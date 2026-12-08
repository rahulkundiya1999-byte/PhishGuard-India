"""Parse .eml files with the standard library and extract header, authentication, link and attachment evidence."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser

from ..schemas import Signal
from .brands import Brand, brands_claimed_in_text
from .domains import extract_urls, parse_url, registered_domain_of

RISKY_ATTACHMENT_EXT = (
    ".exe", ".scr", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".bat", ".cmd", ".ps1", ".msi", ".jar", ".apk",
    ".iso", ".img", ".lnk", ".hta", ".html", ".htm", ".shtml", ".svg", ".one", ".xlsm", ".docm", ".pptm",
)


class EmailParseError(ValueError):
    pass


class _LinkCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str]] = []  # (href, visible text)
        self.text_parts: list[str] = []
        self.forms: list[str] = []
        self._href: str | None = None
        self._buf: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("script", "style"):
            self._skip += 1
        if tag == "a" and a.get("href"):
            self._href = a["href"]
            self._buf = []
        if tag == "form":
            self.forms.append(a.get("action") or "")

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1
        if tag == "a" and self._href is not None:
            self.links.append((self._href, " ".join("".join(self._buf).split())))
            self._href = None

    def handle_data(self, data):
        if self._skip:
            return
        self.text_parts.append(data)
        if self._href is not None:
            self._buf.append(data)


@dataclass
class EmailFindings:
    signals: list[Signal] = field(default_factory=list)
    subject: str = ""
    from_display: str = ""
    from_address: str = ""
    from_domain: str = ""
    reply_to: str = ""
    return_path: str = ""
    auth: dict[str, str] = field(default_factory=dict)
    body_text: str = ""
    urls: list[str] = field(default_factory=list)
    attachments: list[str] = field(default_factory=list)
    claimed_brands: list[Brand] = field(default_factory=list)
    received_hops: int = 0
    has_auth_results: bool = False


def _auth_results(msg: EmailMessage) -> dict[str, str]:
    res: dict[str, str] = {}
    headers = (msg.get_all("Authentication-Results") or []) + (msg.get_all("ARC-Authentication-Results") or [])
    for h in headers:
        for mech in ("spf", "dkim", "dmarc"):
            m = re.search(rf"\b{mech}\s*=\s*([a-z]+)", str(h), re.I)
            if m and mech not in res:
                res[mech] = m.group(1).lower()
    spf_hdr = msg.get("Received-SPF")
    if "spf" not in res and spf_hdr:
        m = re.match(r"\s*([a-z]+)", str(spf_hdr), re.I)
        if m:
            res["spf"] = m.group(1).lower()
    return res


def parse_eml(data: bytes) -> tuple[EmailMessage, str, list[tuple[str, str]], list[str], list[str]]:
    if not data or not data.strip():
        raise EmailParseError("The file is empty.")
    try:
        msg = BytesParser(policy=policy.default).parsebytes(data)
    except Exception as exc:  # pragma: no cover - stdlib parser is very tolerant
        raise EmailParseError(f"Could not parse e-mail: {exc}") from exc
    if not any(msg.get(h) for h in ("From", "Subject", "To", "Date", "Message-ID")):
        raise EmailParseError("No e-mail headers found. Upload the raw message (.eml), e.g. via 'Download original' / 'Show original'.")

    text_parts: list[str] = []
    html_texts: list[str] = []
    links: list[tuple[str, str]] = []
    forms: list[str] = []
    attachments: list[str] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        disp = (part.get_content_disposition() or "").lower()
        ctype = part.get_content_type()
        if filename or disp == "attachment":
            attachments.append(filename or f"unnamed ({ctype})")
            continue
        try:
            content = part.get_content()
        except Exception:
            payload = part.get_payload(decode=True) or b""
            content = payload.decode("utf-8", errors="replace")
        if not isinstance(content, str):
            continue
        if ctype == "text/html":
            lc = _LinkCollector()
            try:
                lc.feed(content)
            except Exception:
                pass
            links += lc.links
            forms += lc.forms
            html_texts.append(" ".join(" ".join(lc.text_parts).split()))
        elif ctype.startswith("text/"):
            text_parts.append(content)
    # Prefer the plain-text body; fall back to text extracted from HTML (avoids duplicating multipart/alternative).
    body_parts = [t for t in text_parts if t.strip()] or [t for t in html_texts if t.strip()]
    return msg, "\n".join(body_parts), links, attachments, forms


def analyze_email(data: bytes) -> EmailFindings:
    msg, body, links, attachments, forms = parse_eml(data)
    f = EmailFindings()
    f.subject = str(msg.get("Subject", "") or "")
    disp, addr = parseaddr(str(msg.get("From", "") or ""))
    f.from_display, f.from_address = disp.strip(), addr.lower()
    f.from_domain = f.from_address.split("@")[-1] if "@" in f.from_address else ""
    reply_to = getaddresses([str(msg.get("Reply-To", "") or "")])
    f.reply_to = reply_to[0][1].lower() if reply_to and reply_to[0][1] else ""
    f.return_path = parseaddr(str(msg.get("Return-Path", "") or ""))[1].lower()
    f.received_hops = len(msg.get_all("Received") or [])
    f.auth = _auth_results(msg)
    f.has_auth_results = bool(f.auth)
    f.body_text = body[:20000]
    f.attachments = attachments

    # Links: href targets plus any URLs written in the text.
    hrefs = [h for h, _ in links if h.lower().startswith(("http://", "https://", "www."))]
    f.urls = list(dict.fromkeys(hrefs + extract_urls(body)))[:50]

    sig = f.signals
    from_reg = registered_domain_of(f.from_domain) if f.from_domain else ""

    # Authentication results (recorded by the receiving mail server).
    for mech, w in (("dmarc", 0.4), ("spf", 0.25), ("dkim", 0.25)):
        val = f.auth.get(mech)
        if val in {"fail", "softfail", "permerror"}:
            sig.append(Signal(id=f"email.{mech}_fail", category="email_auth", severity="high" if mech == "dmarc" else "medium", weight=w,
                              message=f"{mech.upper()} check {val}ed: the receiving server could not confirm the message really came from {f.from_domain or 'the claimed sender'}.",
                              evidence=f"{mech}={val}"))
    if f.auth and all(f.auth.get(m) == "pass" for m in ("spf", "dkim", "dmarc")):
        sig.append(Signal(id="email.auth_pass", category="email_auth", severity="benign", weight=-0.25,
                          message=f"SPF, DKIM and DMARC all passed for {f.from_domain}. This confirms the sending domain, not that the domain itself is trustworthy.",
                          evidence="spf=pass dkim=pass dmarc=pass"))

    if f.reply_to and f.from_address:
        rt_reg = registered_domain_of(f.reply_to.split("@")[-1])
        if rt_reg != from_reg:
            sig.append(Signal(id="email.reply_to_mismatch", category="sender", severity="medium", weight=0.2,
                              message="Replies would go to a different domain than the sender's.",
                              evidence=f"From {f.from_address} · Reply-To {f.reply_to}"))

    # Display-name / subject brand claims vs sending domain.
    f.claimed_brands = brands_claimed_in_text(f"{f.from_display} {f.subject}")
    for brand in f.claimed_brands:
        if f.from_domain and not brand.owns(f.from_domain):
            sig.append(Signal(id="email.brand_sender_mismatch", category="brand", severity="high", weight=0.45,
                              message=f"The sender name or subject claims {brand.name}, but the e-mail was sent from {f.from_domain}, which is not an official {brand.name} domain.",
                              evidence=f"\"{f.from_display}\" <{f.from_address}>"))
            break
    if f.from_display and re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", f.from_display):
        shown = re.search(r"[\w.+-]+@([\w-]+\.[\w.]+)", f.from_display).group(1).lower()
        if registered_domain_of(shown) != from_reg:
            sig.append(Signal(id="email.display_name_address", category="sender", severity="high", weight=0.35,
                              message="The sender's display name shows a different e-mail address than the one actually used.",
                              evidence=f"\"{f.from_display}\" <{f.from_address}>"))

    # Links whose visible text names one site while the href goes elsewhere.
    for href, text in links:
        shown = extract_urls(text)
        if not shown or not href.lower().startswith(("http://", "https://")):
            continue
        shown_p, href_p = parse_url(shown[0]), parse_url(href)
        if shown_p.valid and href_p.valid and shown_p.registered_domain != href_p.registered_domain:
            sig.append(Signal(id="email.link_text_mismatch", category="deception", severity="high", weight=0.4,
                              message="A link displays one web address but actually opens a different website.",
                              evidence=f"shows {shown_p.registered_domain} → opens {href_p.registered_domain}"))
            break

    if any(fm for fm in forms):
        sig.append(Signal(id="email.embedded_form", category="credential_theft", severity="high", weight=0.3,
                          message="The e-mail contains an embedded form that submits data to a web address.",
                          evidence=forms[0][:120]))

    risky = [a for a in attachments if a.lower().endswith(RISKY_ATTACHMENT_EXT)]
    if risky:
        sig.append(Signal(id="email.risky_attachment", category="payload", severity="high", weight=0.4,
                          message="The e-mail carries an attachment type often used to deliver malware or fake login pages.",
                          evidence=", ".join(risky[:5])))
    return f
