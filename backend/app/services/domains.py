"""URL parsing, normalisation and URL extraction from free text."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

import tldextract

# Offline extractor: uses the public-suffix snapshot bundled with tldextract (no network calls).
# bank.in / fin.in are RBI-mandated restricted zones for regulated entities.
_extract = tldextract.TLDExtract(suffix_list_urls=(), extra_suffixes=["bank.in", "fin.in"])

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly", "rb.gy", "shorturl.at",
    "tiny.cc", "rebrand.ly", "buff.ly", "t.ly", "v.gd", "s.id", "bitly.com", "short.io", "shorturl.asia",
    "surl.li", "tny.im", "lnkd.in", "qrco.de", "u.to", "clck.ru", "urlz.fr", "x.gd", "n9.cl", "shrtco.de",
}

# Platforms where anyone can host content under a shared parent domain.
FREE_HOSTING = {
    "web.app", "firebaseapp.com", "github.io", "netlify.app", "vercel.app", "pages.dev", "workers.dev",
    "000webhostapp.com", "weebly.com", "wixsite.com", "blogspot.com", "glitch.me", "herokuapp.com",
    "repl.co", "ngrok.io", "ngrok-free.app", "duckdns.org", "no-ip.org", "ddns.net", "azurewebsites.net",
    "onrender.com", "fly.dev", "surge.sh", "webflow.io", "square.site", "godaddysites.com", "sites.google.com",
    "forms.gle", "trycloudflare.com", "r2.dev", "framer.app", "glide.page", "mystrikingly.com", "jimdosite.com",
    "carrd.co", "web3forms.com", "ipfs.io", "dweb.link", "qr-code-generator.com",
}

SUSPICIOUS_TLDS = {
    "xyz", "top", "icu", "click", "live", "buzz", "rest", "cfd", "sbs", "shop", "online", "site", "fun",
    "monster", "quest", "cyou", "bond", "lol", "tk", "ml", "ga", "cf", "gq", "work", "support", "help",
    "loan", "win", "vip", "cc", "pw", "zip", "mov", "info", "today", "link", "club", "life", "store",
}

_URL_RE = re.compile(
    r"""(?ix)
    \b(
      (?:https?://|hxxps?://|www\.)[^\s<>"'`]+            # explicit scheme or www.
      |
      (?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+          # bare domain ...
      (?:[a-z]{2,24})                                       # ... with a TLD
      (?::\d{2,5})?(?:/[^\s<>"'`]*)?
    )
    """
)
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_TRAILING = ".,;:!?)]}'\">"


@dataclass
class ParsedUrl:
    original: str
    normalized: str
    scheme: str
    host: str
    port: int | None
    path: str
    query: str
    subdomain: str
    domain: str
    suffix: str
    registered_domain: str
    is_ip: bool
    valid: bool
    error: str | None = None

    @property
    def campaign_key(self) -> str:
        """Grouping key: registered domain, or full host where the parent domain is shared by many tenants."""
        if self.registered_domain in FREE_HOSTING or self.registered_domain in URL_SHORTENERS:
            return (self.host + self.path) if self.registered_domain in URL_SHORTENERS else self.host
        return self.registered_domain or self.host


def parse_url(raw: str) -> ParsedUrl:
    original = raw.strip()
    text = original
    # De-fang common obfuscations used when sharing malicious links.
    text = re.sub(r"^hxxp", "http", text, flags=re.I).replace("[.]", ".").replace("(.)", ".")
    if not re.match(r"^[a-z][a-z0-9+.-]*:", text, re.I):
        text = "http://" + text
    try:
        parts = urlsplit(text)
        host = (parts.hostname or "").rstrip(".").lower()
        port = parts.port
    except ValueError as exc:
        return ParsedUrl(original, text, "", "", None, "", "", "", "", "", "", False, False, f"Unparseable URL: {exc}")

    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        return ParsedUrl(original, text, scheme, host, None, parts.path, parts.query, "", "", "", "", False, False,
                         f"Unsupported scheme '{scheme}'")
    if not host:
        return ParsedUrl(original, text, scheme, "", None, parts.path, parts.query, "", "", "", "", False, False, "No host in URL")

    is_ip = False
    try:
        ipaddress.ip_address(host.strip("[]"))
        is_ip = True
    except ValueError:
        # Integer / hex encoded IPs such as http://3232235777
        if re.fullmatch(r"(0x[0-9a-f]+|\d{8,10})", host):
            is_ip = True

    if is_ip:
        sub, dom, suf, reg = "", host, "", host
    else:
        try:
            host_idna = host.encode("idna").decode("ascii")
        except UnicodeError:
            host_idna = host
        host = host_idna
        ext = _extract(host)
        sub, dom, suf = ext.subdomain, ext.domain, ext.suffix
        reg = f"{dom}.{suf}" if dom and suf else ""
        if not suf:
            return ParsedUrl(original, text, scheme, host, port, parts.path, parts.query, sub, dom, suf, reg, False, False,
                             "Host has no recognised public suffix")

    normalized = f"{scheme}://{host}{':' + str(port) if port else ''}{parts.path or '/'}"
    if parts.query:
        normalized += "?" + parts.query
    return ParsedUrl(original, normalized, scheme, host, port, parts.path or "/", parts.query, sub, dom, suf, reg, is_ip, True)


def extract_urls(text: str) -> list[str]:
    """Find URLs (including bare domains like sbi-kyc.xyz/login) in free text, de-duplicated in order."""
    emails = {m.group(0).lower() for m in _EMAIL_RE.finditer(text)}
    found: list[str] = []
    seen: set[str] = set()
    cleaned = text.replace("[.]", ".").replace("(.)", ".")
    for m in _URL_RE.finditer(cleaned):
        candidate = m.group(1).rstrip(_TRAILING)
        start = m.start(1)
        # Skip the domain part of an e-mail address.
        if start > 0 and cleaned[start - 1] == "@":
            continue
        if any(candidate.lower() in e for e in emails) and "/" not in candidate:
            continue
        if not re.match(r"(?i)^(https?|hxxps?)://", candidate):
            # Bare domain: require a real public suffix to avoid matching "e.g." or "Rs.500".
            host = candidate.split("/")[0].split(":")[0]
            if not _extract(host).suffix or re.fullmatch(r"[\d.]+", host):
                continue
        key = candidate.lower()
        if key not in seen:
            seen.add(key)
            found.append(candidate)
    return found


def extract_emails(text: str) -> list[str]:
    seen: list[str] = []
    for m in _EMAIL_RE.finditer(text):
        e = m.group(0).lower().rstrip(".")
        if e not in seen:
            seen.append(e)
    return seen


def registered_domain_of(host: str) -> str:
    host = host.strip().lower().rstrip(".")
    ext = _extract(host)
    return f"{ext.domain}.{ext.suffix}" if ext.domain and ext.suffix else host


def osa_distance(a: str, b: str) -> int:
    """Optimal string alignment distance (Levenshtein + adjacent transpositions)."""
    la, lb = len(a), len(b)
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[la][lb]
