"""Rule-based URL evidence extraction. Each finding is a Signal traceable to the URL itself."""
from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass, field
from urllib.parse import parse_qs, unquote

from ..config import settings
from ..schemas import Signal
from .brands import Brand, lookalike_brand_in_url, official_brand_for
from .domains import FREE_HOSTING, SUSPICIOUS_TLDS, URL_SHORTENERS, ParsedUrl, parse_url

SENSITIVE_WORDS = [
    "login", "signin", "sign-in", "verify", "verification", "kyc", "update", "secure", "account", "banking",
    "wallet", "reward", "refund", "unlock", "suspend", "blocked", "confirm", "password", "otp", "pan",
    "aadhaar", "aadhar", "netbanking", "ekyc", "rewardpoint", "redeem", "claim", "challan", "parcel",
]
RISKY_FILE_EXT = (".apk", ".exe", ".scr", ".bat", ".msi", ".vbs", ".jar", ".xapk", ".apks")


@dataclass
class UrlFindings:
    parsed: ParsedUrl
    signals: list[Signal] = field(default_factory=list)
    official_brand: Brand | None = None
    lookalike_brand: Brand | None = None
    redirect_chain: list[str] = field(default_factory=list)
    final_url: ParsedUrl | None = None
    notes: list[str] = field(default_factory=list)


def _sig(sid: str, category: str, severity: str, weight: float, message: str, evidence: str | None = None) -> Signal:
    return Signal(id=sid, category=category, severity=severity, weight=weight, message=message, evidence=evidence)


def _host_signals(p: ParsedUrl) -> list[Signal]:
    s: list[Signal] = []
    if p.is_ip:
        s.append(_sig("url.ip_host", "url_structure", "high", 0.35,
                      "The link points to a raw IP address instead of a named website.", p.host))
    if "xn--" in p.host:
        s.append(_sig("url.punycode", "url_structure", "medium", 0.3,
                      "The domain uses internationalised (punycode) characters, which can imitate familiar letters.", p.host))
    if p.suffix.split(".")[-1] in SUSPICIOUS_TLDS:
        s.append(_sig("url.suspicious_tld", "domain_reputation", "low", 0.12,
                      f"The domain ends in .{p.suffix}, an extension frequently used for throw-away scam sites.", p.registered_domain))
    if p.registered_domain in FREE_HOSTING:
        s.append(_sig("url.free_hosting", "domain_reputation", "medium", 0.2,
                      f"The page is hosted on {p.registered_domain}, a free platform where anyone can publish a site.", p.host))
    if p.subdomain and len(p.subdomain.split(".")) >= 3:
        s.append(_sig("url.deep_subdomains", "url_structure", "low", 0.12,
                      "The address has many sub-domain levels, a common trick to bury the real domain.", p.host))
    if p.domain.count("-") >= 2:
        s.append(_sig("url.hyphenated_domain", "url_structure", "low", 0.1,
                      "The domain name is built from several hyphenated words.", p.registered_domain))
    if p.domain and sum(ch.isdigit() for ch in p.domain) >= 3 and not p.is_ip:
        s.append(_sig("url.digits_in_domain", "url_structure", "low", 0.05,
                      "The domain name contains several digits.", p.registered_domain))
    if p.port and p.port not in (80, 443):
        s.append(_sig("url.nonstandard_port", "url_structure", "low", 0.1,
                      f"The link uses an unusual network port ({p.port}).", str(p.port)))
    return s


def _path_signals(p: ParsedUrl, raw: str) -> list[Signal]:
    s: list[Signal] = []
    if "@" in raw.split("://", 1)[-1].split("/", 1)[0]:
        s.append(_sig("url.at_symbol", "url_structure", "high", 0.3,
                      "The link contains '@' before the host; browsers ignore everything before it, hiding the real destination.", raw))
    if p.scheme == "http" and not p.is_ip:
        s.append(_sig("url.no_https", "transport", "low", 0.06,
                      "The link does not use HTTPS, so data sent to it is not encrypted.", p.normalized))
    if len(p.normalized) > 120:
        s.append(_sig("url.long", "url_structure", "low", 0.05, "The link is unusually long.", f"{len(p.normalized)} characters"))
    path_q = unquote(p.path + "?" + p.query).lower()
    host_low = p.host.lower()
    words = sorted({w for w in SENSITIVE_WORDS if w in path_q or w in host_low})
    if words:
        s.append(_sig("url.sensitive_keywords", "content", "medium" if len(words) >= 2 else "low",
                      min(0.08 * len(words), 0.25),
                      "The link contains words typical of credential or payment-harvesting pages.", ", ".join(words)))
    if p.path.lower().endswith(RISKY_FILE_EXT):
        s.append(_sig("url.risky_download", "payload", "high", 0.45,
                      "The link downloads an app or program file directly (e.g. an .apk). Fake banking/utility apps are a common fraud route in India.",
                      p.path.rsplit("/", 1)[-1]))
    qs = parse_qs(p.query)
    for key, vals in qs.items():
        if any(re.match(r"(?i)^(https?:)?//", v) for v in vals) and key.lower() in {"url", "u", "redirect", "next", "target", "dest", "continue", "r", "link", "goto"}:
            s.append(_sig("url.embedded_redirect", "url_structure", "low", 0.1,
                          "The link carries another web address as a redirect parameter.", f"{key}={vals[0][:80]}"))
            break
    return s


def _is_public_host(host: str) -> bool:
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return False
    return True


def resolve_redirects(url: str) -> tuple[list[str], str | None]:
    """Follow redirects with HEAD/GET (no body download). Only when network checks are enabled."""
    import httpx

    chain: list[str] = []
    current = url
    try:
        with httpx.Client(follow_redirects=False, timeout=settings.network_timeout_s,
                          headers={"User-Agent": "PhishGuard-India/1.0 (+research)"}) as client:
            for _ in range(settings.max_redirects + 1):
                host = parse_url(current).host
                if not host or not _is_public_host(host):
                    return chain, "Stopped: destination resolves to a private or unresolvable address."
                resp = client.head(current)
                if resp.status_code in (405, 501):
                    resp = client.get(current, headers={"Range": "bytes=0-0"})
                chain.append(current)
                if resp.is_redirect and resp.headers.get("location"):
                    current = str(resp.next_request.url) if resp.next_request else resp.headers["location"]
                    continue
                return chain, None
            return chain, f"Stopped after {settings.max_redirects} redirects."
    except httpx.HTTPError as exc:
        return chain, f"Network check failed: {type(exc).__name__}"


def analyze_url(raw: str, claimed_brands: list[Brand] | None = None) -> UrlFindings:
    parsed = parse_url(raw)
    f = UrlFindings(parsed=parsed)
    if not parsed.valid:
        f.notes.append(parsed.error or "Invalid URL")
        return f

    f.signals += _host_signals(parsed)
    f.signals += _path_signals(parsed, raw)

    if parsed.registered_domain in URL_SHORTENERS:
        f.signals.append(_sig("url.shortener", "obfuscation", "medium", 0.15,
                              f"The link uses the URL shortener {parsed.registered_domain}, which hides the real destination.", parsed.host))

    target = parsed
    if settings.enable_network_checks:
        chain, problem = resolve_redirects(parsed.normalized)
        f.redirect_chain = chain
        if problem:
            f.notes.append(problem)
        if len(chain) > 1:
            final = parse_url(chain[-1])
            f.final_url = final
            if final.valid and final.registered_domain != parsed.registered_domain:
                f.signals.append(_sig("url.cross_domain_redirect", "redirect", "medium", 0.15,
                                      "The link redirects to a different website than the one shown.",
                                      f"{parsed.registered_domain} → {final.registered_domain}"))
                f.signals += [s.model_copy(update={"id": s.id + ".final"}) for s in _host_signals(final)]
                target = final
    elif parsed.registered_domain in URL_SHORTENERS:
        f.notes.append("Shortened link was not expanded because network checks are disabled.")

    f.official_brand = official_brand_for(target)
    if f.official_brand:
        f.signals.append(_sig("brand.official_domain", "brand", "benign", -0.6,
                              f"The destination is an official domain of {f.official_brand.name}.", target.registered_domain))
    else:
        hit = lookalike_brand_in_url(target)
        if hit:
            f.lookalike_brand = hit.brand
            f.signals.append(_sig(f"brand.lookalike_{hit.kind}", "brand", "high", 0.5,
                                  f"The address imitates {hit.brand.name} but is not one of its official domains.", hit.detail))

    for brand in claimed_brands or []:
        if f.official_brand is brand or f.lookalike_brand is brand:
            continue
        if not brand.owns(target.host) and target.registered_domain not in URL_SHORTENERS:
            f.signals.append(_sig("brand.claim_mismatch", "brand", "high", 0.45,
                                  f"The message claims to be from {brand.name}, but the link goes to {target.registered_domain or target.host}, which is not an official {brand.name} domain.",
                                  f"claimed {brand.name}; official: {', '.join(brand.official_domains[:3])}"))
    return f
