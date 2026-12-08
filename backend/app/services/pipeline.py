"""Shared analysis pipeline: every channel reduces to text + URLs + channel-specific signals, then one verdict engine."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from ..config import settings
from ..schemas import AnalysisResult, CampaignInfo, Indicators, ModelInfo, Signal
from .brands import Brand
from .domains import URL_SHORTENERS, extract_emails, extract_urls
from .email_analysis import analyze_email
from .ml import load_model, predict_url
from .qr import classify_payload, decode_qr_image
from .text_analysis import analyze_text
from .url_analysis import UrlFindings, analyze_url
from .verdict import decide, model_signal, recommended_actions

MAX_URLS = 10


@dataclass
class Evidence:
    channel: str
    signals: list[Signal] = field(default_factory=list)
    url_findings: list[UrlFindings] = field(default_factory=list)
    claimed_brands: list[Brand] = field(default_factory=list)
    phone_numbers: list[str] = field(default_factory=list)
    upi_ids: list[str] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)
    text: str = ""
    has_content: bool = False
    notes: list[str] = field(default_factory=list)
    extracted: dict[str, Any] = field(default_factory=dict)
    model: ModelInfo = field(default_factory=ModelInfo)


def _add_urls(ev: Evidence, urls: list[str]) -> None:
    probs: list[ModelInfo] = []
    for u in urls[:MAX_URLS]:
        uf = analyze_url(u, ev.claimed_brands)
        ev.url_findings.append(uf)
        if not uf.parsed.valid:
            ev.notes.extend(uf.notes)
            continue
        ev.has_content = True
        ev.signals.extend(uf.signals)
        ev.notes.extend(n for n in uf.notes if "not expanded" in n or "Stopped" in n or "failed" in n)
        mi = predict_url(uf.final_url.normalized if uf.final_url else uf.parsed.normalized)
        probs.append(mi)
    if len(urls) > MAX_URLS:
        ev.notes.append(f"Only the first {MAX_URLS} links were analysed.")
    used = [m for m in probs if m.used and m.probability is not None]
    if used:
        ev.model = max(used, key=lambda m: m.probability or 0)
    elif probs:
        ev.model = probs[0]
    elif load_model() is None:
        ev.model = ModelInfo(used=False, note="No trained URL model is installed; verdict is based on rule-based evidence only.")

    # An "official domain" benign signal only counts if every analysed link is official.
    valid = [uf for uf in ev.url_findings if uf.parsed.valid]
    if valid and not all(uf.official_brand for uf in valid):
        ev.signals = [s for s in ev.signals if s.id != "brand.official_domain"]


def _add_text(ev: Evidence, text: str, sender: str | None = None) -> None:
    tf = analyze_text(text, sender)
    ev.text = text
    ev.signals.extend(tf.signals)
    for b in tf.claimed_brands:
        if b not in ev.claimed_brands:
            ev.claimed_brands.append(b)
    ev.phone_numbers += [p for p in tf.phone_numbers if p not in ev.phone_numbers]
    ev.upi_ids += [u for u in tf.upi_ids if u not in ev.upi_ids]
    ev.emails += [e for e in extract_emails(text) if e not in ev.emails]
    if tf.word_count >= 3:
        ev.has_content = True


def evidence_from_url(url: str) -> Evidence:
    ev = Evidence(channel="url")
    _add_urls(ev, [url])
    if ev.url_findings and not ev.url_findings[0].parsed.valid:
        ev.extracted["error"] = ev.url_findings[0].notes[0] if ev.url_findings[0].notes else "Invalid URL"
    return ev


def evidence_from_sms(text: str, sender: str | None) -> Evidence:
    ev = Evidence(channel="sms")
    _add_text(ev, text, sender)
    urls = extract_urls(text)
    _add_urls(ev, urls)
    if ev.text and not urls and not ev.phone_numbers and not ev.upi_ids:
        ev.extracted["note"] = "No links, phone numbers or UPI IDs were found in the message."
    ev.extracted["sender"] = sender
    return ev


def evidence_from_email(data: bytes) -> Evidence:
    ef = analyze_email(data)
    ev = Evidence(channel="email")
    ev.claimed_brands = list(ef.claimed_brands)
    _add_text(ev, f"{ef.subject}\n{ef.body_text}")
    ev.signals.extend(ef.signals)
    ev.has_content = True
    _add_urls(ev, ef.urls)
    if ef.from_address and ef.from_address not in ev.emails:
        ev.emails.insert(0, ef.from_address)
    if not ef.has_auth_results:
        ev.notes.append("The file has no SPF/DKIM/DMARC results, so sender authenticity could not be checked.")
    ev.extracted = {
        "subject": ef.subject, "from": f"{ef.from_display} <{ef.from_address}>".strip(), "reply_to": ef.reply_to or None,
        "return_path": ef.return_path or None, "authentication": ef.auth, "received_hops": ef.received_hops,
        "attachments": ef.attachments, "links_found": len(ef.urls), "body_preview": ef.body_text[:500],
    }
    return ev


def evidence_from_qr(data: bytes) -> Evidence:
    payloads = decode_qr_image(data)
    ev = Evidence(channel="qr")
    if not payloads:
        ev.extracted = {"decoded": [], "error": "No QR code could be decoded from this image. Try a sharper, well-lit, uncropped photo."}
        return ev
    raw = payloads[0]
    p = classify_payload(raw)
    ev.extracted = {"decoded": payloads, "payload_type": p.kind, "details": p.details}
    if len(payloads) > 1:
        ev.notes.append(f"The image contains {len(payloads)} QR codes; only the first was analysed.")
    if p.kind == "url":
        _add_urls(ev, [raw])
    elif p.kind == "upi":
        ev.has_content = True
        pa = (p.details.get("payee_address") or "").lower()
        if pa:
            ev.upi_ids.append(pa)
        ev.signals.append(Signal(id="qr.upi_payment", category="financial", severity="info", weight=0.0,
                                 message="This QR code is a UPI payment request: scanning it and entering your PIN sends money to the payee.",
                                 evidence=f"payee {pa or 'unknown'}" + (f", amount ₹{p.details['amount']}" if p.details.get("amount") else "")))
        name = p.details.get("payee_name") or ""
        _add_text(ev, " ".join(x for x in [name, p.details.get("note") or ""] if x))
        ev.has_content = True
        for brand in ev.claimed_brands:
            handle_owner = pa.split("@")[0]
            if not any(t in handle_owner for t in brand.tokens):
                ev.signals.append(Signal(id="qr.upi_brand_mismatch", category="brand", severity="medium", weight=0.3,
                                         message=f"The payee name mentions {brand.name}, but the UPI ID does not look like an official {brand.name} account.",
                                         evidence=f"pn={name}, pa={pa}"))
                break
        if p.details.get("amount"):
            ev.signals.append(Signal(id="qr.upi_preset_amount", category="financial", severity="low", weight=0.1,
                                     message="The amount is pre-filled in the QR code; check it matches what you intend to pay.",
                                     evidence=f"₹{p.details['amount']}"))
    elif p.kind == "text":
        _add_text(ev, raw)
        _add_urls(ev, extract_urls(raw))
    elif p.kind == "wifi":
        ev.has_content = True
        ev.signals.append(Signal(id="qr.wifi", category="payload", severity="low", weight=0.1,
                                 message="The QR code joins a Wi-Fi network. Unknown networks can intercept traffic.",
                                 evidence=p.details.get("ssid")))
    else:
        ev.has_content = True
        ev.signals.append(Signal(id="qr.unusual_scheme", category="payload", severity="medium", weight=0.2,
                                 message=f"The QR code opens an unusual link type ('{p.details.get('scheme')}:').", evidence=raw[:120]))
    return ev


def build_result(ev: Evidence) -> AnalysisResult:
    if not ev.model.used and not ev.model.note:
        ev.model = ModelInfo(used=False, note="No URL to score with a model; verdict is based on rule-based evidence only."
                             if load_model() else "No trained URL model is installed; verdict is based on rule-based evidence only.")
    sig = model_signal(ev.model)
    signals = ev.signals + ([sig] if sig else [])
    verdict, confidence, risk, reliability, reasons, signals = decide(signals, ev.has_content, ev.notes, ev.model)

    urls, domains = [], []
    for uf in ev.url_findings:
        if uf.parsed.valid:
            urls.append(uf.parsed.normalized)
            for d in [uf.parsed.registered_domain] + ([uf.final_url.registered_domain] if uf.final_url else []):
                if d and d not in domains:
                    domains.append(d)
    brand_mismatch = any(s.category == "brand" and s.weight > 0 for s in signals)
    claimed = [b.name for b in ev.claimed_brands]
    for uf in ev.url_findings:
        if uf.lookalike_brand and uf.lookalike_brand.name not in claimed:
            claimed.append(uf.lookalike_brand.name)

    limitations = [
        "Analysis uses the submitted content only; the destination web page itself is not opened or rendered.",
        "Domain age, WHOIS and live threat-intelligence feeds are not checked.",
    ]
    if not settings.enable_network_checks and ev.url_findings:
        limitations.append("Redirects were not followed (network checks are disabled), so shortened links are judged on the visible address only.")
    if not ev.model.used:
        limitations.append("No machine-learning model was used for this result; scores are rule-based heuristics, not calibrated probabilities.")
    limitations += ev.notes
    if not ev.has_content and ev.extracted.get("error"):
        reasons = [ev.extracted["error"]] + reasons

    extracted = dict(ev.extracted)
    if ev.url_findings:
        extracted["url_details"] = [
            {"input": uf.parsed.original, "normalized": uf.parsed.normalized, "host": uf.parsed.host,
             "registered_domain": uf.parsed.registered_domain, "valid": uf.parsed.valid,
             "official_brand": uf.official_brand.name if uf.official_brand else None,
             "redirect_chain": uf.redirect_chain, "is_shortener": uf.parsed.registered_domain in URL_SHORTENERS,
             "error": uf.parsed.error}
            for uf in ev.url_findings
        ]

    return AnalysisResult(
        channel=ev.channel, verdict=verdict, confidence=confidence, risk_score=risk, reliability=reliability,
        reasons=reasons, signals=sorted(signals, key=lambda s: -s.weight),
        indicators=Indicators(urls=urls, domains=domains, brand_mismatch=brand_mismatch, claimed_brands=claimed,
                              phone_numbers=ev.phone_numbers, upi_ids=ev.upi_ids, email_addresses=ev.emails),
        campaign=CampaignInfo(), recommended_actions=recommended_actions(verdict, ev.channel), model=ev.model,
        limitations=limitations, extracted=extracted, analyzed_at=datetime.now(timezone.utc),
    )
