"""Combine signals into one of four verdicts with a reliability level.

Decision logic (documented in docs/VERDICT_LOGIC.md):
  risk = 1 - Π(1 - w)  over phishing-leaning signals (noisy-OR, w in (0,1))
  risk *= Π(1 - |b|)   over benign signals
  risk ≥ 0.70                              → phishing
  0.35 ≤ risk < 0.70                       → suspicious
  risk < 0.20 and benign evidence ≥ 0.25   → safe
  otherwise                                → cannot_determine (abstain)
The numbers are hand-set heuristics, not calibrated probabilities, unless a calibrated model contributes.
"""
from __future__ import annotations

from ..schemas import ModelInfo, Signal

PHISHING_T = 0.70
SUSPICIOUS_T = 0.35
SAFE_T = 0.20
MIN_BENIGN = 0.25


def dedupe(signals: list[Signal]) -> list[Signal]:
    best: dict[str, Signal] = {}
    for s in signals:
        if s.id not in best or abs(s.weight) > abs(best[s.id].weight):
            best[s.id] = s
    return list(best.values())


def risk_score(signals: list[Signal]) -> tuple[float, float]:
    keep_phish = 1.0
    keep_benign = 1.0
    benign_total = 0.0
    for s in signals:
        if s.weight > 0:
            keep_phish *= 1 - min(s.weight, 0.95)
        elif s.weight < 0:
            keep_benign *= 1 - min(-s.weight, 0.95)
            benign_total += -s.weight
    return (1 - keep_phish) * keep_benign, benign_total


def model_signal(model: ModelInfo) -> Signal | None:
    if not model.used or model.probability is None:
        return None
    p = model.probability
    if model.decision == "phishing":
        return Signal(id="model.url_phishing", category="model", severity="high", weight=round(min(0.6, 0.6 * p), 3),
                      message=f"The URL classifier rates this link as likely phishing (score {p:.2f}).", evidence=model.name)
    if model.decision == "safe":
        return Signal(id="model.url_benign", category="model", severity="benign", weight=-0.3,
                      message=f"The URL classifier rates this link as likely legitimate (score {p:.2f}).", evidence=model.name)
    return Signal(id="model.url_abstain", category="model", severity="info", weight=0.0,
                  message=f"The URL classifier is unsure about this link (score {p:.2f} is inside its abstention band).", evidence=model.name)


def decide(signals: list[Signal], has_content: bool, uncertainty_notes: list[str], model: ModelInfo):
    signals = dedupe(signals)
    risk, benign = risk_score(signals)
    risk = round(min(max(risk, 0.0), 1.0), 4)
    phish_sigs = sorted([s for s in signals if s.weight > 0], key=lambda s: -s.weight)
    benign_sigs = sorted([s for s in signals if s.weight < 0], key=lambda s: s.weight)

    if not has_content:
        verdict = "cannot_determine"
    elif risk >= PHISHING_T:
        verdict = "phishing"
    elif risk >= SUSPICIOUS_T:
        verdict = "suspicious"
    elif risk < SAFE_T and benign >= MIN_BENIGN:
        verdict = "safe"
    else:
        verdict = "cannot_determine"

    # Reliability: how many independent kinds of evidence agree, and what we could not check.
    strong_cats = {s.category for s in phish_sigs if s.weight >= 0.1}
    if verdict in ("phishing", "suspicious"):
        if len(strong_cats) >= 3 or (len(strong_cats) >= 2 and phish_sigs[0].weight >= 0.4):
            reliability = "high"
        elif len(strong_cats) >= 2 or phish_sigs[0].weight >= 0.3:
            reliability = "medium"
        else:
            reliability = "low"
    elif verdict == "safe":
        reliability = "high" if benign >= 0.5 and not phish_sigs else "medium" if not any(s.weight >= 0.1 for s in phish_sigs) else "low"
    else:
        reliability = "low"
    if uncertainty_notes and reliability != "low":
        reliability = "medium" if reliability == "high" else "low"
    if model.used and model.decision and verdict in ("phishing", "safe"):
        disagrees = (verdict == "phishing" and model.decision == "safe") or (verdict == "safe" and model.decision == "phishing")
        if disagrees:
            reliability = "low"

    if verdict in ("phishing", "suspicious"):
        confidence = risk
    elif verdict == "safe":
        confidence = round(1 - risk, 4)
    else:
        confidence = 0.0

    reasons = [s.message for s in phish_sigs[:6]]
    if verdict == "safe":
        reasons = [s.message for s in benign_sigs[:4]] + reasons
    if verdict == "cannot_determine":
        if not has_content:
            reasons.insert(0, "There was not enough analysable content (no readable text, link or code).")
        elif not any(s.weight >= 0.1 for s in phish_sigs):
            reasons.insert(0, "No significant phishing indicators were found, but there is not enough positive evidence (such as an official domain) to call this safe.")
        else:
            reasons.insert(0, "Some weak warning signs were found, but not enough to call this suspicious.")
        reasons += [s.message for s in benign_sigs[:2]]
    return verdict, confidence, risk, reliability, reasons, signals


def recommended_actions(verdict: str, channel: str) -> list[str]:
    common_report = "Report it on the National Cyber Crime Reporting Portal (cybercrime.gov.in) or call 1930 if money was lost."
    if verdict == "phishing":
        acts = [
            "Do not click the link, scan the code, call the number, or reply.",
            "Never share OTP, UPI PIN, card details, passwords or Aadhaar/PAN details in response to this.",
            "If you already entered details or paid, call your bank immediately to block cards/UPI and call 1930.",
            common_report,
        ]
        if channel == "sms":
            acts.insert(2, "Report suspected fraud SMS/calls on Sanchar Saathi (Chakshu) at sancharsaathi.gov.in, then delete the message.")
        if channel == "email":
            acts.insert(2, "Use your mail app's 'Report phishing' option, then delete the e-mail.")
        if channel == "qr":
            acts.insert(1, "Scanning a UPI QR code always sends money; you never need to scan or enter a PIN to receive money.")
        return acts
    if verdict == "suspicious":
        return [
            "Do not act on this message until you verify it independently.",
            "Open the official app or type the official website address yourself instead of using the link.",
            "Contact the organisation through the phone number on its official website or your card/passbook.",
            common_report,
        ]
    if verdict == "safe":
        return [
            "No phishing indicators were found and the destination matches an official domain.",
            "Still never share OTPs or PINs; genuine organisations do not ask for them.",
        ]
    return [
        "Treat this with caution: the analysis could not reach a confident conclusion.",
        "Verify by contacting the organisation through its official app, website or helpline.",
        "If you think it is a scam, use 'Report a scam' so analysts can review it.",
    ]
