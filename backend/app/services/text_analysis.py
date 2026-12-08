"""Message-text evidence (SMS, chat messages, e-mail bodies, QR text payloads), tuned to scams common in India."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..schemas import Signal
from .brands import Brand, brands_claimed_in_text

# Each pattern group: (signal id, category, severity, weight, explanation, regexes)
PATTERN_GROUPS: list[tuple[str, str, str, float, str, list[str]]] = [
    ("text.urgency", "social_engineering", "medium", 0.15,
     "The message pressures you to act immediately or face a penalty.",
     [r"\burgent(ly)?\b", r"\bimmediate(ly)?\b", r"within \d+\s*(hours?|hrs?|minutes?|mins?|days?)", r"\btoday\b.*\b(block|suspend|disconnect|expire)",
      r"\b(will be|has been|is|are|get) (blocked|suspended|deactivated|disconnected|closed|terminated|frozen|cancel?led)\b",
      r"\blast (date|day|chance|reminder)\b", r"\bexpir(es|ing|ed) (today|soon|tonight)\b", r"\bfinal (notice|warning)\b", r"\bturant\b|\bjaldi\b"]),
    ("text.kyc_update", "social_engineering", "high", 0.3,
     "It asks you to update KYC / PAN / Aadhaar details through a link or call, a leading bank-fraud pattern in India. Banks do not ask for this through a link in a message.",
     [r"\b(e-?)?kyc\b.*\b(update|pending|expire|verify|complete|suspend|block)", r"\b(update|verify|link)\b.*\b(pan|aadhaa?r|kyc)\b",
      r"\bpan\s*(card)?\b.*\b(block|suspend|update|link)", r"\baadhaa?r\b.*\b(link|update|verify|suspend)"]),
    ("text.credential_request", "credential_theft", "high", 0.35,
     "It asks you to share or enter an OTP, PIN, password, CVV or card details.",
     [r"\b(share|send|tell|enter|provide|submit|give)\b[^.]{0,40}\b(otp|pin|cvv|password|passcode|card (number|details)|net ?banking)\b",
      r"\b(otp|pin|cvv)\b[^.]{0,30}\b(share|send|enter|provide|batao|bhejo)\b"]),
    ("text.reward_lure", "social_engineering", "medium", 0.22,
     "It promises a prize, cashback, refund or reward you were not expecting.",
     [r"\b(won|winner|win)\b.*\b(rs\.?|inr|₹|prize|lottery|lucky|reward|car|iphone)", r"\blottery\b", r"\blucky draw\b",
      r"\b(cashback|reward points?|redeem|claim)\b.*\b(rs\.?|inr|₹|\d)", r"\b(income tax|itr|gst)\b.*\brefund\b", r"\bkbc\b"]),
    ("text.utility_disconnect", "social_engineering", "high", 0.35,
     "It threatens to cut your electricity/gas/mobile connection unless you call or pay now, a widespread scam template.",
     [r"\b(electricity|power|bijli|light)\b.*\b(disconnect|cut|kaat|band)", r"\b(bill|connection)\b.*\b(not updated|disconnect)",
      r"\b(sim|mobile number|number)\b.*\b(block|deactivat|disconnect)"]),
    ("text.parcel_delivery", "social_engineering", "medium", 0.2,
     "It claims a parcel or courier is held and needs a fee or address update.",
     [r"\b(parcel|package|shipment|courier|consignment)\b.*\b(held|hold|pending|failed|undeliver|customs|address|fee|returned)",
      r"\b(india post|speed post)\b.*\b(address|fee|update|held)"]),
    ("text.job_task_scam", "social_engineering", "medium", 0.25,
     "It offers easy part-time or task-based earnings (e.g. liking videos, rating products), a common investment/task scam.",
     [r"\b(part[- ]?time|work from home|wfh)\b.*\b(earn|income|salary|rs|₹|daily)", r"\bearn\b.*\b(rs\.?|₹|inr)\s?\d[\d,]*\s*(per|/|a)\s*(day|daily|hour)",
      r"\b(like|subscribe|rate)\b.*\b(youtube|videos?|hotel|products?)\b.*\b(earn|pay|rs|₹)", r"\btelegram\b.*\b(join|task|earn)"]),
    ("text.authority_threat", "social_engineering", "high", 0.3,
     "It impersonates police, courts, customs or regulators and threatens legal action (\"digital arrest\" style).",
     [r"\b(digital arrest|arrest warrant|fir (has been|is) (registered|filed)|cbi|narcotics|money laundering)\b",
      r"\b(court|police|cyber cell|customs|trai|rbi)\b.*\b(notice|case|action|warrant|arrest|block)"]),
    ("text.payment_request", "financial", "medium", 0.18,
     "It asks you to pay, approve a UPI collect request, or scan a code to receive money (receiving money never needs your PIN).",
     [r"\b(pay|payment|transfer)\b.*\b(immediately|now|today|fine|fee|charges?|penalty)", r"\bcollect request\b",
      r"\b(scan|enter (your )?upi pin)\b.*\b(receive|get|credit)", r"\b(processing|registration|verification) fee\b"]),
    ("text.call_number", "social_engineering", "medium", 0.15,
     "It asks you to call or WhatsApp a personal mobile number rather than an official helpline.",
     [r"\b(call|contact|whatsapp|dial|reach)\b[^.\n]{0,30}(\+?91[\s-]?)?[6-9]\d{9}\b"]),
    ("text.remote_access_app", "payload", "high", 0.35,
     "It asks you to install a screen-sharing / remote-access app or an APK, which lets fraudsters control your phone.",
     [r"\b(anydesk|teamviewer|quick ?support|rustdesk|airdroid)\b", r"\b(download|install)\b.*\b(apk|app)\b.*\b(link|below|here)"]),
]

SAFE_HINTS = [
    r"\b(do not|don't|never|dont)\b[^.]{0,30}\b(share|disclose)\b[^.]{0,30}\b(otp|pin|password|cvv)",
    r"\bnever asks? for\b",
]

_PHONE_RE = re.compile(r"(?<!\d)(?:\+?91[\s-]?)?([6-9]\d{4}[\s-]?\d{5})(?!\d)")
_UPI_RE = re.compile(r"\b[\w.\-]{2,256}@(?:ok)?(?:ybl|ibl|axl|upi|paytm|sbi|icici|hdfcbank|axisbank|apl|yapl|okhdfcbank|okicici|oksbi|okaxis|kotak|pnb|barodampay|freecharge|jupiteraxis|fbl|ikwik|waicici|wahdfcbank|waaxis|wasbi|abfspay|naviaxis|ptyes|ptaxis|pthdfc|ptsbi|superyes|timecosmos|slc)\b", re.I)
_DLT_SENDER_RE = re.compile(r"^[A-Z]{2}-[A-Z0-9]{5,6}(-[A-Z])?$")


@dataclass
class TextFindings:
    signals: list[Signal] = field(default_factory=list)
    claimed_brands: list[Brand] = field(default_factory=list)
    phone_numbers: list[str] = field(default_factory=list)
    upi_ids: list[str] = field(default_factory=list)
    matched_groups: list[str] = field(default_factory=list)
    word_count: int = 0


def find_phone_numbers(text: str) -> list[str]:
    out: list[str] = []
    for m in _PHONE_RE.finditer(text):
        n = re.sub(r"\D", "", m.group(1))
        if n not in out:
            out.append(n)
    return out


def find_upi_ids(text: str) -> list[str]:
    out: list[str] = []
    for m in _UPI_RE.finditer(text):
        v = m.group(0).lower()
        if v not in out:
            out.append(v)
    return out


def analyze_text(text: str, sender: str | None = None) -> TextFindings:
    f = TextFindings()
    low = re.sub(r"\s+", " ", text.lower())
    f.word_count = len(low.split())
    f.claimed_brands = brands_claimed_in_text(text)
    f.phone_numbers = find_phone_numbers(text)
    f.upi_ids = find_upi_ids(text)

    safe_context = any(re.search(p, low) for p in SAFE_HINTS)

    for sid, cat, sev, weight, msg, patterns in PATTERN_GROUPS:
        for pat in patterns:
            m = re.search(pat, low)
            if not m:
                continue
            if sid == "text.credential_request" and safe_context:
                break  # "Do not share your OTP" is a warning, not a request.
            snippet = low[max(0, m.start() - 20): m.end() + 20].strip()
            f.signals.append(Signal(id=sid, category=cat, severity=sev, weight=weight, message=msg, evidence=f"…{snippet}…"))
            f.matched_groups.append(sid)
            break

    script_ids = {"text.kyc_update", "text.utility_disconnect", "text.authority_threat", "text.credential_request",
                  "text.remote_access_app", "text.job_task_scam", "text.reward_lure", "text.parcel_delivery"}
    has_script = [g for g in f.matched_groups if g in script_ids]
    has_contact = bool(f.phone_numbers or f.upi_ids or "text.call_number" in f.matched_groups or re.search(r"https?://|www\.|\.[a-z]{2,}/", low))
    if has_script and has_contact and not safe_context:
        f.signals.append(Signal(id="text.script_with_contact", category="scam_script", severity="high", weight=0.4,
                                message="The message follows a known scam script and gives you a number, link or payment ID to act on.",
                                evidence=", ".join(g.split(".", 1)[1] for g in has_script)))

    if safe_context:
        f.signals.append(Signal(id="text.security_warning", category="content", severity="benign", weight=-0.1,
                                message="The message includes a standard 'never share your OTP/PIN' warning, typical of genuine bank alerts.",
                                evidence=None))

    if sender:
        s = sender.strip()
        digits = re.sub(r"\D", "", s)
        if _DLT_SENDER_RE.match(s.upper()):
            f.signals.append(Signal(id="sender.dlt_header", category="sender", severity="info", weight=0.0,
                                    message="The sender is a registered business header (DLT format). Headers can still be misused, so this is not proof of legitimacy.",
                                    evidence=s))
        elif len(digits) >= 10 and f.claimed_brands:
            f.signals.append(Signal(id="sender.personal_number_brand", category="sender", severity="high", weight=0.35,
                                    message=f"The message claims to be from {f.claimed_brands[0].name} but was sent from an ordinary mobile number. Banks and companies send SMS from registered headers such as 'VM-SBIINB'.",
                                    evidence=s))
        elif len(digits) >= 10:
            f.signals.append(Signal(id="sender.personal_number", category="sender", severity="low", weight=0.05,
                                    message="The message came from a personal mobile number rather than a registered business header.",
                                    evidence=s))
    return f
