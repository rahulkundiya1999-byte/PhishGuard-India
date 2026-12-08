"""Decode QR codes from uploaded images (OpenCV) and classify the payload."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import parse_qs, unquote, urlsplit

import cv2
import numpy as np


class QrDecodeError(ValueError):
    pass


@dataclass
class QrPayload:
    raw: str
    kind: str  # url | upi | wifi | text | other
    details: dict = field(default_factory=dict)


def _decode_with(img: np.ndarray) -> list[str]:
    det = cv2.QRCodeDetector()
    try:
        ok, decoded, _, _ = det.detectAndDecodeMulti(img)
        if ok:
            vals = [d for d in decoded if d]
            if vals:
                return vals
    except cv2.error:
        pass
    try:
        val, _, _ = det.detectAndDecode(img)
        return [val] if val else []
    except cv2.error:
        return []


def decode_qr_image(data: bytes) -> list[str]:
    if not data:
        raise QrDecodeError("The uploaded file is empty.")
    arr = np.frombuffer(data, dtype=np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if img is None:
        raise QrDecodeError("The file is not a readable image (use PNG, JPEG, WEBP or BMP).")
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    attempts = [img, gray]
    h, w = gray.shape
    if max(h, w) < 600:
        attempts.append(cv2.resize(gray, None, fx=3, fy=3, interpolation=cv2.INTER_NEAREST))
    if max(h, w) > 2000:
        scale = 1600 / max(h, w)
        attempts.append(cv2.resize(gray, None, fx=scale, fy=scale, interpolation=cv2.INTER_AREA))
    attempts.append(cv2.adaptiveThreshold(gray, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 31, 10))
    attempts.append(cv2.copyMakeBorder(gray, 40, 40, 40, 40, cv2.BORDER_CONSTANT, value=255))
    for candidate in attempts:
        vals = _decode_with(candidate)
        if vals:
            return list(dict.fromkeys(vals))
    return []


def classify_payload(raw: str) -> QrPayload:
    s = raw.strip()
    low = s.lower()
    if low.startswith("upi://"):
        q = parse_qs(urlsplit(s).query)
        details = {k: unquote(v[0]) for k, v in q.items() if v}
        return QrPayload(s, "upi", {
            "payee_address": details.get("pa"), "payee_name": details.get("pn"), "amount": details.get("am"),
            "note": details.get("tn"), "currency": details.get("cu"), "mode": urlsplit(s).netloc,
        })
    if low.startswith("wifi:"):
        ssid = re.search(r"S:([^;]*)", s)
        return QrPayload(s, "wifi", {"ssid": ssid.group(1) if ssid else None})
    if re.match(r"^(https?://|www\.)", low) or re.match(r"^[a-z0-9-]+(\.[a-z0-9-]+)+(/\S*)?$", low):
        return QrPayload(s, "url", {})
    if re.match(r"^[a-z][a-z0-9+.-]*:", low) and not low.startswith(("mailto:", "tel:", "sms:", "smsto:")):
        return QrPayload(s, "other", {"scheme": low.split(":", 1)[0]})
    return QrPayload(s, "text", {})
