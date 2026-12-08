"""Numeric URL features shared by the training script (backend/ml/train_url_model.py) and inference.

Training and inference MUST use this one function so preprocessing always matches.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from urllib.parse import unquote

from .domains import FREE_HOSTING, SUSPICIOUS_TLDS, URL_SHORTENERS, parse_url
from .url_analysis import SENSITIVE_WORDS

FEATURE_NAMES: list[str] = [
    "url_length", "host_length", "path_length", "query_length", "num_dots_host", "num_hyphens_host",
    "num_digits_url", "num_special_chars", "num_subdomains", "has_at_symbol", "has_double_slash_in_path",
    "num_query_params", "sensitive_word_count", "suspicious_tld", "is_shortener", "is_free_hosting",
    "has_punycode", "host_entropy", "digit_ratio_host", "path_depth", "is_https", "is_ip",
]


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def url_feature_vector(url: str) -> dict[str, float]:
    p = parse_url(url)
    raw = p.normalized if p.valid else url
    host = p.host or ""
    path = p.path or ""
    query = p.query or ""
    low = unquote(raw).lower()
    return {
        "url_length": float(len(raw)),
        "host_length": float(len(host)),
        "path_length": float(len(path)),
        "query_length": float(len(query)),
        "num_dots_host": float(host.count(".")),
        "num_hyphens_host": float(host.count("-")),
        "num_digits_url": float(sum(ch.isdigit() for ch in raw)),
        "num_special_chars": float(len(re.findall(r"[^a-zA-Z0-9./:-]", raw))),
        "num_subdomains": float(len(p.subdomain.split(".")) if p.subdomain else 0),
        "has_at_symbol": float("@" in url),
        "has_double_slash_in_path": float("//" in path),
        "num_query_params": float(len([q for q in query.split("&") if q])),
        "sensitive_word_count": float(sum(w in low for w in SENSITIVE_WORDS)),
        "suspicious_tld": float(bool(p.suffix) and p.suffix.split(".")[-1] in SUSPICIOUS_TLDS),
        "is_shortener": float(p.registered_domain in URL_SHORTENERS),
        "is_free_hosting": float(p.registered_domain in FREE_HOSTING),
        "has_punycode": float("xn--" in host),
        "host_entropy": _entropy(host),
        "digit_ratio_host": (sum(ch.isdigit() for ch in host) / len(host)) if host else 0.0,
        "path_depth": float(len([seg for seg in path.split("/") if seg])),
        "is_https": float(p.scheme == "https"),
        "is_ip": float(p.is_ip),
    }
