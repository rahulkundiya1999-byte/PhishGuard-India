"""Unit tests for parsing and individual evidence extractors."""
from app.services.brands import brands_claimed_in_text, lookalike_brand_in_url, official_brand_for
from app.services.domains import extract_urls, osa_distance, parse_url
from app.services.qr import classify_payload
from app.services.text_analysis import analyze_text, find_phone_numbers, find_upi_ids
from app.services.url_features import FEATURE_NAMES, url_feature_vector
from app.services.verdict import decide, risk_score
from app.schemas import ModelInfo, Signal


def test_parse_url_registered_domain_and_bank_in():
    p = parse_url("https://netbanking.sbi.bank.in/login")
    assert p.valid and p.registered_domain == "sbi.bank.in"
    assert parse_url("http://a.b.sbi-kyc.co.in/x").registered_domain == "sbi-kyc.co.in"
    assert parse_url("http://192.168.1.10/x").is_ip
    assert not parse_url("javascript:alert(1)").valid
    assert parse_url("hxxp://evil[.]xyz/login").registered_domain == "evil.xyz"


def test_extract_urls_handles_bare_domains_and_ignores_noise():
    text = "Update KYC at sbi-kyc.xyz/login or https://bit.ly/abc. Pay Rs.500 e.g. now. Mail a@b.com"
    urls = extract_urls(text)
    assert "sbi-kyc.xyz/login" in urls
    assert "https://bit.ly/abc" in urls
    assert not any("rs.500" in u.lower() or u.lower() == "e.g" for u in urls)
    assert not any("b.com" == u for u in urls)


def test_official_and_lookalike_brands():
    assert official_brand_for(parse_url("https://www.onlinesbi.sbi")).name == "State Bank of India"
    assert official_brand_for(parse_url("https://www.hdfcbank.com/personal")).name == "HDFC Bank"
    assert lookalike_brand_in_url(parse_url("http://sbi-kyc-update.xyz")).brand.name == "State Bank of India"
    hit = lookalike_brand_in_url(parse_url("https://hdfcbnak.com"))
    assert hit and hit.kind == "typosquat"
    # Short tokens must be whole labels: "public" contains "lic" but is not LIC.
    assert lookalike_brand_in_url(parse_url("https://publicnews.com")) is None


def test_osa_distance():
    assert osa_distance("hdfcbank", "hdfcbnak") == 1
    assert osa_distance("paytm", "paytm") == 0


def test_brand_claims_in_text_whole_words():
    names = [b.name for b in brands_claimed_in_text("Your SBI YONO account")]
    assert "State Bank of India" in names
    assert brands_claimed_in_text("public library") == []


def test_phone_and_upi_extraction():
    assert find_phone_numbers("call +91 98765 43210 now") == ["9876543210"]
    assert find_upi_ids("pay to refund99@ybl please") == ["refund99@ybl"]


def test_otp_warning_is_not_a_credential_request():
    f = analyze_text("Your OTP is 123456. Do not share your OTP with anyone. -HDFC Bank")
    ids = [s.id for s in f.signals]
    assert "text.credential_request" not in ids
    assert "text.security_warning" in ids


def test_credential_request_detected():
    f = analyze_text("Please share the OTP you received to complete verification")
    assert "text.credential_request" in [s.id for s in f.signals]


def test_dlt_sender_vs_personal_number():
    assert "sender.dlt_header" in [s.id for s in analyze_text("SBI alert", "VM-SBIINB").signals]
    assert "sender.personal_number_brand" in [s.id for s in analyze_text("SBI alert", "+919812345678").signals]


def test_qr_payload_classification():
    assert classify_payload("upi://pay?pa=x@ybl&pn=Shop&am=10").kind == "upi"
    assert classify_payload("https://example.com").kind == "url"
    assert classify_payload("WIFI:S:Cafe;T:WPA;P:pw;;").kind == "wifi"
    assert classify_payload("just text").kind == "text"


def test_feature_vector_matches_declared_names():
    v = url_feature_vector("http://sbi-kyc.xyz/login?x=1")
    assert list(v.keys()) == FEATURE_NAMES
    assert v["suspicious_tld"] == 1.0 and v["is_https"] == 0.0


def _s(w, cat="c", sid=None):
    return Signal(id=sid or f"s{w}{cat}", category=cat, severity="info", weight=w, message="m")


def test_risk_noisy_or_and_benign_discount():
    r, b = risk_score([_s(0.5), _s(0.5, "d")])
    assert abs(r - 0.75) < 1e-9 and b == 0
    r, b = risk_score([_s(0.5), _s(-0.5, "e")])
    assert abs(r - 0.25) < 1e-9 and b == 0.5


def test_four_verdict_states():
    none = ModelInfo()
    assert decide([_s(0.6, "a"), _s(0.5, "b")], True, [], none)[0] == "phishing"
    assert decide([_s(0.4, "a")], True, [], none)[0] == "suspicious"
    assert decide([_s(-0.6, "brand")], True, [], none)[0] == "safe"
    assert decide([], True, [], none)[0] == "cannot_determine"
    assert decide([_s(0.9, "a")], False, [], none)[0] == "cannot_determine"


def test_uncertainty_notes_lower_reliability():
    sigs = [_s(0.6, "a"), _s(0.5, "b"), _s(0.4, "c")]
    assert decide(sigs, True, [], ModelInfo())[3] == "high"
    assert decide(sigs, True, ["shortener not expanded"], ModelInfo())[3] == "medium"
