"""End-to-end API tests through FastAPI's TestClient (real pipeline, temporary SQLite database)."""

REQUIRED_KEYS = {"submission_id", "channel", "verdict", "confidence", "risk_score", "reliability", "reasons", "signals",
                 "indicators", "campaign", "recommended_actions", "model", "limitations", "analyzed_at"}


def _check_contract(j):
    assert REQUIRED_KEYS <= set(j)
    assert j["verdict"] in {"phishing", "suspicious", "safe", "cannot_determine"}
    assert j["reliability"] in {"high", "medium", "low"}
    assert 0 <= j["confidence"] <= 1 and 0 <= j["risk_score"] <= 1
    assert j["reasons"] and j["recommended_actions"]
    if j["verdict"] == "cannot_determine":
        assert j["confidence"] == 0


def test_health(client):
    j = client.get("/api/health").json()
    assert j["status"] == "ok" and j["model"]["loaded"] is False


def test_url_official_is_safe(client):
    j = client.post("/api/analyze/url", json={"url": "https://www.irctc.co.in/nget/train-search"}).json()
    _check_contract(j)
    assert j["verdict"] == "safe"
    assert any(s["id"] == "brand.official_domain" for s in j["signals"])


def test_url_lookalike_is_phishing(client):
    j = client.post("/api/analyze/url", json={"url": "http://sbi-kyc-update.xyz/login"}).json()
    _check_contract(j)
    assert j["verdict"] == "phishing"
    assert j["indicators"]["brand_mismatch"] is True
    assert "sbi-kyc-update.xyz" in j["indicators"]["domains"]


def test_unknown_url_abstains(client):
    j = client.post("/api/analyze/url", json={"url": "https://example.org/about"}).json()
    _check_contract(j)
    assert j["verdict"] == "cannot_determine"


def test_invalid_url_explains(client):
    j = client.post("/api/analyze/url", json={"url": "javascript:alert(1)"}).json()
    assert j["verdict"] == "cannot_determine"
    assert "Unsupported scheme" in j["reasons"][0]


def test_sms_kyc_scam(client):
    text = "Dear customer your SBI account will be blocked today. Update KYC immediately: sbi-yono-kyc.top/update"
    j = client.post("/api/analyze/sms", json={"text": text, "sender": "+91 9123456789"}).json()
    _check_contract(j)
    assert j["verdict"] == "phishing"
    assert "State Bank of India" in j["indicators"]["claimed_brands"]
    assert j["reliability"] in {"high", "medium"}


def test_sms_electricity_scam_without_link(client):
    text = ("Dear consumer your electricity power will be disconnected tonight at 9.30 pm because previous month "
            "bill was not updated. Please immediately contact our electricity officer 9876543210")
    j = client.post("/api/analyze/sms", json={"text": text}).json()
    _check_contract(j)
    assert j["verdict"] == "phishing"
    assert "9876543210" in j["indicators"]["phone_numbers"]


def test_sms_benign_conversation_not_flagged(client):
    j = client.post("/api/analyze/sms", json={"text": "Hi, are we still meeting for lunch tomorrow at 1?"}).json()
    _check_contract(j)
    assert j["verdict"] == "cannot_determine"
    assert j["risk_score"] < 0.2


def test_sms_official_link_with_dlt_sender_is_safe(client):
    text = "Your Amazon order has shipped. Track it at https://www.amazon.in/gp/your-account/order-history"
    j = client.post("/api/analyze/sms", json={"text": text, "sender": "AX-AMAZON"}).json()
    _check_contract(j)
    assert j["verdict"] == "safe"


def test_email_phishing(client, fixture_bytes):
    r = client.post("/api/analyze/email", files={"file": ("p.eml", fixture_bytes("phishing_bank.eml"), "message/rfc822")})
    j = r.json()
    _check_contract(j)
    ids = {s["id"] for s in j["signals"]}
    assert j["verdict"] == "phishing"
    assert {"email.dmarc_fail", "email.spf_fail", "email.reply_to_mismatch", "email.brand_sender_mismatch", "email.link_text_mismatch"} <= ids
    assert j["extracted"]["authentication"]["dmarc"] == "fail"


def test_email_legit(client, fixture_bytes):
    r = client.post("/api/analyze/email", files={"file": ("l.eml", fixture_bytes("legit_irctc.eml"), "message/rfc822")})
    j = r.json()
    _check_contract(j)
    assert j["verdict"] == "safe"


def test_email_malformed(client, fixture_bytes):
    r = client.post("/api/analyze/email", files={"file": ("x.eml", fixture_bytes("not_an_email.eml"), "message/rfc822")})
    assert r.status_code == 422
    r = client.post("/api/analyze/email", files={"file": ("x.pdf", b"%PDF", "application/pdf")})
    assert r.status_code == 415


def test_qr_phishing_url(client, fixture_bytes):
    j = client.post("/api/analyze/qr", files={"file": ("q.png", fixture_bytes("qr_phishing_url.png"), "image/png")}).json()
    _check_contract(j)
    assert j["extracted"]["decoded"] == ["http://sbi-rewards-kyc.top/login"]
    assert j["verdict"] == "phishing"


def test_qr_official_url(client, fixture_bytes):
    j = client.post("/api/analyze/qr", files={"file": ("q.png", fixture_bytes("qr_official_url.png"), "image/png")}).json()
    assert j["verdict"] == "safe"


def test_qr_upi_brand_mismatch(client, fixture_bytes):
    j = client.post("/api/analyze/qr", files={"file": ("q.png", fixture_bytes("qr_upi.png"), "image/png")}).json()
    _check_contract(j)
    assert j["extracted"]["payload_type"] == "upi"
    assert "refund.desk99@ybl" in j["indicators"]["upi_ids"]
    assert any(s["id"] == "qr.upi_brand_mismatch" for s in j["signals"])
    assert j["verdict"] in {"suspicious", "phishing"}


def test_qr_no_code_and_not_image(client, fixture_bytes):
    j = client.post("/api/analyze/qr", files={"file": ("b.png", fixture_bytes("blank.png"), "image/png")}).json()
    assert j["verdict"] == "cannot_determine" and j["extracted"]["decoded"] == []
    r = client.post("/api/analyze/qr", files={"file": ("x.png", b"not an image", "image/png")})
    assert r.status_code == 422


def test_campaign_grouping(client, analyst_headers):
    texts = [
        "URGENT: Your PNB account is blocked. Complete KYC now at pnb-kyc-help.top/verify to avoid suspension",
        "Dear user, PNB netbanking suspended. Verify your PAN immediately: http://pnb-kyc-help.top/pan",
    ]
    results = [client.post("/api/analyze/sms", json={"text": t}).json() for t in texts]
    assert results[1]["campaign"]["matched"] is True
    cid = results[1]["campaign"]["campaign_id"]
    assert "domain:pnb-kyc-help.top" in results[1]["campaign"]["shared_indicators"]
    detail = client.get(f"/api/analyst/campaigns/{cid}", headers=analyst_headers).json()
    assert detail["submission_count"] >= 2
    assert [t["id"] for t in detail["timeline"]][-1] == results[1]["submission_id"]


def test_safe_results_are_not_clustered(client):
    a = client.post("/api/analyze/url", json={"url": "https://www.irctc.co.in/"}).json()
    b = client.post("/api/analyze/url", json={"url": "https://www.irctc.co.in/"}).json()
    assert a["campaign"]["matched"] is False and b["campaign"]["matched"] is False


def test_submission_lookup_and_feedback(client):
    j = client.post("/api/analyze/url", json={"url": "http://paytm-cashback-claim.xyz"}).json()
    assert client.get(f"/api/submissions/{j['submission_id']}").json()["verdict"] == j["verdict"]
    r = client.post("/api/feedback", json={"submission_id": j["submission_id"], "verdict_correct": True})
    assert r.status_code == 201
    assert client.post("/api/feedback", json={"submission_id": "nope", "verdict_correct": True}).status_code == 404


def test_report_workflow_requires_auth(client, analyst_headers):
    r = client.post("/api/reports", json={"channel": "sms", "content": "Won lottery Rs 25 lakh, call 9999988888", "comment": "got this today"})
    assert r.status_code == 201
    rid = r.json()["id"]
    assert client.get("/api/analyst/reports").status_code == 401
    assert client.get("/api/analyst/reports", headers={"Authorization": "Bearer forged.token"}).status_code == 401
    reports = client.get("/api/analyst/reports", headers=analyst_headers).json()
    assert any(x["id"] == rid for x in reports)
    upd = client.patch(f"/api/analyst/reports/{rid}", json={"status": "confirmed_phishing", "analyst_note": "lottery scam"},
                       headers=analyst_headers).json()
    assert upd["status"] == "confirmed_phishing" and upd["reviewed_by"] == "analyst"


def test_login_rejects_bad_password(client):
    assert client.post("/api/auth/login", json={"username": "analyst", "password": "wrong"}).status_code == 401


def test_stats(client, analyst_headers):
    s = client.get("/api/analyst/stats", headers=analyst_headers).json()
    assert s["campaigns"] >= 1 and sum(s["submissions_by_channel"].values()) > 0
