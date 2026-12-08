"""PhishGuard-India API."""
from __future__ import annotations

import logging
import secrets
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import Depends, FastAPI, File, HTTPException, Request, UploadFile, status
from fastapi.middleware.cors import CORSMiddleware

from . import campaigns
from .auth import analyst_configured, check_login, issue_token, require_analyst
from .config import settings
from .db import get_conn, init_db
from .schemas import (AnalysisResult, FeedbackRequest, LoginRequest, ReportRequest, ReportUpdate, SmsRequest,
                      UrlRequest)
from .services.email_analysis import EmailParseError
from .services.ml import load_model
from .services.pipeline import (build_result, evidence_from_email, evidence_from_qr, evidence_from_sms,
                                evidence_from_url)
from .services.qr import QrDecodeError

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("phishguard")


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    m = load_model()
    log.info("URL model: %s", m.name if m else "none (rules only)")
    if not analyst_configured():
        log.warning("Analyst login disabled: set PHISHGUARD_ANALYST_USERNAME / PHISHGUARD_ANALYST_PASSWORD.")
    yield


app = FastAPI(title="PhishGuard-India API", version="1.0.0", lifespan=lifespan,
              description="Campaign-aware, explainable, reliability-aware phishing analysis for SMS, e-mail, QR codes and URLs.")
app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origins, allow_credentials=False,
                   allow_methods=["*"], allow_headers=["*"])


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


async def _read_upload(file: UploadFile) -> bytes:
    data = await file.read(settings.max_upload_bytes + 1)
    if len(data) > settings.max_upload_bytes:
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, f"File is larger than {settings.max_upload_bytes // (1024 * 1024)} MB.")
    if not data:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "The uploaded file is empty.")
    return data


def _finish(ev) -> AnalysisResult:
    return campaigns.store_and_match(ev, build_result(ev))


# ---------------------------------------------------------------- public
@app.get("/api/health")
def health():
    m = load_model()
    return {
        "status": "ok", "version": app.version,
        "model": {"loaded": bool(m), "name": m.name if m else None, "metadata": m.metadata if m else None},
        "network_checks": settings.enable_network_checks, "analyst_login_configured": analyst_configured(),
    }


@app.post("/api/analyze/url", response_model=AnalysisResult)
def analyze_url(req: UrlRequest):
    return _finish(evidence_from_url(req.url.strip()))


@app.post("/api/analyze/sms", response_model=AnalysisResult)
def analyze_sms(req: SmsRequest):
    return _finish(evidence_from_sms(req.text, req.sender))


@app.post("/api/analyze/email", response_model=AnalysisResult)
async def analyze_email(file: UploadFile = File(..., description="Raw e-mail message (.eml)")):
    name = (file.filename or "").lower()
    if name and not name.endswith((".eml", ".txt", ".msg")):
        raise HTTPException(status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, "Upload a raw e-mail file (.eml).")
    if name.endswith(".msg"):
        raise HTTPException(status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, "Outlook .msg files are not supported yet; save the message as .eml.")
    data = await _read_upload(file)
    try:
        ev = evidence_from_email(data)
    except EmailParseError as exc:
        raise HTTPException(422, str(exc)) from exc
    return _finish(ev)


@app.post("/api/analyze/qr", response_model=AnalysisResult)
async def analyze_qr(file: UploadFile = File(..., description="Image containing a QR code")):
    data = await _read_upload(file)
    try:
        ev = evidence_from_qr(data)
    except QrDecodeError as exc:
        raise HTTPException(422, str(exc)) from exc
    return _finish(ev)


@app.get("/api/submissions/{submission_id}", response_model=AnalysisResult)
def get_submission(submission_id: str):
    r = campaigns.get_submission(submission_id)
    if not r:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Submission not found.")
    return r


@app.post("/api/feedback", status_code=201)
def feedback(req: FeedbackRequest):
    with get_conn() as conn:
        if not conn.execute("SELECT 1 FROM submissions WHERE id = ?", (req.submission_id,)).fetchone():
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Submission not found.")
        fid = f"fb_{secrets.token_hex(6)}"
        conn.execute("INSERT INTO feedback (id, created_at, submission_id, verdict_correct, user_label, comment) VALUES (?,?,?,?,?,?)",
                     (fid, _now(), req.submission_id, int(req.verdict_correct), req.user_label, req.comment))
    return {"id": fid, "status": "recorded"}


@app.post("/api/reports", status_code=201)
def create_report(req: ReportRequest):
    auto = None
    try:
        if req.channel in ("sms", "url"):
            ev = evidence_from_sms(req.content, None) if req.channel == "sms" else evidence_from_url(req.content.strip())
            auto = build_result(ev).verdict
    except Exception:  # the report is stored even if automatic analysis fails
        auto = None
    rid = f"rep_{secrets.token_hex(6)}"
    now = _now()
    with get_conn() as conn:
        conn.execute("INSERT INTO reports (id, created_at, updated_at, channel, content, comment, submission_id, status, auto_verdict)"
                     " VALUES (?,?,?,?,?,?,?,?,?)",
                     (rid, now, now, req.channel, req.content, req.comment, req.submission_id, "new", auto))
    return {"id": rid, "status": "new", "auto_verdict": auto}


# ---------------------------------------------------------------- analyst
@app.post("/api/auth/login")
def login(req: LoginRequest, request: Request):
    if not check_login(request, req.username, req.password):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid username or password.")
    token, exp = issue_token(req.username)
    return {"access_token": token, "token_type": "bearer", "expires_at": exp, "username": req.username}


@app.get("/api/analyst/me")
def me(user: str = Depends(require_analyst)):
    return {"username": user}


@app.get("/api/analyst/stats")
def analyst_stats(_: str = Depends(require_analyst)):
    return campaigns.stats()


@app.get("/api/analyst/campaigns")
def analyst_campaigns(_: str = Depends(require_analyst)):
    return campaigns.list_campaigns()


@app.get("/api/analyst/campaigns/{campaign_id}")
def analyst_campaign(campaign_id: str, _: str = Depends(require_analyst)):
    c = campaigns.campaign_detail(campaign_id)
    if not c:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Campaign not found.")
    return c


@app.get("/api/analyst/submissions")
def analyst_submissions(limit: int = 50, _: str = Depends(require_analyst)):
    return campaigns.recent_submissions(min(max(limit, 1), 500))


@app.get("/api/analyst/reports")
def analyst_reports(status_filter: str | None = None, _: str = Depends(require_analyst)):
    with get_conn() as conn:
        if status_filter:
            rows = conn.execute("SELECT * FROM reports WHERE status = ? ORDER BY created_at DESC LIMIT 500", (status_filter,)).fetchall()
        else:
            rows = conn.execute("SELECT * FROM reports ORDER BY created_at DESC LIMIT 500").fetchall()
        return [dict(r) for r in rows]


@app.patch("/api/analyst/reports/{report_id}")
def update_report(report_id: str, req: ReportUpdate, user: str = Depends(require_analyst)):
    with get_conn() as conn:
        cur = conn.execute("UPDATE reports SET status = ?, analyst_note = COALESCE(?, analyst_note), reviewed_by = ?, updated_at = ? WHERE id = ?",
                           (req.status, req.analyst_note, user, _now(), report_id))
        if cur.rowcount == 0:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Report not found.")
        return dict(conn.execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchone())


@app.get("/api/analyst/feedback")
def analyst_feedback(_: str = Depends(require_analyst)):
    with get_conn() as conn:
        rows = conn.execute("SELECT f.*, s.verdict AS system_verdict, s.channel FROM feedback f JOIN submissions s ON s.id = f.submission_id"
                            " ORDER BY f.created_at DESC LIMIT 500").fetchall()
        return [dict(r) for r in rows]
