"""Shared request/response contract. Every input channel returns AnalysisResult."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

Verdict = Literal["phishing", "suspicious", "safe", "cannot_determine"]
Reliability = Literal["high", "medium", "low"]
Channel = Literal["url", "sms", "email", "qr"]
Severity = Literal["high", "medium", "low", "info", "benign"]


class Signal(BaseModel):
    """One piece of evidence. weight > 0 pushes toward phishing, weight < 0 toward safe."""

    id: str
    category: str
    severity: Severity
    weight: float
    message: str
    evidence: str | None = None


class Indicators(BaseModel):
    urls: list[str] = []
    domains: list[str] = []
    brand_mismatch: bool = False
    claimed_brands: list[str] = []
    phone_numbers: list[str] = []
    upi_ids: list[str] = []
    email_addresses: list[str] = []


class CampaignInfo(BaseModel):
    matched: bool = False
    campaign_id: str | None = None
    label: str | None = None
    related_submissions: int = 0
    first_seen: datetime | None = None
    shared_indicators: list[str] = []


class ModelInfo(BaseModel):
    used: bool = False
    name: str | None = None
    probability: float | None = None
    decision: Literal["phishing", "safe", "abstain"] | None = None
    note: str | None = None


class AnalysisResult(BaseModel):
    submission_id: str | None = None
    channel: Channel
    verdict: Verdict
    confidence: float = Field(..., ge=0, le=1, description="Strength of evidence behind the verdict label (0 for cannot_determine).")
    risk_score: float = Field(..., ge=0, le=1, description="Combined phishing-risk score from all signals.")
    reliability: Reliability
    reasons: list[str]
    signals: list[Signal]
    indicators: Indicators
    campaign: CampaignInfo
    recommended_actions: list[str]
    model: ModelInfo
    limitations: list[str]
    extracted: dict[str, Any] = {}
    analyzed_at: datetime


class UrlRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=4096)


class SmsRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=20_000)
    sender: str | None = Field(None, max_length=64, description="Sender ID or phone number as shown on the phone, e.g. VM-SBIINB")


class FeedbackRequest(BaseModel):
    submission_id: str
    verdict_correct: bool
    user_label: Verdict | None = None
    comment: str | None = Field(None, max_length=2000)


class ReportRequest(BaseModel):
    channel: Channel
    content: str = Field(..., min_length=1, max_length=20_000)
    comment: str | None = Field(None, max_length=2000)
    submission_id: str | None = None


ReportStatus = Literal["new", "reviewing", "confirmed_phishing", "false_positive", "closed"]


class ReportUpdate(BaseModel):
    status: ReportStatus
    analyst_note: str | None = Field(None, max_length=4000)


class LoginRequest(BaseModel):
    username: str
    password: str
