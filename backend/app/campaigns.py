"""Store submissions and group related phishing/suspicious ones into campaigns.

Two submissions are linked when, within the campaign window, they share a concrete indicator
(destination domain/host, phone number, UPI ID, sender address) or their message text is near-identical
(word-shingle Jaccard ≥ 0.6 on messages of 8+ words, with numbers and links normalised).
"""
from __future__ import annotations

import json
import re
import secrets
from collections import Counter
from datetime import datetime, timedelta, timezone

from .config import settings
from .db import get_conn
from .schemas import AnalysisResult, CampaignInfo
from .services.domains import parse_url
from .services.pipeline import Evidence

CLUSTER_VERDICTS = ("phishing", "suspicious")
TEXT_SIMILARITY = 0.6
FREE_MAIL = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "rediffmail.com", "yahoo.co.in", "icloud.com", "proton.me", "protonmail.com"}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(6)}"


def normalise_text(text: str) -> str:
    t = text.lower()
    t = re.sub(r"(https?://|www\.)\S+", " <url> ", t)
    t = re.sub(r"\d+", "0", t)
    t = re.sub(r"[^\w<>\s]", " ", t)
    return " ".join(t.split())


def shingles(text: str, k: int = 3) -> set[str]:
    words = text.split()
    if len(words) < 8:
        return set()
    return {" ".join(words[i:i + k]) for i in range(len(words) - k + 1)}


def jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def redact(text: str, limit: int = 500) -> str:
    t = re.sub(r"(?<!\d)\d{4,8}(?!\d)", "####", text)  # OTPs, PINs, partial account numbers
    t = re.sub(r"(?<!\d)\d{11,19}(?!\d)", "################", t)  # card / account numbers
    return t[:limit]


def indicator_keys(ev: Evidence, result: AnalysisResult) -> list[str]:
    keys: list[str] = []
    for uf in ev.url_findings:
        if not uf.parsed.valid or uf.official_brand:
            continue
        target = uf.final_url if uf.final_url and uf.final_url.valid else uf.parsed
        keys.append(f"domain:{target.campaign_key}")
    keys += [f"phone:{p}" for p in result.indicators.phone_numbers]
    keys += [f"upi:{u}" for u in result.indicators.upi_ids]
    if ev.channel == "email" and result.indicators.email_addresses:
        sender = result.indicators.email_addresses[0]
        keys.append(f"sender:{sender}")
        dom = sender.split("@")[-1]
        if dom not in FREE_MAIL:
            keys.append(f"senderdomain:{dom}")
    return list(dict.fromkeys(keys))


def _label_for(keys: list[str], ev: Evidence) -> str:
    brand = ev.claimed_brands[0].name if ev.claimed_brands else next(
        (uf.lookalike_brand.name for uf in ev.url_findings if uf.lookalike_brand), None)
    dom = next((k.split(":", 1)[1] for k in keys if k.startswith("domain:")), None)
    other = next((k for k in keys if not k.startswith("domain:")), None)
    core = dom or (other.replace(":", " ") if other else ev.channel.upper() + " text pattern")
    return f"{brand} impersonation · {core}" if brand else core


def store_and_match(ev: Evidence, result: AnalysisResult) -> AnalysisResult:
    now = _now()
    sid = _id("sub")
    keys = indicator_keys(ev, result)
    fp = normalise_text(ev.text) if ev.text else ""
    preview_src = ev.text or ", ".join(result.indicators.urls) or json.dumps(result.extracted.get("decoded", ""))
    campaign = CampaignInfo()

    with get_conn() as conn:
        campaign_id = None
        related: list[str] = []
        shared: set[str] = set()
        if result.verdict in CLUSTER_VERDICTS:
            since = (now - timedelta(days=settings.campaign_window_days)).isoformat()
            rows = conn.execute(
                "SELECT id, indicator_keys, fingerprint, campaign_id FROM submissions "
                "WHERE created_at >= ? AND verdict IN ('phishing','suspicious') ORDER BY created_at DESC LIMIT 5000",
                (since,),
            ).fetchall()
            my_sh = shingles(fp)
            for r in rows:
                common = set(keys) & set(json.loads(r["indicator_keys"]))
                sim = jaccard(my_sh, shingles(r["fingerprint"] or "")) if my_sh else 0.0
                if common or sim >= TEXT_SIMILARITY:
                    related.append(r["id"])
                    shared |= common
                    if sim >= TEXT_SIMILARITY:
                        shared.add(f"similar_text:{sim:.2f}")
            if related:
                existing = [r["campaign_id"] for r in rows if r["id"] in related and r["campaign_id"]]
                if existing:
                    campaign_id = Counter(existing).most_common(1)[0][0]
                else:
                    campaign_id = _id("camp")
                    conn.execute("INSERT INTO campaigns (id, label, created_at, first_seen, last_seen) VALUES (?,?,?,?,?)",
                                 (campaign_id, _label_for(keys, ev), now.isoformat(), now.isoformat(), now.isoformat()))
                conn.execute(f"UPDATE submissions SET campaign_id = ? WHERE campaign_id IS NULL AND id IN ({','.join('?' * len(related))})",
                             (campaign_id, *related))

        conn.execute(
            "INSERT INTO submissions (id, created_at, channel, verdict, risk_score, confidence, reliability, content_preview,"
            " fingerprint, indicator_keys, result_json, campaign_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (sid, now.isoformat(), result.channel, result.verdict, result.risk_score, result.confidence, result.reliability,
             redact(preview_src), fp[:4000], json.dumps(keys), "{}", campaign_id),
        )
        if campaign_id:
            row = conn.execute(
                "SELECT MIN(created_at) AS first_seen, MAX(created_at) AS last_seen, COUNT(*) AS n FROM submissions WHERE campaign_id = ?",
                (campaign_id,),
            ).fetchone()
            conn.execute("UPDATE campaigns SET first_seen = ?, last_seen = ? WHERE id = ?", (row["first_seen"], row["last_seen"], campaign_id))
            label = conn.execute("SELECT label FROM campaigns WHERE id = ?", (campaign_id,)).fetchone()["label"]
            campaign = CampaignInfo(matched=True, campaign_id=campaign_id, label=label, related_submissions=row["n"] - 1,
                                    first_seen=datetime.fromisoformat(row["first_seen"]),
                                    shared_indicators=sorted(shared)[:10])
        result = result.model_copy(update={"submission_id": sid, "campaign": campaign})
        conn.execute("UPDATE submissions SET result_json = ? WHERE id = ?", (result.model_dump_json(), sid))
    return result


def list_campaigns(limit: int = 100) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT c.*, COUNT(s.id) AS submission_count, "
            "SUM(CASE WHEN s.verdict='phishing' THEN 1 ELSE 0 END) AS phishing_count, "
            "GROUP_CONCAT(DISTINCT s.channel) AS channels "
            "FROM campaigns c JOIN submissions s ON s.campaign_id = c.id GROUP BY c.id ORDER BY c.last_seen DESC LIMIT ?",
            (limit,),
        ).fetchall()
        out = []
        for r in rows:
            keys = Counter()
            for s in conn.execute("SELECT indicator_keys FROM submissions WHERE campaign_id = ?", (r["id"],)):
                keys.update(json.loads(s["indicator_keys"]))
            out.append({
                "id": r["id"], "label": r["label"], "first_seen": r["first_seen"], "last_seen": r["last_seen"],
                "submission_count": r["submission_count"], "phishing_count": r["phishing_count"],
                "channels": sorted((r["channels"] or "").split(",")),
                "top_indicators": [{"indicator": k, "count": n} for k, n in keys.most_common(5)],
            })
        return out


def campaign_detail(campaign_id: str) -> dict | None:
    with get_conn() as conn:
        c = conn.execute("SELECT * FROM campaigns WHERE id = ?", (campaign_id,)).fetchone()
        if not c:
            return None
        subs = conn.execute(
            "SELECT id, created_at, channel, verdict, risk_score, reliability, content_preview, indicator_keys "
            "FROM submissions WHERE campaign_id = ? ORDER BY created_at ASC", (campaign_id,),
        ).fetchall()
        keys = Counter()
        timeline = []
        for s in subs:
            k = json.loads(s["indicator_keys"])
            keys.update(k)
            timeline.append({**{x: s[x] for x in ("id", "created_at", "channel", "verdict", "risk_score", "reliability", "content_preview")},
                             "indicators": k})
        domains = [k.split(":", 1)[1] for k in keys if k.startswith("domain:")]
        return {
            "id": c["id"], "label": c["label"], "first_seen": c["first_seen"], "last_seen": c["last_seen"],
            "submission_count": len(subs), "timeline": timeline,
            "shared_indicators": [{"indicator": k, "count": n} for k, n in keys.most_common() if n > 1],
            "all_indicators": [{"indicator": k, "count": n} for k, n in keys.most_common()],
            "domains": domains,
        }


def stats() -> dict:
    with get_conn() as conn:
        by_verdict = {r["verdict"]: r["n"] for r in conn.execute("SELECT verdict, COUNT(*) n FROM submissions GROUP BY verdict")}
        by_channel = {r["channel"]: r["n"] for r in conn.execute("SELECT channel, COUNT(*) n FROM submissions GROUP BY channel")}
        reports = {r["status"]: r["n"] for r in conn.execute("SELECT status, COUNT(*) n FROM reports GROUP BY status")}
        fb = conn.execute("SELECT COUNT(*) n, SUM(verdict_correct) ok FROM feedback").fetchone()
        camps = conn.execute("SELECT COUNT(*) n FROM campaigns").fetchone()["n"]
        return {
            "submissions_by_verdict": by_verdict, "submissions_by_channel": by_channel, "reports_by_status": reports,
            "feedback_total": fb["n"], "feedback_marked_correct": fb["ok"] or 0, "campaigns": camps,
        }


def recent_submissions(limit: int = 50) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT id, created_at, channel, verdict, risk_score, reliability, content_preview, campaign_id "
            "FROM submissions ORDER BY created_at DESC LIMIT ?", (limit,),
        ).fetchall()
        return [dict(r) for r in rows]


def get_submission(sid: str) -> dict | None:
    with get_conn() as conn:
        r = conn.execute("SELECT result_json FROM submissions WHERE id = ?", (sid,)).fetchone()
        return json.loads(r["result_json"]) if r else None


def domain_of(url: str) -> str:
    return parse_url(url).registered_domain
