"""SQLite persistence (standard library). One file, created on first start."""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from .config import settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS campaigns (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    created_at TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS submissions (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    channel TEXT NOT NULL,
    verdict TEXT NOT NULL,
    risk_score REAL NOT NULL,
    confidence REAL NOT NULL,
    reliability TEXT NOT NULL,
    content_preview TEXT,
    fingerprint TEXT,
    indicator_keys TEXT NOT NULL DEFAULT '[]',
    result_json TEXT NOT NULL,
    campaign_id TEXT REFERENCES campaigns(id)
);
CREATE INDEX IF NOT EXISTS idx_submissions_created ON submissions(created_at);
CREATE INDEX IF NOT EXISTS idx_submissions_campaign ON submissions(campaign_id);
CREATE TABLE IF NOT EXISTS feedback (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    submission_id TEXT NOT NULL REFERENCES submissions(id),
    verdict_correct INTEGER NOT NULL,
    user_label TEXT,
    comment TEXT
);
CREATE TABLE IF NOT EXISTS reports (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    channel TEXT NOT NULL,
    content TEXT NOT NULL,
    comment TEXT,
    submission_id TEXT,
    status TEXT NOT NULL DEFAULT 'new',
    analyst_note TEXT,
    reviewed_by TEXT,
    auto_verdict TEXT
);
CREATE INDEX IF NOT EXISTS idx_reports_status ON reports(status);
"""


def init_db(path: Path | None = None) -> None:
    p = path or settings.database_path
    p.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(p) as conn:
        conn.executescript(SCHEMA)


@contextmanager
def get_conn() -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(settings.database_path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
