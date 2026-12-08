"""Analyst authentication: one configured analyst account, HMAC-signed bearer tokens (stdlib only)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from collections import defaultdict, deque

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from .config import settings

# Without a configured secret, tokens are signed with a per-process key (they stop working after a restart).
_SECRET = (settings.secret_key or secrets.token_hex(32)).encode()
_bearer = HTTPBearer(auto_error=False)
_failures: dict[str, deque] = defaultdict(deque)
MAX_FAILURES = 10
FAILURE_WINDOW_S = 15 * 60


def analyst_configured() -> bool:
    return bool(settings.analyst_username and settings.analyst_password)


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def issue_token(username: str) -> tuple[str, int]:
    exp = int(time.time()) + settings.token_ttl_s
    payload = _b64(json.dumps({"sub": username, "exp": exp}).encode())
    sig = _b64(hmac.new(_SECRET, payload.encode(), hashlib.sha256).digest())
    return f"{payload}.{sig}", exp


def verify_token(token: str) -> str | None:
    try:
        payload, sig = token.split(".", 1)
        expected = _b64(hmac.new(_SECRET, payload.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(sig, expected):
            return None
        data = json.loads(_unb64(payload))
        if data.get("exp", 0) < time.time():
            return None
        return data.get("sub")
    except Exception:
        return None


def check_login(request: Request, username: str, password: str) -> bool:
    if not analyst_configured():
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE,
                            "Analyst login is not configured. Set PHISHGUARD_ANALYST_USERNAME and PHISHGUARD_ANALYST_PASSWORD.")
    ip = request.client.host if request.client else "unknown"
    q = _failures[ip]
    now = time.time()
    while q and now - q[0] > FAILURE_WINDOW_S:
        q.popleft()
    if len(q) >= MAX_FAILURES:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many failed attempts. Try again later.")
    ok = hmac.compare_digest(username.encode(), settings.analyst_username.encode()) & \
        hmac.compare_digest(password.encode(), settings.analyst_password.encode())
    if not ok:
        q.append(now)
    return ok


def require_analyst(creds: HTTPAuthorizationCredentials | None = Depends(_bearer)) -> str:
    if not creds or creds.scheme.lower() != "bearer":
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Analyst login required.", headers={"WWW-Authenticate": "Bearer"})
    user = verify_token(creds.credentials)
    if not user:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Session expired or invalid. Please log in again.",
                            headers={"WWW-Authenticate": "Bearer"})
    return user
