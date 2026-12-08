"""Runtime configuration, read from environment variables (see backend/.env.example)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent


def _bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _load_dotenv() -> None:
    """Minimal .env loader so the app works without python-dotenv."""
    env_file = BACKEND_DIR / ".env"
    if not env_file.exists():
        return
    for line in env_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


_load_dotenv()


@dataclass
class Settings:
    database_path: Path = field(
        default_factory=lambda: Path(os.getenv("PHISHGUARD_DB", str(BACKEND_DIR / "data" / "phishguard.sqlite3")))
    )
    model_path: Path = field(
        default_factory=lambda: Path(os.getenv("PHISHGUARD_MODEL", str(BACKEND_DIR / "models" / "url_model.joblib")))
    )
    # Following redirects makes outbound requests to the submitted URL. Off by default.
    enable_network_checks: bool = field(default_factory=lambda: _bool("PHISHGUARD_ENABLE_NETWORK_CHECKS", False))
    network_timeout_s: float = field(default_factory=lambda: float(os.getenv("PHISHGUARD_NETWORK_TIMEOUT", "5")))
    max_redirects: int = field(default_factory=lambda: int(os.getenv("PHISHGUARD_MAX_REDIRECTS", "5")))
    analyst_username: str | None = field(default_factory=lambda: os.getenv("PHISHGUARD_ANALYST_USERNAME"))
    analyst_password: str | None = field(default_factory=lambda: os.getenv("PHISHGUARD_ANALYST_PASSWORD"))
    secret_key: str | None = field(default_factory=lambda: os.getenv("PHISHGUARD_SECRET_KEY"))
    token_ttl_s: int = field(default_factory=lambda: int(os.getenv("PHISHGUARD_TOKEN_TTL", str(8 * 3600))))
    cors_origins: list[str] = field(
        default_factory=lambda: [
            o.strip()
            for o in os.getenv("PHISHGUARD_CORS_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000").split(",")
            if o.strip()
        ]
    )
    campaign_window_days: int = field(default_factory=lambda: int(os.getenv("PHISHGUARD_CAMPAIGN_WINDOW_DAYS", "30")))
    max_upload_bytes: int = 5 * 1024 * 1024
    max_text_chars: int = 20_000


settings = Settings()
