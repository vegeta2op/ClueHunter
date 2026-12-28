"""Typed, validated runtime configuration for the ClueHunter backend."""

from __future__ import annotations

import os
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.storage import DEFAULT_DB_PATH


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_optional_int(name: str) -> int | None:
    """Read an optional limit. A typo must stop startup: treating it as "unset" would silently remove the limit."""
    # `docker run --env-file` keeps inline comments ("3   # note"), unlike python-dotenv
    raw = os.getenv(name, "").split("#", 1)[0].strip()
    if not raw:
        return None
    try:
        return int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be a whole number, got '{raw}'.") from exc


def _env_int(name: str, default: int) -> int:
    value = _env_optional_int(name)
    return default if value is None else value


def _env_list(name: str) -> list[str]:
    raw = os.getenv(name, "").strip()
    if not raw:
        return []
    return [item.strip() for item in raw.split(",") if item.strip()]


class Settings(BaseModel):
    """Immutable, validated backend settings loaded from environment variables or test overrides."""

    model_config = ConfigDict(frozen=True)

    app_name: str = "ClueHunter"
    app_version: str = "0.2.0"
    db_path: Path = DEFAULT_DB_PATH
    web_dir: Path = Path("web")
    samples_dir: Path = Path("data/samples")
    fixtures_dir: Path = Path("data/fixtures")
    demo_records_path: Path = Path("data/demo_records.json")
    demo_hunts_path: Path = Path("data/demo_hunts.json")
    demo_warnings_path: Path = Path("data/demo_warnings.json")
    eval_summary_path: Path = Path("data/eval_summary.json")
    benchmark_summary_path: Path = Path("data/benchmark_summary.json")

    upload_passcode: str = ""
    basic_auth_username: str = ""
    basic_auth_password: str = ""
    google_client_id: str = ""
    google_client_secret: str = ""
    google_redirect_uri: str = ""
    reviewer_emails: list[str] = Field(default_factory=list)
    active_sandbox_enabled: bool = False
    feed_include_user_reports: bool = False
    sandbox_proxy_url: str = ""
    opener_url: str = ""
    opener_token: str = ""
    urlscan_api_key: str = ""
    firecrawl_url: str = ""
    firecrawl_api_key: str = ""
    session_ttl_days: int = Field(default=14, ge=1, le=90)
    cookie_secure: bool = False
    guest_device_quota: int | None = Field(default=None, ge=1, le=100)
    guest_ip_cap: int | None = Field(default=None, ge=1, le=500)
    user_weekly_quota: int | None = Field(default=None, ge=1, le=10_000)
    test_mode: bool = True
    trust_proxy_headers: bool = True
    trusted_proxy_hops: int | None = Field(default=None, ge=1, le=10)
    cors_origins: list[str] = Field(default_factory=list)
    log_level: str = "INFO"
    json_logs: bool = True

    rate_limit_max: int | None = Field(default=None, ge=1, le=10_000)
    rate_limit_window_seconds: int = Field(default=60, ge=1, le=86_400)
    daily_server_cap: int | None = Field(default=None, ge=1, le=100_000)
    max_text_chars: int = Field(default=20_000, ge=256, le=200_000)
    low_clarity_width_px: int = Field(default=360, ge=100, le=2000)

    @field_validator(
        "upload_passcode",
        "basic_auth_username",
        "basic_auth_password",
        "google_client_id",
        "google_client_secret",
        "google_redirect_uri",
        "sandbox_proxy_url",
        "opener_url",
        "opener_token",
        "urlscan_api_key",
        "firecrawl_url",
        "firecrawl_api_key",
        mode="before",
    )
    @classmethod
    def _strip_passcode(cls, value: str | None) -> str:
        return (value or "").strip()

    @property
    def basic_auth_enabled(self) -> bool:
        return bool(self.basic_auth_username and self.basic_auth_password)

    @field_validator("log_level", mode="before")
    @classmethod
    def _normalize_log_level(cls, value: str | None) -> str:
        cleaned = (value or "INFO").strip().upper()
        return cleaned if cleaned in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"} else "INFO"

    @classmethod
    def from_env(cls) -> Settings:
        """Construct Settings from environment variables with safe defaults."""
        return cls(
            db_path=Path(os.getenv("CLUEHUNTER_DB_PATH") or str(DEFAULT_DB_PATH)),
            upload_passcode=os.getenv("CLUEHUNTER_UPLOAD_PASSCODE", "").strip(),
            basic_auth_username=os.getenv("CLUEHUNTER_BASIC_AUTH_USERNAME", "").strip(),
            basic_auth_password=os.getenv("CLUEHUNTER_BASIC_AUTH_PASSWORD", "").strip(),
            google_client_id=os.getenv("GOOGLE_CLIENT_ID", "").strip(),
            google_client_secret=os.getenv("GOOGLE_CLIENT_SECRET", "").strip(),
            google_redirect_uri=os.getenv("GOOGLE_REDIRECT_URI", "").strip(),
            reviewer_emails=[email.lower() for email in _env_list("CLUEHUNTER_REVIEWER_EMAILS")],
            active_sandbox_enabled=_env_bool("CLUEHUNTER_ACTIVE_SANDBOX", False),
            feed_include_user_reports=_env_bool("CLUEHUNTER_FEED_INCLUDE_USER_REPORTS", False),
            sandbox_proxy_url=os.getenv("CLUEHUNTER_SANDBOX_PROXY", "").strip(),
            opener_url=os.getenv("CLUEHUNTER_OPENER_URL", "").strip(),
            opener_token=os.getenv("CLUEHUNTER_OPENER_TOKEN", "").strip(),
            urlscan_api_key=os.getenv("URLSCAN_API_KEY", "").strip(),
            firecrawl_url=os.getenv("CLUEHUNTER_FIRECRAWL_URL", "").strip(),
            firecrawl_api_key=os.getenv("CLUEHUNTER_FIRECRAWL_API_KEY", "").strip(),
            session_ttl_days=_env_int("CLUEHUNTER_SESSION_TTL_DAYS", 14),
            cookie_secure=_env_bool("CLUEHUNTER_COOKIE_SECURE", False),
            guest_device_quota=_env_optional_int("CLUEHUNTER_GUEST_DEVICE_QUOTA"),
            guest_ip_cap=_env_optional_int("CLUEHUNTER_GUEST_IP_CAP"),
            user_weekly_quota=_env_optional_int("CLUEHUNTER_USER_WEEKLY_QUOTA"),
            test_mode=_env_bool("CLUEHUNTER_TEST_MODE", True),
            trust_proxy_headers=_env_bool("CLUEHUNTER_TRUST_PROXY_HEADERS", True),
            trusted_proxy_hops=_env_optional_int("CLUEHUNTER_TRUSTED_PROXY_HOPS"),
            cors_origins=_env_list("CLUEHUNTER_CORS_ORIGINS"),
            log_level=os.getenv("CLUEHUNTER_LOG_LEVEL", "INFO"),
            json_logs=_env_bool("CLUEHUNTER_JSON_LOGS", True),
            rate_limit_max=_env_optional_int("CLUEHUNTER_RATE_LIMIT_MAX"),
            rate_limit_window_seconds=_env_int("CLUEHUNTER_RATE_LIMIT_WINDOW_S", 60),
            daily_server_cap=_env_optional_int("CLUEHUNTER_DAILY_SERVER_CAP"),
        )
