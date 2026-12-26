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


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw.strip())
    except ValueError:
        return default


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
    test_mode: bool = True
    trust_proxy_headers: bool = True
    cors_origins: list[str] = Field(default_factory=list)
    log_level: str = "INFO"
    json_logs: bool = True

    rate_limit_max: int = Field(default=15, ge=1, le=10_000)
    rate_limit_window_seconds: int = Field(default=60, ge=1, le=86_400)
    daily_server_cap: int = Field(default=100, ge=1, le=100_000)
    max_text_chars: int = Field(default=20_000, ge=256, le=200_000)
    low_clarity_width_px: int = Field(default=360, ge=100, le=2000)

    @field_validator("upload_passcode", mode="before")
    @classmethod
    def _strip_passcode(cls, value: str | None) -> str:
        return (value or "").strip()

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
            test_mode=_env_bool("CLUEHUNTER_TEST_MODE", True),
            trust_proxy_headers=_env_bool("CLUEHUNTER_TRUST_PROXY_HEADERS", True),
            cors_origins=_env_list("CLUEHUNTER_CORS_ORIGINS"),
            log_level=os.getenv("CLUEHUNTER_LOG_LEVEL", "INFO"),
            json_logs=_env_bool("CLUEHUNTER_JSON_LOGS", True),
            rate_limit_max=_env_int("CLUEHUNTER_RATE_LIMIT_MAX", 15),
            rate_limit_window_seconds=_env_int("CLUEHUNTER_RATE_LIMIT_WINDOW_S", 60),
            daily_server_cap=_env_int("CLUEHUNTER_DAILY_SERVER_CAP", 100),
        )
