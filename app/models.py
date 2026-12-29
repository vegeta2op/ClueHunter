"""Pydantic data models for ClueHunter message records and extraction outputs."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, field_validator

from app.tricks import TRICKS

SourceType = Literal["text", "screenshot", "audio"]
OriginType = Literal["synthetic", "real"]
IndicatorType = Literal["phone", "upi", "email", "domain", "url", "apk_link"]
CueType = Literal[
    "urgency",
    "threat",
    "impersonation",
    "secrecy",
    "payment_request",
    "remote_access",
    "reward",
]


class Indicator(BaseModel):
    """Hard indicator extracted deterministically from a message."""

    type: IndicatorType
    value: str
    method: Literal["regex"] = "regex"

    @field_validator("value")
    @classmethod
    def _strip_value(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("indicator value cannot be empty")
        return cleaned


class Cue(BaseModel):
    """Social-engineering cue grounded by an exact quote in the message text."""

    type: CueType
    quote: str
    target: str | None = None

    @field_validator("quote")
    @classmethod
    def _strip_quote(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("cue quote cannot be empty")
        return cleaned

    @field_validator("target")
    @classmethod
    def _normalize_target(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None


class CueExtractionResponse(BaseModel):
    """Expected JSON payload returned by Sarvam-105B during cue extraction."""

    ordinary: bool = False  # the AI judged the whole message to be an everyday one
    cues: list[Cue] = Field(default_factory=list)
    trick: str | None = None  # a key of app.tricks.TRICKS

    @field_validator("trick", mode="before")
    @classmethod
    def _only_known_tricks(cls, value: object) -> str | None:
        return value if isinstance(value, str) and value in TRICKS else None


class MessageRecord(BaseModel):
    """Normalized record for one ingested message (text, screenshot, or audio)."""

    id: str
    source_type: SourceType
    origin: OriginType = "synthetic"
    language: str = "hi-IN"
    text: str
    indicators: list[Indicator] = Field(default_factory=list)
    cues: list[Cue] = Field(default_factory=list)

    def to_clean_json(self, indent: int = 2) -> str:
        """Serialize to JSON omitting null optional fields (e.g. Cue.target)."""
        return self.model_dump_json(indent=indent, exclude_none=True)
