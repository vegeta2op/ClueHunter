"""Typed Pydantic v2 request, response, and error contracts for ClueHunter HTTP APIs."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

# ── Standard Error Envelope ───────────────────────────────────────────────────


class ErrorDetail(BaseModel):
    """Machine-readable error object attached to all 4xx/5xx responses."""

    code: str
    message: str
    request_id: str


class ErrorResponse(BaseModel):
    """Uniform API error payload preserving backwards-compatible ``detail`` plus structured ``error``."""

    detail: str
    error: ErrorDetail


# ── Requests ──────────────────────────────────────────────────────────────────


class HuntRequest(BaseModel):
    seed_id: str = Field(..., min_length=1, max_length=64, examples=["S-001"])
    live_lookups: bool = False
    force_live: bool = False


class WarningRequest(BaseModel):
    campaign_id: str = Field(..., min_length=1, max_length=32, examples=["CH-001"])
    language: str = Field(default="hi-IN", min_length=2, max_length=32, examples=["hi-IN", "ta-IN", "od-IN"])


class SpeakRequest(BaseModel):
    campaign_id: str = Field(..., min_length=1, max_length=32, examples=["CH-001"])
    language: str = Field(default="hi-IN", min_length=2, max_length=32)
    speaker: str | None = Field(
        default=None, min_length=2, max_length=32, description="No longer needed: each language has its own voice."
    )


class PassiveLookupRequest(BaseModel):
    domain: str = Field(..., min_length=3, max_length=255, examples=["sarvam.ai"])


class LinkAnalyzeRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048, examples=["https://kyc-update.example/verify"])
    force_refresh: bool = False


class MessageLinkAnalyzeRequest(BaseModel):
    force_refresh: bool = False


class PreferencesRequest(BaseModel):
    preferred_view: Literal["simple", "advanced"]


class UserOut(BaseModel):
    id: str
    email: str
    name: str
    avatar_url: str | None = None
    auth_provider: Literal["google"] = "google"
    preferred_view: Literal["simple", "advanced"] = "simple"


class AuthStateResponse(BaseModel):
    authenticated: bool
    user: UserOut | None = None
    google_oauth_enabled: bool
    guest_quota_limit: int | None = None
    guest_quota_remaining: int | None = None
    user_weekly_quota_limit: int | None = None
    user_weekly_quota_remaining: int | None = None
    can_review: bool = False


class UserHistoryItemOut(BaseModel):
    id: str
    source_type: Literal["text", "screenshot", "audio"]
    language: str
    campaign_id: str | None = None
    campaign_confidence: Literal["High", "Medium", "Low"] | None = None
    campaign_possible: bool = False
    text_preview: str
    created_at: str | None = None


class UserHistoryResponse(BaseModel):
    items: list[UserHistoryItemOut]


# ── Shared Domain Output Models (Strictly Masked & Defanged) ──────────────────


class MaskedIndicatorOut(BaseModel):
    type: str
    value: str
    method: str = "regex"


class SharedIndicatorOut(BaseModel):
    type: str
    value: str
    count: str


class CueOut(BaseModel):
    type: str
    quote: str
    target: str | None = None


class EvidenceOut(BaseModel):
    strength: Literal["strong", "medium", "weak"]
    kind: str
    detail: str
    value: str | None = None
    fixture: bool = False


class GraphEdgeOut(BaseModel):
    id: str
    source: str
    target: str
    strength: Literal["strong", "medium"]
    evidence: list[EvidenceOut] = Field(default_factory=list)


class CampaignSummaryOut(BaseModel):
    id: str
    size: int
    visible_size: int
    message_ids: list[str]
    confidence: Literal["High", "Medium", "Low"]
    possible: bool = False
    shared_indicators: list[SharedIndicatorOut] = Field(default_factory=list)
    dominant_tactics: list[str] = Field(default_factory=list)
    languages: list[str] = Field(default_factory=list)


class GraphNodeOut(BaseModel):
    id: str
    source_type: Literal["text", "screenshot", "audio"]
    origin: Literal["synthetic", "real"]
    language: str
    campaign_id: str | None = None
    campaign_confidence: Literal["High", "Medium", "Low"] | None = None
    campaign_possible: bool = False
    indicator_count: int
    cue_count: int
    indicators: list[MaskedIndicatorOut] = Field(default_factory=list)
    tactics: list[str] = Field(default_factory=list)
    text_preview: str
    redacted: bool = False
    media_url: str | None = None
    submission_count: int = 1
    ocr_confidence: float | None = None


class RecordMetaOut(BaseModel):
    content_sha256: str | None = None
    text_sha256: str | None = None
    submission_count: int = 1
    created_at: str | None = None
    last_seen_at: str | None = None
    ocr_confidence: float | None = None
    duration_seconds: float | None = None


# ── Endpoint Responses ────────────────────────────────────────────────────────


class HealthResponse(BaseModel):
    status: Literal["ok"]
    version: str
    records: int
    campaigns: int
    unlinked: int
    byok_enabled: bool = True
    passcode_enabled: bool = False


class ReadinessResponse(BaseModel):
    status: Literal["ready", "degraded"]
    sqlite_ok: bool
    sqlite_latency_ms: float
    records_loaded: int
    campaigns_loaded: int


class MetricsResponse(BaseModel):
    uptime_seconds: float
    total_requests: int
    status_counts: dict[str, int]
    dedup_tier1_file_hits: int
    dedup_tier2_text_hits: int
    novel_analyses: int
    graph_cache_hits: int
    graph_cache_misses: int
    active_rate_limit_ips: int
    daily_server_quota_used: int
    daily_server_quota_limit: int | None = None
    daily_server_quota_remaining: int | None = None


class LanguageInfoOut(BaseModel):
    code: str
    name: str
    native_name: str
    script: str
    indian_language: bool


class OverviewResponse(BaseModel):
    app: str
    version: str
    tagline: str
    synthetic_demo_notice: str
    sarvam_products: list[dict[str, str]]
    languages: list[LanguageInfoOut]
    indian_language_count: int
    counts: dict[str, Any]
    hero_stories: list[dict[str, str]]
    eval_summary: dict[str, Any] | None = None
    benchmark_summary: dict[str, Any] | None = None
    upload_policy: dict[str, Any]


class GraphResponse(BaseModel):
    campaigns: list[CampaignSummaryOut]
    nodes: list[GraphNodeOut]
    edges: list[GraphEdgeOut]
    unlinked_ids: list[str]
    total_nodes: int
    total_edges: int
    etag: str
    filters_applied: dict[str, str | None]


class WebReportOut(BaseModel):
    source: str
    title: str
    url: str


class LinkAnalysisOut(BaseModel):
    target_sha256: str
    url_defanged: str
    domain_defanged: str
    final_url_defanged: str | None = None
    final_domain_defanged: str | None = None
    sandbox_mode: Literal["passive_sandbox", "active_sandbox"] = "passive_sandbox"
    active_sandbox_executed: bool = False
    risk_level: Literal["high", "medium", "low"]
    deterministic_floor: Literal["high", "medium", "low"]
    verdict_title: str
    plain_summary: str
    recommended_action: str
    impersonated_brand: str | None = None
    is_shortener: bool = False
    is_apk_download: bool = False
    domain_age_days: int | None = None
    registrar: str | None = None
    registered_at: str | None = None
    cert_count: int = 0
    redirect_chain_defanged: list[str] = Field(default_factory=list)
    page_title: str | None = None
    page_summary: str | None = None
    page_note: str | None = None
    known_site_name: str | None = Field(default=None, description="Set when an old website was read and its page names itself.")
    ends_on_real_site: bool = Field(
        default=False, description="We opened it, and it ends on the real website of a bank, office or well-known company."
    )
    page_unread: bool = False
    switched_off: bool = False
    web_reports: list[WebReportOut] = Field(default_factory=list)
    blocked_by: str | None = None
    same_page_sites: int = 0
    form_flags: list[str] = Field(default_factory=list)
    red_flags: list[str] = Field(default_factory=list)
    ai_findings: list[str] = Field(default_factory=list)
    ai_analyzed: bool = False
    fixture: bool = False
    cached: bool = False
    analyzed_at: str


class ReviewSiteOut(BaseModel):
    """A reported website and its link check. Never the message, the full link or who sent it."""

    site: str
    people: int
    reported_by_you: bool
    first_reported_at: str
    risk_level: Literal["high", "medium", "low"] | None = None
    blocked_by: str | None = None
    domain_age_days: int | None = None
    page_title: str | None = None
    page_summary: str | None = None
    page_note: str | None = None
    page_unread: bool = False
    switched_off: bool = False
    web_reports: list[WebReportOut] = Field(default_factory=list)
    form_flags: list[str] = Field(default_factory=list)
    same_page_sites: int = 0
    ai_analyzed: bool = False
    outdated: bool = False
    decision: Literal["publish", "reject"] | None = None
    decided_at: str | None = None


class ReviewListResponse(BaseModel):
    items: list[ReviewSiteOut] = Field(default_factory=list)


class ReviewSiteRequest(BaseModel):
    site: str = Field(min_length=1, max_length=260)


class ReviewDecisionRequest(ReviewSiteRequest):
    decision: Literal["publish", "reject", "undo"]


class MessageLinkAnalysisResponse(BaseModel):
    message_id: str
    analyzed_now: int
    cached_reused: int
    sandbox_mode: Literal["passive_sandbox", "active_sandbox"]
    links: list[LinkAnalysisOut] = Field(default_factory=list)
    ai_opinion: Literal["scam", "maybe_scam", "ordinary"] | None = Field(
        default=None, description="What the decision model thinks of the message now that its links were checked."
    )


class SeenBeforeOut(BaseModel):
    """How often other people sent in the same or a similar message. Counts only, and demo messages never count."""

    other_people: int = Field(default=0, description="Other people who sent in this same message.")
    since: str | None = Field(
        default=None, description="Day it was first sent in. Left out for one other person, whom a date could give away."
    )
    similar_messages: int = Field(
        default=0, description="Other people's messages that share a clue with this one or have nearly the same wording."
    )


class SenderOut(BaseModel):
    """The sender an email shows. Senders can be faked, so no warnings never means it is genuine."""

    address: str = Field(description="Masked sender address.")
    warnings: list[str] = Field(default_factory=list)


class TrickOut(BaseModel):
    id: str
    name: str


class NewsArticleOut(BaseModel):
    title: str
    source: str
    url: str
    date: str


class TrickNewsResponse(BaseModel):
    trick: str
    articles: list[NewsArticleOut]


class MessageDetailResponse(BaseModel):
    id: str
    source_type: Literal["text", "screenshot", "audio"]
    origin: Literal["synthetic", "real"]
    language: str
    language_name: str
    campaign_id: str | None = None
    campaign_confidence: Literal["High", "Medium", "Low"] | None = None
    campaign_possible: bool = False
    text_masked: str
    text_html_safe: str
    indicators: list[MaskedIndicatorOut]
    cues: list[CueOut]
    media_url: str | None = None
    meta: RecordMetaOut
    edges: list[GraphEdgeOut]
    link_analyses: list[LinkAnalysisOut] = Field(default_factory=list)
    has_unanalyzed_links: bool = False
    unchecked_link_count: int = Field(
        default=0, description="Links that will not be checked: beyond the per-message limit, or unreadable."
    )
    analysis_incomplete: bool = Field(
        default=False, description="The AI or text reading failed, so an absence of warnings proves nothing."
    )
    ai_opinion: Literal["scam", "maybe_scam", "ordinary"] | None = Field(
        default=None, description="What the decision model thought. Left out when it was unsure or did not answer."
    )
    trick: TrickOut | None = Field(default=None, description="The known scam it resembles, if the AI named one.")
    redacted: bool = Field(default=False, description="Text is hidden because the viewer did not submit it.")
    can_delete: bool = False
    seen_before: SeenBeforeOut | None = Field(default=None, description="Left out when the text is hidden from the viewer.")
    sender: SenderOut | None = Field(default=None, description="Only for emails, and only for whoever can read the text.")


class DeleteResponse(BaseModel):
    ok: bool = True
    deleted: bool = Field(..., description="False when someone else also submitted the same message.")


class HashCheckResponse(BaseModel):
    found: bool
    sha256: str
    tier: Literal["content_sha256", "text_sha256"] | None = None
    message_id: str | None = None
    source_type: Literal["text", "screenshot", "audio"] | None = None
    language: str | None = None
    campaign_id: str | None = None
    campaign_confidence: Literal["High", "Medium", "Low"] | None = None
    campaign_possible: bool = False
    submission_count: int | None = None
    last_seen_at: str | None = None


class HuntStepOut(BaseModel):
    step: int
    hypothesis: str
    action: str
    argument: str
    reason: str
    blocked: bool = False
    block_reason: str | None = None
    observation: dict[str, Any] = Field(default_factory=dict)
    newly_discovered_ids: list[str] = Field(default_factory=list)
    elapsed_ms: int = 0


class HuntResponse(BaseModel):
    seed_id: str
    total_steps: int
    stopped_reason: str
    blocked_actions: int = 0
    safety_fallback_applied: bool = False
    discovered_ids: list[str]
    linked_campaign_id: str | None = None
    linked_member_ids: list[str]
    confidence: str | None = None
    possible: bool = False
    edges: list[GraphEdgeOut]
    summary: str
    steps: list[HuntStepOut]
    cached_demo: bool = False


class WarningResponse(BaseModel):
    campaign_id: str
    confidence: Literal["High", "Medium", "Low"]
    possible: bool
    message_count: int
    language: str
    language_name: str
    native_name: str
    warning_en: str
    warning_translated: str
    report_1930_packet: str
    cached: bool


class PassiveLookupResponse(BaseModel):
    domain: str
    domain_defanged: str
    ignored_shortener: bool
    passive_only: bool = True
    note: str | None = None
    rdap: dict[str, Any] | None = None
    certs: dict[str, Any] | None = None


class CheckStepOut(BaseModel):
    """One step of a check. The counts are there only for the steps they belong to."""

    id: Literal["read", "clues", "wording", "links", "decide"]
    done: bool
    seconds: float
    words: int | None = None
    language: str | None = None
    phones: int | None = None
    payment_ids: int | None = None
    emails: int | None = None
    links: int | None = None
    risky: int | None = None
    signs: int | None = None
    trick: str | None = None
    failed: bool | None = None


class CheckProgressResponse(BaseModel):
    steps: list[CheckStepOut]
    text: str = Field(..., description="What was read so far, masked. Empty until then.")


class AnalyzeResponse(BaseModel):
    dedup_hit: bool
    dedup_tier: Literal["content_sha256", "text_sha256"] | None = None
    submission_count: int
    auth_mode: Literal["byok", "passcode", "session", "guest", "basic_auth"]
    quota_remaining: int | None = None
    low_clarity_ocr: bool = False
    ocr_warnings: list[str] = Field(default_factory=list)
    steps: list[CheckStepOut] = Field(default_factory=list, description="What this check did. Empty for a saved result.")
    record: MessageDetailResponse
