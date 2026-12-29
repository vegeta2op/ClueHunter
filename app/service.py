"""Application service layer for ClueHunter (graph state, masking, dedup, hunts, reports, intake).

Separates domain orchestration cleanly from FastAPI HTTP routing so every operation is
strongly typed, thread-safe, auditable, and testable independent of HTTP transport.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import tempfile
import threading
import time
from array import array
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, NoReturn
from urllib.parse import urlsplit

from app.agent import HuntResult, HuntStep, run_hunt
from app.auth import AuthService
from app.config import Settings
from app.decide import ai_opinion, scam_probability
from app.extract import (
    CUE_RULES_VERSION,
    extract_cues,
    extract_indicators,
    has_enough_to_check,
    looks_like_message,
)
from app.languages import INDIAN_LANGUAGES, SUPPORTED_LANGUAGES, detect_message_language, normalize_language_code
from app.link import (
    IMPERSONATION_WORDS,
    Campaign,
    EvidenceItem,
    LinkEdge,
    LinkingResult,
    drop_harmless_groups,
    link_records,
)
from app.link_sandbox import (
    RULES_VERSION as LINK_RULES_VERSION,
    LinkAnalysisResult,
    analyze_link_in_sandbox,
    count_unchecked_links,
    extract_link_targets_from_record,
    normalize_link_target,
)
from app.lookups import (
    LookupService,
    is_ignored_shortener,
    is_publishable_site,
    normalize_lookup_domain,
    registered_domain,
    validate_domain_for_lookup,
)
from app.models import Cue, Indicator, MessageRecord, SourceType
from app.report import (
    build_campaign_warning,
    defang_url,
    generate_spoken_warning,
    mask_indicator,
    mask_email,
    mask_phone,
    mask_text_identifiers,
    mask_upi,
    public_url,
    sanitize_public_html,
    spoken_text,
    translate_campaign_warning,
)
from app.sarvam import (
    DOC_AI_MAX_FILE_BYTES,
    SAARAS_MAX_DURATION_SECONDS,
    SAARAS_MAX_FILE_BYTES,
    SUPPORTED_AUDIO_EXTENSIONS,
    SUPPORTED_DOC_EXTENSIONS,
    SarvamAPIError,
    SarvamClient,
)
from app.schemas import (
    AnalyzeResponse,
    CheckStepOut,
    CampaignSummaryOut,
    CueOut,
    DeleteResponse,
    EvidenceOut,
    GraphEdgeOut,
    GraphNodeOut,
    GraphResponse,
    HashCheckResponse,
    HealthResponse,
    HuntResponse,
    HuntStepOut,
    LanguageInfoOut,
    LinkAnalysisOut,
    MaskedIndicatorOut,
    MessageDetailResponse,
    MessageLinkAnalysisResponse,
    NewsArticleOut,
    OverviewResponse,
    PassiveLookupResponse,
    ReadinessResponse,
    RecordMetaOut,
    ReviewListResponse,
    ReviewSiteOut,
    SeenBeforeOut,
    SenderOut,
    SharedIndicatorOut,
    TrickNewsResponse,
    TrickOut,
    UserHistoryItemOut,
    UserHistoryResponse,
    UserOut,
    WarningResponse,
)
from app.security import LoginThrottle, OperationalMetrics, RateLimiter, validate_magic_bytes
from app.stix import build_stix_bundle
from app.storage import ClueStore, compute_bytes_sha256, compute_text_sha256
from app.progress import CheckProgress, ProgressBoard
from app.remote_opener import RemoteOpener
from app.sender import check_sender
from app.tricks import TRICKS
from app.wording import same_wording, wording_sketch

ALLOWED_MEDIA_FILENAME_RE = re.compile(r"^S-\d{3}\.(png|wav)$")
SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
# Bulbul v3 names. Browsers with an older copy of the page still send one, and get the language's own voice instead.
OLD_SPEAKERS = frozenset({"shubh", "priya", "aditya", "ritu", "rohan", "neha", "rahul", "pooja"})

HERO_STORIES: list[dict[str, str]] = [
    {
        "seed_id": "S-001",
        "title": "Hindi Screenshot Hunt (Campaign A)",
        "description": "One Hindi WhatsApp screenshot uncovers a 13-message cross-language fake KYC operation.",
    },
    {
        "seed_id": "S-010",
        "title": "Prompt-Injection Defense",
        "description": "Hostile scam text tries to hijack the agent and suppress links; guardrails block it.",
    },
    {
        "seed_id": "S-024",
        "title": "Hidden TLS Cert Cluster (Campaign C)",
        "description": "Four different customs-fee domains linked via shared TLS certificate plus matching script.",
    },
    {
        "seed_id": "S-028",
        "title": "48h Registrar + Script Cluster (Campaign D)",
        "description": "Three job-scam domains registered within 48 hours at the same registrar plus shared script.",
    },
]

SARVAM_PRODUCTS: list[dict[str, str]] = [
    {"name": "Document AI Parse", "endpoint": "POST /doc-ai/v1/job/parse", "role": "Reads scam screenshots in 10 Indian languages"},
    {"name": "Saaras v4", "endpoint": "POST /speech-to-text", "role": "Transcribes scam call clips (<= 30s)"},
    {"name": "Sarvam-105B", "endpoint": "POST /v2/chat/completions", "role": "Extracts verbatim cues & proposes passive hunt lookups"},
    {"name": "Sarvam Prism", "endpoint": "POST /v2/systemone", "role": "Decides how likely a message is to be a scam"},
    {"name": "Sarvam Translate", "endpoint": "POST /translate", "role": "Translates campaign alerts into 10 Indian languages"},
    {"name": "Bulbul v4 Flash", "endpoint": "POST /text-to-speech", "role": "Synthesizes spoken campaign warnings (WAV)"},
]


# ── Typed Domain Errors (cleanly translated to uniform ErrorResponse by HTTP layer) ──


class ServiceError(Exception):
    """Base domain error with HTTP status code and machine-readable code."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 400,
        code: str = "BAD_REQUEST",
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code
        self.headers = headers or {}


class NotFoundError(ServiceError):
    def __init__(self, message: str) -> None:
        super().__init__(message, status_code=404, code="NOT_FOUND")


class ValidationErrorAPI(ServiceError):
    def __init__(self, message: str, *, code: str = "VALIDATION_ERROR") -> None:
        super().__init__(message, status_code=400, code=code)


class NotAMessageError(ServiceError):
    """There is nothing to judge, so nothing is stored and no verdict is given."""

    def __init__(self, message: str) -> None:
        super().__init__(message, status_code=400, code="NOT_A_MESSAGE")


class AuthError(ServiceError):
    def __init__(self, message: str) -> None:
        super().__init__(message, status_code=401, code="UNAUTHORIZED")


class ForbiddenError(ServiceError):
    def __init__(self, message: str) -> None:
        super().__init__(message, status_code=403, code="FORBIDDEN")


class PayloadTooLargeError(ServiceError):
    def __init__(self, message: str) -> None:
        super().__init__(message, status_code=413, code="PAYLOAD_TOO_LARGE")


class RateLimitError(ServiceError):
    def __init__(self, message: str, *, retry_after: int | None = None) -> None:
        headers = {"Retry-After": str(retry_after)} if retry_after is not None else {}
        super().__init__(message, status_code=429, code="RATE_LIMITED", headers=headers)


class UpstreamAPIError(ServiceError):
    def __init__(self, message: str) -> None:
        super().__init__(message, status_code=502, code="UPSTREAM_SARVAM_ERROR")


# ── Public PII Masking & Formatting Helpers ───────────────────────────────────


def _load_json_if_exists(path: Path) -> Any:
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _mask_indicator_value(ind_type: str, value: str, *, defang: bool = True) -> str:
    if ind_type == "phone":
        return mask_phone(value)
    if ind_type == "upi":
        return mask_upi(value)
    if ind_type == "email":
        return mask_email(value)
    if defang and ind_type in {"domain", "url", "apk_link"}:
        return public_url(value)
    return value


def _remask_url(value: str) -> str:
    """Re-apply current masking to a stored, already defanged URL (rows saved by older versions)."""
    return public_url(value.replace("[.]", ".").replace("hxxp", "http"))


def _link_host(link: dict[str, Any]) -> str:
    """The website a saved link result is about: where it leads, or its own address."""
    return str(link.get("final_domain_defanged") or link.get("domain_defanged") or "").replace("[.]", ".")


def _host_only(indicator: Indicator) -> Indicator:
    """Drop the path and query of a URL, which can carry personal details of whoever received it."""
    if indicator.type not in {"url", "apk_link"}:
        return indicator
    raw = indicator.value if "://" in indicator.value else f"https://{indicator.value}"
    parts = urlsplit(raw)
    return indicator.model_copy(update={"value": f"{parts.scheme}://{parts.hostname or 'hidden'}/..."})


def mask_evidence_item(item: EvidenceItem) -> EvidenceOut:
    val = item.value
    if val is not None:
        if item.kind == "shared_phone":
            val = mask_phone(val)
        elif item.kind == "shared_upi":
            val = mask_upi(val)
        elif item.kind == "shared_email":
            val = mask_email(val)
        elif item.kind == "shared_domain":
            val = defang_url(val)
        else:
            val = mask_text_identifiers(val, test_mode=True, defang_urls=True)
    return EvidenceOut(
        strength=item.strength,
        kind=item.kind,
        detail=mask_text_identifiers(item.detail, test_mode=True, defang_urls=True),
        value=val,
        fixture=item.fixture,
    )


def mask_edge(edge: LinkEdge) -> GraphEdgeOut:
    return GraphEdgeOut(
        id=f"{edge.source}__{edge.target}",
        source=edge.source,
        target=edge.target,
        strength=edge.strength,
        evidence=[mask_evidence_item(ev) for ev in edge.evidence],
    )


def mask_shared_indicators(items: list[dict[str, str]]) -> list[SharedIndicatorOut]:
    return [
        SharedIndicatorOut(
            type=item.get("type", ""),
            value=_mask_indicator_value(item.get("type", ""), item.get("value", ""), defang=True),
            count=str(item.get("count", "0")),
        )
        for item in items
    ]


def _mask_nested_strings(obj: Any) -> Any:
    if isinstance(obj, str):
        return mask_text_identifiers(obj, test_mode=True, defang_urls=True)
    if isinstance(obj, list):
        return [_mask_nested_strings(x) for x in obj]
    if isinstance(obj, dict):
        return {str(k): _mask_nested_strings(v) for k, v in obj.items()}
    return obj


def _mask_hunt_argument(action: str, argument: str) -> str:
    if action == "find_shared_indicator" and ":" in argument:
        ind_type, raw_val = argument.split(":", 1)
        return f"{ind_type}:{_mask_indicator_value(ind_type.strip().lower(), raw_val.strip(), defang=True)}"
    if action in {"rdap_lookup", "cert_lookup", "feed_check"}:
        return public_url(argument)
    return mask_text_identifiers(argument, test_mode=True, defang_urls=True)


def _mask_hunt_step(step: HuntStep) -> HuntStepOut:
    return HuntStepOut(
        step=step.step,
        hypothesis=mask_text_identifiers(step.hypothesis, test_mode=True, defang_urls=True),
        action=step.action,
        argument=_mask_hunt_argument(step.action, step.argument),
        reason=mask_text_identifiers(step.reason, test_mode=True, defang_urls=True),
        blocked=step.blocked,
        block_reason=(
            mask_text_identifiers(step.block_reason, test_mode=True, defang_urls=True)
            if step.block_reason
            else None
        ),
        observation=_mask_nested_strings(step.observation),
        newly_discovered_ids=list(step.newly_discovered_ids),
        elapsed_ms=step.elapsed_ms,
    )


def mask_hunt_result(
    hunt: HuntResult,
    *,
    canonical_campaign_id: str | None,
    cached_demo: bool = False,
) -> HuntResponse:
    resolved_camp_id = canonical_campaign_id if hunt.linked_campaign_id is not None else None
    summary = mask_text_identifiers(hunt.summary, test_mode=True, defang_urls=True)
    if resolved_camp_id and hunt.linked_campaign_id and resolved_camp_id != hunt.linked_campaign_id:
        summary = summary.replace(hunt.linked_campaign_id, resolved_camp_id)

    return HuntResponse(
        seed_id=hunt.seed_id,
        total_steps=hunt.total_steps,
        stopped_reason=hunt.stopped_reason,
        blocked_actions=hunt.blocked_actions,
        safety_fallback_applied=hunt.safety_fallback_applied,
        discovered_ids=list(hunt.discovered_ids),
        linked_campaign_id=resolved_camp_id,
        linked_member_ids=list(hunt.linked_member_ids),
        confidence=hunt.confidence,
        possible=hunt.possible,
        edges=[mask_edge(e) for e in hunt.edges],
        summary=summary,
        steps=[_mask_hunt_step(s) for s in hunt.steps],
        cached_demo=cached_demo,
    )


def build_1930_report_packet(
    campaign: Campaign,
    *,
    warning_en: str,
    warning_translated: str,
    language_label: str,
) -> str:
    """Create a neutral, copyable masked packet suitable for 1930 / cybercrime.gov.in reporting."""
    masked_inds = mask_shared_indicators(campaign.shared_indicators)
    ind_lines = [
        f"  - {item.type.upper()}: {item.value} (observed in {item.count} messages)"
        for item in masked_inds
    ] or ["  - Linked via passive domain metadata and tactic script correlation (see evidence graph)"]

    tactics_str = ", ".join(t.replace("_", " ") for t in campaign.dominant_tactics) or "social engineering"
    langs_str = ", ".join(campaign.languages)
    return "\n".join(
        [
            f"CLUEHUNTER CYBER FRAUD CAMPAIGN SUMMARY ({campaign.id})",
            f"Confidence: {campaign.confidence}{' (Possible - medium evidence only)' if campaign.possible else ''}",
            f"Linked Messages: {len(campaign.message_ids)} ({', '.join(campaign.message_ids)})",
            f"Languages Observed: {langs_str}",
            f"Dominant Tactics: {tactics_str}",
            "Masked / Defanged Shared Indicators:",
            *ind_lines,
            "",
            f"Warning ({language_label}):",
            warning_translated,
            "",
            "English Reference:",
            warning_en,
            "",
            "Attribution Notice: ClueHunter tracks scam campaigns, not individuals. Phone numbers and UPI IDs "
            "may be spoofed or belong to mule accounts. Report via National Cyber Crime Helpline 1930 or cybercrime.gov.in.",
        ]
    )


# A real message has a handful of links. One stuffed with thousands would freeze the graph for everybody.
MAX_INDICATORS_PER_TYPE = 30
BLOCKLIST_RECHECK_AFTER = timedelta(hours=24)
# Masking a full-length message takes time, and the graph masks every readable one for a 130-character preview
PREVIEW_SOURCE_CHARS = 2_000


def _limit_indicators(indicators: list[Indicator]) -> list[Indicator]:
    seen: Counter[str] = Counter()
    kept: list[Indicator] = []
    for indicator in indicators:
        seen[indicator.type] += 1
        if seen[indicator.type] <= MAX_INDICATORS_PER_TYPE:
            kept.append(indicator)
    return kept


PRIVATE_PREVIEW = "Private submission. Only the person who sent it can read the text."


@dataclass(frozen=True)
class Viewer:
    """Who is asking. ``owner_keys`` unlock their own submissions; ``sees_all`` is for Basic Auth instances."""

    owner_keys: tuple[str, ...] = ()
    sees_all: bool = False


ANONYMOUS = Viewer()


@dataclass(frozen=True)
class _GraphSnapshot:
    records: list[MessageRecord]
    by_id: dict[str, MessageRecord]
    metas: dict[str, dict[str, Any]]
    linking: LinkingResult
    camp_by_msg: dict[str, Campaign]
    etag: str


class ClueHunterService:
    """Core backend service managing SQLite state, caching, masking, Sarvam orchestration, and feeds."""

    def __init__(
        self,
        *,
        settings: Settings,
        store: ClueStore | None = None,
        sarvam_client: SarvamClient | None = None,
        lookup_service: LookupService | None = None,
        live_lookup_service: LookupService | None = None,
        byok_client_factory: Callable[[str], SarvamClient] | None = None,
        google_http_client: Any = None,
        active_sandbox_runner: Callable[..., dict[str, Any]] | None = None,
        opener_http_client: Any = None,
        urlscan_http_client: Any = None,
        limiter: RateLimiter | None = None,
        metrics: OperationalMetrics | None = None,
    ) -> None:
        self.settings = settings
        self.store = store or ClueStore(settings.db_path)
        self.auth = AuthService(store=self.store, settings=settings, http_client=google_http_client)
        self._owns_sarvam = sarvam_client is None
        self.server_sarvam = sarvam_client or SarvamClient()
        self.graph_lookup = lookup_service or LookupService(fixtures_dir=settings.fixtures_dir, allow_live=False)
        self.live_lookup = live_lookup_service or LookupService(
            fixtures_dir=settings.fixtures_dir,
            allow_live=True,
            search_url=settings.firecrawl_url,
            search_key=settings.firecrawl_api_key,
        )
        self._byok_factory = byok_client_factory
        self._opener = RemoteOpener.from_settings(
            settings.opener_url, settings.opener_token, http_client=opener_http_client
        )
        self._active_sandbox_runner = active_sandbox_runner or self._opener
        self._opens_pages = settings.active_sandbox_enabled or self._opener is not None
        self._urlscan_http_client = urlscan_http_client
        self.limiter = limiter or RateLimiter(
            max_requests=settings.rate_limit_max,
            window_seconds=settings.rate_limit_window_seconds,
            daily_server_cap=settings.daily_server_cap,
        )
        self.metrics = metrics or OperationalMetrics()
        self.progress = ProgressBoard()
        self.login_throttle = LoginThrottle()

        self._media_index: dict[str, dict[str, Any]] = {}
        self._demo_hunts: dict[str, Any] = _load_json_if_exists(settings.demo_hunts_path) or {}
        self._demo_warnings: dict[str, Any] = _load_json_if_exists(settings.demo_warnings_path) or {}
        self._eval_summary: dict[str, Any] | None = _load_json_if_exists(settings.eval_summary_path)
        self._benchmark_summary: dict[str, Any] | None = _load_json_if_exists(settings.benchmark_summary_path)

        self._seed_demo_records_if_empty()

        self._state_lock = threading.Lock()
        self._snapshot: _GraphSnapshot | None = None
        self._wording: dict[str, tuple[int, array[int]]] = {}  # message ID -> hash of its text, wording sketch

    def close(self) -> None:
        if self._owns_sarvam:
            self.server_sarvam.close()
        if self._opener is not None:
            self._opener.close()

    def _seed_demo_records_if_empty(self) -> None:
        raw = _load_json_if_exists(self.settings.demo_records_path)
        if not isinstance(raw, list):
            return
        should_seed = self.store.count_records() == 0
        for item in raw:
            if not isinstance(item, dict) or not item.get("id"):
                continue
            rid = str(item["id"])
            self._media_index[rid] = {
                "media_file": item.get("media_file"),
                "duration_seconds": item.get("duration_seconds"),
            }
            rec = MessageRecord.model_validate(item)
            stored = None if should_seed else self.store.get_record(rid)
            # An existing database keeps its demo messages, so bring over corrected warning signs too
            if should_seed or (stored is not None and stored.origin == "synthetic" and stored.cues != rec.cues):
                self.store.save_record(
                    rec,
                    content_sha256=item.get("content_sha256"),
                    text_sha256=item.get("text_sha256"),
                    ocr_confidence=item.get("ocr_confidence"),
                )

    def _get_snapshot(self) -> _GraphSnapshot:
        with self._state_lock:
            if self._snapshot is not None:
                self.metrics.record_graph_cache(hit=True)
                return self._snapshot

            self.metrics.record_graph_cache(hit=False)
            records = self.store.list_records()
            metas = self.store.list_record_metas()
            by_id = {r.id: r for r in records}
            linking = link_records(
                records, lookup_service=self.graph_lookup, use_cache=True, pages_by_message=self._pages_by_message(records)
            )
            linking = drop_harmless_groups(
                linking,
                {r.id for r in records if not r.cues and not metas.get(r.id, {}).get("analysis_incomplete")},
            )
            # link_records numbers clusters by size; swap in permanent numbers so IDs survive new reports
            numbers = self.store.assign_campaign_numbers([c.message_ids for c in linking.campaigns])
            linking = linking.model_copy(
                update={
                    "campaigns": [
                        c.model_copy(update={"id": f"CH-{no:03d}"})
                        for c, no in zip(linking.campaigns, numbers, strict=True)
                    ]
                }
            )
            camp_by_msg: dict[str, Campaign] = {}
            for camp in linking.campaigns:
                for mid in camp.message_ids:
                    camp_by_msg[mid] = camp

            # Deterministic ETag over record IDs, submission counts, and edge topology
            fp_parts = [
                f"{r.id}:{metas.get(r.id, {}).get('submission_count', 1)}"
                for r in records
            ]
            fp_parts.extend(f"{e.source}>{e.target}:{e.strength}" for e in linking.edges)
            fp_parts.extend(f"{c.id}={c.message_ids[0]}" for c in linking.campaigns)
            etag_hash = hashlib.sha256("|".join(fp_parts).encode("utf-8")).hexdigest()[:20]

            self._snapshot = _GraphSnapshot(
                records=records,
                by_id=by_id,
                metas=metas,
                linking=linking,
                camp_by_msg=camp_by_msg,
                etag=f'W/"graph-{etag_hash}"',
            )
            return self._snapshot

    def _pages_by_message(self, records: list[MessageRecord]) -> dict[str, dict[str, str]]:
        shared = self.store.list_shared_pages()
        pages: dict[str, dict[str, str]] = {}
        for rec in records if shared else []:
            for target in extract_link_targets_from_record(rec):
                found = shared.get(normalize_link_target(target)[2])
                if found:
                    pages.setdefault(rec.id, {}).update(found)
        return pages

    def invalidate_cache(self) -> None:
        with self._state_lock:
            self._snapshot = None

    # ── Viewer-Based Privacy ──────────────────────────────────────────────────

    def viewer_for(self, *, user: UserOut | None, device_id: str | None, sees_all: bool = False) -> Viewer:
        keys: list[str] = []
        if user is not None:
            keys.append(f"user:{user.id}")
        norm_device = self.auth.normalize_device_id(device_id)
        if norm_device:
            keys.append(self.auth.device_owner_key(norm_device))
        return Viewer(owner_keys=tuple(keys), sees_all=sees_all)

    def _owned_ids(self, viewer: Viewer) -> set[str]:
        return set(self.store.list_record_ids_for_owners(viewer.owner_keys))

    @staticmethod
    def _can_read(rec: MessageRecord, viewer: Viewer, owned: set[str]) -> bool:
        return rec.origin == "synthetic" or viewer.sees_all or rec.id in owned

    def _wording_of(self, rec: MessageRecord) -> array[int]:
        cached = self._wording.get(rec.id)
        if cached is None or cached[0] != hash(rec.text):
            cached = self._wording[rec.id] = (hash(rec.text), wording_sketch(rec.text))
        return cached[1]

    def _seen_before(self, rec: MessageRecord, *, snap: _GraphSnapshot, viewer: Viewer) -> SeenBeforeOut:
        """Count what other people sent in. Never affects the verdict, or repeat reports could frame a real message."""
        people = self.store.count_other_submitters(rec.id, viewer.owner_keys)
        created = str((snap.metas.get(rec.id) or {}).get("created_at") or "")
        linked = {e.target if e.source == rec.id else e.source for e in snap.linking.edges if rec.id in (e.source, e.target)}
        mine = self._owned_ids(viewer) | {rec.id}
        wording = self._wording_of(rec)
        similar = sum(
            1
            for other in snap.records
            if other.origin == "real"
            and other.id not in mine
            and (other.id in linked or same_wording(wording, self._wording_of(other)))
        )
        return SeenBeforeOut(
            other_people=people,
            since=created[:10] or None if people > 1 and rec.origin == "real" else None,
            similar_messages=similar,
        )

    def _find_record(self, record_id: str, snap: _GraphSnapshot) -> MessageRecord:
        rec = snap.by_id.get(record_id) or snap.by_id.get(record_id.strip().upper())
        if rec is None:
            raise NotFoundError(f"Message '{record_id}' not found.")
        return rec

    def _find_readable_record(self, record_id: str, snap: _GraphSnapshot, viewer: Viewer) -> MessageRecord:
        rec = self._find_record(record_id, snap)
        if not self._can_read(rec, viewer, self._owned_ids(viewer)):
            raise ForbiddenError("Only the person who submitted this message can do that.")
        return rec

    def _corpus_for(self, snap: _GraphSnapshot, viewer: Viewer) -> list[MessageRecord]:
        """All messages, with other people's private details swapped for stand-ins.

        The hunt agent reads hostile text, so assume it repeats anything it is shown, in a form masking cannot
        recognise. Equal values get equal stand-ins, so the agent still finds the same links.
        """
        owned = self._owned_ids(viewer)
        readable = {r.id for r in snap.records if self._can_read(r, viewer, owned)}
        if len(readable) == len(snap.records):
            return snap.records

        def words(target: str | None) -> list[str]:
            return re.findall(r"[a-z0-9]+", (target or "").lower())

        known: set[str] = set(IMPERSONATION_WORDS)
        for rec in snap.records:
            if rec.id in readable:
                known.update(i.value.lower() for i in rec.indicators)
                known.update(w for c in rec.cues for w in words(c.target))
        aliases: dict[str, str] = {}

        def stand_in(value: str) -> str:
            return value if value in known else aliases.setdefault(value, f"hidden{len(aliases) + 1}")

        def hide(rec: MessageRecord) -> MessageRecord:
            indicators: list[Indicator] = []
            for ind in rec.indicators:
                if ind.type == "domain" or ind.value.lower() in known:
                    indicators.append(ind)
                elif ind.type == "phone":
                    indicators.append(ind.model_copy(update={"value": stand_in(ind.value)}))
                elif ind.type in {"upi", "email"}:
                    bank = ind.value.lower().rpartition("@")[2]
                    indicators.append(ind.model_copy(update={"value": f"{stand_in(ind.value.lower())}@{bank}"}))
            cues = [
                Cue(type=c.type, quote="hidden", target=" ".join(stand_in(w) for w in words(c.target)) or None)
                for c in rec.cues
            ]
            return rec.model_copy(update={"text": "", "indicators": indicators, "cues": cues})

        return [rec if rec.id in readable else hide(rec) for rec in snap.records]

    def delete_submission(self, record_id: str, *, viewer: Viewer) -> DeleteResponse:
        """Remove the caller's claim on a message, and the message itself once nobody else submitted it."""
        snap = self._get_snapshot()
        rec = self._find_readable_record(record_id, snap, viewer)
        if rec.origin == "synthetic":
            raise ForbiddenError("Demo messages cannot be deleted.")
        deleted = self.store.release_submission(rec.id, viewer.owner_keys, force=viewer.sees_all)
        if deleted:
            in_use = {
                normalize_link_target(t)[2]
                for other in snap.records
                if other.id != rec.id
                for t in extract_link_targets_from_record(other)
            }
            mine = {normalize_link_target(t)[2] for t in extract_link_targets_from_record(rec)}
            self.store.delete_link_analyses(sorted(mine - in_use))
            self._wording.pop(rec.id, None)
        self.invalidate_cache()
        return DeleteResponse(deleted=deleted)

    def _enforce_ip_rate_limit(self, client_ip: str) -> None:
        retry = self.limiter.check_ip(client_ip)
        if retry is not None:
            raise RateLimitError(
                "Rate limit exceeded. Please wait briefly before running another live request.",
                retry_after=retry,
            )

    def _resolve_live_client(
        self,
        *,
        byok_key: str | None,
        demo_passcode: str | None,
        session_user: UserOut | None = None,
        device_id: str | None = None,
        basic_auth_ok: bool = False,
        require_auth: bool,
        client_ip: str = "unknown",
        connection_ip: str = "unknown",
    ) -> tuple[SarvamClient, bool, str]:
        cleaned_byok = (byok_key or "").strip()
        if cleaned_byok:
            if len(cleaned_byok) < 8 or not cleaned_byok.isascii() or not cleaned_byok.isprintable():
                raise ValidationErrorAPI("Invalid X-Sarvam-Api-Key header format.")
            client_obj = (
                self._byok_factory(cleaned_byok)
                if self._byok_factory is not None
                else SarvamClient(api_key=cleaned_byok, use_cache=False)
            )
            client_obj.use_cache = False
            return client_obj, True, "byok"

        if demo_passcode is not None:
            expected = self.settings.upload_passcode
            wait = self.login_throttle.retry_after(client_ip, connection_ip) if expected and require_auth else None
            if wait is not None:
                raise RateLimitError("Too many wrong passcodes. Please wait and try again.", retry_after=wait)
            given = demo_passcode.strip()
            # Bytes, because compare_digest refuses non-ASCII strings
            if expected and given and hmac.compare_digest(given.encode("utf-8"), expected.encode("utf-8")):
                return self.server_sarvam, False, "passcode"
            if require_auth:
                if expected and given:
                    self.login_throttle.record_failure(client_ip, connection_ip)
                raise AuthError("Invalid X-Demo-Passcode.")

        if session_user is not None:
            return self.server_sarvam, False, "session"

        if basic_auth_ok:
            return self.server_sarvam, False, "basic_auth"

        if require_auth and device_id:
            return self.server_sarvam, False, "guest"

        if require_auth:
            weekly_hint = (
                f" for {self.settings.user_weekly_quota} checks/week"
                if self.settings.user_weekly_quota is not None
                else ""
            )
            raise AuthError(
                f"Free device checkups require a valid X-Device-ID, or sign in with Google{weekly_hint} "
                "(or use your own X-Sarvam-Api-Key)."
            )
        return self.server_sarvam, False, "server_public"

    def _serialize_message_detail(
        self,
        rec: MessageRecord,
        *,
        snap: _GraphSnapshot,
        viewer: Viewer,
        redacted: bool = False,
        can_delete: bool = False,
    ) -> MessageDetailResponse:
        """Serialize one message. ``redacted`` keeps campaign evidence but hides everything the sender wrote."""
        camp = snap.camp_by_msg.get(rec.id)
        meta = snap.metas.get(rec.id) or self.store.get_record_meta(rec.id) or {}
        media_meta = self._media_index.get(rec.id) or {}
        media_file = media_meta.get("media_file")
        media_url = (
            f"/media/{media_file}"
            if media_file and ALLOWED_MEDIA_FILENAME_RE.match(str(media_file))
            else None
        )

        masked_cues = [
            CueOut(
                type=c.type,
                quote="" if redacted else mask_text_identifiers(c.quote, test_mode=True, defang_urls=True),
                target=None if redacted else c.target,  # can be a person's name
            )
            for c in rec.cues
        ]
        node_edges = [
            mask_edge(e)
            for e in snap.linking.edges
            if e.source == rec.id or e.target == rec.id
        ]
        lang_name = SUPPORTED_LANGUAGES[rec.language].name if rec.language in SUPPORTED_LANGUAGES else rec.language
        link_analyses, has_unanalyzed_links = ([], False) if redacted else self._load_cached_links_for_record(rec)
        sender = None if redacted else check_sender(rec.text)
        trick = meta.get("trick")
        return MessageDetailResponse(
            id=rec.id,
            source_type=rec.source_type,
            origin=rec.origin,
            language=rec.language,
            language_name=lang_name,
            campaign_id=camp.id if camp else None,
            campaign_confidence=camp.confidence if camp else None,
            campaign_possible=camp.possible if camp else False,
            text_masked=PRIVATE_PREVIEW if redacted else mask_text_identifiers(rec.text, test_mode=True, defang_urls=True),
            text_html_safe=PRIVATE_PREVIEW if redacted else sanitize_public_html(rec.text, test_mode=True, defang_urls=True),
            indicators=[
                MaskedIndicatorOut(**mask_indicator(_host_only(i) if redacted else i, defang=True))
                for i in rec.indicators
            ],
            cues=masked_cues,
            media_url=media_url,
            meta=RecordMetaOut(
                # A hash would let anyone confirm a guess at the hidden text
                content_sha256=None if redacted else meta.get("content_sha256"),
                text_sha256=None if redacted else meta.get("text_sha256"),
                submission_count=int(meta.get("submission_count", 1)),
                created_at=meta.get("created_at"),
                last_seen_at=meta.get("last_seen_at"),
                ocr_confidence=meta.get("ocr_confidence"),
                duration_seconds=media_meta.get("duration_seconds"),
            ),
            edges=node_edges,
            link_analyses=link_analyses,
            has_unanalyzed_links=has_unanalyzed_links,
            unchecked_link_count=0 if redacted else count_unchecked_links(rec),
            analysis_incomplete=bool(meta.get("analysis_incomplete")),
            ai_opinion=None if redacted else ai_opinion(meta.get("scam_probability"), link_analyses),
            trick=TrickOut(id=trick, name=TRICKS[trick].name) if trick in TRICKS and not redacted else None,
            redacted=redacted,
            can_delete=can_delete,
            seen_before=None if redacted else self._seen_before(rec, snap=snap, viewer=viewer),
            sender=SenderOut(address=mask_email(sender.address), warnings=sender.warnings) if sender else None,
        )

    def _to_link_out(self, raw: dict[str, Any] | LinkAnalysisResult, *, cached: bool) -> LinkAnalysisOut:
        data = raw.model_dump() if isinstance(raw, LinkAnalysisResult) else dict(raw)
        data["cached"] = cached
        for key in ("url_defanged", "final_url_defanged"):
            if data.get(key):
                data[key] = _remask_url(str(data[key]))
        fingerprints, age = data.get("page_fingerprints") or [], data.get("domain_age_days")
        if fingerprints and not (age is not None and age > 365):  # scammers copy genuine pages, so say nothing on old sites
            data["same_page_sites"] = len(self.store.find_page_copies(fingerprints, site=registered_domain(_link_host(data))))
        data["redirect_chain_defanged"] = [_remask_url(str(u)) for u in data.get("redirect_chain_defanged") or []]
        return LinkAnalysisOut.model_validate(data)

    def _needs_recheck(self, cached_row: dict[str, Any]) -> bool:
        """Saved under older rules, or saved without opening a page that a page opener can now open."""
        if cached_row.get("fixture"):
            return False
        if int(cached_row.get("rules_version") or 1) < LINK_RULES_VERSION:
            return True
        if not self._opens_pages or (self._opener is not None and not self._opener.awake):
            return False
        unopened = cached_row.get("is_shortener") or cached_row.get("page_unread")
        return cached_row.get("sandbox_mode") == "passive_sandbox" and bool(unopened)

    def _blocklist_is_due(self, cached_row: dict[str, Any]) -> bool:
        """New scam sites reach blocklists hours or days late, so ask again about saved results once a day."""
        if cached_row.get("fixture") or cached_row.get("blocked_by") or not self.live_lookup.allow_live:
            return False
        checked_at = str(cached_row.get("blocklist_checked_at") or "")
        return checked_at < (datetime.now(timezone.utc) - BLOCKLIST_RECHECK_AFTER).isoformat()

    def _is_newly_blocked(self, digest: str, cached_row: dict[str, Any]) -> bool:
        if not self._blocklist_is_due(cached_row):
            return False
        hosts = {_link_host(cached_row), str(cached_row.get("domain_defanged") or "").replace("[.]", ".")}
        if any(self.live_lookup.feed_check(host).get("listed") for host in sorted(hosts)):
            return True
        cached_row["blocklist_checked_at"] = datetime.now(timezone.utc).isoformat()
        self.store.update_link_payload(digest, cached_row)
        return False

    def _load_cached_links_for_record(self, rec: MessageRecord) -> tuple[list[LinkAnalysisOut], bool]:
        targets = extract_link_targets_from_record(rec)
        if not targets:
            return [], False
        digests: list[str] = []
        for t in targets:
            try:
                _, _, d = normalize_link_target(t)
                digests.append(d)
            except ValueError:
                continue
        cached_map = self.store.get_link_analyses_bulk(digests)
        out: list[LinkAnalysisOut] = []
        missing_or_upgradeable = False
        for d in digests:
            row = cached_map.get(d)
            if row is None:
                missing_or_upgradeable = True
                continue
            if self._needs_recheck(row) or self._blocklist_is_due(row):
                missing_or_upgradeable = True
            try:
                out.append(self._to_link_out(row, cached=True))
            except Exception:
                missing_or_upgradeable = True
        return out, missing_or_upgradeable

    def _analyze_and_cache_target(
        self,
        raw_target: str,
        *,
        sarvam_client: SarvamClient | None,
        context_cues: list[str] | None,
        use_cache: bool,
        force_refresh: bool,
        persist_to_store: bool,
        server_funded: bool,
    ) -> tuple[LinkAnalysisOut, bool]:
        """Return ``(LinkAnalysisOut, analyzed_now)`` using SQLite cache unless missing or refreshed.

        ``server_funded`` analyses draw on the daily AI budget. Once it is spent the rule-based verdict is still
        returned, but not stored, so the link gets a full analysis when the budget resets.
        """
        canonical, host, digest = normalize_link_target(raw_target)
        if not force_refresh:
            cached_row = self.store.get_link_analysis(digest)
            if (
                cached_row is not None
                and not self._needs_recheck(cached_row)
                and not self._is_newly_blocked(digest, cached_row)
            ):
                return self._to_link_out(cached_row, cached=True), False

        if server_funded and sarvam_client is not None and not self.limiter.consume_server_quota():
            sarvam_client, persist_to_store = None, False

        lookup_svc = self.graph_lookup if host.endswith(".example") else self.live_lookup
        result = analyze_link_in_sandbox(
            canonical,
            lookup_service=lookup_svc,
            sarvam_client=sarvam_client,
            active_sandbox=self._opens_pages,
            sandbox_proxy=self.settings.sandbox_proxy_url,
            urlscan_api_key=self.settings.urlscan_api_key,
            allow_live_passive=lookup_svc.allow_live,
            message_context_cues=context_cues,
            use_cache=use_cache,
            active_runner=self._active_sandbox_runner,
            urlscan_http_client=self._urlscan_http_client,
            find_copies=lambda pages, site: list(self.store.find_page_copies(pages, site=site).values()),
        )
        # Keep only verdicts the AI took part in, so an outage does not freeze a rule-only answer forever
        if persist_to_store and (result.ai_analyzed or result.fixture):
            self.store.save_link_analysis(
                target_sha256=result.target_sha256,
                normalized_target=result.normalized_target,
                sandbox_mode=result.sandbox_mode,
                risk_level=result.risk_level,
                payload=result.model_dump(),
                analyzed_at=result.analyzed_at,
                site=registered_domain(_link_host(result.model_dump())),
                page_fingerprints=result.page_fingerprints,
            )
            if result.page_fingerprints:
                self.invalidate_cache()  # the page can join this message to others in the graph
        return self._to_link_out(result, cached=False), True

    def _ensure_links_analyzed_for_record(
        self,
        rec: MessageRecord,
        *,
        sarvam_client: SarvamClient | None,
        use_cache: bool,
        force_refresh: bool = False,
        persist_to_store: bool = True,
        server_funded: bool = False,
    ) -> tuple[list[LinkAnalysisOut], int, int]:
        """Analyze any unanalyzed links on ``rec`` (or all if ``force_refresh=True``)."""
        targets = extract_link_targets_from_record(rec)
        if not targets:
            return [], 0, 0
        cues_list = [c.type for c in rec.cues]
        results: list[LinkAnalysisOut] = []
        analyzed_now = 0
        cached_reused = 0
        for target in targets:
            try:
                item, ran_now = self._analyze_and_cache_target(
                    target,
                    sarvam_client=sarvam_client,
                    context_cues=cues_list,
                    use_cache=use_cache,
                    force_refresh=force_refresh,
                    persist_to_store=persist_to_store,
                    server_funded=server_funded,
                )
                results.append(item)
                if ran_now:
                    analyzed_now += 1
                else:
                    cached_reused += 1
            except ValueError:
                continue
        return results, analyzed_now, cached_reused

    # ── Public Service Operations ─────────────────────────────────────────────

    def health(self) -> HealthResponse:
        snap = self._get_snapshot()
        return HealthResponse(
            status="ok",
            version=self.settings.app_version,
            records=len(snap.records),
            campaigns=len(snap.linking.campaigns),
            unlinked=len(snap.linking.unlinked_ids),
            byok_enabled=True,
            passcode_enabled=bool(self.settings.upload_passcode),
        )

    def readiness(self) -> ReadinessResponse:
        t0 = time.perf_counter()
        db_ok = self.store.ping()
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        if not db_ok:
            return ReadinessResponse(
                status="degraded",
                sqlite_ok=False,
                sqlite_latency_ms=latency_ms,
                records_loaded=0,
                campaigns_loaded=0,
            )
        snap = self._get_snapshot()
        return ReadinessResponse(
            status="ready",
            sqlite_ok=True,
            sqlite_latency_ms=latency_ms,
            records_loaded=len(snap.records),
            campaigns_loaded=len(snap.linking.campaigns),
        )

    def overview(self) -> OverviewResponse:
        if self._opener is not None:
            self._opener.wake()  # somebody opened the site, so have it ready before they send a link
        snap = self._get_snapshot()
        lang_list = [
            LanguageInfoOut(
                code=spec.code,
                name=spec.name,
                native_name=spec.native_name,
                script=spec.script,
                indian_language=spec.indian_language,
            )
            for spec in SUPPORTED_LANGUAGES.values()
        ]
        return OverviewResponse(
            app=self.settings.app_name,
            version=self.settings.app_version,
            tagline="One scam message in. The whole campaign out.",
            synthetic_demo_notice=(
                "Pre-loaded messages S-001 through S-040 are synthetic demo data using .example domains "
                "and impossible +91 00000 00XXX phone numbers. ClueHunter tracks campaigns, never individuals."
            ),
            sarvam_products=SARVAM_PRODUCTS,
            languages=lang_list,
            indian_language_count=len(INDIAN_LANGUAGES),
            counts={
                "total_messages": len(snap.records),
                "campaigns": len(snap.linking.campaigns),
                "edges": len(snap.linking.edges),
                "unlinked": len(snap.linking.unlinked_ids),
                "by_source_type": dict(Counter(r.source_type for r in snap.records)),
                "by_language": dict(Counter(r.language for r in snap.records)),
            },
            hero_stories=HERO_STORIES,
            eval_summary=self._eval_summary,
            benchmark_summary=self._benchmark_summary,
            upload_policy={
                "google_oauth_enabled": self.auth.google_oauth_enabled,
                "guest_device_quota": self.settings.guest_device_quota,
                "user_weekly_quota": self.settings.user_weekly_quota,
                "passcode_enabled": bool(self.settings.upload_passcode),
                "byok_enabled": True,
                "consent_required": True,
                "max_image_mb": DOC_AI_MAX_FILE_BYTES // (1024 * 1024),
                "max_audio_mb": SAARAS_MAX_FILE_BYTES // (1024 * 1024),
                "max_audio_seconds": int(SAARAS_MAX_DURATION_SECONDS),
                "recommended_image_floor_px": self.settings.low_clarity_width_px,
                "active_sandbox_enabled": self._opens_pages,
                "sandbox_mode": "active_sandbox" if self._opens_pages else "passive_sandbox",
            },
        )

    def get_graph(
        self,
        *,
        language: str | None = None,
        source_type: str | None = None,
        confidence: str | None = None,
        campaign_id: str | None = None,
        viewer: Viewer = ANONYMOUS,
    ) -> tuple[GraphResponse, str]:
        snap = self._get_snapshot()
        owned = self._owned_ids(viewer)

        norm_lang: str | None = None
        if language and language.strip().lower() not in {"all", ""}:
            try:
                norm_lang = normalize_language_code(language)
            except ValueError as exc:
                raise ValidationErrorAPI(str(exc)) from exc

        norm_source = source_type.strip().lower() if source_type and source_type.strip().lower() != "all" else None
        if norm_source and norm_source not in {"text", "screenshot", "audio"}:
            raise ValidationErrorAPI("source_type must be text, screenshot, or audio.")

        norm_conf = confidence.strip().capitalize() if confidence and confidence.strip().lower() != "all" else None
        if norm_conf and norm_conf not in {"High", "Medium", "Low"}:
            raise ValidationErrorAPI("confidence must be High, Medium, or Low.")

        norm_camp = campaign_id.strip().upper() if campaign_id and campaign_id.strip().lower() != "all" else None

        filter_sig = f"{norm_lang}|{norm_source}|{norm_conf}|{norm_camp}"
        # Viewers see different text for the same graph, so what they can read is part of the ETag
        visible_sig = "all" if viewer.sees_all else ",".join(sorted(owned))
        etag_full = f'W/"graph-{hashlib.sha256(f"{snap.etag}|{filter_sig}|{visible_sig}".encode()).hexdigest()[:20]}"'

        filtered_nodes: list[GraphNodeOut] = []
        included_ids: set[str] = set()
        for rec in snap.records:
            camp = snap.camp_by_msg.get(rec.id)
            if norm_lang and rec.language != norm_lang:
                continue
            if norm_source and rec.source_type != norm_source:
                continue
            if norm_conf and (camp is None or camp.confidence != norm_conf):
                continue
            if norm_camp and (camp is None or camp.id != norm_camp):
                continue

            included_ids.add(rec.id)
            meta = snap.metas.get(rec.id) or {}
            media_meta = self._media_index.get(rec.id) or {}
            media_file = media_meta.get("media_file")
            redacted = not self._can_read(rec, viewer, owned)
            preview_full = (
                PRIVATE_PREVIEW
                if redacted
                else mask_text_identifiers(
                    re.sub(r"\s+", " ", rec.text)[:PREVIEW_SOURCE_CHARS], test_mode=True, defang_urls=True
                )
            )
            preview = re.sub(r"\s+", " ", preview_full).strip()
            if len(preview) > 130:
                preview = preview[:127].rstrip() + "..."

            filtered_nodes.append(
                GraphNodeOut(
                    id=rec.id,
                    source_type=rec.source_type,
                    origin=rec.origin,
                    language=rec.language,
                    campaign_id=camp.id if camp else None,
                    campaign_confidence=camp.confidence if camp else None,
                    campaign_possible=camp.possible if camp else False,
                    indicator_count=len(rec.indicators),
                    cue_count=len(rec.cues),
                    indicators=[
                        MaskedIndicatorOut(**mask_indicator(_host_only(i) if redacted else i, defang=True))
                        for i in rec.indicators
                    ],
                    tactics=sorted({c.type for c in rec.cues}),
                    text_preview=preview,
                    redacted=redacted,
                    media_url=f"/media/{media_file}" if media_file else None,
                    submission_count=int(meta.get("submission_count", 1)),
                    ocr_confidence=meta.get("ocr_confidence"),
                )
            )

        filtered_edges = [
            mask_edge(e)
            for e in snap.linking.edges
            if e.source in included_ids and e.target in included_ids
        ]

        campaigns_out: list[CampaignSummaryOut] = []
        for camp in snap.linking.campaigns:
            matching_members = [m for m in camp.message_ids if m in included_ids]
            if not matching_members:
                continue
            campaigns_out.append(
                CampaignSummaryOut(
                    id=camp.id,
                    size=len(camp.message_ids),
                    visible_size=len(matching_members),
                    message_ids=matching_members,
                    confidence=camp.confidence,
                    possible=camp.possible,
                    shared_indicators=mask_shared_indicators(camp.shared_indicators),
                    dominant_tactics=camp.dominant_tactics,
                    languages=camp.languages,
                )
            )

        response = GraphResponse(
            campaigns=campaigns_out,
            nodes=filtered_nodes,
            edges=filtered_edges,
            unlinked_ids=[uid for uid in snap.linking.unlinked_ids if uid in included_ids],
            total_nodes=len(filtered_nodes),
            total_edges=len(filtered_edges),
            etag=etag_full,
            filters_applied={
                "language": norm_lang,
                "source_type": norm_source,
                "confidence": norm_conf,
                "campaign_id": norm_camp,
            },
        )
        return response, etag_full

    def get_message_detail(self, record_id: str, *, viewer: Viewer = ANONYMOUS) -> MessageDetailResponse:
        snap = self._get_snapshot()
        rec = self._find_record(record_id, snap)
        readable = self._can_read(rec, viewer, self._owned_ids(viewer))
        return self._serialize_message_detail(
            rec, snap=snap, viewer=viewer, redacted=not readable, can_delete=readable and rec.origin == "real"
        )

    def analyze_message_links(
        self,
        record_id: str,
        *,
        client_ip: str,
        force_refresh: bool = False,
        byok_key: str | None = None,
        demo_passcode: str | None = None,
        viewer: Viewer = ANONYMOUS,
    ) -> MessageLinkAnalysisResponse:
        """Analyze any unanalyzed links on an existing message (or refresh all), caching in SQLite."""
        rec = self._find_readable_record(record_id, self._get_snapshot(), viewer)

        mode = "active_sandbox" if self._opens_pages else "passive_sandbox"
        cached_list, has_unanalyzed = self._load_cached_links_for_record(rec)
        if not force_refresh and not has_unanalyzed:
            return MessageLinkAnalysisResponse(
                message_id=rec.id,
                analyzed_now=0,
                cached_reused=len(cached_list),
                sandbox_mode=mode,  # type: ignore[arg-type]
                links=cached_list,
                ai_opinion=ai_opinion((self.store.get_record_meta(rec.id) or {}).get("scam_probability"), cached_list),
            )

        self._enforce_ip_rate_limit(client_ip)
        client, should_close, auth_mode = self._resolve_live_client(
            byok_key=byok_key,
            demo_passcode=demo_passcode,
            require_auth=False,
        )
        try:
            links, analyzed_now, cached_reused = self._ensure_links_analyzed_for_record(
                rec,
                sarvam_client=client,
                use_cache=(auth_mode != "byok" and rec.origin == "synthetic"),
                force_refresh=force_refresh,
                persist_to_store=(auth_mode != "byok"),
                server_funded=(auth_mode != "byok"),
            )
            meta = self.store.get_record_meta(rec.id) or {}
            opinion = meta.get("scam_probability")
            # Ask again now that more is known about the links. No answer keeps the earlier one. A link the AI just
            # looked at also shows that today's AI budget is not used up.
            asked_ai = any(link.ai_analyzed and not link.cached for link in links)
            if asked_ai and rec.origin == "real" and not meta.get("analysis_incomplete"):
                latest = scam_probability(rec.text, links, client)
                if latest is not None:
                    opinion = latest
                    if auth_mode != "byok":
                        self.store.set_scam_probability(rec.id, latest)
                        self.invalidate_cache()
            return MessageLinkAnalysisResponse(
                message_id=rec.id,
                analyzed_now=analyzed_now,
                cached_reused=cached_reused,
                sandbox_mode=mode,  # type: ignore[arg-type]
                links=links,
                ai_opinion=ai_opinion(opinion, links),
            )
        finally:
            if should_close:
                client.close()

    def analyze_single_link(
        self,
        *,
        url: str,
        client_ip: str,
        force_refresh: bool = False,
        byok_key: str | None = None,
        demo_passcode: str | None = None,
    ) -> LinkAnalysisOut:
        """Standalone hybrid sandbox + Sarvam-105B analysis for any URL or domain."""
        try:
            canonical, _, digest = normalize_link_target(url)
        except ValueError as exc:
            raise ValidationErrorAPI(str(exc)) from exc

        if not force_refresh:
            cached_row = self.store.get_link_analysis(digest)
            if (
                cached_row is not None
                and not self._needs_recheck(cached_row)
                and not self._blocklist_is_due(cached_row)
            ):
                return self._to_link_out(cached_row, cached=True)

        self._enforce_ip_rate_limit(client_ip)
        client, should_close, auth_mode = self._resolve_live_client(
            byok_key=byok_key,
            demo_passcode=demo_passcode,
            require_auth=False,
        )
        try:
            item, _ = self._analyze_and_cache_target(
                canonical,
                sarvam_client=client,
                context_cues=None,
                use_cache=(auth_mode != "byok"),
                force_refresh=force_refresh,
                persist_to_store=(auth_mode != "byok"),
                server_funded=(auth_mode != "byok"),
            )
            return item
        finally:
            if should_close:
                client.close()

    def check_hash(self, sha256: str, *, viewer: Viewer = ANONYMOUS) -> HashCheckResponse:
        cleaned = sha256.strip().lower()
        if not SHA256_HEX_RE.match(cleaned):
            raise ValidationErrorAPI("Invalid SHA-256 digest (expected 64 hex characters).")

        hit = self.store.find_by_content_sha256(cleaned)
        tier: str = "content_sha256"
        if hit is None:
            hit = self.store.find_by_text_sha256(cleaned)
            tier = "text_sha256"
        # Never confirm that somebody else privately submitted this content
        if hit is None or not self._can_read(hit, viewer, self._owned_ids(viewer)):
            return HashCheckResponse(found=False, sha256=cleaned)

        snap = self._get_snapshot()
        camp = snap.camp_by_msg.get(hit.id)
        meta = snap.metas.get(hit.id) or self.store.get_record_meta(hit.id) or {}
        if hit.origin == "real" and int(meta.get("cue_rules") or 1) < CUE_RULES_VERSION:
            return HashCheckResponse(found=False, sha256=cleaned)  # let it be checked again under the current rules
        return HashCheckResponse(
            found=True,
            sha256=cleaned,
            tier=tier,  # type: ignore[arg-type]
            message_id=hit.id,
            source_type=hit.source_type,
            language=hit.language,
            campaign_id=camp.id if camp else None,
            campaign_confidence=camp.confidence if camp else None,
            campaign_possible=camp.possible if camp else False,
            submission_count=int(meta.get("submission_count", 1)),
            last_seen_at=meta.get("last_seen_at"),
        )

    def resolve_hunt(
        self,
        seed_id: str,
        *,
        client_ip: str,
        live_lookups: bool = False,
        force_live: bool = False,
        byok_key: str | None = None,
        demo_passcode: str | None = None,
        viewer: Viewer = ANONYMOUS,
    ) -> HuntResponse:
        snap = self._get_snapshot()
        seed_record = self._find_readable_record(seed_id, snap, viewer)
        resolved_seed = seed_record.id

        canonical_camp = snap.camp_by_msg.get(resolved_seed)
        canonical_camp_id = canonical_camp.id if canonical_camp else None

        if not force_live and not live_lookups and resolved_seed in self._demo_hunts:
            cached_payload = self._demo_hunts[resolved_seed]
            demo_members = set(cached_payload.get("linked_member_ids") or [])
            current_members = set(canonical_camp.message_ids) if canonical_camp else {resolved_seed}
            if demo_members == current_members:
                hunt_obj = HuntResult.model_validate(cached_payload)
                return mask_hunt_result(
                    hunt_obj,
                    canonical_campaign_id=canonical_camp_id,
                    cached_demo=True,
                )

        self._enforce_ip_rate_limit(client_ip)
        client, should_close, auth_mode = self._resolve_live_client(
            byok_key=byok_key,
            demo_passcode=demo_passcode,
            require_auth=False,
        )
        if auth_mode != "byok" and not self.limiter.consume_server_quota():
            raise RateLimitError(
                "Daily server API budget reached. Supply X-Sarvam-Api-Key (BYOK) to continue running live hunts."
            )

        lookup_svc = self.live_lookup if live_lookups else self.graph_lookup
        try:
            hunt_obj = run_hunt(
                resolved_seed,
                self._corpus_for(snap, viewer),
                client=client,
                lookup_service=lookup_svc,
                # The disk cache keeps prompts, which list clues from every message the hunt reaches
                use_cache=(auth_mode != "byok" and all(r.origin == "synthetic" for r in snap.records)),
            )
        except SarvamAPIError as exc:
            raise UpstreamAPIError(f"Sarvam Hunt Agent error: {exc}") from exc
        finally:
            if should_close:
                client.close()

        return mask_hunt_result(
            hunt_obj,
            canonical_campaign_id=canonical_camp_id,
            cached_demo=False,
        )

    def _get_campaign_warning_tuple(
        self,
        campaign_id: str,
        language: str,
        *,
        client_ip: str,
        byok_key: str | None,
        demo_passcode: str | None,
    ) -> tuple[Campaign, str, str, str, bool]:
        try:
            norm_lang = normalize_language_code(language)
        except ValueError as exc:
            raise ValidationErrorAPI(str(exc)) from exc

        snap = self._get_snapshot()
        camp = next((c for c in snap.linking.campaigns if c.id == campaign_id.strip().upper()), None)
        if camp is None:
            raise NotFoundError(f"Campaign '{campaign_id}' not found.")

        warning_en = build_campaign_warning(
            campaign_id=camp.id,
            message_count=len(camp.message_ids),
            tactics=camp.dominant_tactics,
            confidence=camp.confidence,
        )
        if norm_lang == "en-IN":
            return camp, norm_lang, warning_en, warning_en, True

        cached_camp = (self._demo_warnings.get("campaigns") or {}).get(camp.id)
        if isinstance(cached_camp, dict) and int(cached_camp.get("message_count", -1)) == len(camp.message_ids):
            pre = (cached_camp.get("translations") or {}).get(norm_lang)
            if isinstance(pre, str) and pre.strip():
                return camp, norm_lang, warning_en, pre, True

        self._enforce_ip_rate_limit(client_ip)
        client, should_close, auth_mode = self._resolve_live_client(
            byok_key=byok_key,
            demo_passcode=demo_passcode,
            require_auth=False,
        )
        is_cached = auth_mode != "byok" and client.has_cached_translation(
            warning_en, target_language_code=norm_lang
        )
        if auth_mode != "byok" and not is_cached and not self.limiter.consume_server_quota():
            raise RateLimitError(
                "Daily server API budget reached. Supply X-Sarvam-Api-Key (BYOK) for live translation."
            )
        try:
            tr = translate_campaign_warning(
                warning_en,
                target_language=norm_lang,
                client=client,
                use_cache=(auth_mode != "byok"),
            )
            return camp, norm_lang, warning_en, tr["translated_text"], bool(tr.get("cached"))
        except SarvamAPIError as exc:
            raise UpstreamAPIError(f"Sarvam Translate error: {exc}") from exc
        finally:
            if should_close:
                client.close()

    def build_warning_report(
        self,
        *,
        campaign_id: str,
        language: str,
        client_ip: str,
        byok_key: str | None = None,
        demo_passcode: str | None = None,
    ) -> WarningResponse:
        camp, norm_lang, warning_en, warning_tr, cached = self._get_campaign_warning_tuple(
            campaign_id,
            language,
            client_ip=client_ip,
            byok_key=byok_key,
            demo_passcode=demo_passcode,
        )
        lang_spec = SUPPORTED_LANGUAGES[norm_lang]
        return WarningResponse(
            campaign_id=camp.id,
            confidence=camp.confidence,
            possible=camp.possible,
            message_count=len(camp.message_ids),
            language=norm_lang,
            language_name=lang_spec.name,
            native_name=lang_spec.native_name,
            warning_en=warning_en,
            warning_translated=warning_tr,
            report_1930_packet=build_1930_report_packet(
                camp,
                warning_en=warning_en,
                warning_translated=warning_tr,
                language_label=f"{lang_spec.name} ({norm_lang})",
            ),
            cached=cached,
        )

    def synthesize_warning_speech(
        self,
        *,
        campaign_id: str,
        language: str,
        speaker: str | None,
        client_ip: str,
        byok_key: str | None = None,
        demo_passcode: str | None = None,
    ) -> tuple[bytes, str, str, bool]:
        if speaker is not None and speaker.strip().lower() not in OLD_SPEAKERS:
            raise ValidationErrorAPI(f"Unsupported speaker '{speaker}'. Leave it out: each language has its own voice.")

        camp, norm_lang, _, warning_tr, _ = self._get_campaign_warning_tuple(
            campaign_id,
            language,
            client_ip=client_ip,
            byok_key=byok_key,
            demo_passcode=demo_passcode,
        )

        self._enforce_ip_rate_limit(client_ip)
        client, should_close, auth_mode = self._resolve_live_client(
            byok_key=byok_key,
            demo_passcode=demo_passcode,
            require_auth=False,
        )
        is_cached = auth_mode != "byok" and client.has_cached_speech(spoken_text(warning_tr), language_code=norm_lang)
        if auth_mode != "byok" and not is_cached and not self.limiter.consume_server_quota():
            raise RateLimitError(
                "Daily server API budget reached. Supply X-Sarvam-Api-Key (BYOK) for live Bulbul TTS."
            )
        try:
            spoken = generate_spoken_warning(
                warning_tr,
                language_code=norm_lang,
                client=client,
                use_cache=(auth_mode != "byok"),
            )
            return spoken["audio_bytes"], camp.id, norm_lang, bool(spoken.get("cached"))
        except SarvamAPIError as exc:
            raise UpstreamAPIError(f"Sarvam Bulbul TTS error: {exc}") from exc
        finally:
            if should_close:
                client.close()

    def get_stix_bundle(self) -> tuple[dict[str, Any], str]:
        snap = self._get_snapshot()
        return build_stix_bundle(
            snap.linking,
            snap.by_id,
            self.graph_lookup,
            include_user_reports=self.settings.feed_include_user_reports,
            site_reviews={s: row for s, row in self.store.list_site_reviews().items() if is_publishable_site(s)},
        )

    # ── Reviewing Reported Websites for the Feed ──────────────────────────────

    def is_reviewer(self, user: UserOut | None) -> bool:
        return user is not None and user.email.strip().lower() in self.settings.reviewer_emails

    def _reported_sites(self) -> dict[str, list[tuple[MessageRecord, dict[str, Any] | None]]]:
        """Websites that links in real messages lead to, each with the messages and their saved link checks."""
        links = [
            (rec, *normalize_link_target(target)[1:])
            for rec in self._get_snapshot().records
            if rec.origin == "real"
            for target in extract_link_targets_from_record(rec)
        ]
        saved = self.store.get_link_analyses_bulk([digest for _, _, digest in links])
        reports: dict[str, list[tuple[MessageRecord, dict[str, Any] | None]]] = {}
        for rec, host, digest in links:
            row = saved.get(digest)
            site = normalize_lookup_domain(_link_host(row) if row else host)
            if is_publishable_site(site):
                reports.setdefault(site, []).append((rec, row))
        return reports

    def list_review_sites(self, *, viewer: Viewer) -> ReviewListResponse:
        """Reported websites, undecided and riskiest first. Leaves out the message, the full link and who sent it."""
        reports, reviews = self._reported_sites(), self.store.list_site_reviews()
        senders, metas = self.store.list_submitters(), self._get_snapshot().metas
        risk = ("low", "medium", "high").index
        items: list[ReviewSiteOut] = []

        def shown(text: str | None) -> str | None:
            return mask_text_identifiers(text, test_mode=True, defang_urls=True) if text else None

        for site in reports.keys() | reviews.keys():
            found, review = reports.get(site, []), reviews.get(site) or {}
            checks = [row for _, row in found if row]
            worst = max(checks, key=lambda row: risk(row["risk_level"]), default=None)
            link = self._to_link_out(worst, cached=True) if worst else None
            people = set().union(*(senders.get(rec.id, set()) for rec, _ in found))
            dates = [str(metas.get(rec.id, {}).get("created_at") or "") for rec, _ in found]
            items.append(
                ReviewSiteOut(
                    site=defang_url(site),
                    people=len(people),
                    reported_by_you=bool(people & set(viewer.owner_keys)),
                    first_reported_at=str(review.get("first_reported_at") or min(dates, default="")),
                    risk_level=link.risk_level if link else None,
                    blocked_by=link.blocked_by if link else None,
                    domain_age_days=link.domain_age_days if link else None,
                    page_title=shown(link.page_title) if link else None,
                    page_summary=shown(link.page_summary) if link else None,
                    page_note=shown(link.page_note) if link else None,
                    page_unread=bool(link and link.page_unread),
                    switched_off=bool(link and link.switched_off),
                    web_reports=link.web_reports if link else [],
                    form_flags=link.form_flags if link else [],
                    same_page_sites=link.same_page_sites if link else 0,
                    ai_analyzed=bool(link and link.ai_analyzed),
                    outdated=any(row is None or self._needs_recheck(row) for _, row in found),
                    decision=review.get("decision"),
                    decided_at=review.get("decided_at"),
                )
            )
        items.sort(key=lambda i: (i.decision is not None, -risk(i.risk_level) if i.risk_level else 1, -i.people, i.site))
        return ReviewListResponse(items=items)

    def review_site(self, *, site: str, decision: str, reviewer: str) -> None:
        name = normalize_lookup_domain(site.replace("[.]", "."))
        if decision == "undo":
            self.store.delete_site_review(name)
            return
        if not is_publishable_site(name):
            raise ValidationErrorAPI("This is not a website that can be listed as a scam.")
        found, earlier = self._reported_sites().get(name, []), self.store.list_site_reviews().get(name)
        if not found and earlier is None:
            raise NotFoundError("Nobody has reported this website.")
        metas = self._get_snapshot().metas
        now = datetime.now(timezone.utc).isoformat()
        first = min((str(metas.get(rec.id, {}).get("created_at") or now) for rec, _ in found), default=now)
        self.store.save_site_review(site=name, decision=decision, first_reported_at=first, decided_by=reviewer)

    def recheck_site(self, *, site: str, client_ip: str) -> None:
        """Check a reported website's links again if they were checked under older rules, or not at all."""
        found = self._reported_sites().get(normalize_lookup_domain(site.replace("[.]", ".")))
        if not found:
            raise NotFoundError("Nobody has reported this website.")
        self._enforce_ip_rate_limit(client_ip)
        client, _, _ = self._resolve_live_client(byok_key=None, demo_passcode=None, require_auth=False)
        for rec in {rec.id: rec for rec, _ in found}.values():
            self._ensure_links_analyzed_for_record(rec, sarvam_client=client, use_cache=False, server_funded=True)

    def trick_news(self, trick: str) -> TrickNewsResponse:
        if trick not in TRICKS:
            raise NotFoundError("We don't know a scam by that name.")
        return TrickNewsResponse(trick=trick, articles=[NewsArticleOut(**a) for a in self.live_lookup.trick_news(trick)])

    def passive_domain_lookup(self, *, domain: str, client_ip: str) -> PassiveLookupResponse:
        self._enforce_ip_rate_limit(client_ip)
        try:
            norm = validate_domain_for_lookup(domain)
        except ValueError as exc:
            raise ValidationErrorAPI(str(exc)) from exc

        if is_ignored_shortener(norm):
            return PassiveLookupResponse(
                domain=norm,
                domain_defanged=defang_url(norm),
                ignored_shortener=True,
                passive_only=True,
                note="URL shortener domain is ignored for campaign linking (never proves shared operators).",
            )

        with ThreadPoolExecutor(max_workers=2) as pool:
            rdap_fut = pool.submit(self.live_lookup.rdap_lookup, norm, use_cache=True)
            cert_fut = pool.submit(self.live_lookup.cert_lookup, norm, use_cache=True)
            rdap = rdap_fut.result()
            certs = cert_fut.result()

        return PassiveLookupResponse(
            domain=norm,
            domain_defanged=defang_url(norm),
            ignored_shortener=False,
            passive_only=True,
            rdap=rdap,
            certs=certs,
        )

    def get_user_history(self, user_id: str, *, limit: int = 20) -> UserHistoryResponse:
        """Return masked summaries of messages submitted by a signed-in user."""
        snap = self._get_snapshot()
        ids = self.store.list_record_ids_for_owners((f"user:{user_id}",), limit=limit)
        items: list[UserHistoryItemOut] = []
        for mid in ids:
            rec = snap.by_id.get(mid)
            if rec is None:
                continue
            camp = snap.camp_by_msg.get(mid)
            meta = snap.metas.get(mid) or {}
            preview_full = mask_text_identifiers(rec.text, test_mode=True, defang_urls=True)
            preview = re.sub(r"\s+", " ", preview_full).strip()
            if len(preview) > 110:
                preview = preview[:107].rstrip() + "..."
            items.append(
                UserHistoryItemOut(
                    id=rec.id,
                    source_type=rec.source_type,
                    language=rec.language,
                    campaign_id=camp.id if camp else None,
                    campaign_confidence=camp.confidence if camp else None,
                    campaign_possible=camp.possible if camp else False,
                    text_preview=preview or "(empty message)",
                    created_at=meta.get("created_at"),
                )
            )
        return UserHistoryResponse(items=items)

    def analyze_submission(
        self,
        *,
        consent: bool,
        source_type: str,
        language: str,
        text: str | None,
        image_width: int | None,
        upload_filename: str | None,
        upload_bytes: bytes | None,
        upload_exceeded_limit: bool,
        client_ip: str,
        byok_key: str | None,
        demo_passcode: str | None,
        session_user: UserOut | None = None,
        device_id: str | None = None,
        basic_auth_ok: bool = False,
        connection_ip: str = "unknown",
        progress: CheckProgress | None = None,
    ) -> AnalyzeResponse:
        if not consent:
            raise ValidationErrorAPI(
                "Explicit consent is required: confirm that submitted content may be sent to Sarvam AI APIs. "
                "The uploaded file is not kept; the extracted text is stored privately until you delete it.",
                code="CONSENT_REQUIRED",
            )

        progress = progress or CheckProgress()
        norm_source = source_type.strip().lower()
        if norm_source not in {"text", "screenshot", "audio"}:
            raise ValidationErrorAPI("source_type must be one of: text, screenshot, audio.")

        norm_device_id = self.auth.normalize_device_id(device_id)
        client, should_close, auth_mode = self._resolve_live_client(
            byok_key=byok_key,
            demo_passcode=demo_passcode,
            session_user=session_user,
            device_id=norm_device_id,
            basic_auth_ok=basic_auth_ok,
            require_auth=True,
            client_ip=client_ip,
            connection_ip=connection_ip,
        )
        # Signed-in submissions belong to the account only, so signing out on a shared computer hides them
        owner_key = (
            f"user:{session_user.id}"
            if session_user is not None
            else self.auth.device_owner_key(norm_device_id) if norm_device_id else None
        )
        viewer = self.viewer_for(user=session_user, device_id=norm_device_id, sees_all=basic_auth_ok)
        refund: Callable[[], None] | None = None
        try:
            self._enforce_ip_rate_limit(client_ip)
            quota_remaining: int | None = None

            def _refund_personal_quota() -> None:
                nonlocal refund, quota_remaining
                if refund is not None:
                    refund()
                    refund = None
                    quota_remaining = None if quota_remaining is None else quota_remaining + 1

            def _refuse(reason: str) -> NoReturn:
                """The AI has already done its work, so keep the charge or blank files would be free AI calls."""
                nonlocal refund
                charged, refund = refund is not None, None
                raise NotAMessageError(f"{reason} This used one check." if charged else reason)

            def _replay(existing: MessageRecord, tier: str) -> AnalyzeResponse:
                (self.metrics.record_dedup_tier1 if tier == "content_sha256" else self.metrics.record_dedup_tier2)()
                new_count = self.store.increment_submission(existing.id)
                if owner_key is not None:
                    self.store.add_submitter(existing.id, owner_key)
                self.invalidate_cache()
                return AnalyzeResponse(
                    dedup_hit=True,
                    dedup_tier=tier,  # type: ignore[arg-type]
                    submission_count=new_count,
                    auth_mode=auth_mode,  # type: ignore[arg-type]
                    quota_remaining=quota_remaining,
                    low_clarity_ocr=low_clarity_ocr,
                    ocr_warnings=ocr_warnings,
                    record=self._serialize_message_detail(
                        existing,
                        snap=self._get_snapshot(),
                        viewer=viewer,
                        can_delete=existing.origin == "real" and owner_key is not None,
                    ),
                )

            def _check_again(existing: MessageRecord) -> bool:
                """The AI never finished with it, or it was checked under older wording rules."""
                meta = self.store.get_record_meta(existing.id) or {}
                outdated = existing.origin == "real" and int(meta.get("cue_rules") or 1) < CUE_RULES_VERSION
                return bool(meta.get("analysis_incomplete")) or outdated

            def _charge_server_and_user_quota() -> None:
                nonlocal quota_remaining, refund
                if auth_mode == "byok":
                    return
                if auth_mode == "guest":
                    assert norm_device_id is not None
                    allowed_guest, rem_guest = self.auth.consume_guest_quota(
                        client_ip=client_ip, device_id=norm_device_id
                    )
                    if not allowed_guest:
                        weekly_txt = (
                            f"up to {self.settings.user_weekly_quota} checks per week"
                            if self.settings.user_weekly_quota is not None
                            else "unlimited checks"
                        )
                        raise ServiceError(
                            f"You have used all {self.settings.guest_device_quota} free checks on this device. "
                            f"Sign in with Google for {weekly_txt}, or supply your own Sarvam API key (BYOK).",
                            status_code=429,
                            code="GUEST_QUOTA_EXCEEDED",
                        )
                    quota_remaining = rem_guest
                    if rem_guest is not None:
                        refund = lambda: self.auth.refund_guest_quota(client_ip=client_ip, device_id=norm_device_id)
                elif auth_mode == "session" and session_user is not None:
                    allowed_user, rem_user = self.auth.consume_user_weekly_quota(session_user.id)
                    if not allowed_user:
                        raise ServiceError(
                            f"You have reached your weekly limit of {self.settings.user_weekly_quota} checks. "
                            "Your allowance resets Monday UTC, or supply your own Sarvam API key (BYOK).",
                            status_code=429,
                            code="WEEKLY_QUOTA_EXCEEDED",
                        )
                    quota_remaining = rem_user
                    if rem_user is not None:
                        refund = lambda: self.auth.refund_user_weekly_quota(session_user.id)
                if not self.limiter.consume_server_quota():
                    raise RateLimitError(
                        "Daily server API budget reached. Provide your own X-Sarvam-Api-Key (BYOK)."
                    )

            cleaned_lang = language.strip()
            if cleaned_lang.lower() in {"", "unknown", "auto"}:
                resolved_lang = "unknown"
            else:
                try:
                    resolved_lang = normalize_language_code(cleaned_lang)
                except ValueError as exc:
                    raise ValidationErrorAPI(str(exc)) from exc

            # The Sarvam disk cache would keep a second, undeletable copy of what people submit
            use_disk_cache = False
            retry_of: MessageRecord | None = None  # an earlier result that needs a new check
            ocr_confidence: float | None = None
            low_clarity_ocr = False
            ocr_warnings: list[str] = []

            if norm_source == "text":
                raw_text = (text or "").strip()
                if not raw_text:
                    raise ValidationErrorAPI("text is required when source_type='text'.")
                if len(raw_text) > self.settings.max_text_chars:
                    raise PayloadTooLargeError(
                        f"Text exceeds maximum length of {self.settings.max_text_chars} characters."
                    )

                if not has_enough_to_check(raw_text, extract_indicators(raw_text, test_mode=self.settings.test_mode)):
                    raise ServiceError(
                        "That's too short to check. Paste the whole message, or a link, phone number or UPI ID.",
                        status_code=400,
                        code="TOO_SHORT",
                    )

                content_sha = compute_text_sha256(raw_text)
                text_sha: str | None = content_sha

                existing = self.store.find_by_content_sha256(content_sha) or self.store.find_by_text_sha256(text_sha)
                if existing is not None:
                    if not _check_again(existing):
                        return _replay(existing, "text_sha256")
                    retry_of = existing

                _charge_server_and_user_quota()

                progress.start("read")
                extracted_text = raw_text
                if resolved_lang == "unknown":
                    resolved_lang = detect_message_language(extracted_text)
            else:
                if upload_filename is None or upload_bytes is None:
                    raise ValidationErrorAPI(f"file upload is required when source_type='{norm_source}'.")

                orig_name = Path(upload_filename or "upload").name
                ext = Path(orig_name).suffix.lower()
                allowed_exts = SUPPORTED_DOC_EXTENSIONS if norm_source == "screenshot" else SUPPORTED_AUDIO_EXTENSIONS
                max_bytes = DOC_AI_MAX_FILE_BYTES if norm_source == "screenshot" else SAARAS_MAX_FILE_BYTES
                if ext not in allowed_exts:
                    raise ValidationErrorAPI(
                        f"Unsupported {norm_source} extension '{ext or '(none)'}'. "
                        f"Supported: {', '.join(sorted(allowed_exts))}"
                    )
                if upload_exceeded_limit or len(upload_bytes) > max_bytes:
                    raise PayloadTooLargeError(
                        f"Uploaded {norm_source} exceeds maximum size of {max_bytes // (1024 * 1024)} MB."
                    )
                if not upload_bytes:
                    raise ValidationErrorAPI("Uploaded file is empty (0 bytes).")

                # Validate real file signature magic bytes BEFORE disk IO or Sarvam API calls
                try:
                    validate_magic_bytes(upload_bytes, ext)
                except ValueError as exc:
                    raise ValidationErrorAPI(str(exc), code="INVALID_FILE_SIGNATURE") from exc

                # Tier 1 VirusTotal file-hash dedup
                content_sha = compute_bytes_sha256(upload_bytes)
                existing_file = self.store.find_by_content_sha256(content_sha)
                if existing_file is not None:
                    if not _check_again(existing_file):
                        return _replay(existing_file, "content_sha256")
                    retry_of = existing_file

                _charge_server_and_user_quota()

                progress.start("read")
                with tempfile.TemporaryDirectory(prefix="cluehunter_upload_") as tmpdir:
                    temp_path = Path(tmpdir) / f"upload{ext}"
                    temp_path.write_bytes(upload_bytes)
                    try:
                        if norm_source == "screenshot":
                            doc_lang = "hi-IN" if resolved_lang == "unknown" else resolved_lang
                            parsed = client.parse_document(temp_path, language=doc_lang, use_cache=use_disk_cache)
                            extracted_text = parsed["text"]
                            if resolved_lang == "unknown":
                                resolved_lang = detect_message_language(extracted_text)
                            ocr_confidence = parsed.get("ocr_confidence")

                            reported_width = image_width
                            results_obj = parsed.get("results") if isinstance(parsed.get("results"), dict) else {}
                            for doc in results_obj.get("documents") or []:
                                if isinstance(doc, dict):
                                    if doc.get("partial"):
                                        ocr_warnings.append("Document AI reported partial OCR completion.")
                                    for warn in doc.get("warnings") or []:
                                        ocr_warnings.append(str(warn))
                                    for page in doc.get("pages") or []:
                                        if isinstance(page, dict) and isinstance(page.get("image_width"), (int, float)):
                                            reported_width = int(page["image_width"])
                                            break
                            if reported_width is not None and reported_width < self.settings.low_clarity_width_px:
                                low_clarity_ocr = True
                                ocr_warnings.append(
                                    f"Low image width ({reported_width}px < {self.settings.low_clarity_width_px}px); "
                                    "OCR accuracy may drop."
                                )
                            if ocr_confidence is not None and ocr_confidence < 0.7:
                                low_clarity_ocr = True
                        else:
                            stt = client.transcribe_audio(
                                temp_path, language_code=resolved_lang, use_cache=use_disk_cache
                            )
                            extracted_text = stt["transcript"]
                            detected = stt.get("language_code")
                            if resolved_lang == "unknown":
                                if detected:
                                    try:
                                        resolved_lang = normalize_language_code(str(detected))
                                    except ValueError:
                                        resolved_lang = detect_message_language(extracted_text)
                                else:
                                    resolved_lang = detect_message_language(extracted_text)
                    except ValueError as exc:
                        raise ValidationErrorAPI(str(exc)) from exc
                    except SarvamAPIError as exc:
                        raise UpstreamAPIError(f"Sarvam intake error: {exc}") from exc

                # Tier 2 text_sha256 dedup (catches WhatsApp re-compressed screenshots!)
                text_sha = compute_text_sha256(extracted_text) if extracted_text.strip() else None
                if text_sha:
                    existing_text = self.store.find_by_text_sha256(text_sha)
                    if existing_text is not None:
                        if not _check_again(existing_text):
                            return _replay(existing_text, "text_sha256")
                        retry_of = existing_text

            # Novel message -> deterministic regex + Sarvam-105B. Without some reasoning it flags
            # everyday bank alerts and one-time codes as scams
            self.metrics.record_novel_analysis()
            progress.done(
                text=mask_text_identifiers(extracted_text, test_mode=True, defang_urls=True),
                words=len(extracted_text.split()),
                language=SUPPORTED_LANGUAGES[resolved_lang].name if resolved_lang in SUPPORTED_LANGUAGES else None,
            )
            progress.start("clues")
            indicators = _limit_indicators(extract_indicators(extracted_text, test_mode=self.settings.test_mode))
            if not has_enough_to_check(extracted_text, indicators):
                _refuse(
                    "We couldn't find a message in this picture. Add a clear screenshot that shows the whole message."
                    if norm_source == "screenshot"
                    else "We couldn't hear a message in this recording. Try one where the caller speaks clearly."
                )
            found = Counter(i.type for i in indicators)
            draft = MessageRecord(id="draft", source_type=norm_source, text=extracted_text, indicators=indicators)  # type: ignore[arg-type]
            link_count = len(extract_link_targets_from_record(draft))
            progress.done(
                phones=found["phone"], payment_ids=found["upi"], emails=found["email"], links=link_count + count_unchecked_links(draft)
            )
            progress.start("wording")
            cue_meta: dict[str, Any] = {}
            cues = extract_cues(
                extracted_text,
                client,
                use_cache=use_disk_cache,
                reasoning_effort="low",
                meta_out=cue_meta,
            )
            cues_failed = bool(cue_meta.get("cues_failed"))
            if cues_failed:
                _refund_personal_quota()
            elif (
                not cues
                # A link or UPI ID is always checked. A CV or article often has a phone number or email in it.
                and not any(i.type not in {"phone", "email"} for i in indicators)
                and (not indicators or len(extracted_text) > 200)
                and not looks_like_message(extracted_text, client, use_cache=use_disk_cache)
            ):
                # Only asked when nothing suspicious was found, so this can never hide a warning
                _refuse(
                    "This doesn't look like a message someone sent you, so we can't say whether it's safe. "
                    "Add the message, email or link you're unsure about."
                )
            progress.done(
                signs=len({c.type for c in cues}),
                trick=TRICKS[cue_meta["trick"]].name if cue_meta.get("trick") in TRICKS and cues else None,
                failed=cues_failed,
            )
            record_id = retry_of.id if retry_of is not None else self.store.allocate_user_record_id()
            source_typed: SourceType = norm_source  # type: ignore[assignment]
            new_record = MessageRecord(
                id=record_id,
                source_type=source_typed,
                origin="real",
                language=resolved_lang,
                text=extracted_text,
                indicators=indicators,
                cues=cues,
            )
            self.store.save_record(
                new_record,
                content_sha256=content_sha,
                text_sha256=text_sha,
                ocr_confidence=ocr_confidence,
                submitted_by_user_id=session_user.id if session_user is not None else None,
                analysis_incomplete=cues_failed,
                cue_rules=CUE_RULES_VERSION,
                trick=cue_meta.get("trick"),
            )
            submission_count = self.store.increment_submission(record_id) if retry_of is not None else 1
            if owner_key is not None:
                self.store.add_submitter(record_id, owner_key)
            # Automatically analyze any extracted URLs/domains in sandbox mode for newly submitted messages
            # (covered by this submission's own quota charge; at most four links)
            if link_count:
                progress.start("links")
            links, _, _ = self._ensure_links_analyzed_for_record(
                new_record,
                sarvam_client=None if cues_failed else client,
                use_cache=use_disk_cache,
                persist_to_store=not cues_failed,
            )
            if link_count:
                progress.done(links=len(links), risky=sum(link.risk_level != "low" for link in links))
            progress.start("decide")
            self.store.set_scam_probability(
                record_id, None if cues_failed else scam_probability(extracted_text, links, client)
            )
            self.invalidate_cache()
            snap = self._get_snapshot()
            progress.done()
            return AnalyzeResponse(
                steps=[CheckStepOut(**step) for step in progress.steps()],
                dedup_hit=False,
                dedup_tier=None,
                submission_count=submission_count,
                auth_mode=auth_mode,  # type: ignore[arg-type]
                quota_remaining=quota_remaining,
                low_clarity_ocr=low_clarity_ocr,
                ocr_warnings=ocr_warnings,
                record=self._serialize_message_detail(
                    new_record, snap=snap, viewer=viewer, can_delete=owner_key is not None
                ),
            )
        except Exception:
            if refund is not None:
                refund()
            raise
        finally:
            if should_close:
                client.close()
