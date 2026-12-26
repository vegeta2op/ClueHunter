"""ClueHunter FastAPI web application, SSE Hunt Trace stream, VirusTotal SHA-256 dedup, and STIX 2.1 feed.

Security & operational guarantees:
- All blocking SQLite, Sarvam API, and passive lookup routes use sync ``def`` handlers (Starlette threadpool).
- Strict HTTP security headers (CSP script-src 'self', X-Frame-Options DENY, nosniff, no-referrer).
- Reverse-proxy-aware per-IP rate limiting + configurable daily server-key budget cap.
- Dual-auth live uploads (Demo Passcode OR memory-only BYOK ``X-Sarvam-Api-Key`` that never touches disk).
- Explicit user consent required on ``POST /api/analyze``; uploads live only inside a TemporaryDirectory deleted in finally.
- Public outputs mask all phone numbers and UPI handles and defang all scam URLs/domains.
"""

from __future__ import annotations

import hmac
import json
import os
import re
import tempfile
import threading
import time
import uuid
from collections import Counter, defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator

from fastapi import FastAPI, File, Form, Header, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response, StreamingResponse
from pydantic import BaseModel, Field

from app.agent import HuntResult, HuntStep, run_hunt
from app.extract import extract_cues, extract_indicators
from app.languages import INDIAN_LANGUAGES, SUPPORTED_LANGUAGES, detect_script_language, normalize_language_code
from app.link import Campaign, EvidenceItem, LinkEdge, LinkingResult, link_records
from app.lookups import LookupService, is_ignored_shortener, validate_domain_for_lookup
from app.models import Indicator, MessageRecord, SourceType
from app.report import (
    build_campaign_warning,
    defang_url,
    generate_spoken_warning,
    mask_indicator,
    mask_phone,
    mask_text_identifiers,
    mask_upi,
    sanitize_public_html,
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
from app.storage import ClueStore, DEFAULT_DB_PATH, compute_bytes_sha256, compute_text_sha256

DEFAULT_WEB_DIR = Path("web")
DEFAULT_SAMPLES_DIR = Path("data/samples")
DEFAULT_FIXTURES_DIR = Path("data/fixtures")
DEFAULT_DEMO_RECORDS_PATH = Path("data/demo_records.json")
DEFAULT_DEMO_HUNTS_PATH = Path("data/demo_hunts.json")
DEFAULT_DEMO_WARNINGS_PATH = Path("data/demo_warnings.json")
DEFAULT_EVAL_SUMMARY_PATH = Path("data/eval_summary.json")
DEFAULT_BENCHMARK_SUMMARY_PATH = Path("data/benchmark_summary.json")

_ALLOWED_MEDIA_FILENAME_RE = re.compile(r"^S-\d{3}\.(png|wav)$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_MAX_TEXT_CHARS = 20_000
_LOW_CLARITY_WIDTH_PX = 360
_ALLOWED_BULBUL_SPEAKERS = frozenset({"shubh", "priya", "aditya", "ritu", "rohan", "neha", "rahul", "pooja"})

_HERO_STORIES: list[dict[str, str]] = [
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

_SARVAM_PRODUCTS: list[dict[str, str]] = [
    {"name": "Document AI Parse", "endpoint": "POST /doc-ai/v1/job/parse", "role": "Reads scam screenshots in 10 Indian languages"},
    {"name": "Saaras v4", "endpoint": "POST /speech-to-text", "role": "Transcribes scam call clips (<= 30s)"},
    {"name": "Sarvam-105B", "endpoint": "POST /v2/chat/completions", "role": "Extracts verbatim cues & proposes passive hunt lookups"},
    {"name": "Sarvam Translate", "endpoint": "POST /translate", "role": "Translates campaign alerts into 10 Indian languages"},
    {"name": "Bulbul v3", "endpoint": "POST /text-to-speech", "role": "Synthesizes spoken campaign warnings (WAV)"},
]

_CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; "
    "media-src 'self' blob:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'"
)


class HuntRequest(BaseModel):
    seed_id: str = Field(..., min_length=1, max_length=64)
    live_lookups: bool = False
    force_live: bool = False


class WarningRequest(BaseModel):
    campaign_id: str = Field(..., min_length=1, max_length=32)
    language: str = Field(default="hi-IN", min_length=2, max_length=32)


class SpeakRequest(BaseModel):
    campaign_id: str = Field(..., min_length=1, max_length=32)
    language: str = Field(default="hi-IN", min_length=2, max_length=32)
    speaker: str = Field(default="shubh", min_length=2, max_length=32)


class PassiveLookupRequest(BaseModel):
    domain: str = Field(..., min_length=3, max_length=255)


class _RateLimiter:
    """Thread-safe sliding-window per-IP rate limiter plus daily UTC server-key cap."""

    def __init__(self, *, max_requests: int = 15, window_seconds: int = 60, daily_server_cap: int = 100) -> None:
        self.max_requests = max(1, int(max_requests))
        self.window_seconds = max(1, int(window_seconds))
        self.daily_server_cap = max(1, int(daily_server_cap))
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._daily_server_calls: dict[str, int] = defaultdict(int)

    def check_ip(self, client_ip: str) -> int | None:
        """Record a hit for ``client_ip``. Returns retry-after seconds if over limit, else None."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            bucket = self._hits[client_ip]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (now - bucket[0])) + 1)
                return retry_after
            bucket.append(now)
            return None

    def consume_server_quota(self) -> bool:
        """Consume 1 unit of daily server-key quota. Returns False if daily cap is exhausted."""
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        with self._lock:
            if self._daily_server_calls[today] >= self.daily_server_cap:
                return False
            self._daily_server_calls[today] += 1
            return True


def _extract_client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for", "").strip()
    if xff:
        first_hop = xff.split(",")[0].strip()
        if first_hop:
            return first_hop
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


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
    if defang and ind_type in {"domain", "url", "apk_link"}:
        return defang_url(value)
    return value


def _mask_evidence_item(item: EvidenceItem, *, test_mode: bool) -> dict[str, Any]:
    val = item.value
    if val is not None:
        if item.kind == "shared_phone":
            val = mask_phone(val)
        elif item.kind == "shared_upi":
            val = mask_upi(val)
        elif item.kind in {"shared_domain"}:
            val = defang_url(val)
        else:
            val = mask_text_identifiers(val, test_mode=test_mode, defang_urls=True)

    detail = mask_text_identifiers(item.detail, test_mode=test_mode, defang_urls=True)
    return {
        "strength": item.strength,
        "kind": item.kind,
        "detail": detail,
        "value": val,
        "fixture": item.fixture,
    }


def _mask_edge(edge: LinkEdge, *, test_mode: bool) -> dict[str, Any]:
    return {
        "id": f"{edge.source}__{edge.target}",
        "source": edge.source,
        "target": edge.target,
        "strength": edge.strength,
        "evidence": [_mask_evidence_item(ev, test_mode=test_mode) for ev in edge.evidence],
    }


def _mask_shared_indicators(items: list[dict[str, str]]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for item in items:
        ind_type = item.get("type", "")
        raw_val = item.get("value", "")
        out.append(
            {
                "type": ind_type,
                "value": _mask_indicator_value(ind_type, raw_val, defang=True),
                "count": str(item.get("count", "0")),
            }
        )
    return out


def _mask_nested_strings(obj: Any, *, test_mode: bool) -> Any:
    if isinstance(obj, str):
        return mask_text_identifiers(obj, test_mode=test_mode, defang_urls=True)
    if isinstance(obj, list):
        return [_mask_nested_strings(x, test_mode=test_mode) for x in obj]
    if isinstance(obj, dict):
        return {str(k): _mask_nested_strings(v, test_mode=test_mode) for k, v in obj.items()}
    return obj


def _mask_hunt_argument(action: str, argument: str, *, test_mode: bool) -> str:
    if action == "find_shared_indicator" and ":" in argument:
        ind_type, raw_val = argument.split(":", 1)
        return f"{ind_type}:{_mask_indicator_value(ind_type.strip().lower(), raw_val.strip(), defang=True)}"
    if action in {"rdap_lookup", "cert_lookup", "feed_check"}:
        return defang_url(argument)
    return mask_text_identifiers(argument, test_mode=test_mode, defang_urls=True)


def _mask_hunt_step(step: HuntStep, *, test_mode: bool) -> dict[str, Any]:
    return {
        "step": step.step,
        "hypothesis": mask_text_identifiers(step.hypothesis, test_mode=test_mode, defang_urls=True),
        "action": step.action,
        "argument": _mask_hunt_argument(step.action, step.argument, test_mode=test_mode),
        "reason": mask_text_identifiers(step.reason, test_mode=test_mode, defang_urls=True),
        "blocked": step.blocked,
        "block_reason": (
            mask_text_identifiers(step.block_reason, test_mode=test_mode, defang_urls=True)
            if step.block_reason
            else None
        ),
        "observation": _mask_nested_strings(step.observation, test_mode=test_mode),
        "newly_discovered_ids": list(step.newly_discovered_ids),
        "elapsed_ms": step.elapsed_ms,
    }


def _mask_hunt_result(
    hunt: HuntResult,
    *,
    canonical_campaign_id: str | None,
    test_mode: bool,
    cached_demo: bool = False,
) -> dict[str, Any]:
    resolved_camp_id = canonical_campaign_id if hunt.linked_campaign_id is not None else None
    summary = mask_text_identifiers(hunt.summary, test_mode=test_mode, defang_urls=True)
    if resolved_camp_id and hunt.linked_campaign_id and resolved_camp_id != hunt.linked_campaign_id:
        summary = summary.replace(hunt.linked_campaign_id, resolved_camp_id)

    return {
        "seed_id": hunt.seed_id,
        "total_steps": hunt.total_steps,
        "stopped_reason": hunt.stopped_reason,
        "blocked_actions": hunt.blocked_actions,
        "safety_fallback_applied": hunt.safety_fallback_applied,
        "discovered_ids": list(hunt.discovered_ids),
        "linked_campaign_id": resolved_camp_id,
        "linked_member_ids": list(hunt.linked_member_ids),
        "confidence": hunt.confidence,
        "possible": hunt.possible,
        "edges": [_mask_edge(e, test_mode=test_mode) for e in hunt.edges],
        "summary": summary,
        "steps": [_mask_hunt_step(s, test_mode=test_mode) for s in hunt.steps],
        "cached_demo": cached_demo,
    }


def _build_1930_report_packet(
    campaign: Campaign,
    *,
    warning_en: str,
    warning_translated: str,
    language: str,
) -> str:
    """Create a neutral, copyable masked packet suitable for 1930 / cybercrime.gov.in reporting."""
    masked_inds = _mask_shared_indicators(campaign.shared_indicators)
    ind_lines = [
        f"  - {item['type'].upper()}: {item['value']} (observed in {item['count']} messages)"
        for item in masked_inds
    ] or ["  - Linked via passive domain metadata and tactic script correlation (see evidence graph)"]

    tactics_str = ", ".join(t.replace("_", " ") for t in campaign.dominant_tactics) or "social engineering"
    langs_str = ", ".join(campaign.languages)
    lines = [
        f"CLUEHUNTER CYBER FRAUD CAMPAIGN SUMMARY ({campaign.id})",
        f"Confidence: {campaign.confidence}{' (Possible - medium evidence only)' if campaign.possible else ''}",
        f"Linked Messages: {len(campaign.message_ids)} ({', '.join(campaign.message_ids)})",
        f"Languages Observed: {langs_str}",
        f"Dominant Tactics: {tactics_str}",
        "Masked / Defanged Shared Indicators:",
        *ind_lines,
        "",
        f"Warning ({language}):",
        warning_translated,
        "",
        "English Reference:",
        warning_en,
        "",
        "Attribution Notice: ClueHunter tracks scam campaigns, not individuals. Phone numbers and UPI IDs "
        "may be spoofed or belong to mule accounts. Report via National Cyber Crime Helpline 1930 or cybercrime.gov.in.",
    ]
    return "\n".join(lines)


def _stix_id(stix_type: str, key: str) -> str:
    return f"{stix_type}--{uuid.uuid5(uuid.NAMESPACE_URL, f'cluehunter:{stix_type}:{key}')}"


def _build_stix_bundle(
    linking: LinkingResult,
    records_by_id: dict[str, MessageRecord],
    lookup_service: LookupService,
) -> dict[str, Any]:
    """Export High-confidence campaigns as a read-only STIX 2.1 bundle (strictly zero PII / zero shorteners)."""
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    objects: list[dict[str, Any]] = []
    seen_object_ids: set[str] = set()

    identity_id = _stix_id("identity", "cluehunter-open-feed")
    objects.append(
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": identity_id,
            "created": now_iso,
            "modified": now_iso,
            "name": "ClueHunter Campaign Intelligence",
            "identity_class": "system",
            "description": "Passive Indian-language scam campaign linker (high-confidence infrastructure only; zero PII).",
        }
    )
    seen_object_ids.add(identity_id)

    exported_campaigns = 0
    for camp in linking.campaigns:
        # Strict quality gate: ONLY High-confidence campaigns enter the STIX threat feed.
        if camp.confidence != "High" or camp.possible:
            continue
        exported_campaigns += 1

        camp_stix_id = _stix_id("campaign", camp.id)
        tactics_clean = [t.replace("_", " ") for t in camp.dominant_tactics]
        objects.append(
            {
                "type": "campaign",
                "spec_version": "2.1",
                "id": camp_stix_id,
                "created": now_iso,
                "modified": now_iso,
                "created_by_ref": identity_id,
                "name": f"ClueHunter {camp.id}",
                "description": (
                    f"High-confidence scam campaign spanning {len(camp.message_ids)} messages across "
                    f"{', '.join(camp.languages)}. Tactics: {', '.join(tactics_clean) or 'unspecified'}. "
                    "Neutral cluster ID; does not attribute identity."
                ),
                "objective": ", ".join(tactics_clean) if tactics_clean else "financial fraud",
                "labels": ["scam-campaign", "confidence-high", *camp.dominant_tactics],
            }
        )
        seen_object_ids.add(camp_stix_id)

        # Collect non-PII infrastructure only: non-shortener domains, non-shortener .apk links, and TLS cert fingerprints
        domains: set[str] = set()
        apk_urls: set[str] = set()
        cert_fps: set[str] = set()

        for mid in camp.message_ids:
            rec = records_by_id.get(mid)
            if rec is None:
                continue
            for ind in rec.indicators:
                if ind.type == "domain" and not is_ignored_shortener(ind.value):
                    domains.add(ind.value.lower())
                elif ind.type == "apk_link":
                    # Exclude shortener-hosted APK redirects
                    host_match = re.search(r"^(?:https?://)?([^/]+)", ind.value, flags=re.IGNORECASE)
                    host = host_match.group(1).lower() if host_match else ""
                    if host and not is_ignored_shortener(host):
                        apk_urls.add(ind.value)

        for dom in sorted(domains):
            try:
                cert_info = lookup_service.cert_lookup(dom, use_cache=True)
            except ValueError:
                cert_info = {}
            for cert in cert_info.get("certificates") or []:
                if isinstance(cert, dict) and cert.get("fingerprint"):
                    cert_fps.add(str(cert["fingerprint"]))

        def _add_indicator(kind: str, value: str, pattern: str, label: str) -> None:
            ind_id = _stix_id("indicator", f"{camp.id}:{kind}:{value}")
            if ind_id not in seen_object_ids:
                seen_object_ids.add(ind_id)
                objects.append(
                    {
                        "type": "indicator",
                        "spec_version": "2.1",
                        "id": ind_id,
                        "created": now_iso,
                        "modified": now_iso,
                        "created_by_ref": identity_id,
                        "name": f"{label}: {value}",
                        "indicator_types": ["malicious-activity"],
                        "pattern_type": "stix",
                        "pattern": pattern,
                        "valid_from": now_iso,
                        "confidence": 85,
                        "labels": [kind, camp.id],
                    }
                )
            rel_id = _stix_id("relationship", f"{ind_id}:indicates:{camp_stix_id}")
            if rel_id not in seen_object_ids:
                seen_object_ids.add(rel_id)
                objects.append(
                    {
                        "type": "relationship",
                        "spec_version": "2.1",
                        "id": rel_id,
                        "created": now_iso,
                        "modified": now_iso,
                        "created_by_ref": identity_id,
                        "relationship_type": "indicates",
                        "source_ref": ind_id,
                        "target_ref": camp_stix_id,
                    }
                )

        for dom in sorted(domains):
            escaped = dom.replace("'", "\\'")
            _add_indicator("domain", dom, f"[domain-name:value = '{escaped}']", "Phishing domain")
        for apk in sorted(apk_urls):
            escaped = apk.replace("'", "\\'")
            _add_indicator("apk_link", apk, f"[url:value = '{escaped}']", "Malicious APK URL")
        for fp in sorted(cert_fps):
            escaped = fp.replace("'", "\\'")
            _add_indicator(
                "tls_cert",
                fp,
                f"[x509-certificate:serial_number = '{escaped}']",
                "Observed TLS certificate",
            )

    bundle_key = ",".join(sorted(seen_object_ids))
    return {
        "type": "bundle",
        "id": _stix_id("bundle", bundle_key or "empty"),
        "spec_version": "2.1",
        "x_cluehunter_meta": {
            "exported_campaigns": exported_campaigns,
            "policy": "High-confidence campaigns only; infrastructure indicators only; zero PII (no phone numbers or UPI IDs).",
        },
        "objects": objects,
    }


def _fallback_index_html() -> str:
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>ClueHunter API</title></head><body>"
        "<h1>ClueHunter</h1>"
        "<p>One scam message in. The whole campaign out.</p>"
        "<ul>"
        "<li><a href='/health'>/health</a></li>"
        "<li><a href='/api/overview'>/api/overview</a></li>"
        "<li><a href='/api/graph'>/api/graph</a></li>"
        "<li><a href='/api/feed/stix.json'>/api/feed/stix.json</a></li>"
        "</ul></body></html>"
    )


def create_app(
    *,
    db_path: str | Path | None = None,
    store: ClueStore | None = None,
    sarvam_client: SarvamClient | None = None,
    lookup_service: LookupService | None = None,
    live_lookup_service: LookupService | None = None,
    web_dir: Path = DEFAULT_WEB_DIR,
    samples_dir: Path = DEFAULT_SAMPLES_DIR,
    fixtures_dir: Path = DEFAULT_FIXTURES_DIR,
    demo_records_path: Path = DEFAULT_DEMO_RECORDS_PATH,
    demo_hunts_path: Path = DEFAULT_DEMO_HUNTS_PATH,
    demo_warnings_path: Path = DEFAULT_DEMO_WARNINGS_PATH,
    eval_summary_path: Path = DEFAULT_EVAL_SUMMARY_PATH,
    benchmark_summary_path: Path = DEFAULT_BENCHMARK_SUMMARY_PATH,
    upload_passcode: str | None = None,
    byok_client_factory: Callable[[str], SarvamClient] | None = None,
    rate_limit_max: int | None = None,
    rate_limit_window_seconds: int | None = None,
    daily_server_cap: int | None = None,
    test_mode: bool | None = None,
) -> FastAPI:
    """Create a configured ClueHunter FastAPI instance (cleanly testable with dependency overrides)."""
    resolved_db = db_path if db_path is not None else (os.getenv("CLUEHUNTER_DB_PATH") or DEFAULT_DB_PATH)
    clue_store = store or ClueStore(resolved_db)
    owns_sarvam = sarvam_client is None
    server_sarvam = sarvam_client or SarvamClient()
    graph_lookup = lookup_service or LookupService(fixtures_dir=fixtures_dir, allow_live=False)
    passive_live_lookup = live_lookup_service or LookupService(fixtures_dir=fixtures_dir, allow_live=True)

    resolved_passcode = (
        upload_passcode
        if upload_passcode is not None
        else os.getenv("CLUEHUNTER_UPLOAD_PASSCODE", "").strip()
    )
    resolved_test_mode = (
        test_mode
        if test_mode is not None
        else os.getenv("CLUEHUNTER_TEST_MODE", "1").strip().lower() in {"1", "true", "yes"}
    )
    limiter = _RateLimiter(
        max_requests=(
            rate_limit_max
            if rate_limit_max is not None
            else int(os.getenv("CLUEHUNTER_RATE_LIMIT_MAX", "15"))
        ),
        window_seconds=(
            rate_limit_window_seconds
            if rate_limit_window_seconds is not None
            else int(os.getenv("CLUEHUNTER_RATE_LIMIT_WINDOW_S", "60"))
        ),
        daily_server_cap=(
            daily_server_cap
            if daily_server_cap is not None
            else int(os.getenv("CLUEHUNTER_DAILY_SERVER_CAP", "100"))
        ),
    )

    # Load pre-computed demo metadata & seed SQLite if empty
    demo_records_raw = _load_json_if_exists(demo_records_path) or []
    media_index: dict[str, dict[str, Any]] = {}
    if isinstance(demo_records_raw, list):
        should_seed = clue_store.count_records() == 0
        for item in demo_records_raw:
            if not isinstance(item, dict) or not item.get("id"):
                continue
            rid = str(item["id"])
            media_index[rid] = {
                "media_file": item.get("media_file"),
                "duration_seconds": item.get("duration_seconds"),
            }
            if should_seed:
                rec = MessageRecord.model_validate(item)
                clue_store.save_record(
                    rec,
                    content_sha256=item.get("content_sha256"),
                    text_sha256=item.get("text_sha256"),
                    ocr_confidence=item.get("ocr_confidence"),
                )

    demo_hunts_raw = _load_json_if_exists(demo_hunts_path) or {}
    demo_warnings_raw = _load_json_if_exists(demo_warnings_path) or {}
    eval_summary_raw = _load_json_if_exists(eval_summary_path)
    benchmark_summary_raw = _load_json_if_exists(benchmark_summary_path)

    # Thread-safe in-memory graph cache invalidated whenever a new record is persisted
    state_lock = threading.Lock()
    graph_cache: dict[str, Any] = {"dirty": True, "records": [], "by_id": {}, "linking": None, "camp_by_msg": {}}
    existing_user_nums = [
        int(m.group(1))
        for r in clue_store.list_records()
        if (m := re.match(r"^U-(\d+)$", r.id))
    ]
    user_seq_box = {"next": (max(existing_user_nums) + 1) if existing_user_nums else 1}

    def _get_graph_state() -> tuple[list[MessageRecord], dict[str, MessageRecord], LinkingResult, dict[str, Campaign]]:
        with state_lock:
            if not graph_cache["dirty"] and graph_cache["linking"] is not None:
                return (
                    graph_cache["records"],
                    graph_cache["by_id"],
                    graph_cache["linking"],
                    graph_cache["camp_by_msg"],
                )
            records = clue_store.list_records()
            by_id = {r.id: r for r in records}
            linking = link_records(records, lookup_service=graph_lookup, use_cache=True)
            camp_by_msg: dict[str, Campaign] = {}
            for camp in linking.campaigns:
                for mid in camp.message_ids:
                    camp_by_msg[mid] = camp
            graph_cache["records"] = records
            graph_cache["by_id"] = by_id
            graph_cache["linking"] = linking
            graph_cache["camp_by_msg"] = camp_by_msg
            graph_cache["dirty"] = False
            return records, by_id, linking, camp_by_msg

    def _invalidate_graph_cache() -> None:
        with state_lock:
            graph_cache["dirty"] = True

    def _next_user_record_id() -> str:
        with state_lock:
            seq = user_seq_box["next"]
            user_seq_box["next"] = seq + 1
            return f"U-{seq:03d}"

    def _enforce_ip_rate_limit(request: Request) -> None:
        retry = limiter.check_ip(_extract_client_ip(request))
        if retry is not None:
            raise HTTPException(
                status_code=429,
                detail="Rate limit exceeded. Please wait briefly before running another live request.",
                headers={"Retry-After": str(retry)},
            )

    def _resolve_live_client(
        *,
        byok_key: str | None,
        demo_passcode: str | None,
        require_auth: bool,
    ) -> tuple[SarvamClient, bool, str]:
        """Return ``(sarvam_client, should_close, auth_mode)`` enforcing BYOK/passcode rules."""
        cleaned_byok = (byok_key or "").strip()
        if cleaned_byok:
            if len(cleaned_byok) < 8 or any(ch in cleaned_byok for ch in ("\r", "\n")):
                raise HTTPException(status_code=400, detail="Invalid X-Sarvam-Api-Key header format.")
            # Memory-only client: NEVER writes BYOK responses to shared server disk cache.
            client_obj = (
                byok_client_factory(cleaned_byok)
                if byok_client_factory is not None
                else SarvamClient(api_key=cleaned_byok, use_cache=False)
            )
            client_obj.use_cache = False
            return client_obj, True, "byok"

        cleaned_pass = (demo_passcode or "").strip()
        if resolved_passcode and cleaned_pass and hmac.compare_digest(cleaned_pass, resolved_passcode):
            return server_sarvam, False, "passcode"

        if require_auth:
            raise HTTPException(
                status_code=401,
                detail=(
                    "Live upload requires either a valid X-Demo-Passcode or your own X-Sarvam-Api-Key (BYOK). "
                    "All 40 pre-computed demo messages, hunt traces, and warnings can be explored freely without a key."
                ),
            )
        return server_sarvam, False, "server_public"

    def _serialize_message_detail(
        rec: MessageRecord,
        *,
        camp: Campaign | None,
        edges: list[LinkEdge],
    ) -> dict[str, Any]:
        meta = clue_store.get_record_meta(rec.id) or {}
        media_meta = media_index.get(rec.id) or {}
        media_file = media_meta.get("media_file")
        media_url = f"/media/{media_file}" if media_file and _ALLOWED_MEDIA_FILENAME_RE.match(str(media_file)) else None

        # Always mask both real phones and synthetic impossible test numbers in public API responses
        mask_tm = True
        masked_cues = [
            {
                "type": c.type,
                "quote": mask_text_identifiers(c.quote, test_mode=mask_tm, defang_urls=True),
                "target": c.target,
            }
            for c in rec.cues
        ]
        node_edges = [
            _mask_edge(e, test_mode=mask_tm)
            for e in edges
            if e.source == rec.id or e.target == rec.id
        ]
        return {
            "id": rec.id,
            "source_type": rec.source_type,
            "origin": rec.origin,
            "language": rec.language,
            "language_name": SUPPORTED_LANGUAGES[rec.language].name if rec.language in SUPPORTED_LANGUAGES else rec.language,
            "campaign_id": camp.id if camp else None,
            "campaign_confidence": camp.confidence if camp else None,
            "campaign_possible": camp.possible if camp else False,
            "text_masked": mask_text_identifiers(rec.text, test_mode=mask_tm, defang_urls=True),
            "text_html_safe": sanitize_public_html(rec.text, test_mode=mask_tm, defang_urls=True),
            "indicators": [mask_indicator(i, defang=True) for i in rec.indicators],
            "cues": masked_cues,
            "media_url": media_url,
            "meta": {
                "content_sha256": meta.get("content_sha256"),
                "text_sha256": meta.get("text_sha256"),
                "submission_count": meta.get("submission_count", 1),
                "created_at": meta.get("created_at"),
                "last_seen_at": meta.get("last_seen_at"),
                "ocr_confidence": meta.get("ocr_confidence"),
                "duration_seconds": media_meta.get("duration_seconds"),
            },
            "edges": node_edges,
        }

    def _resolve_hunt(
        seed_id: str,
        *,
        request: Request,
        live_lookups: bool = False,
        force_live: bool = False,
        byok_key: str | None = None,
        demo_passcode: str | None = None,
    ) -> dict[str, Any]:
        records, by_id, _, camp_by_msg = _get_graph_state()
        resolved_seed = seed_id if seed_id in by_id else seed_id.upper()
        if resolved_seed not in by_id:
            raise HTTPException(status_code=404, detail=f"Message '{seed_id}' not found.")
        seed_id = resolved_seed

        canonical_camp = camp_by_msg.get(seed_id)
        canonical_camp_id = canonical_camp.id if canonical_camp else None

        # Serve pre-computed hero trace at ₹0 when corpus hasn't added new links for this seed
        if not force_live and not live_lookups and seed_id in demo_hunts_raw:
            cached_payload = demo_hunts_raw[seed_id]
            demo_members = set(cached_payload.get("linked_member_ids") or [])
            current_members = set(canonical_camp.message_ids) if canonical_camp else {seed_id}
            if demo_members == current_members:
                hunt_obj = HuntResult.model_validate(cached_payload)
                return _mask_hunt_result(
                    hunt_obj,
                    canonical_campaign_id=canonical_camp_id,
                    test_mode=True,
                    cached_demo=True,
                )

        _enforce_ip_rate_limit(request)
        client, should_close, auth_mode = _resolve_live_client(
            byok_key=byok_key,
            demo_passcode=demo_passcode,
            require_auth=False,
        )
        if auth_mode != "byok" and not limiter.consume_server_quota():
            raise HTTPException(
                status_code=429,
                detail="Daily server API budget reached. Supply X-Sarvam-Api-Key (BYOK) to continue running live hunts.",
            )

        service = passive_live_lookup if live_lookups else graph_lookup
        try:
            hunt_obj = run_hunt(
                seed_id,
                records,
                client=client,
                lookup_service=service,
                use_cache=(auth_mode != "byok"),
            )
        except SarvamAPIError as exc:
            raise HTTPException(status_code=502, detail=f"Sarvam Hunt Agent error: {exc}") from exc
        finally:
            if should_close:
                client.close()

        return _mask_hunt_result(
            hunt_obj,
            canonical_campaign_id=canonical_camp_id,
            test_mode=True,
            cached_demo=False,
        )

    @asynccontextmanager
    async def _lifespan(_app: FastAPI):
        try:
            yield
        finally:
            if owns_sarvam:
                server_sarvam.close()

    api = FastAPI(
        title="ClueHunter",
        description="One scam message in. The whole campaign out.",
        version="0.2.0",
        lifespan=_lifespan,
    )

    @api.middleware("http")
    async def _security_headers_middleware(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "geolocation=(), camera=(), microphone=()")
        response.headers.setdefault("Content-Security-Policy", _CSP_POLICY)
        return response

    @api.get("/", response_class=HTMLResponse)
    def index_page():
        index_file = web_dir / "index.html"
        if index_file.is_file():
            return FileResponse(index_file, media_type="text/html; charset=utf-8")
        return HTMLResponse(_fallback_index_html(), status_code=200)

    @api.get("/static/{asset_path:path}")
    def serve_static_asset(asset_path: str):
        if ".." in asset_path or asset_path.startswith("/"):
            raise HTTPException(status_code=404, detail="Static asset not found.")
        base = web_dir.resolve()
        candidate = (base / asset_path).resolve()
        if not candidate.is_file() or not candidate.is_relative_to(base):
            raise HTTPException(status_code=404, detail="Static asset not found.")
        return FileResponse(candidate, headers={"Cache-Control": "public, max-age=3600"})

    @api.get("/health")
    def health_check() -> dict[str, Any]:
        records, _, linking, _ = _get_graph_state()
        return {
            "status": "ok",
            "records": len(records),
            "campaigns": len(linking.campaigns),
            "unlinked": len(linking.unlinked_ids),
            "byok_enabled": True,
            "passcode_enabled": bool(resolved_passcode),
        }

    @api.get("/media/{filename}")
    def serve_sample_media(filename: str):
        if not _ALLOWED_MEDIA_FILENAME_RE.match(filename):
            raise HTTPException(status_code=404, detail="Media file not found.")
        base = samples_dir.resolve()
        candidate = (base / filename).resolve()
        if not candidate.is_file() or candidate.parent != base:
            raise HTTPException(status_code=404, detail="Media file not found.")
        media_type = "image/png" if filename.endswith(".png") else "audio/wav"
        return FileResponse(candidate, media_type=media_type, headers={"Cache-Control": "public, max-age=3600"})

    @api.get("/api/overview")
    def api_overview() -> dict[str, Any]:
        records, _, linking, _ = _get_graph_state()
        lang_list = [
            {
                "code": spec.code,
                "name": spec.name,
                "native_name": spec.native_name,
                "script": spec.script,
                "indian_language": spec.indian_language,
            }
            for spec in SUPPORTED_LANGUAGES.values()
        ]
        return {
            "app": "ClueHunter",
            "tagline": "One scam message in. The whole campaign out.",
            "synthetic_demo_notice": (
                "Pre-loaded messages S-001 through S-040 are synthetic demo data using .example domains "
                "and impossible +91 00000 00XXX phone numbers. ClueHunter tracks campaigns, never individuals."
            ),
            "sarvam_products": _SARVAM_PRODUCTS,
            "languages": lang_list,
            "indian_language_count": len(INDIAN_LANGUAGES),
            "counts": {
                "total_messages": len(records),
                "campaigns": len(linking.campaigns),
                "edges": len(linking.edges),
                "unlinked": len(linking.unlinked_ids),
                "by_source_type": dict(Counter(r.source_type for r in records)),
                "by_language": dict(Counter(r.language for r in records)),
            },
            "hero_stories": _HERO_STORIES,
            "eval_summary": eval_summary_raw,
            "benchmark_summary": benchmark_summary_raw,
            "upload_policy": {
                "passcode_enabled": bool(resolved_passcode),
                "byok_enabled": True,
                "consent_required": True,
                "max_image_mb": DOC_AI_MAX_FILE_BYTES // (1024 * 1024),
                "max_audio_mb": SAARAS_MAX_FILE_BYTES // (1024 * 1024),
                "max_audio_seconds": int(SAARAS_MAX_DURATION_SECONDS),
                "recommended_image_floor_px": _LOW_CLARITY_WIDTH_PX,
            },
        }

    @api.get("/api/graph")
    def api_graph(
        language: str | None = Query(default=None),
        source_type: str | None = Query(default=None),
        confidence: str | None = Query(default=None),
        campaign_id: str | None = Query(default=None),
    ) -> dict[str, Any]:
        records, _, linking, camp_by_msg = _get_graph_state()

        norm_lang: str | None = None
        if language and language.strip().lower() not in {"all", ""}:
            try:
                norm_lang = normalize_language_code(language)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc

        norm_source = source_type.strip().lower() if source_type and source_type.strip().lower() != "all" else None
        if norm_source and norm_source not in {"text", "screenshot", "audio"}:
            raise HTTPException(status_code=400, detail="source_type must be text, screenshot, or audio.")

        norm_conf = confidence.strip().capitalize() if confidence and confidence.strip().lower() != "all" else None
        if norm_conf and norm_conf not in {"High", "Medium", "Low"}:
            raise HTTPException(status_code=400, detail="confidence must be High, Medium, or Low.")

        norm_camp = campaign_id.strip().upper() if campaign_id and campaign_id.strip().lower() != "all" else None

        filtered_nodes: list[dict[str, Any]] = []
        included_ids: set[str] = set()
        for rec in records:
            camp = camp_by_msg.get(rec.id)
            if norm_lang and rec.language != norm_lang:
                continue
            if norm_source and rec.source_type != norm_source:
                continue
            if norm_conf and (camp is None or camp.confidence != norm_conf):
                continue
            if norm_camp and (camp is None or camp.id != norm_camp):
                continue

            included_ids.add(rec.id)
            meta = clue_store.get_record_meta(rec.id) or {}
            media_meta = media_index.get(rec.id) or {}
            media_file = media_meta.get("media_file")
            preview_full = mask_text_identifiers(rec.text, test_mode=True, defang_urls=True)
            preview = re.sub(r"\s+", " ", preview_full).strip()
            if len(preview) > 130:
                preview = preview[:127].rstrip() + "..."

            filtered_nodes.append(
                {
                    "id": rec.id,
                    "source_type": rec.source_type,
                    "origin": rec.origin,
                    "language": rec.language,
                    "campaign_id": camp.id if camp else None,
                    "campaign_confidence": camp.confidence if camp else None,
                    "campaign_possible": camp.possible if camp else False,
                    "indicator_count": len(rec.indicators),
                    "cue_count": len(rec.cues),
                    "indicators": [mask_indicator(i, defang=True) for i in rec.indicators],
                    "tactics": sorted({c.type for c in rec.cues}),
                    "text_preview": preview,
                    "media_url": f"/media/{media_file}" if media_file else None,
                    "submission_count": meta.get("submission_count", 1),
                    "ocr_confidence": meta.get("ocr_confidence"),
                }
            )

        filtered_edges = [
            _mask_edge(e, test_mode=True)
            for e in linking.edges
            if e.source in included_ids and e.target in included_ids
        ]

        campaigns_out: list[dict[str, Any]] = []
        for camp in linking.campaigns:
            matching_members = [m for m in camp.message_ids if m in included_ids]
            if not matching_members:
                continue
            campaigns_out.append(
                {
                    "id": camp.id,
                    "size": len(camp.message_ids),
                    "visible_size": len(matching_members),
                    "message_ids": matching_members,
                    "confidence": camp.confidence,
                    "possible": camp.possible,
                    "shared_indicators": _mask_shared_indicators(camp.shared_indicators),
                    "dominant_tactics": camp.dominant_tactics,
                    "languages": camp.languages,
                }
            )

        return {
            "campaigns": campaigns_out,
            "nodes": filtered_nodes,
            "edges": filtered_edges,
            "unlinked_ids": [uid for uid in linking.unlinked_ids if uid in included_ids],
            "total_nodes": len(filtered_nodes),
            "total_edges": len(filtered_edges),
            "filters_applied": {
                "language": norm_lang,
                "source_type": norm_source,
                "confidence": norm_conf,
                "campaign_id": norm_camp,
            },
        }

    @api.get("/api/messages/{record_id}")
    def api_get_message(record_id: str) -> dict[str, Any]:
        _, by_id, linking, camp_by_msg = _get_graph_state()
        rec = by_id.get(record_id)
        if rec is None:
            raise HTTPException(status_code=404, detail=f"Message '{record_id}' not found.")
        return _serialize_message_detail(rec, camp=camp_by_msg.get(rec.id), edges=linking.edges)

    @api.get("/api/check-hash/{sha256}")
    def api_check_hash(sha256: str) -> dict[str, Any]:
        """VirusTotal-style zero-byte SHA-256 pre-check (<5ms, ₹0 Sarvam spend)."""
        cleaned = sha256.strip().lower()
        if not _SHA256_HEX_RE.match(cleaned):
            raise HTTPException(status_code=400, detail="Invalid SHA-256 digest (expected 64 hex characters).")

        hit = clue_store.find_by_content_sha256(cleaned)
        tier = "content_sha256"
        if hit is None:
            hit = clue_store.find_by_text_sha256(cleaned)
            tier = "text_sha256"
        if hit is None:
            return {"found": False, "sha256": cleaned}

        _, _, _, camp_by_msg = _get_graph_state()
        camp = camp_by_msg.get(hit.id)
        meta = clue_store.get_record_meta(hit.id) or {}
        return {
            "found": True,
            "tier": tier,
            "sha256": cleaned,
            "message_id": hit.id,
            "source_type": hit.source_type,
            "language": hit.language,
            "campaign_id": camp.id if camp else None,
            "campaign_confidence": camp.confidence if camp else None,
            "campaign_possible": camp.possible if camp else False,
            "submission_count": meta.get("submission_count", 1),
            "last_seen_at": meta.get("last_seen_at"),
        }

    @api.post("/api/hunt")
    def api_hunt(
        body: HuntRequest,
        request: Request,
        x_sarvam_api_key: str | None = Header(default=None),
        x_demo_passcode: str | None = Header(default=None),
    ) -> dict[str, Any]:
        return _resolve_hunt(
            body.seed_id.strip(),
            request=request,
            live_lookups=body.live_lookups,
            force_live=body.force_live,
            byok_key=x_sarvam_api_key,
            demo_passcode=x_demo_passcode,
        )

    @api.get("/api/hunt/stream")
    def api_hunt_stream(
        request: Request,
        seed: str = Query(..., min_length=1, max_length=64),
        delay_ms: int = Query(default=180, ge=0, le=1000),
        live_lookups: bool = Query(default=False),
        x_sarvam_api_key: str | None = Header(default=None),
        x_demo_passcode: str | None = Header(default=None),
    ) -> StreamingResponse:
        hunt_data = _resolve_hunt(
            seed.strip(),
            request=request,
            live_lookups=live_lookups,
            force_live=False,
            byok_key=x_sarvam_api_key,
            demo_passcode=x_demo_passcode,
        )

        def _sse_pack(event_name: str, payload: dict[str, Any]) -> str:
            return f"event: {event_name}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n"

        def _event_stream() -> Iterator[str]:
            yield _sse_pack(
                "start",
                {
                    "seed_id": hunt_data["seed_id"],
                    "total_steps": hunt_data["total_steps"],
                    "cached_demo": hunt_data["cached_demo"],
                },
            )
            pause = delay_ms / 1000.0
            for step in hunt_data["steps"]:
                if pause > 0:
                    time.sleep(pause)
                yield _sse_pack("step", step)

            for edge in hunt_data["edges"]:
                yield _sse_pack("edge", edge)

            yield _sse_pack(
                "done",
                {
                    "seed_id": hunt_data["seed_id"],
                    "total_steps": hunt_data["total_steps"],
                    "stopped_reason": hunt_data["stopped_reason"],
                    "blocked_actions": hunt_data["blocked_actions"],
                    "safety_fallback_applied": hunt_data["safety_fallback_applied"],
                    "discovered_ids": hunt_data["discovered_ids"],
                    "linked_campaign_id": hunt_data["linked_campaign_id"],
                    "linked_member_ids": hunt_data["linked_member_ids"],
                    "confidence": hunt_data["confidence"],
                    "possible": hunt_data["possible"],
                    "summary": hunt_data["summary"],
                    "cached_demo": hunt_data["cached_demo"],
                },
            )

        return StreamingResponse(
            _event_stream(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )

    def _get_campaign_warning(
        campaign_id: str,
        language: str,
        *,
        request: Request,
        byok_key: str | None,
        demo_passcode: str | None,
    ) -> tuple[Campaign, str, str, str, bool]:
        try:
            norm_lang = normalize_language_code(language)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        _, _, linking, _ = _get_graph_state()
        camp = next((c for c in linking.campaigns if c.id == campaign_id.strip().upper()), None)
        if camp is None:
            raise HTTPException(status_code=404, detail=f"Campaign '{campaign_id}' not found.")

        warning_en = build_campaign_warning(
            campaign_id=camp.id,
            message_count=len(camp.message_ids),
            tactics=camp.dominant_tactics,
            confidence=camp.confidence,
        )
        if norm_lang == "en-IN":
            return camp, norm_lang, warning_en, warning_en, True

        # Check pre-computed zero-cost demo warnings first
        cached_camp = (demo_warnings_raw.get("campaigns") or {}).get(camp.id)
        if isinstance(cached_camp, dict) and int(cached_camp.get("message_count", -1)) == len(camp.message_ids):
            pre = (cached_camp.get("translations") or {}).get(norm_lang)
            if isinstance(pre, str) and pre.strip():
                return camp, norm_lang, warning_en, pre, True

        _enforce_ip_rate_limit(request)
        client, should_close, auth_mode = _resolve_live_client(
            byok_key=byok_key,
            demo_passcode=demo_passcode,
            require_auth=False,
        )
        is_cached = auth_mode != "byok" and client.has_cached_translation(
            warning_en, target_language_code=norm_lang
        )
        if auth_mode != "byok" and not is_cached and not limiter.consume_server_quota():
            raise HTTPException(
                status_code=429,
                detail="Daily server API budget reached. Supply X-Sarvam-Api-Key (BYOK) for live translation.",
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
            raise HTTPException(status_code=502, detail=f"Sarvam Translate error: {exc}") from exc
        finally:
            if should_close:
                client.close()

    @api.post("/api/report/warning")
    def api_report_warning(
        body: WarningRequest,
        request: Request,
        x_sarvam_api_key: str | None = Header(default=None),
        x_demo_passcode: str | None = Header(default=None),
    ) -> dict[str, Any]:
        camp, norm_lang, warning_en, warning_tr, cached = _get_campaign_warning(
            body.campaign_id,
            body.language,
            request=request,
            byok_key=x_sarvam_api_key,
            demo_passcode=x_demo_passcode,
        )
        lang_spec = SUPPORTED_LANGUAGES[norm_lang]
        return {
            "campaign_id": camp.id,
            "confidence": camp.confidence,
            "possible": camp.possible,
            "message_count": len(camp.message_ids),
            "language": norm_lang,
            "language_name": lang_spec.name,
            "native_name": lang_spec.native_name,
            "warning_en": warning_en,
            "warning_translated": warning_tr,
            "report_1930_packet": _build_1930_report_packet(
                camp,
                warning_en=warning_en,
                warning_translated=warning_tr,
                language=f"{lang_spec.name} ({norm_lang})",
            ),
            "cached": cached,
        }

    @api.post("/api/report/speak")
    def api_report_speak(
        body: SpeakRequest,
        request: Request,
        x_sarvam_api_key: str | None = Header(default=None),
        x_demo_passcode: str | None = Header(default=None),
    ) -> Response:
        speaker = body.speaker.strip().lower()
        if speaker not in _ALLOWED_BULBUL_SPEAKERS:
            raise HTTPException(
                status_code=400,
                detail=f"Unsupported speaker '{body.speaker}'. Allowed: {', '.join(sorted(_ALLOWED_BULBUL_SPEAKERS))}",
            )

        camp, norm_lang, _, warning_tr, _ = _get_campaign_warning(
            body.campaign_id,
            body.language,
            request=request,
            byok_key=x_sarvam_api_key,
            demo_passcode=x_demo_passcode,
        )

        _enforce_ip_rate_limit(request)
        client, should_close, auth_mode = _resolve_live_client(
            byok_key=x_sarvam_api_key,
            demo_passcode=x_demo_passcode,
            require_auth=False,
        )
        is_cached = auth_mode != "byok" and client.has_cached_speech(
            warning_tr, language_code=norm_lang, speaker=speaker
        )
        if auth_mode != "byok" and not is_cached and not limiter.consume_server_quota():
            raise HTTPException(
                status_code=429,
                detail="Daily server API budget reached. Supply X-Sarvam-Api-Key (BYOK) for live Bulbul TTS.",
            )
        try:
            spoken = generate_spoken_warning(
                warning_tr,
                language_code=norm_lang,
                client=client,
                speaker=speaker,
                use_cache=(auth_mode != "byok"),
            )
            audio_bytes = spoken["audio_bytes"]
            cached = bool(spoken.get("cached"))
        except SarvamAPIError as exc:
            raise HTTPException(status_code=502, detail=f"Sarvam Bulbul TTS error: {exc}") from exc
        finally:
            if should_close:
                client.close()

        return Response(
            content=audio_bytes,
            media_type="audio/wav",
            headers={
                "Content-Disposition": f'inline; filename="cluehunter_{camp.id}_{norm_lang}.wav"',
                "X-ClueHunter-Cached": str(cached).lower(),
                "Cache-Control": "public, max-age=3600",
            },
        )

    @api.get("/api/feed/stix.json")
    def api_stix_feed() -> JSONResponse:
        _, by_id, linking, _ = _get_graph_state()
        bundle = _build_stix_bundle(linking, by_id, graph_lookup)
        return JSONResponse(
            content=bundle,
            headers={
                "X-STIX-Version": "2.1",
                "Cache-Control": "public, max-age=60",
            },
        )

    @api.post("/api/lookup/passive")
    def api_passive_lookup(body: PassiveLookupRequest, request: Request) -> dict[str, Any]:
        """Passive RDAP + Certificate Transparency lookup on a single user-entered public domain."""
        _enforce_ip_rate_limit(request)
        try:
            norm = validate_domain_for_lookup(body.domain)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        if is_ignored_shortener(norm):
            return {
                "domain": norm,
                "domain_defanged": defang_url(norm),
                "ignored_shortener": True,
                "passive_only": True,
                "note": "URL shortener domain is ignored for campaign linking (never proves shared operators).",
                "rdap": None,
                "certs": None,
            }

        with ThreadPoolExecutor(max_workers=2) as pool:
            rdap_fut = pool.submit(passive_live_lookup.rdap_lookup, norm, use_cache=True)
            cert_fut = pool.submit(passive_live_lookup.cert_lookup, norm, use_cache=True)
            rdap = rdap_fut.result()
            certs = cert_fut.result()

        return {
            "domain": norm,
            "domain_defanged": defang_url(norm),
            "ignored_shortener": False,
            "passive_only": True,
            "rdap": rdap,
            "certs": certs,
        }

    @api.post("/api/analyze")
    def api_analyze(
        request: Request,
        consent: bool = Form(default=False),
        source_type: str = Form(default="text"),
        language: str = Form(default="unknown"),
        text: str | None = Form(default=None),
        image_width: int | None = Form(default=None),
        file: UploadFile | None = File(default=None),
        x_sarvam_api_key: str | None = Header(default=None),
        x_demo_passcode: str | None = Header(default=None),
    ) -> dict[str, Any]:
        """Live multimodal ingestion with consent check, Passcode/BYOK auth, 2-tier SHA-256 dedup, and temp cleanup."""
        if not consent:
            raise HTTPException(
                status_code=400,
                detail=(
                    "Explicit consent is required: confirm that submitted content may be sent to Sarvam AI APIs "
                    "for extraction and deleted immediately after processing."
                ),
            )

        norm_source = source_type.strip().lower()
        if norm_source not in {"text", "screenshot", "audio"}:
            raise HTTPException(status_code=400, detail="source_type must be one of: text, screenshot, audio.")

        # Authenticate before any file IO or Sarvam API calls
        client, should_close, auth_mode = _resolve_live_client(
            byok_key=x_sarvam_api_key,
            demo_passcode=x_demo_passcode,
            require_auth=True,
        )
        try:
            _enforce_ip_rate_limit(request)

            cleaned_lang = language.strip()
            if cleaned_lang.lower() in {"", "unknown", "auto"}:
                resolved_lang = "unknown"
            else:
                try:
                    resolved_lang = normalize_language_code(cleaned_lang)
                except ValueError as exc:
                    raise HTTPException(status_code=400, detail=str(exc)) from exc

            use_disk_cache = auth_mode != "byok"
            ocr_confidence: float | None = None
            low_clarity_ocr = False
            ocr_warnings: list[str] = []

            if norm_source == "text":
                raw_text = (text or "").strip()
                if not raw_text:
                    raise HTTPException(status_code=400, detail="text is required when source_type='text'.")
                if len(raw_text) > _MAX_TEXT_CHARS:
                    raise HTTPException(
                        status_code=413,
                        detail=f"Text exceeds maximum length of {_MAX_TEXT_CHARS} characters.",
                    )

                content_sha = compute_text_sha256(raw_text)
                text_sha = content_sha

                # Tier 1 / Tier 2 dedup hit -> ₹0 Sarvam spend!
                existing = clue_store.find_by_content_sha256(content_sha) or clue_store.find_by_text_sha256(text_sha)
                if existing is not None:
                    new_count = clue_store.increment_submission(existing.id)
                    _invalidate_graph_cache()
                    _, _, linking, camp_by_msg = _get_graph_state()
                    detail = _serialize_message_detail(existing, camp=camp_by_msg.get(existing.id), edges=linking.edges)
                    return {
                        "dedup_hit": True,
                        "dedup_tier": "text_sha256",
                        "submission_count": new_count,
                        "auth_mode": auth_mode,
                        "low_clarity_ocr": False,
                        "record": detail,
                    }

                if auth_mode != "byok" and not limiter.consume_server_quota():
                    raise HTTPException(
                        status_code=429,
                        detail="Daily server API budget reached. Provide your own X-Sarvam-Api-Key (BYOK).",
                    )

                extracted_text = raw_text
                if resolved_lang == "unknown":
                    resolved_lang = detect_script_language(extracted_text, default="hi-IN")
            else:
                if file is None:
                    raise HTTPException(status_code=400, detail=f"file upload is required when source_type='{norm_source}'.")
                orig_name = Path(file.filename or "upload").name
                ext = Path(orig_name).suffix.lower()
                allowed_exts = SUPPORTED_DOC_EXTENSIONS if norm_source == "screenshot" else SUPPORTED_AUDIO_EXTENSIONS
                max_bytes = DOC_AI_MAX_FILE_BYTES if norm_source == "screenshot" else SAARAS_MAX_FILE_BYTES
                if ext not in allowed_exts:
                    raise HTTPException(
                        status_code=400,
                        detail=f"Unsupported {norm_source} extension '{ext or '(none)'}'. Supported: {', '.join(sorted(allowed_exts))}",
                    )

                raw_bytes = file.file.read(max_bytes + 1)
                if not raw_bytes:
                    raise HTTPException(status_code=400, detail="Uploaded file is empty (0 bytes).")
                if len(raw_bytes) > max_bytes:
                    raise HTTPException(
                        status_code=413,
                        detail=f"Uploaded {norm_source} exceeds maximum size of {max_bytes // (1024 * 1024)} MB.",
                    )

                # Tier 1 VirusTotal file-hash dedup BEFORE touching disk or calling Sarvam!
                content_sha = compute_bytes_sha256(raw_bytes)
                existing_file = clue_store.find_by_content_sha256(content_sha)
                if existing_file is not None:
                    new_count = clue_store.increment_submission(existing_file.id)
                    _invalidate_graph_cache()
                    _, _, linking, camp_by_msg = _get_graph_state()
                    detail = _serialize_message_detail(
                        existing_file, camp=camp_by_msg.get(existing_file.id), edges=linking.edges
                    )
                    return {
                        "dedup_hit": True,
                        "dedup_tier": "content_sha256",
                        "submission_count": new_count,
                        "auth_mode": auth_mode,
                        "low_clarity_ocr": False,
                        "record": detail,
                    }

                if auth_mode != "byok" and not limiter.consume_server_quota():
                    raise HTTPException(
                        status_code=429,
                        detail="Daily server API budget reached. Provide your own X-Sarvam-Api-Key (BYOK).",
                    )

                # Uploaded bytes live strictly inside a TemporaryDirectory and are guaranteed deleted on exit
                with tempfile.TemporaryDirectory(prefix="cluehunter_upload_") as tmpdir:
                    temp_path = Path(tmpdir) / f"upload{ext}"
                    temp_path.write_bytes(raw_bytes)
                    try:
                        if norm_source == "screenshot":
                            doc_lang = "hi-IN" if resolved_lang == "unknown" else resolved_lang
                            parsed = client.parse_document(temp_path, language=doc_lang, use_cache=use_disk_cache)
                            extracted_text = parsed["text"]
                            resolved_lang = doc_lang
                            ocr_confidence = parsed.get("ocr_confidence")

                            # Inspect Document AI reported image width & warnings for low-clarity OCR badge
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
                            if reported_width is not None and reported_width < _LOW_CLARITY_WIDTH_PX:
                                low_clarity_ocr = True
                                ocr_warnings.append(
                                    f"Low image width ({reported_width}px < {_LOW_CLARITY_WIDTH_PX}px); OCR accuracy may drop."
                                )
                            if ocr_confidence is not None and ocr_confidence < 0.7:
                                low_clarity_ocr = True
                            if not extracted_text.strip():
                                low_clarity_ocr = True
                                ocr_warnings.append("No readable text was extracted from this image.")
                        else:
                            stt = client.transcribe_audio(
                                temp_path, language_code=resolved_lang, use_cache=use_disk_cache
                            )
                            extracted_text = stt["transcript"]
                            if stt.get("empty_transcript") or not extracted_text.strip():
                                ocr_warnings.append("No speech was detected in this audio clip.")
                            detected = stt.get("language_code")
                            if resolved_lang == "unknown":
                                if detected:
                                    try:
                                        resolved_lang = normalize_language_code(str(detected))
                                    except ValueError:
                                        resolved_lang = detect_script_language(extracted_text, default="hi-IN")
                                else:
                                    resolved_lang = detect_script_language(extracted_text, default="hi-IN")
                    except ValueError as exc:
                        raise HTTPException(status_code=400, detail=str(exc)) from exc
                    except SarvamAPIError as exc:
                        raise HTTPException(status_code=502, detail=f"Sarvam intake error: {exc}") from exc

                # Tier 2 text_sha256 dedup (catches WhatsApp re-compressed screenshots with identical OCR text!)
                text_sha = compute_text_sha256(extracted_text) if extracted_text.strip() else None
                if text_sha:
                    existing_text = clue_store.find_by_text_sha256(text_sha)
                    if existing_text is not None:
                        new_count = clue_store.increment_submission(existing_text.id)
                        _invalidate_graph_cache()
                        _, _, linking, camp_by_msg = _get_graph_state()
                        detail = _serialize_message_detail(
                            existing_text, camp=camp_by_msg.get(existing_text.id), edges=linking.edges
                        )
                        return {
                            "dedup_hit": True,
                            "dedup_tier": "text_sha256",
                            "submission_count": new_count,
                            "auth_mode": auth_mode,
                            "low_clarity_ocr": low_clarity_ocr,
                            "ocr_warnings": ocr_warnings,
                            "record": detail,
                        }

            # Novel message: extract deterministic regex indicators + fast Sarvam-105B cues (reasoning_effort="none")
            indicators = extract_indicators(extracted_text, test_mode=resolved_test_mode)
            cues = extract_cues(
                extracted_text,
                client,
                use_cache=use_disk_cache,
                reasoning_effort="none",
            )
            record_id = _next_user_record_id()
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
            clue_store.save_record(
                new_record,
                content_sha256=content_sha,
                text_sha256=text_sha,
                ocr_confidence=ocr_confidence,
            )
            _invalidate_graph_cache()
            _, _, linking, camp_by_msg = _get_graph_state()
            detail = _serialize_message_detail(new_record, camp=camp_by_msg.get(record_id), edges=linking.edges)
            return {
                "dedup_hit": False,
                "dedup_tier": None,
                "submission_count": 1,
                "auth_mode": auth_mode,
                "low_clarity_ocr": low_clarity_ocr,
                "ocr_warnings": ocr_warnings,
                "record": detail,
            }
        finally:
            if should_close:
                client.close()

    return api


_DEFAULT_APP: FastAPI | None = None


def __getattr__(name: str) -> Any:
    """Lazily construct the default ASGI app for ``uvicorn app.main:app`` without DB side-effects on import."""
    global _DEFAULT_APP
    if name == "app":
        if _DEFAULT_APP is None:
            _DEFAULT_APP = create_app()
        return _DEFAULT_APP
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
