"""Security primitives, magic-byte validation, rate limiting, secret-safe JSON logging, and metrics."""

from __future__ import annotations

import base64
import hmac
import ipaddress
import json
import logging
import re
import threading
import time
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException, Request
from starlette.types import ASGIApp, Message, Receive, Scope, Send

CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob: https://lh3.googleusercontent.com; "
    "media-src 'self' blob:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "frame-ancestors 'none'; "
    "form-action 'self'; "
    "base-uri 'self'"
)

_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(api[-_ ]?subscription[-_ ]?key\s*[:=]\s*)[^\s,;\"']+", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"(x-sarvam-api-key\s*[:=]\s*)[^\s,;\"']+", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"(x-demo-passcode\s*[:=]\s*)[^\s,;\"']+", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"(authorization\s*[:=]\s*(?:bearer\s+)?)[^\s,;\"']+", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"\bsk_[A-Za-z0-9_-]{8,}\b"), "[REDACTED_KEY]"),
]


def redact_secrets(text: str, extra_secrets: tuple[str, ...] = ()) -> str:
    """Scrub API keys, passcodes, and auth tokens before anything is emitted to logs."""
    out = text
    for secret in extra_secrets:
        if secret and len(secret) >= 6:
            out = out.replace(secret, "[REDACTED]")
    for pattern, repl in _SECRET_PATTERNS:
        out = pattern.sub(repl, out)
    return out


class PlainLogFormatter(logging.Formatter):
    """Human-readable log lines with the same secret redaction as the JSON format."""

    def __init__(self, extra_secrets: tuple[str, ...] = ()) -> None:
        super().__init__("%(asctime)s %(levelname)s %(name)s %(message)s")
        self._extra_secrets = extra_secrets

    def format(self, record: logging.LogRecord) -> str:
        return redact_secrets(super().format(record), self._extra_secrets)


class JsonLogFormatter(logging.Formatter):
    """Structured single-line JSON log formatter with automatic secret redaction."""

    def __init__(self, extra_secrets: tuple[str, ...] = ()) -> None:
        super().__init__()
        self._extra_secrets = extra_secrets

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_secrets(record.getMessage(), self._extra_secrets),
        }
        for field in ("event", "request_id", "method", "path", "status", "duration_ms", "client_ip"):
            val = getattr(record, field, None)
            if val is not None:
                payload[field] = redact_secrets(str(val), self._extra_secrets) if isinstance(val, str) else val
        if record.exc_info and record.exc_info[0] is not None:
            payload["exception"] = record.exc_info[0].__name__
        return json.dumps(payload, ensure_ascii=False)


def configure_logger(
    name: str = "cluehunter.api",
    *,
    level: str = "INFO",
    json_logs: bool = True,
    extra_secrets: tuple[str, ...] = (),
) -> logging.Logger:
    """Create or configure a logger with secret-redacting structured formatting."""
    logger = logging.getLogger(name)
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    formatter: logging.Formatter = (
        JsonLogFormatter(extra_secrets=extra_secrets)
        if json_logs
        else PlainLogFormatter(extra_secrets=extra_secrets)
    )
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(formatter)
        logger.addHandler(handler)
        logger.propagate = False
    else:
        logger.handlers[0].setFormatter(formatter)
    return logger


def validate_magic_bytes(data: bytes, extension: str) -> None:
    """Verify uploaded file header signatures match the declared extension (blocks disguised files)."""
    ext = extension.lower().strip()
    if not data:
        raise ValueError("Uploaded file is empty (0 bytes).")

    if ext == ".png":
        if not data.startswith(b"\x89PNG\r\n\x1a\n"):
            raise ValueError("File content does not match PNG signature.")
        return

    if ext in {".jpg", ".jpeg"}:
        if not data.startswith(b"\xff\xd8\xff"):
            raise ValueError("File content does not match JPEG signature.")
        return

    if ext == ".pdf":
        if not data.startswith(b"%PDF-"):
            raise ValueError("File content does not match PDF signature.")
        return

    if ext == ".wav":
        if len(data) < 12 or data[:4] != b"RIFF" or data[8:12] != b"WAVE":
            raise ValueError("File content does not match RIFF/WAVE signature.")
        return

    if ext == ".mp3":
        is_id3 = data.startswith(b"ID3")
        is_mpeg_frame = len(data) >= 2 and data[0] == 0xFF and (data[1] & 0xE0) == 0xE0
        if not (is_id3 or is_mpeg_frame):
            raise ValueError("File content does not match MP3 signature.")
        return

    if ext in {".ogg", ".opus"}:
        if not data.startswith(b"OggS"):
            raise ValueError("File content does not match Ogg/Opus signature.")
        return

    if ext == ".flac":
        if not data.startswith(b"fLaC"):
            raise ValueError("File content does not match FLAC signature.")
        return

    if ext == ".m4a":
        if len(data) < 12 or data[4:8] != b"ftyp":
            raise ValueError("File content does not match M4A/ISO-BMFF signature.")
        return

    if ext == ".aac":
        is_adts = len(data) >= 2 and data[0] == 0xFF and (data[1] & 0xF0) == 0xF0
        if not (is_adts or data.startswith(b"ADIF") or data.startswith(b"ID3")):
            raise ValueError("File content does not match AAC signature.")
        return

    if ext == ".webm":
        if not data.startswith(b"\x1a\x45\xdf\xa3"):
            raise ValueError("File content does not match WebM/EBML signature.")
        return

    raise ValueError(f"Unsupported extension '{ext}' for signature validation.")


def verify_basic_auth_header(
    authorization_header: str | None,
    *,
    expected_username: str,
    expected_password: str,
) -> bool:
    """Validate an HTTP Basic Authorization header in constant time (RFC 7617)."""
    if not authorization_header or not expected_username or not expected_password:
        return False
    parts = authorization_header.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "basic":
        return False
    try:
        decoded = base64.b64decode(parts[1].strip(), validate=True).decode("utf-8")
    except Exception:
        return False
    if ":" not in decoded:
        return False
    provided_user, provided_pass = decoded.split(":", 1)
    user_ok = hmac.compare_digest(provided_user.encode("utf-8"), expected_username.encode("utf-8"))
    pass_ok = hmac.compare_digest(provided_pass.encode("utf-8"), expected_password.encode("utf-8"))
    return user_ok and pass_ok


_INTERNAL_PROXY_NETS = tuple(
    ipaddress.ip_network(net)
    for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "100.64.0.0/10", "::1/128", "fc00::/7")
)


def _is_internal_hop(value: str) -> bool:
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    return any(addr in net for net in _INTERNAL_PROXY_NETS if net.version == addr.version)


def _is_public_ip(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def extract_client_ip(request: Request, *, trust_proxy_headers: bool = True, proxy_hops: int | None = None) -> str:
    """Resolve the client IP behind ``proxy_hops`` trusted reverse proxies.

    Proxies append to X-Forwarded-For, so only entries counted from the right are trustworthy. Anything
    further left is supplied by the caller and must never decide quotas or rate limits. Unless ``proxy_hops`` is
    set explicitly, a connection arriving straight from a public address has no proxy and its header is ignored.
    """
    peer = request.client.host if request.client else ""
    if trust_proxy_headers and (proxy_hops is not None or not _is_public_ip(peer)):
        hops = [h.strip() for h in request.headers.get("x-forwarded-for", "").split(",") if h.strip()]
        while len(hops) > 1 and _is_internal_hop(hops[-1]):
            hops.pop()
        if hops:
            return hops[-min(proxy_hops or 1, len(hops))]
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


class RateLimiter:
    """Thread-safe sliding-window per-IP rate limiter with stale-bucket eviction and daily server quota."""

    def __init__(
        self,
        *,
        max_requests: int | None = None,
        window_seconds: int = 60,
        daily_server_cap: int | None = None,
        max_tracked_ips: int = 5_000,
    ) -> None:
        self.max_requests = max(1, int(max_requests)) if max_requests is not None else None
        self.window_seconds = max(1, int(window_seconds))
        self.daily_server_cap = max(1, int(daily_server_cap)) if daily_server_cap is not None else None
        self.max_tracked_ips = max(10, int(max_tracked_ips))
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._daily_server_calls: dict[str, int] = defaultdict(int)
        self._ops_since_gc = 0

    def _evict_stale_locked(self, now: float) -> None:
        cutoff = now - self.window_seconds
        stale_keys = [ip for ip, dq in self._hits.items() if not dq or dq[-1] <= cutoff]
        for ip in stale_keys:
            self._hits.pop(ip, None)
        # Hard memory ceiling if flooded by unique spoofed IPs
        if len(self._hits) > self.max_tracked_ips:
            oldest = sorted(self._hits.items(), key=lambda kv: kv[1][-1] if kv[1] else 0.0)
            for ip, _ in oldest[: len(self._hits) - self.max_tracked_ips]:
                self._hits.pop(ip, None)

    def retry_after(self, key: str) -> int | None:
        """Seconds until ``key`` may try again, without recording a hit. None when it is under the limit."""
        if self.max_requests is None:
            return None
        now = time.monotonic()
        with self._lock:
            recent = [t for t in self._hits.get(key, ()) if t > now - self.window_seconds]
            if len(recent) < self.max_requests:
                return None
            return max(1, int(self.window_seconds - (now - recent[0])) + 1)

    def check_ip(self, client_ip: str) -> int | None:
        """Record a hit for ``client_ip``. Returns retry-after seconds if over limit, else None (disabled when unset)."""
        if self.max_requests is None:
            return None
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            self._ops_since_gc += 1
            if self._ops_since_gc >= 128 or len(self._hits) > self.max_tracked_ips:
                self._evict_stale_locked(now)
                self._ops_since_gc = 0

            bucket = self._hits[client_ip]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                return max(1, int(self.window_seconds - (now - bucket[0])) + 1)
            bucket.append(now)
            return None

    def consume_server_quota(self) -> bool:
        """Consume 1 unit of daily UTC server-key quota. Always True when daily cap env var is unset."""
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        with self._lock:
            # Drop prior days to keep dict size O(1)
            for day in list(self._daily_server_calls.keys()):
                if day != today:
                    self._daily_server_calls.pop(day, None)
            if self.daily_server_cap is not None and self._daily_server_calls[today] >= self.daily_server_cap:
                return False
            self._daily_server_calls[today] += 1
            return True

    def stats(self) -> dict[str, int | None]:
        """Return non-PII operational quota and active-bucket stats."""
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        now = time.monotonic()
        with self._lock:
            self._evict_stale_locked(now)
            used = int(self._daily_server_calls.get(today, 0))
            return {
                "active_rate_limit_ips": len(self._hits),
                "daily_server_quota_used": used,
                "daily_server_quota_limit": self.daily_server_cap,
                "daily_server_quota_remaining": (
                    max(0, self.daily_server_cap - used) if self.daily_server_cap is not None else None
                ),
            }


class LoginThrottle:
    """Slows down password and passcode guessing. Always on, and only wrong guesses count.

    The client address can come from a header that a direct visitor may forge, so the real connection has its own,
    higher limit: high enough that one attacker behind a shared proxy does not lock everybody out at once.
    """

    def __init__(self, *, per_client: int = 10, per_connection: int = 100, window_seconds: int = 300) -> None:
        self._clients = RateLimiter(max_requests=per_client, window_seconds=window_seconds)
        self._connections = RateLimiter(max_requests=per_connection, window_seconds=window_seconds)

    def retry_after(self, client_ip: str, connection_ip: str) -> int | None:
        waits = (self._clients.retry_after(client_ip), self._connections.retry_after(connection_ip))
        return max((w for w in waits if w is not None), default=None)

    def record_failure(self, client_ip: str, connection_ip: str) -> None:
        self._clients.check_ip(client_ip)
        self._connections.check_ip(connection_ip)


class BodySizeLimitMiddleware:
    """Refuse oversized request bodies before they fill memory or the temp folder."""

    def __init__(self, app: ASGIApp, *, upload_path: str, max_upload_bytes: int, max_bytes: int = 64 * 1024) -> None:
        self._app = app
        self._upload_path = upload_path
        self._max_upload_bytes = max_upload_bytes
        self._max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        limit = self._max_upload_bytes if scope.get("path") == self._upload_path else self._max_bytes
        too_large = HTTPException(status_code=413, detail=f"Request body is larger than {limit // 1024} KB.")
        declared = dict(scope["headers"]).get(b"content-length", b"")
        received = 0

        async def limited_receive() -> Message:
            nonlocal received
            if declared.isdigit() and int(declared[:20]) > limit:
                raise too_large
            message = await receive()
            received += len(message.get("body") or b"")  # the declared length may be missing
            if received > limit:
                raise too_large
            return message

        await self._app(scope, limited_receive, send)


class OperationalMetrics:
    """Thread-safe in-memory non-PII operational telemetry counters."""

    def __init__(self) -> None:
        self._started_at = time.monotonic()
        self._lock = threading.Lock()
        self._total_requests = 0
        self._status_counts: Counter[str] = Counter()
        self._dedup_tier1 = 0
        self._dedup_tier2 = 0
        self._novel_analyses = 0
        self._graph_cache_hits = 0
        self._graph_cache_misses = 0

    def record_http(self, status_code: int) -> None:
        with self._lock:
            self._total_requests += 1
            self._status_counts[str(status_code)] += 1

    def record_dedup_tier1(self) -> None:
        with self._lock:
            self._dedup_tier1 += 1

    def record_dedup_tier2(self) -> None:
        with self._lock:
            self._dedup_tier2 += 1

    def record_novel_analysis(self) -> None:
        with self._lock:
            self._novel_analyses += 1

    def record_graph_cache(self, *, hit: bool) -> None:
        with self._lock:
            if hit:
                self._graph_cache_hits += 1
            else:
                self._graph_cache_misses += 1

    def snapshot(self, limiter: RateLimiter) -> dict[str, Any]:
        lim = limiter.stats()
        with self._lock:
            return {
                "uptime_seconds": round(time.monotonic() - self._started_at, 2),
                "total_requests": self._total_requests,
                "status_counts": dict(self._status_counts),
                "dedup_tier1_file_hits": self._dedup_tier1,
                "dedup_tier2_text_hits": self._dedup_tier2,
                "novel_analyses": self._novel_analyses,
                "graph_cache_hits": self._graph_cache_hits,
                "graph_cache_misses": self._graph_cache_misses,
                **lim,
            }
