"""ClueHunter FastAPI HTTP layer: OpenAPI contracts, middleware, error envelopes, SSE, and ETag caching."""

from __future__ import annotations

import asyncio
import json
import re
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator, Callable

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Query, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response, StreamingResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Receive, Scope, Send

from app.auth import DEVICE_COOKIE_NAME, OAUTH_STATE_COOKIE_NAME, SESSION_COOKIE_NAME, AuthServiceError
from app.config import Settings
from app.lookups import LookupService
from app.sarvam import DOC_AI_MAX_FILE_BYTES, SAARAS_MAX_FILE_BYTES, SarvamClient
from app.schemas import (
    AnalyzeResponse,
    AuthStateResponse,
    CheckProgressResponse,
    DeleteResponse,
    ErrorDetail,
    ErrorResponse,
    GraphResponse,
    HashCheckResponse,
    HealthResponse,
    HuntRequest,
    HuntResponse,
    LinkAnalysisOut,
    LinkAnalyzeRequest,
    MessageDetailResponse,
    MessageLinkAnalysisResponse,
    MessageLinkAnalyzeRequest,
    MetricsResponse,
    OverviewResponse,
    PassiveLookupRequest,
    PassiveLookupResponse,
    PreferencesRequest,
    ReadinessResponse,
    ReviewDecisionRequest,
    ReviewListResponse,
    ReviewSiteRequest,
    SpeakRequest,
    TrickNewsResponse,
    UserHistoryResponse,
    UserOut,
    WarningRequest,
    WarningResponse,
)
from app.security import (
    CSP_POLICY,
    BodySizeLimitMiddleware,
    configure_logger,
    extract_client_ip,
    verify_basic_auth_header,
)
from app.service import ALLOWED_MEDIA_FILENAME_RE, ClueHunterService, ForbiddenError, ServiceError, Viewer
from app.storage import ClueStore

MAX_SLOW_REQUESTS = 24  # of the 40 worker threads, so pages and the graph always have some left
MIN_PASSWORD_CHARS = 12  # a shorter login password gets a warning at startup
_UPLOAD_OVERHEAD_BYTES = 256 * 1024  # form fields and multipart framing around the largest allowed file

_REQUEST_ID_SAFE_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

_OPENAPI_TAGS = [
    {"name": "System", "description": "Liveness, readiness, operational telemetry, and static assets."},
    {"name": "Account", "description": "Google OAuth 2.0 + PKCE sign-in, sessions, view preferences, and personal history."},
    {"name": "Investigation", "description": "Campaign graph, masked message details, and VirusTotal SHA-256 pre-checks."},
    {"name": "Hunt Agent", "description": "8-step read-only passive Sarvam-105B Hunt Agent and SSE live trace stream."},
    {"name": "Reports & Feeds", "description": "10-language warnings, Bulbul v4 speech, STIX 2.1 feed, and passive domain lookups."},
    {"name": "Ingestion", "description": "Consent-gated live multimodal analysis (Google session, Passcode, or memory-only BYOK)."},
]

_COMMON_ERROR_RESPONSES: dict[int | str, dict[str, Any]] = {
    400: {"model": ErrorResponse, "description": "Invalid input or failed validation"},
    401: {"model": ErrorResponse, "description": "Authentication required (Passcode or BYOK API key)"},
    403: {"model": ErrorResponse, "description": "The message belongs to someone else"},
    404: {"model": ErrorResponse, "description": "Requested resource not found"},
    429: {"model": ErrorResponse, "description": "Per-IP rate limit or daily server quota exceeded"},
}


class _NonSSEGZipMiddleware:
    """Apply GZip compression to JSON/HTML responses while bypassing Server-Sent Event streams."""

    def __init__(self, app: ASGIApp, minimum_size: int = 1024) -> None:
        self._app = app
        self._gzip = GZipMiddleware(app, minimum_size=minimum_size)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and scope.get("path", "").endswith("/stream"):
            await self._app(scope, receive, send)
            return
        await self._gzip(scope, receive, send)


def _fallback_index_html() -> str:
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>ClueHunter API</title></head><body>"
        "<h1>ClueHunter</h1>"
        "<p>One scam message in. The whole campaign out.</p>"
        "<ul>"
        "<li><a href='/docs'>/docs (OpenAPI)</a></li>"
        "<li><a href='/health'>/health</a></li>"
        "<li><a href='/ready'>/ready</a></li>"
        "<li><a href='/api/metrics'>/api/metrics</a></li>"
        "<li><a href='/api/overview'>/api/overview</a></li>"
        "<li><a href='/api/graph'>/api/graph</a></li>"
        "<li><a href='/api/feed/stix.json'>/api/feed/stix.json</a></li>"
        "</ul></body></html>"
    )


def _request_id(request: Request) -> str:
    rid = getattr(request.state, "request_id", None)
    if isinstance(rid, str) and rid:
        return rid
    return uuid.uuid4().hex[:16]


def _apply_security_headers(response: Response, *, request_id: str, duration_ms: float | None = None) -> None:
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "geolocation=(), camera=(), microphone=()")
    response.headers.setdefault("Content-Security-Policy", CSP_POLICY)
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
    response.headers["X-Request-ID"] = request_id
    if duration_ms is not None:
        response.headers["X-Process-Time-Ms"] = f"{duration_ms:.2f}"


def _build_error_response(
    *,
    status_code: int,
    code: str,
    message: str,
    request_id: str,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    payload = ErrorResponse(
        detail=message,
        error=ErrorDetail(code=code, message=message, request_id=request_id),
    )
    resp = JSONResponse(
        status_code=status_code,
        content=payload.model_dump(),
        headers=headers or {},
    )
    _apply_security_headers(resp, request_id=request_id)
    return resp


def _etag_matches(if_none_match: str | None, current_etag: str) -> bool:
    if not if_none_match:
        return False
    candidates = [tag.strip() for tag in if_none_match.split(",")]
    bare = current_etag.removeprefix("W/")
    return any(c in ("*", current_etag, bare, f"W/{bare}") for c in candidates)


def create_app(
    *,
    settings: Settings | None = None,
    db_path: str | Path | None = None,
    store: ClueStore | None = None,
    sarvam_client: SarvamClient | None = None,
    lookup_service: LookupService | None = None,
    live_lookup_service: LookupService | None = None,
    web_dir: Path | None = None,
    samples_dir: Path | None = None,
    fixtures_dir: Path | None = None,
    demo_records_path: Path | None = None,
    demo_hunts_path: Path | None = None,
    demo_warnings_path: Path | None = None,
    eval_summary_path: Path | None = None,
    benchmark_summary_path: Path | None = None,
    upload_passcode: str | None = None,
    basic_auth_username: str | None = None,
    basic_auth_password: str | None = None,
    google_client_id: str | None = None,
    google_client_secret: str | None = None,
    google_redirect_uri: str | None = None,
    google_http_client: Any = None,
    active_sandbox_enabled: bool | None = None,
    sandbox_proxy_url: str | None = None,
    urlscan_api_key: str | None = None,
    active_sandbox_runner: Callable[..., dict[str, Any]] | None = None,
    opener_url: str | None = None,
    opener_token: str | None = None,
    opener_http_client: Any = None,
    urlscan_http_client: Any = None,
    guest_device_quota: int | None = None,
    guest_ip_cap: int | None = None,
    user_weekly_quota: int | None = None,
    byok_client_factory: Callable[[str], SarvamClient] | None = None,
    rate_limit_max: int | None = None,
    rate_limit_window_seconds: int | None = None,
    daily_server_cap: int | None = None,
    test_mode: bool | None = None,
    trust_proxy_headers: bool | None = None,
) -> FastAPI:
    """Create a production-configured ClueHunter FastAPI instance with full dependency injection."""
    base = settings or Settings.from_env()
    overrides: dict[str, Any] = {}
    if db_path is not None:
        overrides["db_path"] = Path(db_path)
    if web_dir is not None:
        overrides["web_dir"] = web_dir
    if samples_dir is not None:
        overrides["samples_dir"] = samples_dir
    if fixtures_dir is not None:
        overrides["fixtures_dir"] = fixtures_dir
    if demo_records_path is not None:
        overrides["demo_records_path"] = demo_records_path
    if demo_hunts_path is not None:
        overrides["demo_hunts_path"] = demo_hunts_path
    if demo_warnings_path is not None:
        overrides["demo_warnings_path"] = demo_warnings_path
    if eval_summary_path is not None:
        overrides["eval_summary_path"] = eval_summary_path
    if benchmark_summary_path is not None:
        overrides["benchmark_summary_path"] = benchmark_summary_path
    if upload_passcode is not None:
        overrides["upload_passcode"] = upload_passcode
    if basic_auth_username is not None:
        overrides["basic_auth_username"] = basic_auth_username
    if basic_auth_password is not None:
        overrides["basic_auth_password"] = basic_auth_password
    if google_client_id is not None:
        overrides["google_client_id"] = google_client_id
    if google_client_secret is not None:
        overrides["google_client_secret"] = google_client_secret
    if google_redirect_uri is not None:
        overrides["google_redirect_uri"] = google_redirect_uri
    if active_sandbox_enabled is not None:
        overrides["active_sandbox_enabled"] = active_sandbox_enabled
    if sandbox_proxy_url is not None:
        overrides["sandbox_proxy_url"] = sandbox_proxy_url
    if opener_url is not None:
        overrides["opener_url"] = opener_url
    if opener_token is not None:
        overrides["opener_token"] = opener_token
    if urlscan_api_key is not None:
        overrides["urlscan_api_key"] = urlscan_api_key
    if guest_device_quota is not None:
        overrides["guest_device_quota"] = guest_device_quota
    if guest_ip_cap is not None:
        overrides["guest_ip_cap"] = guest_ip_cap
    if user_weekly_quota is not None:
        overrides["user_weekly_quota"] = user_weekly_quota
    if rate_limit_max is not None:
        overrides["rate_limit_max"] = rate_limit_max
    if rate_limit_window_seconds is not None:
        overrides["rate_limit_window_seconds"] = rate_limit_window_seconds
    if daily_server_cap is not None:
        overrides["daily_server_cap"] = daily_server_cap
    if test_mode is not None:
        overrides["test_mode"] = test_mode
    if trust_proxy_headers is not None:
        overrides["trust_proxy_headers"] = trust_proxy_headers

    cfg = base.model_copy(update=overrides) if overrides else base

    service = ClueHunterService(
        settings=cfg,
        store=store,
        sarvam_client=sarvam_client,
        lookup_service=lookup_service,
        live_lookup_service=live_lookup_service,
        byok_client_factory=byok_client_factory,
        google_http_client=google_http_client,
        active_sandbox_runner=active_sandbox_runner,
        opener_http_client=opener_http_client,
        urlscan_http_client=urlscan_http_client,
    )

    secrets_to_scrub = tuple(
        s
        for s in (
            cfg.upload_passcode,
            cfg.basic_auth_password,
            cfg.google_client_secret,
            cfg.opener_token,
            service.server_sarvam.api_key,
        )
        if s and len(s) >= 6
    )
    logger = configure_logger(
        "cluehunter.api",
        level=cfg.log_level,
        json_logs=cfg.json_logs,
        extra_secrets=secrets_to_scrub,
    )

    @asynccontextmanager
    async def _lifespan(_app: FastAPI):
        logger.info("ClueHunter API starting", extra={"event": "startup"})
        if cfg.basic_auth_enabled and len(cfg.basic_auth_password) < MIN_PASSWORD_CHARS:
            logger.warning(
                "CLUEHUNTER_BASIC_AUTH_PASSWORD is short and easy to guess. Use at least %d characters.",
                MIN_PASSWORD_CHARS,
                extra={"event": "weak_password"},
            )
        try:
            yield
        finally:
            service.close()
            logger.info("ClueHunter API stopped", extra={"event": "shutdown"})

    api = FastAPI(
        title=cfg.app_name,
        summary="Passive Indian-language scam campaign investigation API.",
        description=(
            "One scam message in. The whole campaign out.\n\n"
            "ClueHunter ingests Indian-language screenshots, short audio clips, and texts via Sarvam AI, "
            "runs deterministic campaign linking with click-to-inspect evidence, masks all PII publicly, "
            "and exports High-confidence infrastructure via STIX 2.1."
        ),
        version=cfg.app_version,
        openapi_tags=_OPENAPI_TAGS,
        lifespan=_lifespan,
        docs_url=None,  # the built-in pages load scripts from other sites, which our CSP blocks: see api_docs_page
        redoc_url=None,
    )
    api.state.service = service
    api.state.settings = cfg

    # Optional explicit CORS (same-origin by default when CLUEHUNTER_CORS_ORIGINS is empty)
    if cfg.cors_origins:
        api.add_middleware(
            CORSMiddleware,
            allow_origins=cfg.cors_origins,
            allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
            allow_headers=["Content-Type", "X-Demo-Passcode", "X-Sarvam-Api-Key", "X-Device-ID", "X-Check-ID", "X-Request-ID", "If-None-Match"],
            expose_headers=["X-Request-ID", "X-Process-Time-Ms", "ETag", "X-STIX-Version", "X-ClueHunter-Cached"],
        )

    # GZip compression for large JSON/HTML responses (bypasses SSE streams)
    api.add_middleware(_NonSSEGZipMiddleware, minimum_size=1024)
    api.add_middleware(
        BodySizeLimitMiddleware,
        upload_path="/api/analyze",
        max_upload_bytes=max(DOC_AI_MAX_FILE_BYTES, SAARAS_MAX_FILE_BYTES) + _UPLOAD_OVERHEAD_BYTES,
    )

    # ── Request Lifecycle, Observability & Security Headers Middleware ────────

    _BASIC_AUTH_EXEMPT_PATHS = frozenset({"/health", "/ready"})

    def _is_forged_by_another_site(request: Request) -> bool:
        """True when a browser says another website sent this. Browsers attach Basic Auth to such requests too."""
        if request.method in {"GET", "HEAD", "OPTIONS"} and request.url.path != "/api/hunt/stream":
            return False
        origin = request.headers.get("origin", "").rstrip("/").lower()
        if origin and ("*" in cfg.cors_origins or origin in {o.rstrip("/").lower() for o in cfg.cors_origins}):
            return False
        sent_from = request.headers.get("sec-fetch-site")
        if sent_from:
            return sent_from not in {"same-origin", "none"}
        return bool(origin) and origin.split("://", 1)[-1] != request.headers.get("host", "").lower()

    def _refuse(request: Request, *, event: str, **error: Any) -> JSONResponse:
        """Answer without running the route, and leave a trace in the log and metrics."""
        service.metrics.record_http(error["status_code"])
        logger.warning(
            error["message"],
            extra={
                "event": event,
                "request_id": _request_id(request),
                "method": request.method,
                "path": request.url.path,
                "status": error["status_code"],
                "client_ip": _client_ip(request),
            },
        )
        return _build_error_response(request_id=_request_id(request), **error)

    async def _slow_slot() -> AsyncIterator[None]:
        yield

    # Routes that wait on the AI or on lookups share these slots and queue for them. A slot is taken after the upload
    # has arrived and given back before the reply is sent, so slow senders, slow readers and paused hunts hold none.
    waits_on_others = [Depends(_slow_slot, scope="function", max_concurrency=MAX_SLOW_REQUESTS)]

    @api.middleware("http")
    async def _request_lifecycle_middleware(request: Request, call_next):
        incoming_rid = (request.headers.get("x-request-id") or "").strip()
        rid = incoming_rid if _REQUEST_ID_SAFE_RE.match(incoming_rid) else uuid.uuid4().hex[:16]
        request.state.request_id = rid
        request.state.basic_auth_ok = False
        t0 = time.perf_counter()

        if _is_forged_by_another_site(request):
            return _refuse(
                request,
                event="cross_site_blocked",
                status_code=403,
                code="CROSS_SITE_BLOCKED",
                message="This request came from another website.",
            )

        # Optional HTTP Basic Auth gate for local / private self-hosted deployments
        if cfg.basic_auth_enabled and request.url.path not in _BASIC_AUTH_EXEMPT_PATHS and request.method != "OPTIONS":
            given = request.headers.get("authorization")
            who = (_client_ip(request), _connection_ip(request))
            wait = service.login_throttle.retry_after(*who) if given else None
            if wait is not None:
                return _refuse(
                    request,
                    event="login_blocked",
                    status_code=429,
                    code="RATE_LIMITED",
                    message="Too many wrong passwords. Please wait and try again.",
                    headers={"Retry-After": str(wait)},
                )
            ok = verify_basic_auth_header(
                given,
                expected_username=cfg.basic_auth_username,
                expected_password=cfg.basic_auth_password,
            )
            if not ok:
                if given:
                    service.login_throttle.record_failure(*who)
                return _refuse(
                    request,
                    event="login_failed" if given else "login_required",
                    status_code=401,
                    code="BASIC_AUTH_REQUIRED",
                    message="Basic authentication required.",
                    headers={"WWW-Authenticate": 'Basic realm="ClueHunter", charset="UTF-8"'},
                )
            request.state.basic_auth_ok = True

        try:
            response = await call_next(request)
        except Exception:
            duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            service.metrics.record_http(500)
            logger.exception(
                "Unhandled exception during request",
                extra={
                    "event": "unhandled_error",
                    "request_id": rid,
                    "method": request.method,
                    "path": request.url.path,
                    "status": 500,
                    "duration_ms": duration_ms,
                    "client_ip": _client_ip(request),
                },
            )
            resp = _build_error_response(
                status_code=500,
                code="INTERNAL_ERROR",
                message="Internal server error.",
                request_id=rid,
            )
            resp.headers["X-Process-Time-Ms"] = f"{duration_ms:.2f}"
            return resp

        duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        # Asked for every second during a check, so it would drown the log and the request count
        is_routine = request.url.path == "/api/progress" and response.status_code == 200
        if not is_routine:
            service.metrics.record_http(response.status_code)
        _apply_security_headers(response, request_id=rid, duration_ms=duration_ms)
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")  # replies can hold private messages
        if _is_https(request):
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
        if is_routine:
            return response
        logger.info(
            "HTTP request completed",
            extra={
                "event": "http_request",
                "request_id": rid,
                "method": request.method,
                "path": request.url.path,
                "status": response.status_code,
                "duration_ms": duration_ms,
                "client_ip": _client_ip(request),
            },
        )
        return response

    # ── Uniform Global Exception Handlers ─────────────────────────────────────

    @api.exception_handler(ServiceError)
    async def _handle_service_error(request: Request, exc: ServiceError):
        return _build_error_response(
            status_code=exc.status_code,
            code=exc.code,
            message=exc.message,
            request_id=_request_id(request),
            headers=exc.headers,
        )

    @api.exception_handler(AuthServiceError)
    async def _handle_auth_error(request: Request, exc: AuthServiceError):
        return _build_error_response(
            status_code=exc.status_code,
            code=exc.code,
            message=exc.message,
            request_id=_request_id(request),
        )

    @api.exception_handler(StarletteHTTPException)
    async def _handle_http_exception(request: Request, exc: StarletteHTTPException):
        code_map = {
            400: "BAD_REQUEST",
            401: "UNAUTHORIZED",
            403: "FORBIDDEN",
            404: "NOT_FOUND",
            405: "METHOD_NOT_ALLOWED",
            413: "PAYLOAD_TOO_LARGE",
            429: "RATE_LIMITED",
            502: "UPSTREAM_ERROR",
            503: "SERVICE_UNAVAILABLE",
        }
        msg = exc.detail if isinstance(exc.detail, str) else str(exc.detail)
        return _build_error_response(
            status_code=exc.status_code,
            code=code_map.get(exc.status_code, f"HTTP_{exc.status_code}"),
            message=msg,
            request_id=_request_id(request),
            headers=dict(exc.headers) if exc.headers else None,
        )

    @api.exception_handler(RequestValidationError)
    async def _handle_validation_error(request: Request, exc: RequestValidationError):
        parts = []
        for err in exc.errors()[:5]:
            loc = ".".join(str(x) for x in err.get("loc", []) if x != "body")
            msg = err.get("msg", "invalid value")
            parts.append(f"{loc}: {msg}" if loc else msg)
        summary = "; ".join(parts) or "Request validation failed."
        return _build_error_response(
            status_code=422,
            code="VALIDATION_ERROR",
            message=summary,
            request_id=_request_id(request),
        )

    def _client_ip(request: Request) -> str:
        return extract_client_ip(
            request, trust_proxy_headers=cfg.trust_proxy_headers, proxy_hops=cfg.trusted_proxy_hops
        )

    def _connection_ip(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    def _is_https(request: Request) -> bool:
        if cfg.cookie_secure:
            return True
        if cfg.trust_proxy_headers and request.headers.get("x-forwarded-proto", "").strip().lower() == "https":
            return True
        return request.url.scheme == "https"

    def _set_session_cookie(response: Response, token: str, request: Request) -> None:
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=token,
            max_age=cfg.session_ttl_days * 86_400,
            httponly=True,
            samesite="lax",
            secure=_is_https(request),
            path="/",
        )

    def _current_user(request: Request) -> UserOut | None:
        return service.auth.resolve_session_user(request.cookies.get(SESSION_COOKIE_NAME))

    def _effective_device_id(request: Request, header_device_id: str | None) -> str | None:
        # Prefer server-issued HttpOnly device cookie so clearing localStorage cannot reset guest count
        cookie_dev = service.auth.normalize_device_id(request.cookies.get(DEVICE_COOKIE_NAME))
        if cookie_dev:
            return cookie_dev
        return service.auth.normalize_device_id(header_device_id)

    def _viewer(request: Request, header_device_id: str | None) -> Viewer:
        return service.viewer_for(
            user=_current_user(request),
            device_id=_effective_device_id(request, header_device_id),
            sees_all=bool(getattr(request.state, "basic_auth_ok", False)),
        )

    def _reviewer(request: Request) -> str:
        """Who is deciding what goes into the public feed. Refuses everybody else."""
        if getattr(request.state, "basic_auth_ok", False):
            return "operator"
        user = _current_user(request)
        if user is None:
            raise AuthServiceError("Sign in with Google to review reports.", status_code=401, code="UNAUTHORIZED")
        if not service.is_reviewer(user):
            raise ForbiddenError("Only this site's reviewer can do this.")
        return user.id

    # ── Google-Only Account & Session Routes ──────────────────────────────────

    @api.get(
        "/api/auth/me",
        response_model=AuthStateResponse,
        tags=["Account"],
        summary="Current Google session, saved view mode, guest (3/device) & weekly Google (15/week) quota",
    )
    def api_auth_me(
        request: Request,
        x_device_id: str | None = Header(default=None),
    ) -> AuthStateResponse:
        auth = service.auth.get_auth_state(
            request.cookies.get(SESSION_COOKIE_NAME),
            client_ip=_client_ip(request),
            device_id=_effective_device_id(request, x_device_id),
        )
        operator = bool(getattr(request.state, "basic_auth_ok", False))
        return auth.model_copy(update={"can_review": operator or service.is_reviewer(auth.user)})

    @api.get(
        "/api/auth/google/start",
        tags=["Account"],
        summary="Begin Google OAuth 2.0 + PKCE sign-in / sign-up",
    )
    def api_auth_google_start(request: Request):
        callback_url = str(request.url_for("api_auth_google_callback"))
        if _is_https(request) and callback_url.startswith("http://"):
            callback_url = "https://" + callback_url[len("http://") :]
        try:
            auth_url, oauth_state = service.auth.start_google_oauth(callback_url=callback_url)
        except AuthServiceError as exc:
            accept = request.headers.get("accept", "")
            if "application/json" in accept and "text/html" not in accept:
                raise
            return RedirectResponse(url="/?auth_error=google_not_configured", status_code=302)
        resp = RedirectResponse(url=auth_url, status_code=302)
        resp.set_cookie(
            key=OAUTH_STATE_COOKIE_NAME,
            value=oauth_state,
            max_age=600,
            httponly=True,
            samesite="lax",
            secure=_is_https(request),
            path="/api/auth/google",
        )
        return resp

    @api.get(
        "/api/auth/google/callback",
        name="api_auth_google_callback",
        tags=["Account"],
        summary="Complete Google OAuth 2.0 + PKCE callback and issue HttpOnly session cookie",
    )
    def api_auth_google_callback(
        request: Request,
        code: str | None = Query(default=None),
        state: str | None = Query(default=None),
        error: str | None = Query(default=None),
    ):
        if error:
            return RedirectResponse(url="/?auth_error=cancelled", status_code=302)
        if not code or not state:
            return RedirectResponse(url="/?auth_error=missing_params", status_code=302)
        try:
            _, session_token = service.auth.complete_google_oauth(
                code=code, state=state, browser_state=request.cookies.get(OAUTH_STATE_COOKIE_NAME)
            )
        except AuthServiceError as exc:
            accept = request.headers.get("accept", "")
            if "application/json" in accept and "text/html" not in accept:
                raise
            return RedirectResponse(url=f"/?auth_error={exc.code.lower()}", status_code=302)

        resp = RedirectResponse(url="/", status_code=302)
        _set_session_cookie(resp, session_token, request)
        resp.delete_cookie(key=OAUTH_STATE_COOKIE_NAME, path="/api/auth/google")
        return resp

    @api.post(
        "/api/auth/logout",
        tags=["Account"],
        summary="Revoke server session and clear HttpOnly session cookie",
    )
    def api_auth_logout(request: Request) -> JSONResponse:
        service.auth.logout(request.cookies.get(SESSION_COOKIE_NAME))
        resp = JSONResponse(content={"ok": True})
        resp.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
        return resp

    @api.patch(
        "/api/auth/preferences",
        response_model=UserOut,
        tags=["Account"],
        summary="Save user's preferred view mode ('simple' or 'advanced')",
        responses={401: _COMMON_ERROR_RESPONSES[401]},
    )
    def api_auth_preferences(body: PreferencesRequest, request: Request) -> UserOut:
        user = _current_user(request)
        if user is None:
            raise AuthServiceError("Sign in with Google to save view preferences.", status_code=401, code="UNAUTHORIZED")
        return service.auth.update_preferences(user_id=user.id, preferred_view=body.preferred_view)

    @api.get(
        "/api/auth/history",
        response_model=UserHistoryResponse,
        tags=["Account"],
        summary="List masked summaries of messages submitted by the signed-in user",
        responses={401: _COMMON_ERROR_RESPONSES[401]},
    )
    def api_auth_history(request: Request) -> UserHistoryResponse:
        user = _current_user(request)
        if user is None:
            raise AuthServiceError("Sign in with Google to view your history.", status_code=401, code="UNAUTHORIZED")
        return service.get_user_history(user.id)

    # ── System & Static Routes ────────────────────────────────────────────────

    @api.get("/", response_class=HTMLResponse, tags=["System"], include_in_schema=False)
    def index_page():
        index_file = cfg.web_dir / "index.html"
        if index_file.is_file():
            return FileResponse(
                index_file, media_type="text/html; charset=utf-8", headers={"Cache-Control": "no-cache"}
            )
        return HTMLResponse(_fallback_index_html(), status_code=200)

    @api.get("/docs", tags=["System"], include_in_schema=False)
    def api_docs_page():
        page = cfg.web_dir / "api-docs.html"
        if not page.is_file():
            raise HTTPException(status_code=404, detail="API page not found.")
        return FileResponse(page, media_type="text/html; charset=utf-8", headers={"Cache-Control": "no-cache"})

    @api.get("/static/{asset_path:path}", tags=["System"], include_in_schema=False)
    def serve_static_asset(asset_path: str, if_none_match: str | None = Header(default=None)):
        if ".." in asset_path or asset_path.startswith("/"):
            raise HTTPException(status_code=404, detail="Static asset not found.")
        base_dir = cfg.web_dir.resolve()
        try:
            candidate = (base_dir / asset_path).resolve()
            found = candidate.is_relative_to(base_dir) and candidate.is_file()
        except (OSError, ValueError):  # null bytes, or a name longer than the disk allows
            found = False
        if not found:
            raise HTTPException(status_code=404, detail="Static asset not found.")
        # File names carry no version, so browsers must revalidate or a deploy would mix new HTML with old JS
        resp = FileResponse(candidate, headers={"Cache-Control": "no-cache"}, stat_result=candidate.stat())
        if _etag_matches(if_none_match, resp.headers["etag"]):
            return Response(status_code=304, headers={"ETag": resp.headers["etag"], "Cache-Control": "no-cache"})
        return resp

    @api.get("/media/{filename}", tags=["System"], include_in_schema=False)
    def serve_sample_media(filename: str):
        if not ALLOWED_MEDIA_FILENAME_RE.match(filename):
            raise HTTPException(status_code=404, detail="Media file not found.")
        base_dir = cfg.samples_dir.resolve()
        candidate = (base_dir / filename).resolve()
        if not candidate.is_file() or candidate.parent != base_dir:
            raise HTTPException(status_code=404, detail="Media file not found.")
        media_type = "image/png" if filename.endswith(".png") else "audio/wav"
        return FileResponse(candidate, media_type=media_type, headers={"Cache-Control": "public, max-age=3600"})

    @api.get("/health", response_model=HealthResponse, tags=["System"], summary="Liveness probe")
    def health_check() -> HealthResponse:
        return service.health()

    @api.get(
        "/ready",
        response_model=ReadinessResponse,
        tags=["System"],
        summary="Readiness probe (verifies SQLite connectivity)",
        responses={503: {"model": ReadinessResponse, "description": "SQLite store unavailable"}},
    )
    def readiness_check() -> Response:
        probe = service.readiness()
        status = 200 if probe.sqlite_ok else 503
        return JSONResponse(status_code=status, content=probe.model_dump())

    @api.get(
        "/api/metrics",
        response_model=MetricsResponse,
        tags=["System"],
        summary="Non-PII operational telemetry",
    )
    def api_metrics() -> MetricsResponse:
        return MetricsResponse(**service.metrics.snapshot(service.limiter))

    # ── Investigation & Graph Routes ──────────────────────────────────────────

    @api.get(
        "/api/overview",
        response_model=OverviewResponse,
        tags=["Investigation"],
        summary="App metadata, Sarvam product inventory, 10 Indian languages, and eval/benchmark reports",
    )
    def api_overview() -> OverviewResponse:
        return service.overview()

    @api.get(
        "/api/graph",
        response_model=GraphResponse,
        tags=["Investigation"],
        summary="Deterministic campaign graph with masked PII and ETag support",
        responses={304: {"description": "Not Modified (ETag matched)"}, 400: _COMMON_ERROR_RESPONSES[400]},
    )
    def api_graph(
        request: Request,
        language: str | None = Query(default=None),
        source_type: str | None = Query(default=None),
        confidence: str | None = Query(default=None),
        campaign_id: str | None = Query(default=None),
        if_none_match: str | None = Header(default=None),
        x_device_id: str | None = Header(default=None),
    ) -> Response:
        graph_data, etag = service.get_graph(
            language=language,
            source_type=source_type,
            confidence=confidence,
            campaign_id=campaign_id,
            viewer=_viewer(request, x_device_id),
        )
        headers = {"ETag": etag, "Cache-Control": "private, no-cache"}
        if _etag_matches(if_none_match, etag):
            return Response(status_code=304, headers=headers)
        return JSONResponse(content=graph_data.model_dump(), headers=headers)

    @api.get(
        "/api/messages/{record_id}",
        response_model=MessageDetailResponse,
        tags=["Investigation"],
        summary="Masked evidence, OCR/ASR text, media URL, cached link analyses, and links for one message",
        responses={404: _COMMON_ERROR_RESPONSES[404]},
    )
    def api_get_message(
        record_id: str, request: Request, x_device_id: str | None = Header(default=None)
    ) -> MessageDetailResponse:
        return service.get_message_detail(record_id, viewer=_viewer(request, x_device_id))

    @api.delete(
        "/api/messages/{record_id}",
        response_model=DeleteResponse,
        tags=["Investigation"],
        summary="Delete a message you submitted, including its extracted text",
        responses={403: _COMMON_ERROR_RESPONSES[403], 404: _COMMON_ERROR_RESPONSES[404]},
    )
    def api_delete_message(
        record_id: str, request: Request, x_device_id: str | None = Header(default=None)
    ) -> DeleteResponse:
        return service.delete_submission(record_id, viewer=_viewer(request, x_device_id))

    @api.post(
        "/api/messages/{record_id}/analyze-links",
        dependencies=waits_on_others,
        response_model=MessageLinkAnalysisResponse,
        tags=["Investigation"],
        summary="Analyze any unanalyzed links on an existing message in sandbox mode (cached in SQLite)",
        responses=_COMMON_ERROR_RESPONSES,
    )
    def api_analyze_message_links(
        record_id: str,
        request: Request,
        body: MessageLinkAnalyzeRequest | None = None,
        x_sarvam_api_key: str | None = Header(default=None),
        x_demo_passcode: str | None = Header(default=None),
        x_device_id: str | None = Header(default=None),
    ) -> MessageLinkAnalysisResponse:
        return service.analyze_message_links(
            record_id,
            client_ip=_client_ip(request),
            force_refresh=bool(body.force_refresh) if body is not None else False,
            byok_key=x_sarvam_api_key,
            demo_passcode=x_demo_passcode,
            viewer=_viewer(request, x_device_id),
        )

    @api.post(
        "/api/links/analyze",
        dependencies=waits_on_others,
        response_model=LinkAnalysisOut,
        tags=["Reports & Feeds"],
        summary="Run hybrid sandbox + Sarvam-105B AI safety analysis on any URL or domain",
        responses=_COMMON_ERROR_RESPONSES,
    )
    def api_analyze_single_link(
        body: LinkAnalyzeRequest,
        request: Request,
        x_sarvam_api_key: str | None = Header(default=None),
        x_demo_passcode: str | None = Header(default=None),
    ) -> LinkAnalysisOut:
        return service.analyze_single_link(
            url=body.url,
            client_ip=_client_ip(request),
            force_refresh=body.force_refresh,
            byok_key=x_sarvam_api_key,
            demo_passcode=x_demo_passcode,
        )

    @api.get(
        "/api/check-hash/{sha256}",
        response_model=HashCheckResponse,
        tags=["Investigation"],
        summary="VirusTotal-style zero-byte SHA-256 deduplication pre-check (<5ms, ₹0)",
        responses={400: _COMMON_ERROR_RESPONSES[400]},
    )
    def api_check_hash(
        sha256: str, request: Request, x_device_id: str | None = Header(default=None)
    ) -> HashCheckResponse:
        return service.check_hash(sha256, viewer=_viewer(request, x_device_id))

    # ── Hunt Agent & SSE Streaming Routes ─────────────────────────────────────

    @api.post(
        "/api/hunt",
        dependencies=waits_on_others,
        response_model=HuntResponse,
        tags=["Hunt Agent"],
        summary="Run or replay the 8-step read-only passive Hunt Agent from a seed message",
        responses=_COMMON_ERROR_RESPONSES,
    )
    def api_hunt(
        body: HuntRequest,
        request: Request,
        x_sarvam_api_key: str | None = Header(default=None),
        x_demo_passcode: str | None = Header(default=None),
        x_device_id: str | None = Header(default=None),
    ) -> HuntResponse:
        return service.resolve_hunt(
            body.seed_id.strip(),
            client_ip=_client_ip(request),
            live_lookups=body.live_lookups,
            force_live=body.force_live,
            byok_key=x_sarvam_api_key,
            demo_passcode=x_demo_passcode,
            viewer=_viewer(request, x_device_id),
        )

    @api.get(
        "/api/hunt/stream",
        dependencies=waits_on_others,
        tags=["Hunt Agent"],
        summary="Server-Sent Events stream of Hunt Agent steps, discovered edges, and final summary",
        responses=_COMMON_ERROR_RESPONSES,
    )
    def api_hunt_stream(
        request: Request,
        seed: str = Query(..., min_length=1, max_length=64),
        delay_ms: int = Query(default=180, ge=0, le=1000),
        live_lookups: bool = Query(default=False),
        x_sarvam_api_key: str | None = Header(default=None),
        x_demo_passcode: str | None = Header(default=None),
        x_device_id: str | None = Header(default=None),
    ) -> StreamingResponse:
        hunt_data = service.resolve_hunt(
            seed.strip(),
            client_ip=_client_ip(request),
            live_lookups=live_lookups,
            force_live=False,
            byok_key=x_sarvam_api_key,
            demo_passcode=x_demo_passcode,
            viewer=_viewer(request, x_device_id),
        )
        dumped = hunt_data.model_dump()

        def _sse_pack(event_name: str, payload: dict[str, Any]) -> str:
            return f"event: {event_name}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n"

        # Async, so hundreds of open hunts pause without occupying the worker threads other visitors need
        async def _event_stream() -> AsyncIterator[str]:
            yield _sse_pack(
                "start",
                {
                    "seed_id": dumped["seed_id"],
                    "total_steps": dumped["total_steps"],
                    "cached_demo": dumped["cached_demo"],
                },
            )
            pause = delay_ms / 1000.0
            for step in dumped["steps"]:
                if pause > 0:
                    await asyncio.sleep(pause)
                yield _sse_pack("step", step)

            for edge in dumped["edges"]:
                yield _sse_pack("edge", edge)

            yield _sse_pack(
                "done",
                {
                    "seed_id": dumped["seed_id"],
                    "total_steps": dumped["total_steps"],
                    "stopped_reason": dumped["stopped_reason"],
                    "blocked_actions": dumped["blocked_actions"],
                    "safety_fallback_applied": dumped["safety_fallback_applied"],
                    "discovered_ids": dumped["discovered_ids"],
                    "linked_campaign_id": dumped["linked_campaign_id"],
                    "linked_member_ids": dumped["linked_member_ids"],
                    "confidence": dumped["confidence"],
                    "possible": dumped["possible"],
                    "summary": dumped["summary"],
                    "cached_demo": dumped["cached_demo"],
                },
            )

        return StreamingResponse(
            _event_stream(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
                "Content-Encoding": "identity",
            },
        )

    # ── Reports, Bulbul Audio, STIX 2.1 Feed & Passive Domain Lookup ──────────

    @api.post(
        "/api/report/warning",
        dependencies=waits_on_others,
        response_model=WarningResponse,
        tags=["Reports & Feeds"],
        summary="Translated campaign alert (10 Indian languages) + copyable masked 1930 packet",
        responses=_COMMON_ERROR_RESPONSES,
    )
    def api_report_warning(
        body: WarningRequest,
        request: Request,
        x_sarvam_api_key: str | None = Header(default=None),
        x_demo_passcode: str | None = Header(default=None),
    ) -> WarningResponse:
        return service.build_warning_report(
            campaign_id=body.campaign_id,
            language=body.language,
            client_ip=_client_ip(request),
            byok_key=x_sarvam_api_key,
            demo_passcode=x_demo_passcode,
        )

    @api.post(
        "/api/report/speak",
        dependencies=waits_on_others,
        tags=["Reports & Feeds"],
        summary="Synthesize spoken campaign alert (audio/wav) via Sarvam Bulbul v4 Flash",
        responses={200: {"content": {"audio/wav": {}}}, **_COMMON_ERROR_RESPONSES},
    )
    def api_report_speak(
        body: SpeakRequest,
        request: Request,
        x_sarvam_api_key: str | None = Header(default=None),
        x_demo_passcode: str | None = Header(default=None),
    ) -> Response:
        audio_bytes, camp_id, norm_lang, cached = service.synthesize_warning_speech(
            campaign_id=body.campaign_id,
            language=body.language,
            speaker=body.speaker,
            client_ip=_client_ip(request),
            byok_key=x_sarvam_api_key,
            demo_passcode=x_demo_passcode,
        )
        return Response(
            content=audio_bytes,
            media_type="audio/wav",
            headers={
                "Content-Disposition": f'inline; filename="cluehunter_{camp_id}_{norm_lang}.wav"',
                "X-ClueHunter-Cached": str(cached).lower(),
                "Cache-Control": "public, max-age=3600",
            },
        )

    @api.get(
        "/api/review/sites",
        response_model=ReviewListResponse,
        tags=["Reports & Feeds"],
        summary="Reported websites waiting for a decision (reviewer only)",
        responses={401: _COMMON_ERROR_RESPONSES[401], 403: _COMMON_ERROR_RESPONSES[403]},
    )
    def api_review_sites(request: Request, x_device_id: str | None = Header(default=None)) -> ReviewListResponse:
        _reviewer(request)
        return service.list_review_sites(viewer=_viewer(request, x_device_id))

    @api.post(
        "/api/review/sites",
        response_model=ReviewListResponse,
        tags=["Reports & Feeds"],
        summary="Publish a reported website in the feed, reject it, or undo that (reviewer only)",
        responses=_COMMON_ERROR_RESPONSES,
    )
    def api_review_decide(
        body: ReviewDecisionRequest, request: Request, x_device_id: str | None = Header(default=None)
    ) -> ReviewListResponse:
        service.review_site(site=body.site, decision=body.decision, reviewer=_reviewer(request))
        return service.list_review_sites(viewer=_viewer(request, x_device_id))

    @api.post(
        "/api/review/sites/check",
        response_model=ReviewListResponse,
        tags=["Reports & Feeds"],
        summary="Check a reported website again (reviewer only)",
        dependencies=waits_on_others,
        responses=_COMMON_ERROR_RESPONSES,
    )
    def api_review_check(
        body: ReviewSiteRequest, request: Request, x_device_id: str | None = Header(default=None)
    ) -> ReviewListResponse:
        _reviewer(request)
        service.recheck_site(site=body.site, client_ip=_client_ip(request))
        return service.list_review_sites(viewer=_viewer(request, x_device_id))

    @api.get(
        "/api/feed/stix.json",
        tags=["Reports & Feeds"],
        summary="Read-only STIX 2.1 threat feed (TLP:CLEAR, High-confidence infrastructure only, zero PII)",
        responses={304: {"description": "Not Modified (ETag matched)"}},
    )
    def api_stix_feed(if_none_match: str | None = Header(default=None)) -> Response:
        bundle, etag = service.get_stix_bundle()
        headers = {
            "X-STIX-Version": "2.1",
            "ETag": etag,
            "Cache-Control": "public, max-age=60",
        }
        if _etag_matches(if_none_match, etag):
            return Response(status_code=304, headers=headers)
        return JSONResponse(content=bundle, headers=headers)

    @api.get(
        "/api/tricks/{trick}/news",
        dependencies=waits_on_others,
        response_model=TrickNewsResponse,
        tags=["Reports & Feeds"],
        summary="Recent news about one of the known scams, searched with fixed words and never with a person's message",
        responses=_COMMON_ERROR_RESPONSES,
    )
    def api_trick_news(trick: str) -> TrickNewsResponse:
        return service.trick_news(trick)

    @api.post(
        "/api/lookup/passive",
        dependencies=waits_on_others,
        response_model=PassiveLookupResponse,
        tags=["Reports & Feeds"],
        summary="Passive RDAP + Certificate Transparency lookup for a single public domain (SSRF-validated)",
        responses=_COMMON_ERROR_RESPONSES,
    )
    def api_passive_lookup(body: PassiveLookupRequest, request: Request) -> PassiveLookupResponse:
        return service.passive_domain_lookup(domain=body.domain, client_ip=_client_ip(request))

    # ── Live Multimodal Ingestion ─────────────────────────────────────────────

    @api.get(
        "/api/progress",
        response_model=CheckProgressResponse,
        tags=["Ingestion"],
        summary="What a running check has finished so far, for whoever started it with the same X-Check-ID",
    )
    async def api_progress(x_check_id: str | None = Header(default=None)) -> CheckProgressResponse:
        return CheckProgressResponse(**service.progress.snapshot(x_check_id))

    @api.post(
        "/api/analyze",
        dependencies=waits_on_others,
        response_model=AnalyzeResponse,
        tags=["Ingestion"],
        summary="Live multimodal submission (text, screenshot, <=30s audio) with 2-tier SHA-256 dedup & BYOK",
        responses={413: {"model": ErrorResponse, "description": "Payload too large"}, **_COMMON_ERROR_RESPONSES},
    )
    def api_analyze(
        request: Request,
        response: Response,
        consent: bool = Form(default=False),
        source_type: str = Form(default="text"),
        language: str = Form(default="unknown"),
        text: str | None = Form(default=None),
        image_width: int | None = Form(default=None),
        file: UploadFile | None = File(default=None),
        x_sarvam_api_key: str | None = Header(default=None),
        x_demo_passcode: str | None = Header(default=None),
        x_device_id: str | None = Header(default=None),
        x_check_id: str | None = Header(default=None),
    ) -> AnalyzeResponse:
        upload_filename: str | None = None
        upload_bytes: bytes | None = None
        upload_exceeded = False

        if file is not None:
            upload_filename = file.filename or "upload"
            max_cap = DOC_AI_MAX_FILE_BYTES if source_type.strip().lower() == "screenshot" else SAARAS_MAX_FILE_BYTES
            chunk = file.file.read(max_cap + 1)
            if len(chunk) > max_cap:
                upload_exceeded = True
                upload_bytes = chunk[:max_cap]
            else:
                upload_bytes = chunk

        effective_dev = _effective_device_id(request, x_device_id)
        progress = service.progress.open(x_check_id)
        try:
            result = service.analyze_submission(
                consent=consent,
                source_type=source_type,
                language=language,
                text=text,
                image_width=image_width,
                upload_filename=upload_filename,
                upload_bytes=upload_bytes,
                upload_exceeded_limit=upload_exceeded,
                client_ip=_client_ip(request),
                byok_key=x_sarvam_api_key,
                demo_passcode=x_demo_passcode,
                session_user=_current_user(request),
                device_id=effective_dev,
                basic_auth_ok=bool(getattr(request.state, "basic_auth_ok", False)),
                connection_ip=_connection_ip(request),
                progress=progress,
            )
        finally:
            service.progress.close(x_check_id, progress)
        # Anchor device ID in HttpOnly cookie so clearing browser localStorage neither resets the guest allowance
        # nor locks people out of their own submissions (EventSource cannot send X-Device-ID at all)
        if effective_dev and not request.cookies.get(DEVICE_COOKIE_NAME):
            response.set_cookie(
                key=DEVICE_COOKIE_NAME,
                value=effective_dev,
                max_age=365 * 86_400,
                httponly=True,
                samesite="lax",
                secure=_is_https(request),
                path="/",
            )
        return result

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
