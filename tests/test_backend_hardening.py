"""Production backend hardening tests: config, magic bytes, error envelopes, ETag, GZip, logging, metrics, N+1."""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.config import Settings
from app.main import create_app
from app.models import Cue, Indicator, MessageRecord
from app.sarvam import SarvamClient
from app.security import JsonLogFormatter, RateLimiter, redact_secrets, validate_magic_bytes
from app.stix import TLP_CLEAR_MARKING_ID
from app.storage import ClueStore


def _mock_sarvam(tmp_path: Path, calls: list[str] | None = None) -> SarvamClient:
    log = calls if calls is not None else []

    def _handler(request: httpx.Request) -> httpx.Response:
        log.append(request.url.path)
        if request.url.path == "/v2/chat/completions":
            return httpx.Response(
                200,
                json={"choices": [{"message": {"content": '{"cues": []}'}, "finish_reason": "stop"}]},
            )
        return httpx.Response(200, json={})

    return SarvamClient(
        api_key="sk_live_super_secret_key_999",
        cache_dir=tmp_path / "cache",
        http_client=httpx.Client(transport=httpx.MockTransport(_handler)),
    )


def test_settings_env_loading_and_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CLUEHUNTER_UPLOAD_PASSCODE", "  pass-123  ")
    monkeypatch.setenv("CLUEHUNTER_RATE_LIMIT_MAX", "25")
    monkeypatch.setenv("CLUEHUNTER_TRUST_PROXY_HEADERS", "false")
    monkeypatch.setenv("CLUEHUNTER_CORS_ORIGINS", "https://a.example, https://b.example")
    monkeypatch.setenv("CLUEHUNTER_LOG_LEVEL", "not_a_level")

    cfg = Settings.from_env()
    assert cfg.upload_passcode == "pass-123"
    assert cfg.rate_limit_max == 25
    assert cfg.trust_proxy_headers is False
    assert cfg.cors_origins == ["https://a.example", "https://b.example"]
    assert cfg.log_level == "INFO"

    with pytest.raises(ValidationError):
        Settings(rate_limit_max=0)


def test_magic_byte_validation_blocks_disguised_uploads_before_sarvam(tmp_path: Path) -> None:
    # Valid signatures pass
    validate_magic_bytes(b"\x89PNG\r\n\x1a\nrest", ".png")
    validate_magic_bytes(b"\xff\xd8\xff\xe0jpeg", ".jpg")
    validate_magic_bytes(b"%PDF-1.7\n", ".pdf")
    validate_magic_bytes(b"RIFF\x24\x00\x00\x00WAVEfmt ", ".wav")
    validate_magic_bytes(b"ID3\x03\x00mp3", ".mp3")
    validate_magic_bytes(b"\xff\xfb\x90\x00mp3frame", ".mp3")
    validate_magic_bytes(b"OggS\x00\x02opus", ".ogg")
    validate_magic_bytes(b"fLaC\x00\x00", ".flac")
    validate_magic_bytes(b"\x00\x00\x00\x20ftypM4A ", ".m4a")
    validate_magic_bytes(b"\x1a\x45\xdf\xa3webm", ".webm")

    # End-to-end HTTP test: disguised HTML/EXE renamed to .png/.wav rejected BEFORE Sarvam
    calls: list[str] = []
    app = create_app(
        store=ClueStore(":memory:"),
        sarvam_client=_mock_sarvam(tmp_path, calls),
        upload_passcode="pass-123",
    )
    client = TestClient(app)
    headers = {"X-Demo-Passcode": "pass-123"}

    for fname, body, src_type in (
        ("evil.png", b"<html><script>alert(1)</script></html>", "screenshot"),
        ("malware.jpg", b"\x7fELF\x02\x01\x01\x00binary", "screenshot"),
        ("fake.pdf", b"MZ\x90\x00windows-exe", "screenshot"),
        ("not_audio.wav", b"plain text pretending to be wav", "audio"),
    ):
        resp = client.post(
            "/api/analyze",
            data={"consent": "true", "source_type": src_type},
            files={"file": (fname, body, "application/octet-stream")},
            headers=headers,
        )
        assert resp.status_code == 400, f"Expected 400 for disguised {fname}, got {resp.status_code}"
        err = resp.json()
        assert err["error"]["code"] == "INVALID_FILE_SIGNATURE"
        assert err["error"]["request_id"]
    assert calls == []


def test_uniform_error_envelope_request_id_and_unhandled_500_redaction(tmp_path: Path) -> None:
    app = create_app(store=ClueStore(":memory:"), sarvam_client=_mock_sarvam(tmp_path))

    @app.get("/_test_boom")
    def _boom():
        raise RuntimeError("secret_internal_db_path=/var/lib/cluehunter/private.key")

    client = TestClient(app, raise_server_exceptions=False)

    # 1. Valid client X-Request-ID is propagated on 404
    r404 = client.get("/api/messages/NO-SUCH", headers={"X-Request-ID": "trace-req-42"})
    assert r404.status_code == 404
    assert r404.headers["x-request-id"] == "trace-req-42"
    assert "x-process-time-ms" in r404.headers
    assert r404.json()["error"]["code"] == "NOT_FOUND"
    assert r404.json()["error"]["request_id"] == "trace-req-42"

    # 2. Malicious X-Request-ID with newlines/spaces is replaced
    r400 = client.get("/api/check-hash/bad", headers={"X-Request-ID": "evil\ninjected header"})
    assert r400.status_code == 400
    assert r400.headers["x-request-id"] != "evil\ninjected header"
    assert len(r400.headers["x-request-id"]) == 16
    assert r400.json()["error"]["code"] == "VALIDATION_ERROR"

    # 3. Pydantic 422 uses uniform ErrorResponse envelope
    r422 = client.post("/api/hunt", json={})
    assert r422.status_code == 422
    assert r422.json()["error"]["code"] == "VALIDATION_ERROR"
    assert "seed_id" in r422.json()["detail"]

    # 4. Unhandled 500 never leaks traceback or internal paths
    r500 = client.get("/_test_boom")
    assert r500.status_code == 500
    assert r500.headers["x-frame-options"] == "DENY"
    assert r500.json()["error"]["code"] == "INTERNAL_ERROR"
    assert "secret_internal_db_path" not in r500.text
    assert "RuntimeError" not in r500.text


def test_secret_redaction_and_json_log_formatter() -> None:
    raw = (
        "Failed with api-subscription-key=abc123456789 "
        "X-Sarvam-Api-Key: userkey_secret_99 Authorization: Bearer tok_999 sk_live_abcd12345678"
    )
    scrubbed = redact_secrets(raw, extra_secrets=("my-custom-passcode",))
    assert "abc123456789" not in scrubbed
    assert "userkey_secret_99" not in scrubbed
    assert "tok_999" not in scrubbed
    assert "sk_live_abcd12345678" not in scrubbed

    formatter = JsonLogFormatter(extra_secrets=("top-secret-passcode",))
    rec = logging.LogRecord(
        name="cluehunter.api",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Request failed for top-secret-passcode",
        args=(),
        exc_info=None,
    )
    rec.event = "http_request"
    rec.request_id = "req-1"
    rec.status = 401
    rec.duration_ms = 1.23

    formatted = formatter.format(rec)
    parsed = json.loads(formatted)
    assert "top-secret-passcode" not in formatted
    assert "[REDACTED]" in parsed["message"]
    assert parsed["request_id"] == "req-1"
    assert parsed["status"] == 401


def test_readiness_probe_healthy_and_degraded_503(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = ClueStore(":memory:")
    app = create_app(store=store, sarvam_client=_mock_sarvam(tmp_path))
    client = TestClient(app)

    r_ok = client.get("/ready")
    assert r_ok.status_code == 200
    data = r_ok.json()
    assert data["status"] == "ready"
    assert data["sqlite_ok"] is True
    assert data["records_loaded"] == 40
    assert data["campaigns_loaded"] == 5

    monkeypatch.setattr(store, "ping", lambda: False)
    r_bad = client.get("/ready")
    assert r_bad.status_code == 503
    assert r_bad.json()["status"] == "degraded"
    assert r_bad.json()["sqlite_ok"] is False


def test_operational_metrics_etag_304_and_gzip_compression(tmp_path: Path) -> None:
    app = create_app(
        store=ClueStore(":memory:"),
        sarvam_client=_mock_sarvam(tmp_path),
        upload_passcode="pass-123",
        daily_server_cap=10,
    )
    client = TestClient(app)

    # 1. Graph ETag + GZip compression
    r_g1 = client.get("/api/graph", headers={"Accept-Encoding": "gzip"})
    assert r_g1.status_code == 200
    assert r_g1.headers.get("content-encoding") == "gzip"
    etag1 = r_g1.headers["etag"]
    assert etag1.startswith('W/"graph-')
    assert r_g1.json()["total_nodes"] == 40

    # 2. If-None-Match hits 304 Not Modified!
    r_g2 = client.get("/api/graph", headers={"If-None-Match": etag1})
    assert r_g2.status_code == 304
    assert r_g2.content == b""

    # 3. STIX ETag + TLP:CLEAR marking definition + 304 Not Modified
    r_stix1 = client.get("/api/feed/stix.json")
    assert r_stix1.status_code == 200
    stix_etag = r_stix1.headers["etag"]
    assert any(obj["id"] == TLP_CLEAR_MARKING_ID for obj in r_stix1.json()["objects"])
    r_stix2 = client.get("/api/feed/stix.json", headers={"If-None-Match": stix_etag})
    assert r_stix2.status_code == 304

    # 4. SSE stream is NEVER gzip-buffered
    r_sse = client.get("/api/hunt/stream?seed=S-001&delay_ms=0", headers={"Accept-Encoding": "gzip"})
    assert r_sse.status_code == 200
    assert r_sse.headers.get("content-encoding") == "identity"
    assert "event: done\n" in r_sse.text

    # 5. Tier 1 dedup hit + novel text analysis invalidate ETag and increment metrics accurately
    s001_bytes = Path("data/samples/S-001.png").read_bytes()
    r_dedup = client.post(
        "/api/analyze",
        data={"consent": "true", "source_type": "screenshot", "language": "hi-IN"},
        files={"file": ("S-001.png", s001_bytes, "image/png")},
        headers={"X-Demo-Passcode": "pass-123"},
    )
    assert r_dedup.status_code == 200 and r_dedup.json()["dedup_hit"] is True

    r_novel = client.post(
        "/api/analyze",
        data={"consent": "true", "source_type": "text", "text": "Urgent fresh scam alert kyc.help@fakebank"},
        headers={"X-Demo-Passcode": "pass-123"},
    )
    assert r_novel.status_code == 200 and r_novel.json()["dedup_hit"] is False

    # Old ETag now returns 200 with a NEW ETag
    r_g3 = client.get("/api/graph", headers={"If-None-Match": etag1})
    assert r_g3.status_code == 200
    assert r_g3.headers["etag"] != etag1
    assert r_g3.json()["total_nodes"] == 41

    # Metrics reflect exact operational telemetry with zero PII
    r_m = client.get("/api/metrics")
    assert r_m.status_code == 200
    m = r_m.json()
    assert m["total_requests"] >= 7
    assert m["dedup_tier1_file_hits"] == 1
    assert m["novel_analyses"] == 1
    assert m["graph_cache_hits"] >= 1
    assert m["graph_cache_misses"] >= 1
    assert m["daily_server_quota_used"] == 1
    assert m["daily_server_quota_remaining"] == 9
    assert "kyc.help@fakebank" not in r_m.text


def test_cors_and_proxy_trust_controls_and_rate_limiter_memory_bound(tmp_path: Path) -> None:
    # 1. Default app has CORS disabled
    default_client = TestClient(create_app(store=ClueStore(":memory:"), sarvam_client=_mock_sarvam(tmp_path)))
    r_no_cors = default_client.get("/health", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in r_no_cors.headers

    # 2. Explicit CORS allowlist + trust_proxy_headers=False ignores spoofed X-Forwarded-For
    cfg = Settings(
        upload_passcode="pass-123",
        cors_origins=["https://cluehunter.example"],
        trust_proxy_headers=False,
        rate_limit_max=1,
    )
    hardened_client = TestClient(
        create_app(settings=cfg, store=ClueStore(":memory:"), sarvam_client=_mock_sarvam(tmp_path))
    )
    r_cors = hardened_client.get("/health", headers={"Origin": "https://cluehunter.example"})
    assert r_cors.headers.get("access-control-allow-origin") == "https://cluehunter.example"

    r1 = hardened_client.post(
        "/api/lookup/passive",
        json={"domain": "bit.ly"},
        headers={"X-Forwarded-For": "1.1.1.1"},
    )
    assert r1.status_code == 200
    # Spoofing a different X-Forwarded-For fails to bypass IP limit when trust_proxy_headers=False!
    r2 = hardened_client.post(
        "/api/lookup/passive",
        json={"domain": "bit.ly"},
        headers={"X-Forwarded-For": "2.2.2.2"},
    )
    assert r2.status_code == 429

    # 3. RateLimiter enforces hard memory cap on tracked IPs
    lim = RateLimiter(max_requests=5, window_seconds=60, max_tracked_ips=12)
    for i in range(60):
        lim.check_ip(f"198.51.100.{i}")
    assert lim.stats()["active_rate_limit_ips"] <= 12


def test_storage_bulk_list_records_and_metas_zero_n_plus_1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = ClueStore(tmp_path / "bulk.db")
    for idx in range(25):
        store.save_record(
            MessageRecord(
                id=f"B-{idx:03d}",
                source_type="text",
                origin="synthetic",
                language="hi-IN",
                text=f"Message {idx} kyc.help@fakebank",
                indicators=[Indicator(type="upi", value="kyc.help@fakebank")],
                cues=[Cue(type="urgency", quote=f"Message {idx}")],
            )
        )

    open_calls = 0
    real_open = store._open_connection

    def _counting_open():
        nonlocal open_calls
        open_calls += 1
        return real_open()

    monkeypatch.setattr(store, "_open_connection", _counting_open)

    records = store.list_records()
    assert len(records) == 25
    assert all(len(r.indicators) == 1 and len(r.cues) == 1 for r in records)
    assert open_calls == 1  # Strictly 1 connection (NOT 26)!

    metas = store.list_record_metas()
    assert len(metas) == 25
    assert open_calls == 2  # Strictly 1 more connection (NOT 25)!


def test_openapi_schema_has_typed_models_tags_and_no_answer_key_leak(tmp_path: Path) -> None:
    app = create_app(store=ClueStore(":memory:"), sarvam_client=_mock_sarvam(tmp_path))
    client = TestClient(app)

    r = client.get("/openapi.json")
    assert r.status_code == 200
    spec = r.json()
    assert spec["openapi"].startswith("3.")
    tag_names = {t["name"] for t in spec["tags"]}
    assert {"System", "Investigation", "Hunt Agent", "Reports & Feeds", "Ingestion"} <= tag_names

    schemas = spec["components"]["schemas"]
    for required_model in (
        "HealthResponse",
        "ReadinessResponse",
        "MetricsResponse",
        "OverviewResponse",
        "GraphResponse",
        "MessageDetailResponse",
        "HashCheckResponse",
        "HuntResponse",
        "WarningResponse",
        "PassiveLookupResponse",
        "AnalyzeResponse",
        "ErrorResponse",
    ):
        assert required_model in schemas, f"Missing OpenAPI schema: {required_model}"

    assert "answer_key" not in r.text.lower()


def test_web_ui_assets_served_and_strict_csp_zero_xss_sinks(tmp_path: Path) -> None:
    app = create_app(store=ClueStore(":memory:"), sarvam_client=_mock_sarvam(tmp_path))
    client = TestClient(app)

    r_idx = client.get("/")
    assert r_idx.status_code == 200
    html = r_idx.text
    assert "Synthetic demo data" in html
    assert '/static/vendor/cytoscape.min.js' in html
    assert '/static/app.js' in html
    assert '/static/styles.css' in html
    assert "print-1930-card" in html
    assert "passive-lookup-form" in html

    # Strict CSP compatibility: zero inline <script> bodies and zero inline on*= event handlers
    assert "<script>" not in html.lower()
    assert "onclick=" not in html.lower()
    assert "onerror=" not in html.lower()

    for asset_path, expected_ct in (
        ("/static/styles.css", "text/css"),
        ("/static/app.js", "javascript"),
        ("/static/vendor/cytoscape.min.js", "javascript"),
    ):
        resp = client.get(asset_path)
        assert resp.status_code == 200, f"Asset missing: {asset_path}"
        assert expected_ct in resp.headers["content-type"].lower()
        assert len(resp.content) > 500

    # Strict XSS sink audit on web/app.js: must never use innerHTML / outerHTML / eval / document.write
    app_js = Path("web/app.js").read_text(encoding="utf-8")
    for forbidden in (".innerHTML", ".outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert forbidden not in app_js, f"Forbidden DOM/XSS sink '{forbidden}' found in web/app.js"



def test_api_page_loads_only_our_own_files(tmp_path: Path) -> None:
    """The security rules block scripts from other sites and inline scripts, which left /docs blank."""
    client = TestClient(create_app(store=ClueStore(":memory:"), sarvam_client=_mock_sarvam(tmp_path)))
    page = client.get("/docs")
    assert page.status_code == 200
    assert "script-src 'self';" in page.headers["Content-Security-Policy"]
    assert not re.findall(r"<script(?![^>]*\bsrc=)", page.text)
    files = re.findall(r'(?:src|href)="([^"]+)"', page.text)
    assert any(name.endswith("swagger-ui-bundle.js") for name in files)
    for name in files:
        assert name.startswith("/static/")
        assert client.get(name).status_code == 200
    assert client.get("/openapi.json").status_code == 200
    assert client.get("/redoc").status_code == 404
