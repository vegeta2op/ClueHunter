"""Comprehensive FastAPI backend, SSE streaming, VirusTotal SHA-256 dedup, BYOK, STIX 2.1, and security tests."""

from __future__ import annotations

import base64
import io
import json
import tempfile
import wave
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from app.languages import INDIAN_LANGUAGES, SUPPORTED_LANGUAGES
from app.lookups import LookupService
from app.main import create_app
from app.sarvam import SarvamClient
from app.storage import ClueStore, compute_bytes_sha256


def _make_wav_bytes(duration_s: float = 1.0, sample_rate: int = 8000) -> bytes:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        wf.writeframes(b"\x00\x00" * int(duration_s * sample_rate))
    return buf.getvalue()


def _make_mock_sarvam(
    tmp_path: Path,
    *,
    doc_text: str = "Urgent! Verify KYC now via kyc.help@fakebank <script>alert(1)</script>",
    doc_width: int = 720,
    stt_text: str = "Urgent electricity bill call +91 00000 00051",
    cues_json: str = '{"cues": [{"type": "urgency", "quote": "Urgent"}]}',
    call_log: list[tuple[str, dict[str, Any]]] | None = None,
    use_cache: bool = True,
    api_key: str = "test-server-key",
) -> SarvamClient:
    log = call_log if call_log is not None else []
    wav_b64 = base64.b64encode(_make_wav_bytes(0.4)).decode("ascii")

    def _handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        meta: dict[str, Any] = {"api_key": request.headers.get("api-subscription-key")}
        if path == "/v2/chat/completions":
            body = json.loads(request.content.decode("utf-8"))
            meta["reasoning_effort"] = body.get("reasoning_effort")
            log.append((path, meta))
            return httpx.Response(
                200,
                json={"choices": [{"message": {"content": cues_json}, "finish_reason": "stop"}]},
            )
        if path == "/doc-ai/v1/job/parse":
            log.append((path, meta))
            return httpx.Response(200, json={"job_id": "job-mock", "status": "completed"})
        if path == "/doc-ai/v1/job/job-mock/results":
            log.append((path, meta))
            return httpx.Response(
                200,
                json={
                    "documents": [
                        {
                            "status": "completed",
                            "partial": False,
                            "warnings": [],
                            "pages": [
                                {
                                    "page_num": 1,
                                    "image_width": doc_width,
                                    "image_height": 800,
                                    "blocks": [{"reading_order": 1, "text": doc_text}],
                                }
                            ],
                        }
                    ]
                },
            )
        if path == "/speech-to-text":
            log.append((path, meta))
            return httpx.Response(
                200,
                json={"request_id": "stt-1", "transcript": stt_text, "language_code": "hi-IN"},
            )
        if path == "/translate":
            log.append((path, meta))
            return httpx.Response(
                200,
                json={"request_id": "tr-1", "translated_text": "चेतावनी संदेश", "source_language_code": "en-IN"},
            )
        if path == "/text-to-speech":
            log.append((path, {**meta, **json.loads(request.content)}))
            return httpx.Response(200, json={"request_id": "tts-1", "audios": [wav_b64]})
        raise AssertionError(f"Unexpected Sarvam endpoint: {path}")

    return SarvamClient(
        api_key=api_key,
        cache_dir=tmp_path / "sarvam_cache",
        http_client=httpx.Client(transport=httpx.MockTransport(_handler)),
        use_cache=use_cache,
    )


def _build_test_client(
    tmp_path: Path,
    *,
    call_log: list[tuple[str, dict[str, Any]]] | None = None,
    doc_text: str = "Urgent! Verify KYC now via kyc.help@fakebank <script>alert(1)</script>",
    doc_width: int = 720,
    upload_passcode: str = "demo-secret-pass",
    rate_limit_max: int = 50,
    daily_server_cap: int = 50,
    live_lookup_service: LookupService | None = None,
) -> tuple[TestClient, ClueStore, Path]:
    store = ClueStore(":memory:")
    byok_cache_dir = tmp_path / "byok_cache_must_stay_empty"
    server_client = _make_mock_sarvam(
        tmp_path,
        doc_text=doc_text,
        doc_width=doc_width,
        call_log=call_log,
    )

    def _byok_factory(user_key: str) -> SarvamClient:
        return _make_mock_sarvam(
            byok_cache_dir,
            doc_text=doc_text,
            doc_width=doc_width,
            call_log=call_log,
            use_cache=False,
            api_key=user_key,
        )

    fastapi_app = create_app(
        store=store,
        sarvam_client=server_client,
        byok_client_factory=_byok_factory,
        live_lookup_service=live_lookup_service,
        upload_passcode=upload_passcode,
        rate_limit_max=rate_limit_max,
        daily_server_cap=daily_server_cap,
        test_mode=True,
    )
    return TestClient(fastapi_app), store, byok_cache_dir


def test_index_health_overview_and_security_headers(tmp_path: Path) -> None:
    client, _, _ = _build_test_client(tmp_path)

    r_idx = client.get("/")
    assert r_idx.status_code == 200
    assert "text/html" in r_idx.headers["content-type"]
    assert r_idx.headers["x-content-type-options"] == "nosniff"
    assert r_idx.headers["x-frame-options"] == "DENY"
    assert r_idx.headers["referrer-policy"] == "no-referrer"
    csp = r_idx.headers["content-security-policy"]
    assert "script-src 'self'" in csp
    assert "script-src 'self' 'unsafe-inline'" not in csp

    r_health = client.get("/health")
    assert r_health.status_code == 200
    health = r_health.json()
    assert health["status"] == "ok"
    assert health["records"] == 40
    assert health["campaigns"] == 5
    assert health["unlinked"] == 12
    assert health["byok_enabled"] is True
    assert health["passcode_enabled"] is True

    r_ov = client.get("/api/overview")
    assert r_ov.status_code == 200
    ov = r_ov.json()
    assert len(ov["sarvam_products"]) == 6
    assert ov["indian_language_count"] == 10
    assert ov["counts"]["total_messages"] == 40
    assert ov["counts"]["campaigns"] == 5
    assert len(ov["hero_stories"]) == 4
    assert ov["eval_summary"]["cluehunter"]["metrics"]["precision"] == 1.0
    assert ov["benchmark_summary"] is not None


def test_media_allowlist_and_path_traversal_blocked(tmp_path: Path) -> None:
    client, _, _ = _build_test_client(tmp_path)

    r_png = client.get("/media/S-001.png")
    assert r_png.status_code == 200
    assert r_png.headers["content-type"] == "image/png"
    assert r_png.content.startswith(b"\x89PNG")

    r_wav = client.get("/media/S-018.wav")
    assert r_wav.status_code == 200
    assert r_wav.headers["content-type"] == "audio/wav"
    assert r_wav.content.startswith(b"RIFF")

    for bad_path in (
        "/media/../.env",
        "/media/%2e%2e/.env",
        "/media/../../etc/passwd",
        "/media/S-001.json",
        "/media/S-999.png",
        "/media/answer_key.json",
        "/static/../.env",
        "/static/%2e%2e/pyproject.toml",
    ):
        resp = client.get(bad_path)
        assert resp.status_code in (400, 404), f"{bad_path} unexpectedly returned {resp.status_code}"


def test_graph_filtering_and_zero_raw_pii_leak(tmp_path: Path) -> None:
    client, _, _ = _build_test_client(tmp_path)

    r_all = client.get("/api/graph")
    assert r_all.status_code == 200
    data = r_all.json()
    assert data["total_nodes"] == 40
    assert len(data["campaigns"]) == 5
    assert len(data["unlinked_ids"]) == 12

    # Strict PII masking & URL defanging across the entire serialized graph payload
    raw_dump = r_all.text
    assert "kyc.help@fakebank" not in raw_dump
    assert "+910000000014" not in raw_dump
    assert "+91 00000 00014" not in raw_dump
    assert "https://kyc-update.example" not in raw_dump
    assert "kyc•••@fakebank" in raw_dump
    assert "+91 ••••• •••14" in raw_dump
    assert "kyc-update[.]example" in raw_dump

    # Filters work cleanly
    r_ta = client.get("/api/graph?language=ta-IN")
    assert r_ta.status_code == 200
    assert all(n["language"] == "ta-IN" for n in r_ta.json()["nodes"])

    r_od = client.get("/api/graph?language=odia")
    assert r_od.status_code == 200
    assert all(n["language"] == "od-IN" for n in r_od.json()["nodes"])

    r_aud = client.get("/api/graph?source_type=audio")
    assert r_aud.status_code == 200
    assert r_aud.json()["total_nodes"] == 6

    r_low = client.get("/api/graph?confidence=Low")
    assert r_low.status_code == 200
    low_camps = {c["id"] for c in r_low.json()["campaigns"]}
    assert low_camps == {"CH-003", "CH-005"}

    assert client.get("/api/graph?source_type=video").status_code == 400
    assert client.get("/api/graph?language=xx-ZZ").status_code == 400
    assert client.get("/api/graph?confidence=Extreme").status_code == 400


def test_message_detail_masking_and_virustotal_check_hash(tmp_path: Path) -> None:
    client, _, _ = _build_test_client(tmp_path)

    r_msg = client.get("/api/messages/S-001")
    assert r_msg.status_code == 200
    msg = r_msg.json()
    assert msg["id"] == "S-001"
    assert msg["campaign_id"] == "CH-001"
    assert msg["media_url"] == "/media/S-001.png"
    assert "kyc.help@fakebank" not in r_msg.text
    assert "+910000000014" not in r_msg.text
    assert len(msg["edges"]) >= 12

    assert client.get("/api/messages/NO-SUCH-ID").status_code == 404

    # Real SHA-256 of S-001.png hits VirusTotal pre-check immediately
    s001_sha = compute_bytes_sha256(Path("data/samples/S-001.png").read_bytes())
    r_hit = client.get(f"/api/check-hash/{s001_sha}")
    assert r_hit.status_code == 200
    hit = r_hit.json()
    assert hit["found"] is True
    assert hit["tier"] == "content_sha256"
    assert hit["message_id"] == "S-001"
    assert hit["campaign_id"] == "CH-001"
    assert hit["submission_count"] == 1

    r_miss = client.get("/api/check-hash/" + ("a" * 64))
    assert r_miss.status_code == 200
    assert r_miss.json()["found"] is False

    assert client.get("/api/check-hash/not-a-valid-sha256").status_code == 400


def test_hunt_demo_cache_canonical_campaign_ids_and_sse_stream(tmp_path: Path) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []
    client, _, _ = _build_test_client(tmp_path, call_log=calls)

    # S-001 -> CH-001 (demo cached, zero Sarvam HTTP calls, zero raw PII)
    r1 = client.post("/api/hunt", json={"seed_id": "S-001"})
    assert r1.status_code == 200
    h1 = r1.json()
    assert h1["cached_demo"] is True
    assert h1["linked_campaign_id"] == "CH-001"
    assert len(h1["linked_member_ids"]) == 13
    assert "kyc.help@fakebank" not in r1.text
    assert "+910000000014" not in r1.text
    assert calls == []

    # S-024 -> maps canonically to CH-003 (not local subset CH-001!)
    r24 = client.post("/api/hunt", json={"seed_id": "S-024"})
    assert r24.status_code == 200
    assert r24.json()["linked_campaign_id"] == "CH-003"
    assert len(r24.json()["linked_member_ids"]) == 4

    # S-028 -> maps canonically to CH-005
    r28 = client.post("/api/hunt", json={"seed_id": "S-028"})
    assert r28.status_code == 200
    assert r28.json()["linked_campaign_id"] == "CH-005"

    assert client.post("/api/hunt", json={"seed_id": "NOPE"}).status_code == 404

    # SSE stream emits start -> step* -> edge* -> done
    r_sse = client.get("/api/hunt/stream?seed=S-024&delay_ms=0")
    assert r_sse.status_code == 200
    assert "text/event-stream" in r_sse.headers["content-type"]
    body = r_sse.text
    assert "event: start\n" in body
    assert "event: step\n" in body
    assert "event: edge\n" in body
    assert "event: done\n" in body
    assert '"linked_campaign_id": "CH-003"' in body
    assert calls == []


def test_report_warning_10_languages_and_bulbul_speak(tmp_path: Path) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []
    client, _, _ = _build_test_client(tmp_path, call_log=calls)

    # All 10 Indian languages for CH-001 served from pre-computed demo cache at ₹0
    for lang in (*INDIAN_LANGUAGES.keys(), "or-IN"):
        r = client.post("/api/report/warning", json={"campaign_id": "CH-001", "language": lang})
        assert r.status_code == 200, f"Failed for {lang}: {r.text}"
        data = r.json()
        assert data["cached"] is True
        assert data["warning_translated"]
        assert "1930" in data["report_1930_packet"]
        assert "cybercrime.gov.in" in data["report_1930_packet"]
        assert "kyc.help@fakebank" not in data["report_1930_packet"]
        assert "kyc•••@fakebank" in data["report_1930_packet"]
    assert calls == []

    assert client.post("/api/report/warning", json={"campaign_id": "CH-999", "language": "hi-IN"}).status_code == 404
    assert client.post("/api/report/warning", json={"campaign_id": "CH-001", "language": "xx-ZZ"}).status_code == 400

    # Bulbul TTS returns WAV bytes, in a voice made for the language
    for lang in SUPPORTED_LANGUAGES:
        r_wav = client.post("/api/report/speak", json={"campaign_id": "CH-001", "language": lang})
        assert r_wav.status_code == 200, f"Failed for {lang}: {r_wav.text}"
        assert r_wav.headers["content-type"] == "audio/wav"
        assert r_wav.content.startswith(b"RIFF")
        path, sent = calls[-1]
        assert path == "/text-to-speech" and sent["model"] == "bulbul:v4-flash" and sent["language_code"] == lang
        assert f"_{'or' if lang == 'od-IN' else lang[:2]}_" in sent["speaker"]
        # Read as one number, some voices say "nineteen hundred and thirty", which nobody can dial
        assert "1 9 3 0" in sent["text"] and "1930" not in sent["text"]
    assert len(calls) == len(SUPPORTED_LANGUAGES)

    # Browsers may keep an older copy of the page, which still asks for a Bulbul v3 voice
    old_page = client.post("/api/report/speak", json={"campaign_id": "CH-001", "language": "hi-IN", "speaker": "shubh"})
    assert old_page.status_code == 200 and old_page.headers["x-cluehunter-cached"] == "true"

    # Invalid speaker rejected
    assert client.post(
        "/api/report/speak",
        json={"campaign_id": "CH-001", "language": "hi-IN", "speaker": "unknown_voice"},
    ).status_code == 400


def test_stix_feed_exports_only_high_confidence_with_zero_pii(tmp_path: Path) -> None:
    client, _, _ = _build_test_client(tmp_path)

    r = client.get("/api/feed/stix.json")
    assert r.status_code == 200
    assert r.headers["x-stix-version"] == "2.1"
    bundle = r.json()
    assert bundle["type"] == "bundle"
    assert bundle["spec_version"] == "2.1"

    camp_names = {obj["name"] for obj in bundle["objects"] if obj["type"] == "campaign"}
    # CH-003 and CH-005 are Low [possible], so they are excluded
    assert camp_names == {f"ClueHunter {cid} (synthetic demo data)" for cid in ("CH-001", "CH-002", "CH-004")}

    raw_text = r.text
    assert "bit.ly" not in raw_text
    assert "@fakebank" not in raw_text
    assert "+91" not in raw_text
    assert "0000000" not in raw_text
    assert "kyc-update.example" in raw_text
    assert any(obj["type"] == "relationship" and obj["relationship_type"] == "indicates" for obj in bundle["objects"])


def test_analyze_rejects_missing_consent_bad_auth_bad_ext_oversize_and_long_audio(tmp_path: Path) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []
    client, _, _ = _build_test_client(tmp_path, call_log=calls)

    # Missing consent -> 400
    assert client.post("/api/analyze", data={"consent": "false", "source_type": "text", "text": "hi"}).status_code == 400

    # Missing auth -> 401
    assert client.post("/api/analyze", data={"consent": "true", "source_type": "text", "text": "hi"}).status_code == 401

    # Wrong passcode -> 401
    assert client.post(
        "/api/analyze",
        data={"consent": "true", "source_type": "text", "text": "hi"},
        headers={"X-Demo-Passcode": "wrong-pass"},
    ).status_code == 401

    auth = {"X-Demo-Passcode": "demo-secret-pass"}

    # Oversized text -> 413
    assert client.post(
        "/api/analyze",
        data={"consent": "true", "source_type": "text", "text": "x" * 20_500},
        headers=auth,
    ).status_code == 413

    # Unsupported extension -> 400
    assert client.post(
        "/api/analyze",
        data={"consent": "true", "source_type": "screenshot"},
        files={"file": ("shot.webp", b"RIFF1234WEBP", "image/webp")},
        headers=auth,
    ).status_code == 400

    # Empty file -> 400
    assert client.post(
        "/api/analyze",
        data={"consent": "true", "source_type": "screenshot"},
        files={"file": ("empty.png", b"", "image/png")},
        headers=auth,
    ).status_code == 400

    # Audio > 30s rejected locally before Sarvam HTTP call -> 400
    long_wav = _make_wav_bytes(duration_s=31.5, sample_rate=8000)
    r_long = client.post(
        "/api/analyze",
        data={"consent": "true", "source_type": "audio", "language": "hi-IN"},
        files={"file": ("long_call.wav", long_wav, "audio/wav")},
        headers=auth,
    )
    assert r_long.status_code == 400
    assert "30s" in r_long.json()["detail"]
    assert calls == []


def test_analyze_two_tier_dedup_and_temp_dir_cleanup(tmp_path: Path) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []
    # Configure mocked Document AI to return S-001's exact extracted text (simulating WhatsApp re-compression)
    demo_records = json.loads(Path("data/demo_records.json").read_text(encoding="utf-8"))
    s001_text = next(r["text"] for r in demo_records if r["id"] == "S-001")

    client, store, _ = _build_test_client(tmp_path, call_log=calls, doc_text=s001_text)
    auth = {"X-Demo-Passcode": "demo-secret-pass"}

    # Tier 1: exact S-001.png bytes -> instant content_sha256 hit, ZERO Sarvam calls
    s001_bytes = Path("data/samples/S-001.png").read_bytes()
    r1 = client.post(
        "/api/analyze",
        data={"consent": "true", "source_type": "screenshot", "language": "hi-IN"},
        files={"file": ("S-001.png", s001_bytes, "image/png")},
        headers=auth,
    )
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["dedup_hit"] is True
    assert d1["dedup_tier"] == "content_sha256"
    assert d1["submission_count"] == 2
    assert d1["record"]["id"] == "S-001"
    assert calls == []

    # Tier 2: re-compressed JPEG bytes (different content_sha256, identical OCR text) -> skips Sarvam-105B!
    r2 = client.post(
        "/api/analyze",
        data={"consent": "true", "source_type": "screenshot", "language": "hi-IN"},
        files={"file": ("whatsapp_recompressed.jpg", b"\xff\xd8\xffrecompressed-jpeg-bytes", "image/jpeg")},
        headers=auth,
    )
    assert r2.status_code == 200
    d2 = r2.json()
    assert d2["dedup_hit"] is True
    assert d2["dedup_tier"] == "text_sha256"
    assert d2["submission_count"] == 3
    assert d2["record"]["id"] == "S-001"
    assert store.count_records() == 40  # No duplicate node created!
    assert any(p == "/doc-ai/v1/job/parse" for p, _ in calls)
    assert not any(p == "/v2/chat/completions" for p, _ in calls)

    # Verify zero leftover TemporaryDirectory uploads
    leftovers = list(Path(tempfile.gettempdir()).glob("cluehunter_upload_*"))
    assert leftovers == []


def test_analyze_novel_byok_upload_links_escapes_xss_never_caches_and_flags_low_clarity(tmp_path: Path) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []
    client, store, byok_cache_dir = _build_test_client(
        tmp_path,
        call_log=calls,
        doc_text="Urgent! Pay ₹10 to kyc.help@fakebank <script>alert('xss')</script>",
        doc_width=320,
    )
    byok_key = "byok-secret-user-key-98765"

    r = client.post(
        "/api/analyze",
        data={"consent": "true", "source_type": "screenshot", "language": "hi-IN", "image_width": "320"},
        files={"file": ("blurry.jpg", b"\xff\xd8\xffnovel-blurry-image", "image/jpeg")},
        headers={"X-Sarvam-Api-Key": byok_key},
    )
    assert r.status_code == 200
    payload = r.json()
    assert payload["dedup_hit"] is False
    assert payload["auth_mode"] == "byok"
    assert payload["low_clarity_ocr"] is True
    assert payload["record"]["id"] == "U-001"
    assert payload["record"]["campaign_id"] == "CH-001"  # Deterministically linked via shared UPI!
    assert "&lt;script&gt;" in payload["record"]["text_html_safe"]
    assert "kyc.help@fakebank" not in r.text
    assert byok_key not in r.text

    # Sarvam-105B ran with brief reasoning and user's BYOK key
    chat_calls = [m for p, m in calls if p == "/v2/chat/completions"]
    assert len(chat_calls) == 1
    assert chat_calls[0]["reasoning_effort"] == "low"
    assert chat_calls[0]["api_key"] == byok_key

    # BYOK client NEVER writes anything to disk
    assert not byok_cache_dir.exists() or list(byok_cache_dir.rglob("*")) == []
    assert store.count_records() == 41

    # Graph cache invalidated and now shows 41 nodes
    g = client.get("/api/graph").json()
    assert g["total_nodes"] == 41
    ch1 = next(c for c in g["campaigns"] if c["id"] == "CH-001")
    assert ch1["size"] == 14
    assert "U-001" in ch1["message_ids"]


def test_rate_limit_proxy_ip_and_daily_server_cap_with_byok_bypass(tmp_path: Path) -> None:
    client, _, _ = _build_test_client(tmp_path, rate_limit_max=2, daily_server_cap=1)
    passcode_headers = {"X-Demo-Passcode": "demo-secret-pass", "X-Forwarded-For": "203.0.113.10, 10.0.0.1"}

    # 1st novel text upload via passcode consumes the 1 daily server credit
    r1 = client.post(
        "/api/analyze",
        data={"consent": "true", "source_type": "text", "text": "Urgent novel scam alpha 1 kyc.help@fakebank"},
        headers=passcode_headers,
    )
    assert r1.status_code == 200

    # 2nd novel text upload via passcode hits daily server cap -> 429
    r2 = client.post(
        "/api/analyze",
        data={"consent": "true", "source_type": "text", "text": "Urgent novel scam beta 2 kyc.help@fakebank"},
        headers=passcode_headers,
    )
    assert r2.status_code == 429

    # 3rd request from same IP hits per-IP rate limit -> 429 with Retry-After
    r3 = client.post(
        "/api/analyze",
        data={"consent": "true", "source_type": "text", "text": "Urgent novel scam gamma 3"},
        headers={"X-Sarvam-Api-Key": "byok-secret-key-1111", "X-Forwarded-For": "203.0.113.10, 10.0.0.1"},
    )
    assert r3.status_code == 429
    assert "retry-after" in r3.headers

    # Different client IP using BYOK bypasses the exhausted daily server cap cleanly!
    r4 = client.post(
        "/api/analyze",
        data={"consent": "true", "source_type": "text", "text": "Urgent novel scam delta 4 kyc.help@fakebank"},
        headers={"X-Sarvam-Api-Key": "byok-secret-key-2222", "X-Forwarded-For": "198.51.100.7"},
    )
    assert r4.status_code == 200
    assert r4.json()["auth_mode"] == "byok"


def test_passive_lookup_ssrf_shortener_and_mocked_live(tmp_path: Path) -> None:
    def _lookup_handler(request: httpx.Request) -> httpx.Response:
        if "rdap.org" in str(request.url):
            return httpx.Response(
                200,
                json={
                    "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "GoDaddy.com"]]]}],
                    "events": [{"eventAction": "registration", "eventDate": "2023-08-01T00:00:00Z"}],
                },
            )
        if "crt.sh" in str(request.url):
            return httpx.Response(
                200,
                json=[{"id": 9991, "issuer_name": "Let's Encrypt", "not_before": "2026-12-01", "name_value": "sarvam.ai"}],
            )
        raise AssertionError(f"Unexpected passive lookup URL: {request.url}")

    live_service = LookupService(
        fixtures_dir=Path("data/fixtures"),
        cache_dir=tmp_path / "lcache",
        allow_live=True,
        http_client=httpx.Client(transport=httpx.MockTransport(_lookup_handler)),
    )
    client, _, _ = _build_test_client(tmp_path, live_lookup_service=live_service)

    # SSRF / internal hosts rejected
    for bad_dom in ("127.0.0.1", "localhost", "169.254.169.254", "db.internal", "evil.com/path"):
        assert client.post("/api/lookup/passive", json={"domain": bad_dom}).status_code == 400

    # Shortener explicitly flagged as ignored
    r_short = client.post("/api/lookup/passive", json={"domain": "bit.ly"})
    assert r_short.status_code == 200
    assert r_short.json()["ignored_shortener"] is True

    # Real public domain returns fixture=False RDAP + CT data
    r_live = client.post("/api/lookup/passive", json={"domain": "sarvam.ai"})
    assert r_live.status_code == 200
    res = r_live.json()
    assert res["passive_only"] is True
    assert res["rdap"]["fixture"] is False
    assert res["rdap"]["registrar"] == "GoDaddy.com"
    assert res["certs"]["fixture"] is False
    assert res["certs"]["certificates"][0]["fingerprint"] == "crtsh:9991"


def test_all_40_messages_mask_synthetic_pii_even_when_test_mode_false(tmp_path: Path) -> None:
    store = ClueStore(":memory:")
    fastapi_app = create_app(
        store=store,
        sarvam_client=_make_mock_sarvam(tmp_path),
        upload_passcode="",
        test_mode=False,
    )
    client = TestClient(fastapi_app)

    # Empty server passcode fails closed -> empty or arbitrary X-Demo-Passcode must get 401
    assert client.post(
        "/api/analyze",
        data={"consent": "true", "source_type": "text", "text": "hello"},
        headers={"X-Demo-Passcode": ""},
    ).status_code == 401

    graph_text = client.get("/api/graph").text
    assert "+910000000014" not in graph_text
    assert "00000 00014" not in graph_text
    assert "kyc.help@fakebank" not in graph_text

    hunt_text = client.post("/api/hunt", json={"seed_id": "s-001"}).text
    assert "+910000000014" not in hunt_text
    assert "kyc.help@fakebank" not in hunt_text

    for idx in range(1, 41):
        mid = f"S-{idx:03d}"
        resp = client.get(f"/api/messages/{mid}")
        assert resp.status_code == 200
        body = resp.text
        # Every extracted phone & UPI indicator must be masked; no raw 10-digit synthetic phones or UPIs leak
        for ind in resp.json()["indicators"]:
            if ind["type"] == "phone":
                assert "•••••" in ind["value"], f"Unmasked phone indicator in {mid}: {ind}"
            if ind["type"] == "upi":
                assert "•••@" in ind["value"], f"Unmasked UPI indicator in {mid}: {ind}"
        assert "00000 000" not in body, f"Unmasked synthetic spaced phone leaked in {mid}"
        assert "+910000000014" not in body, f"Unmasked +910000000014 leaked in {mid}"
        assert "+910000000051" not in body, f"Unmasked +910000000051 leaked in {mid}"
        assert "kyc.help@fakebank" not in body, f"Unmasked UPI leaked in {mid}"


def test_analyze_novel_audio_upload_links_into_campaign_via_saaras(tmp_path: Path) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []
    client, store, _ = _build_test_client(tmp_path, call_log=calls)

    wav_bytes = _make_wav_bytes(duration_s=2.0, sample_rate=8000)
    r = client.post(
        "/api/analyze",
        data={"consent": "true", "source_type": "audio", "language": "unknown"},
        files={"file": ("scam_call.wav", wav_bytes, "audio/wav")},
        headers={"X-Sarvam-Api-Key": "byok-audio-test-key-999"},
    )
    assert r.status_code == 200
    data = r.json()
    assert data["dedup_hit"] is False
    assert data["auth_mode"] == "byok"
    assert data["record"]["source_type"] == "audio"
    assert data["record"]["language"] == "hi-IN"
    # Linked via shared electricity phone +91 00000 00051 with S-007, S-031, S-032
    assert data["record"]["campaign_id"] is not None
    edge_peers = {
        e["target"] if e["source"] == "U-001" else e["source"]
        for e in data["record"]["edges"]
    }
    assert edge_peers == {"S-007", "S-031", "S-032"}
    assert "+910000000051" not in r.text
    assert any(p == "/speech-to-text" for p, _ in calls)
    assert store.count_records() == 41


def test_live_hunt_non_demo_seed_and_cached_tts_skips_daily_quota(tmp_path: Path) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []
    store = ClueStore(":memory:")
    finish_json = json.dumps(
        {
            "hypothesis": "Seed shares digital arrest domain",
            "action": "finish",
            "argument": "Linked digital arrest messages via shared domain.",
            "reason": "Done.",
        }
    )
    sarvam = _make_mock_sarvam(tmp_path, cues_json=finish_json, call_log=calls)
    fastapi_app = create_app(
        store=store,
        sarvam_client=sarvam,
        byok_client_factory=lambda k: _make_mock_sarvam(
            tmp_path / "byok", cues_json=finish_json, call_log=calls, api_key=k, use_cache=False
        ),
        upload_passcode="pass",
        daily_server_cap=1,
        rate_limit_max=20,
    )
    client = TestClient(fastapi_app)

    # 1st Bulbul TTS call consumes the 1 daily quota credit and caches WAV on disk
    r_tts1 = client.post("/api/report/speak", json={"campaign_id": "CH-001", "language": "hi-IN"})
    assert r_tts1.status_code == 200
    assert r_tts1.headers["x-cluehunter-cached"] == "false"

    # 2nd identical Bulbul TTS call hits disk cache -> succeeds despite daily_server_cap=1!
    r_tts2 = client.post("/api/report/speak", json={"campaign_id": "CH-001", "language": "hi-IN"})
    assert r_tts2.status_code == 200
    assert r_tts2.headers["x-cluehunter-cached"] == "true"

    # Live hunt on non-demo seed S-005 using BYOK bypasses exhausted daily cap and links CH-002 deterministically
    r_hunt = client.post(
        "/api/hunt",
        json={"seed_id": "S-005"},
        headers={"X-Sarvam-Api-Key": "byok-hunt-key-4444"},
    )
    assert r_hunt.status_code == 200
    h = r_hunt.json()
    assert h["cached_demo"] is False
    assert h["linked_campaign_id"] == "CH-002"
    assert len(h["linked_member_ids"]) == 5

