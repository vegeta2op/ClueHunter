"""Day 3 Stage 1 tests: SQLite WAL, VirusTotal 2-tier SHA-256 dedup, mutagen, HTTP pooling, parallel lookups."""

from __future__ import annotations

import json
import sqlite3
import threading
import unicodedata
import wave
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from app.extract import extract_message_record
from app.link import link_records
from app.lookups import LookupService
from app.models import Cue, Indicator, MessageRecord
from app.sarvam import (
    SarvamClient,
    _extract_doc_ai_confidence,
    probe_audio_duration_seconds,
)
from app.storage import ClueStore, compute_bytes_sha256, compute_text_sha256


def _write_tiny_wav(path: Path, duration_s: float = 0.5, sample_rate: int = 8000) -> None:
    frames = int(duration_s * sample_rate)
    with wave.open(str(path), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        wf.writeframes(b"\x00\x00" * frames)


def test_sqlite_wal_mode_and_busy_timeout_on_file_db(tmp_path: Path) -> None:
    db_path = tmp_path / "wal_test.db"
    store = ClueStore(db_path)
    with store._connect() as conn:
        journal = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        timeout = conn.execute("PRAGMA busy_timeout;").fetchone()[0]
    assert str(journal).lower() == "wal"
    assert int(timeout) >= 5000


def test_sqlite_auto_migrates_legacy_day2_database(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    conn = sqlite3.connect(str(db_path))
    conn.executescript(
        """
        CREATE TABLE messages (
            id TEXT PRIMARY KEY,
            source_type TEXT NOT NULL,
            origin TEXT NOT NULL,
            language TEXT NOT NULL,
            text TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        INSERT INTO messages VALUES ('S-OLD', 'text', 'synthetic', 'hi-IN', 'Pay kyc.help@fakebank', '2026-12-26T00:00:00Z');
        """
    )
    conn.commit()
    conn.close()

    store = ClueStore(db_path)
    rec = store.get_record("S-OLD")
    assert rec is not None
    assert rec.id == "S-OLD"

    meta = store.get_record_meta("S-OLD")
    assert meta is not None
    assert meta["submission_count"] == 1
    assert meta["content_sha256"] is None
    assert store.increment_submission("S-OLD") == 2


def test_virustotal_two_tier_sha256_dedup(tmp_path: Path) -> None:
    store = ClueStore(tmp_path / "dedup.db")
    raw_bytes = b"\x89PNG\r\n\x1a\nfake-screenshot-payload"
    file_digest = compute_bytes_sha256(raw_bytes)

    rec = MessageRecord(
        id="S-IMG-1",
        source_type="screenshot",
        origin="synthetic",
        language="hi-IN",
        text="तुरंत   KYC अपडेट करें\nkyc.help@fakebank",
        indicators=[Indicator(type="upi", value="kyc.help@fakebank")],
        cues=[Cue(type="urgency", quote="तुरंत")],
    )
    store.save_record(rec, content_sha256=file_digest, ocr_confidence=0.93)

    # Tier 1: exact raw file hash match (case-insensitive)
    hit1 = store.find_by_content_sha256(file_digest.upper())
    assert hit1 is not None
    assert hit1.id == "S-IMG-1"

    # Tier 2: re-compressed image with different whitespace / NFD Unicode still hits text_sha256
    nfd_variant = unicodedata.normalize("NFD", "  तुरंत KYC अपडेट करें   kyc.help@fakebank  ")
    text_digest = compute_text_sha256(nfd_variant)
    hit2 = store.find_by_text_sha256(text_digest)
    assert hit2 is not None
    assert hit2.id == "S-IMG-1"

    assert store.increment_submission("S-IMG-1") == 2
    assert store.increment_submission("S-IMG-1") == 3
    meta = store.get_record_meta("S-IMG-1")
    assert meta is not None
    assert meta["submission_count"] == 3
    assert meta["ocr_confidence"] == pytest.approx(0.93)
    assert meta["last_seen_at"]

    with pytest.raises(KeyError):
        store.increment_submission("S-DOES-NOT-EXIST")


def test_text_record_populates_both_sha256_columns() -> None:
    store = ClueStore(":memory:")
    rec = MessageRecord(
        id="S-TXT-1",
        source_type="text",
        origin="synthetic",
        language="en-IN",
        text="Urgent! Pay kyc.help@fakebank now",
        indicators=[Indicator(type="upi", value="kyc.help@fakebank")],
    )
    store.save_record(rec)
    digest = compute_text_sha256("Urgent!   Pay kyc.help@fakebank now")
    assert store.find_by_content_sha256(digest) is not None
    assert store.find_by_text_sha256(digest) is not None
    store.close()


def test_memory_store_is_thread_safe_for_worker_threads() -> None:
    store = ClueStore(":memory:")
    errors: list[Exception] = []

    def _worker(idx: int) -> None:
        try:
            rec = MessageRecord(
                id=f"T-{idx}",
                source_type="text",
                origin="synthetic",
                language="en-IN",
                text=f"Thread message {idx} kyc.help@fakebank",
            )
            store.save_record(rec)
            assert store.get_record(f"T-{idx}") is not None
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=_worker, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors
    assert store.count_records() == 4
    store.close()


def test_probe_audio_duration_uses_mutagen_without_ffprobe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import subprocess
    import mutagen

    wav_path = tmp_path / "clip.wav"
    _write_tiny_wav(wav_path, duration_s=1.25)

    # Ensure ffprobe is never needed
    def _boom(*args, **kwargs):
        raise AssertionError("ffprobe should not be called when wave/mutagen succeeds")

    monkeypatch.setattr(subprocess, "run", _boom)

    # 1. WAV path via stdlib wave
    assert probe_audio_duration_seconds(wav_path) == pytest.approx(1.25, abs=0.02)

    # 2. Non-WAV path via pure-Python mutagen (simulated MP3 header via monkeypatched mutagen.File)
    mp3_path = tmp_path / "voice.mp3"
    mp3_path.write_bytes(b"ID3dummy")
    monkeypatch.setattr(
        mutagen,
        "File",
        lambda _: SimpleNamespace(info=SimpleNamespace(length=14.6)),
    )
    assert probe_audio_duration_seconds(mp3_path) == pytest.approx(14.6)


def test_sarvam_client_connection_pool_reuse_and_close() -> None:
    with SarvamClient(api_key="test-key") as client:
        c1 = client._client_context()
        c2 = client._client_context()
        assert c1 is c2
        assert not c1.is_closed
    assert client._pooled_client is None
    assert c1.is_closed


def test_sarvam_client_byok_use_cache_false_never_writes_disk(tmp_path: Path) -> None:
    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v2/chat/completions":
            return httpx.Response(
                200,
                json={"choices": [{"message": {"content": '{"cues": []}'}, "finish_reason": "stop"}]},
            )
        if request.url.path == "/translate":
            return httpx.Response(
                200,
                json={"translated_text": "चेतावनी", "source_language_code": "en-IN"},
            )
        raise AssertionError(f"Unexpected path: {request.url.path}")

    http_client = httpx.Client(transport=httpx.MockTransport(_handler))
    client = SarvamClient(
        api_key="byok-secret-key",
        cache_dir=tmp_path,
        http_client=http_client,
        use_cache=False,
    )
    res1 = client.chat_completion([{"role": "user", "content": "hi"}], use_cache=True)
    res2 = client.translate_text("Alert", target_language_code="hi-IN", use_cache=True)
    assert res1["cached"] is False
    assert res2["cached"] is False
    assert list(tmp_path.rglob("*")) == []


def test_doc_ai_adaptive_polling_and_ocr_confidence_and_cache_backfill(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    img = tmp_path / "shot.png"
    img.write_bytes(b"\x89PNG\r\n\x1a\ncontent")

    status_calls = 0
    slept: list[float] = []
    monkeypatch.setattr("app.sarvam.time.sleep", lambda s: slept.append(s))

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal status_calls
        if request.url.path == "/doc-ai/v1/job/parse":
            return httpx.Response(200, json={"job_id": "job-1", "status": "pending"})
        if request.url.path == "/doc-ai/v1/job/job-1/status":
            status_calls += 1
            st = "processing" if status_calls == 1 else "completed"
            return httpx.Response(200, json={"job_id": "job-1", "status": st})
        if request.url.path == "/doc-ai/v1/job/job-1/results":
            return httpx.Response(
                200,
                json={
                    "documents": [
                        {
                            "pages": [
                                {
                                    "page_num": 1,
                                    "blocks": [
                                        {"reading_order": 1, "text": "Urgent KYC", "confidence": 0.92},
                                        {"reading_order": 2, "text": "kyc.help@fakebank", "confidence": 0.86},
                                    ],
                                }
                            ]
                        }
                    ]
                },
            )
        raise AssertionError(f"Unexpected path: {request.url.path}")

    http_client = httpx.Client(transport=httpx.MockTransport(_handler))
    client = SarvamClient(api_key="test-key", cache_dir=tmp_path / "cache", http_client=http_client)

    parsed = client.parse_document(img, language="hi-IN")
    assert parsed["cached"] is False
    assert parsed["ocr_confidence"] == pytest.approx(0.89)
    assert slept == [0.5, 0.75]

    # Simulate legacy Day 2 cache file missing ocr_confidence -> verify backfill on read
    cache_files = list((tmp_path / "cache" / "doc_ai_parse").glob("*.json"))
    assert len(cache_files) == 1
    raw_cache = json.loads(cache_files[0].read_text(encoding="utf-8"))
    raw_cache["response"].pop("ocr_confidence", None)
    cache_files[0].write_text(json.dumps(raw_cache), encoding="utf-8")

    cached_parsed = client.parse_document(img, language="hi-IN")
    assert cached_parsed["cached"] is True
    assert cached_parsed["ocr_confidence"] == pytest.approx(0.89)
    assert _extract_doc_ai_confidence({}) is None


def test_link_records_runs_live_rdap_and_cert_lookups_in_parallel(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    barrier = threading.Barrier(2)

    service = LookupService(fixtures_dir=tmp_path, cache_dir=tmp_path / "lcache", allow_live=True)

    def _fake_rdap(domain: str, *, use_cache: bool = True) -> dict:
        barrier.wait(timeout=2.0)
        return {
            "domain": domain,
            "registrar": "TestReg",
            "registered_at": "2026-12-25T10:00:00Z",
            "available": True,
            "fixture": False,
        }

    def _fake_cert(domain: str, *, use_cache: bool = True) -> dict:
        barrier.wait(timeout=2.0)
        return {
            "domain": domain,
            "certificates": [{"fingerprint": "FP-SHARED", "san_domains": ["a.test", "b.test"]}],
            "available": True,
            "fixture": False,
        }

    monkeypatch.setattr(service, "rdap_lookup", _fake_rdap)
    monkeypatch.setattr(service, "cert_lookup", _fake_cert)

    rec_a = MessageRecord(
        id="P-1",
        source_type="text",
        origin="synthetic",
        language="en-IN",
        text="Check a.test now",
        indicators=[Indicator(type="domain", value="a.test")],
    )
    rec_b = MessageRecord(
        id="P-2",
        source_type="text",
        origin="synthetic",
        language="en-IN",
        text="Check b.test now",
        indicators=[Indicator(type="domain", value="b.test")],
    )
    # Two domains x (rdap + cert) = 4 tasks; barrier(2) guarantees RDAP and CT execute concurrently!
    result = link_records([rec_a, rec_b], lookup_service=service)
    assert len(result.campaigns) == 1
    assert result.campaigns[0].message_ids == ["P-1", "P-2"]


def test_extract_message_record_populates_meta_out_and_forwards_reasoning_effort(
    tmp_path: Path,
) -> None:
    img = tmp_path / "m.png"
    img.write_bytes(b"\x89PNG\r\n\x1a\nfake")
    seen_payloads: list[dict] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/doc-ai/v1/job/parse":
            return httpx.Response(200, json={"job_id": "j2", "status": "completed"})
        if request.url.path == "/doc-ai/v1/job/j2/results":
            return httpx.Response(
                200,
                json={
                    "documents": [
                        {
                            "pages": [
                                {
                                    "page_num": 1,
                                    "blocks": [
                                        {
                                            "reading_order": 1,
                                            "text": "Urgent pay kyc.help@fakebank",
                                            "confidence": 0.95,
                                        }
                                    ],
                                }
                            ]
                        }
                    ]
                },
            )
        if request.url.path == "/v2/chat/completions":
            seen_payloads.append(json.loads(request.content.decode("utf-8")))
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "content": '{"cues": [{"type": "urgency", "quote": "Urgent"}]}'
                            },
                            "finish_reason": "stop",
                        }
                    ]
                },
            )
        raise AssertionError(f"Unexpected path: {request.url.path}")

    client = SarvamClient(
        api_key="test-key",
        cache_dir=tmp_path / "cache",
        http_client=httpx.Client(transport=httpx.MockTransport(_handler)),
    )
    meta: dict = {}
    rec = extract_message_record(
        record_id="S-META",
        source_type="screenshot",
        language="en-IN",
        image_path=img,
        client=client,
        reasoning_effort="none",
        meta_out=meta,
    )
    assert rec.id == "S-META"
    assert meta["ocr_confidence"] == pytest.approx(0.95)
    assert seen_payloads and seen_payloads[0]["reasoning_effort"] == "none"
