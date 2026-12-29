"""Day 2 unit tests: Saaras v4 audio, Translate, Bulbul, masking, SQLite, 40-sample integrity & isolation."""

from __future__ import annotations

import base64
import json
import wave
from collections import Counter
from pathlib import Path

import httpx
import pytest

from app.extract import extract_from_sample_file, extract_indicators, extract_message_record
from app.ingest import ingest_samples_directory
from app.languages import INDIAN_LANGUAGES, normalize_language_code
from app.models import Cue, Indicator, MessageRecord
from app.report import (
    build_campaign_warning,
    defang_url,
    mask_indicator,
    mask_phone,
    mask_text_identifiers,
    mask_upi,
    translate_campaign_warning,
)
from app.sarvam import SarvamClient, probe_audio_duration_seconds
from app.storage import ClueStore

ROOT = Path(__file__).resolve().parent.parent
SAMPLES_DIR = ROOT / "data" / "samples"
FIXTURES_DIR = ROOT / "data" / "fixtures"
ANSWER_KEY_PATH = ROOT / "data" / "answer_key.json"


def _write_silent_wav(path: Path, seconds: float, sample_rate: int = 8000) -> Path:
    n_frames = int(seconds * sample_rate)
    with wave.open(str(path), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        wf.writeframes(b"\x00\x00" * n_frames)
    return path


def test_ten_indian_languages_and_odia_alias() -> None:
    assert len(INDIAN_LANGUAGES) == 10
    assert normalize_language_code("or-IN") == "od-IN"
    assert normalize_language_code("od-IN") == "od-IN"
    assert normalize_language_code("hi") == "hi-IN"
    with pytest.raises(ValueError):
        normalize_language_code("xx-ZZ")


def test_saaras_transcribe_enforces_30s_limit_and_caches(tmp_path: Path) -> None:
    too_long = _write_silent_wav(tmp_path / "long.wav", seconds=32.0)
    short_wav = _write_silent_wav(tmp_path / "short.wav", seconds=2.0)

    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        assert request.url.path == "/speech-to-text"
        assert request.headers.get("api-subscription-key") == "test-key"
        return httpx.Response(
            200,
            json={
                "request_id": "req-stt-1",
                "transcript": "तुरंत +91 00000 00014 पर कॉल करें और ₹10 भेजें।",
                "language_code": "hi-IN",
            },
        )

    with httpx.Client(transport=httpx.MockTransport(handler)) as http_client:
        client = SarvamClient(api_key="test-key", cache_dir=tmp_path / "cache", http_client=http_client)

        with pytest.raises(ValueError, match="at most 30s"):
            client.transcribe_audio(too_long)
        assert calls == 0

        first = client.transcribe_audio(short_wav, language_code="hi-IN")
        assert first["cached"] is False
        assert "+91 00000 00014" in first["transcript"]
        assert calls == 1

        second = client.transcribe_audio(short_wav, language_code="hi-IN")
        assert second["cached"] is True
        assert second["transcript"] == first["transcript"]
        assert calls == 1

        rec = extract_message_record(
            record_id="S-AUDIO-TEST",
            source_type="audio",
            language="hi-IN",
            audio_path=short_wav,
            client=client,
            test_mode=True,
            regex_only=True,
        )
        assert rec.source_type == "audio"
        assert ("phone", "+910000000014") in {(i.type, i.value) for i in rec.indicators}


def test_translate_and_bulbul_tts_caching(tmp_path: Path) -> None:
    wav_path = _write_silent_wav(tmp_path / "sample.wav", seconds=0.5)
    wav_b64 = base64.b64encode(wav_path.read_bytes()).decode("ascii")
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        body = json.loads(request.content.decode("utf-8"))
        if request.url.path == "/translate":
            assert body["target_language_code"] == "od-IN"
            return httpx.Response(
                200,
                json={"request_id": "req-tr-1", "translated_text": "ସ୍କାମ୍ ସତର୍କତା (1930)"},
            )
        if request.url.path == "/text-to-speech":
            assert body["language_code"] == "od-IN"
            assert body["model"] == "bulbul:v4-flash" and body["speaker"] == "ipsita_or_customer"
            return httpx.Response(200, json={"request_id": "req-tts-1", "audios": [wav_b64]})
        raise AssertionError(f"Unexpected endpoint: {request.url.path}")

    with httpx.Client(transport=httpx.MockTransport(handler)) as http_client:
        client = SarvamClient(api_key="test-key", cache_dir=tmp_path / "cache", http_client=http_client)

        tr1 = translate_campaign_warning("Scam alert 1930", target_language="or-IN", client=client)
        tr2 = translate_campaign_warning("Scam alert 1930", target_language="od-IN", client=client)
        assert tr1["cached"] is False
        assert tr2["cached"] is True
        assert tr1["translated_text"] == tr2["translated_text"]

        tts1 = client.synthesize_speech(tr1["translated_text"], language_code="or-IN")
        tts2 = client.synthesize_speech(tr1["translated_text"], language_code="od-IN")
        assert tts1["cached"] is False
        assert tts2["cached"] is True
        assert tts1["audio_bytes"] == wav_path.read_bytes()
        assert calls == ["/translate", "/text-to-speech"]


def test_report_masking_and_defanging() -> None:
    assert mask_phone("+910000000014") == "+91 ••••• •••14"
    assert mask_upi("kyc.help@fakebank") == "kyc•••@fakebank"
    assert defang_url("https://kyc-update.example/sbi") == "hxxps://kyc-update[.]example/sbi"

    masked_ind = mask_indicator(Indicator(type="upi", value="kyc.help@fakebank"))
    assert masked_ind["value"] == "kyc•••@fakebank"

    snippet = "Send Rs 10 to kyc.help@fakebank or call +91 00000 00014 now."
    masked_text = mask_text_identifiers(snippet, test_mode=True)
    assert "kyc.help@fakebank" not in masked_text
    assert "00000 00014" not in masked_text
    assert "kyc•••@fakebank" in masked_text
    assert "+91 ••••• •••14" in masked_text

    warning = build_campaign_warning(campaign_id="CH-001", message_count=14, tactics=["urgency", "threat"])
    assert "1930" in warning and "cybercrime.gov.in" in warning


def test_asr_spaced_phone_extraction() -> None:
    # ASR transcripts sometimes insert spaces between spoken digit groups
    inds = extract_indicators("हेल्पलाइन नंबर 0 0 0 0 0 0 0 0 1 4 पर कॉल करें", test_mode=True)
    assert ("phone", "+910000000014") in {(i.type, i.value) for i in inds}


def test_sqlite_store_round_trip_and_lookup(tmp_path: Path) -> None:
    store = ClueStore(tmp_path / "test.db")
    rec = MessageRecord(
        id="S-003",
        source_type="text",
        origin="synthetic",
        language="ta-IN",
        text="அவசர அறிவிப்பு kyc.help@fakebank +91 00000 00015",
        indicators=[
            Indicator(type="upi", value="kyc.help@fakebank"),
            Indicator(type="phone", value="+910000000015"),
        ],
        cues=[Cue(type="urgency", quote="அவசர அறிவிப்பு")],
    )
    store.save_record(rec)
    store.save_record(rec)  # idempotent upsert
    assert store.count_records() == 1

    loaded = store.get_record("S-003")
    assert loaded == rec
    assert store.find_by_indicator("upi", "kyc.help@fakebank") == ["S-003"]


def test_forty_samples_fixtures_answer_key_and_batch_ingest(tmp_path: Path) -> None:
    manifests = sorted(SAMPLES_DIR.glob("S-*.json"))
    assert len(manifests) == 40

    by_source: Counter[str] = Counter()
    languages_present: set[str] = set()
    sample_ids: set[str] = set()

    for path in manifests:
        data = json.loads(path.read_text(encoding="utf-8"))
        sample_ids.add(data["id"])
        by_source[data["source_type"]] += 1
        languages_present.add(data["language"])
        assert data["origin"] == "synthetic"
        # Sample files must never contain ground-truth campaign answers
        assert "campaign" not in data
        assert "answer" not in data

        if data["source_type"] == "screenshot":
            assert (SAMPLES_DIR / data["image_path"]).is_file()
        elif data["source_type"] == "audio":
            wav = SAMPLES_DIR / data["audio_path"]
            assert wav.is_file()
            dur = probe_audio_duration_seconds(wav)
            assert dur is not None and 0.5 < dur <= 30.0

    assert by_source == Counter({"text": 22, "screenshot": 12, "audio": 6})
    assert set(INDIAN_LANGUAGES.keys()).issubset(languages_present)

    # Fixtures integrity
    rdap = json.loads((FIXTURES_DIR / "rdap.json").read_text(encoding="utf-8"))
    certs = json.loads((FIXTURES_DIR / "certs.json").read_text(encoding="utf-8"))
    assert set(rdap.keys()) == set(certs.keys())
    assert len(rdap) >= 13
    for domain, entry in rdap.items():
        assert domain.endswith(".example")
        assert entry.get("fixture") is True
    for domain, entry in certs.items():
        assert entry.get("fixture") is True
        assert entry.get("certificates")

    # Answer key covers all 40 IDs with zero duplicates or gaps
    answer_key = json.loads(ANSWER_KEY_PATH.read_text(encoding="utf-8"))
    covered: list[str] = []
    for camp in answer_key["campaigns"].values():
        covered.extend(camp["members"])
    covered.extend(answer_key["unlinked_single_scams"])
    covered.extend(answer_key["legitimate_messages"])
    assert len(covered) == 40
    assert set(covered) == sample_ids

    # Batch ingest all 40 samples through the exact same pipeline with mocked Doc AI + Saaras
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/doc-ai/v1/job/parse":
            return httpx.Response(202, json={"job_id": "mock-doc", "status": "completed"})
        if request.url.path == "/doc-ai/v1/job/mock-doc/results":
            return httpx.Response(200, json={"text": "Mock OCR kyc.help@fakebank +91 00000 00014"})
        if request.url.path == "/speech-to-text":
            return httpx.Response(200, json={"transcript": "Mock ASR +91 00000 00014", "language_code": "hi-IN"})
        raise AssertionError(f"Unexpected endpoint: {request.url.path}")

    store = ClueStore(tmp_path / "all40.db")
    with httpx.Client(transport=httpx.MockTransport(handler)) as http_client:
        client = SarvamClient(api_key="test-key", cache_dir=tmp_path / "cache", http_client=http_client)
        records, errors = ingest_samples_directory(
            SAMPLES_DIR,
            store=store,
            client=client,
            test_mode=True,
            regex_only=True,
            use_cache=False,
        )

    assert errors == []
    assert len(records) == 40
    assert store.count_records() == 40


def test_app_code_never_references_answer_key() -> None:
    app_dir = ROOT / "app"
    for py_file in app_dir.rglob("*.py"):
        content = py_file.read_text(encoding="utf-8")
        assert "answer_key" not in content, f"{py_file} must never read or reference answer_key.json"
