"""Unit tests for ClueHunter intake, regex extraction, quote grounding, and Sarvam caching."""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import httpx
import pytest

from app.extract import (
    extract_cues,
    extract_indicators,
    extract_message_record,
    main as extract_cli_main,
    verify_and_filter_cues,
)
from app.models import Cue, MessageRecord
from app.sarvam import SarvamClient

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "data" / "samples"


def test_extract_indicators_all_types_and_test_mode() -> None:
    text = (
        "तुरंत ₹10 kyc.help@fakebank पर भेजें या https://kyc-update.example/sbi-kyc.apk "
        "और https://www.sbi-help.example/login। कॉल करें +91 00000 00014 या +91 98765 43210. "
        "Email support@bank-help.example should not be treated as UPI."
    )
    inds = extract_indicators(text, test_mode=True)
    pairs = {(i.type, i.value) for i in inds}

    assert ("upi", "kyc.help@fakebank") in pairs
    assert ("upi", "support@bank-help") not in pairs
    assert ("apk_link", "https://kyc-update.example/sbi-kyc.apk") in pairs
    assert ("domain", "kyc-update.example") in pairs
    assert ("url", "https://www.sbi-help.example/login") in pairs
    assert ("domain", "sbi-help.example") in pairs
    assert ("phone", "+910000000014") in pairs
    assert ("phone", "+919876543210") in pairs


def test_impossible_phone_ignored_outside_test_mode() -> None:
    text = "Helpdesk: +91 00000 00014"
    assert extract_indicators(text, test_mode=False) == []
    assert [(i.type, i.value) for i in extract_indicators(text, test_mode=True)] == [
        ("phone", "+910000000014")
    ]


def test_legitimate_bank_alert_does_not_extract_upi_ref_as_phone() -> None:
    sample = json.loads((SAMPLES_DIR / "S-008.json").read_text(encoding="utf-8"))
    inds = extract_indicators(sample["text"], test_mode=True)
    assert inds == []


def test_verify_and_filter_cues_enforces_exact_quote_grounding() -> None:
    text = "आपका SBI खाता आज रात 9 बजे\nबंद हो जाएगा। तुरंत ₹10 भेजें।"
    raw_cues = [
        Cue(type="urgency", quote="आज रात 9 बजे बंद हो जाएगा"),  # matches across OCR newline
        Cue(type="impersonation", target="bank", quote="SBI खाता"),
        Cue(type="threat", quote="Your account will be closed tonight"),  # translated -> must drop!
    ]
    verified = verify_and_filter_cues(text, raw_cues)
    assert len(verified) == 2
    for cue in verified:
        assert cue.quote in text
    assert verified[0].quote == "आज रात 9 बजे\nबंद हो जाएगा"
    assert verified[1].target == "bank"


def test_doc_ai_parse_polling_and_disk_cache(tmp_path: Path) -> None:
    calls: list[str] = []
    status_checks = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal status_checks
        calls.append(f"{request.method} {request.url.path}")
        assert request.headers.get("api-subscription-key") == "test-key"

        if request.method == "POST" and request.url.path == "/doc-ai/v1/job/parse":
            return httpx.Response(202, json={"job_id": "job-123", "status": "pending"})

        if request.method == "GET" and request.url.path == "/doc-ai/v1/job/job-123/status":
            status_checks += 1
            state = "pending" if status_checks == 1 else "completed"
            return httpx.Response(200, json={"job_id": "job-123", "status": state})

        if request.method == "GET" and request.url.path == "/doc-ai/v1/job/job-123/results":
            return httpx.Response(
                200,
                json={
                    "job_id": "job-123",
                    "status": "completed",
                    "documents": [
                        {
                            "document_id": "doc-1",
                            "pages": [
                                {
                                    "page_num": 1,
                                    "blocks": [
                                        {"text": "kyc.help@fakebank", "reading_order": 2},
                                        {"text": "जरूरी सूचना: आपका SBI खाता बंद होगा।", "reading_order": 1},
                                    ],
                                }
                            ],
                        }
                    ],
                },
            )
        raise AssertionError(f"Unexpected request: {request.method} {request.url}")

    transport = httpx.MockTransport(handler)
    with httpx.Client(transport=transport) as http_client:
        client = SarvamClient(
            api_key="test-key",
            cache_dir=tmp_path / "cache",
            http_client=http_client,
        )
        first = client.parse_document(
            SAMPLES_DIR / "S-001.png",
            language="hi-IN",
            poll_interval=0.0,
        )
        assert first["cached"] is False
        assert first["text"] == "जरूरी सूचना: आपका SBI खाता बंद होगा।\nkyc.help@fakebank"
        assert len(calls) == 4  # POST parse + 2 status polls + GET results

        # Second identical call must hit cache without making any HTTP requests
        second = client.parse_document(
            SAMPLES_DIR / "S-001.png",
            language="hi-IN",
            poll_interval=0.0,
        )
        assert second["cached"] is True
        assert second["text"] == first["text"]
        assert len(calls) == 4


def test_doc_ai_download_url_zip_fallback(tmp_path: Path) -> None:
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w") as zf:
        zf.writestr("page_1.md", "Turant KYC verify karein kyc.help@fakebank")
    zip_bytes = zip_buf.getvalue()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/doc-ai/v1/job/parse":
            return httpx.Response(202, json={"job_id": "job-zip", "status": "completed"})
        if request.url.path == "/doc-ai/v1/job/job-zip/results":
            return httpx.Response(404, json={"detail": "not available"})
        if request.url.path == "/doc-ai/v1/job/job-zip/download-url":
            return httpx.Response(
                200,
                json={"url": "https://downloads.example/job-zip.zip", "headers": {}},
            )
        if str(request.url) == "https://downloads.example/job-zip.zip":
            assert "api-subscription-key" not in request.headers
            return httpx.Response(200, content=zip_bytes)
        raise AssertionError(f"Unexpected request: {request.url}")

    with httpx.Client(transport=httpx.MockTransport(handler)) as http_client:
        client = SarvamClient(api_key="test-key", cache_dir=tmp_path / "cache", http_client=http_client)
        result = client.parse_document(SAMPLES_DIR / "S-002.png", poll_interval=0.0)
        assert result["text"] == "Turant KYC verify karein kyc.help@fakebank"


def test_extract_cues_retries_once_then_succeeds(tmp_path: Path) -> None:
    attempts = 0
    seen_payloads: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        seen_payloads.append(json.loads(request.content.decode("utf-8")))
        if attempts == 1:
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {"content": "not valid json at all"},
                            "finish_reason": "stop",
                        }
                    ]
                },
            )
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "reasoning_content": "checking cues",
                            "content": '```json\n{"cues": [{"type": "urgency", "quote": "तुरंत ₹10 भेजें"}, {"type": "threat", "quote": "hallucinated quote"}]}\n```',
                        },
                        "finish_reason": "stop",
                    }
                ]
            },
        )

    with httpx.Client(transport=httpx.MockTransport(handler)) as http_client:
        client = SarvamClient(api_key="test-key", cache_dir=tmp_path / "cache", http_client=http_client)
        cues = extract_cues("तुरंत ₹10 भेजें kyc.help@fakebank पर", client, use_cache=False)

    assert attempts == 2
    assert "<UNTRUSTED_SCAM_MESSAGE>" in seen_payloads[0]["messages"][1]["content"]
    assert len(cues) == 1
    assert cues[0].type == "urgency"
    assert cues[0].quote == "तुरंत ₹10 भेजें"


def test_extract_cues_falls_back_cleanly_after_two_failures(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": "{broken"}, "finish_reason": "stop"}]},
        )

    with httpx.Client(transport=httpx.MockTransport(handler)) as http_client:
        client = SarvamClient(api_key="test-key", cache_dir=tmp_path / "cache", http_client=http_client)
        record = extract_message_record(
            record_id="S-010",
            source_type="text",
            language="hi-IN",
            text="URGENT: Rs 10 bhejein kyc.help@fakebank par.",
            client=client,
            test_mode=True,
            use_cache=False,
        )

    assert record.cues == []
    assert [(i.type, i.value) for i in record.indicators] == [("upi", "kyc.help@fakebank")]


def test_all_ten_samples_present_and_cli_outputs_valid_json(capsys: pytest.CaptureFixture[str]) -> None:
    sample_jsons = sorted(SAMPLES_DIR.glob("S-*.json"))
    assert len(sample_jsons) == 10
    assert (SAMPLES_DIR / "S-001.png").is_file()
    assert (SAMPLES_DIR / "S-002.png").is_file()

    # Verify CLI works end-to-end on text sample in regex-only mode
    exit_code = extract_cli_main(["--sample", str(SAMPLES_DIR / "S-003.json"), "--test-mode", "--regex-only"])
    assert exit_code == 0
    out = capsys.readouterr().out
    record = MessageRecord.model_validate_json(out)
    assert record.id == "S-003"
    assert record.language == "ta-IN"
    assert ("upi", "kyc.help@fakebank") in {(i.type, i.value) for i in record.indicators}
    assert ("phone", "+910000000015") in {(i.type, i.value) for i in record.indicators}
