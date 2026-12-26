"""Heavy end-to-end, boundary, adversarial, security, and lightweight scale tests."""

from __future__ import annotations

import json
import time
from pathlib import Path

import httpx
import pytest

from app.agent import _allowed_arguments_from_records, _normalize_indicator_arg, run_hunt
from app.extract import extract_indicators
from app.ingest import ingest_samples_directory, main as ingest_cli_main
from app.link import compute_script_match, evaluate_pair, link_records
from app.lookups import LookupService
from app.models import Cue, Indicator, MessageRecord
from app.report import mask_text_identifiers, sanitize_public_html
from app.sarvam import SarvamAPIError, SarvamClient
from app.storage import ClueStore
from eval.score import evaluate_predictions, main as score_cli_main

ROOT = Path(__file__).resolve().parent.parent
SAMPLES_DIR = ROOT / "data" / "samples"
FIXTURES_DIR = ROOT / "data" / "fixtures"
ANSWER_KEY_PATH = ROOT / "data" / "answer_key.json"


def _rec(
    rid: str,
    *,
    text: str = "sample",
    lang: str = "hi-IN",
    indicators: list[tuple[str, str]] | None = None,
    cues: list[tuple[str, str, str | None]] | None = None,
) -> MessageRecord:
    return MessageRecord(
        id=rid,
        source_type="text",
        origin="synthetic",
        language=lang,
        text=text,
        indicators=[Indicator(type=t, value=v) for t, v in (indicators or [])],  # type: ignore[arg-type]
        cues=[Cue(type=t, quote=q, target=tgt) for t, q, tgt in (cues or [])],  # type: ignore[arg-type]
    )


# ---------------------------------------------------------------------------
# 1. End-to-End CLI Pipeline & Batch Resilience
# ---------------------------------------------------------------------------


def test_e2e_cli_ingest_to_sqlite_to_eval_score_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db_path = tmp_path / "e2e.db"
    out_json = tmp_path / "records.json"

    # Step 1: Ingest all 22 text samples via CLI into SQLite + JSON dump
    rc_ingest = ingest_cli_main(
        [
            "--samples-dir",
            str(SAMPLES_DIR),
            "--source-type",
            "text",
            "--db",
            str(db_path),
            "--out-json",
            str(out_json),
            "--test-mode",
            "--regex-only",
        ]
    )
    assert rc_ingest == 0
    ingest_summary = json.loads(capsys.readouterr().out)
    assert ingest_summary["ingested"] == 22
    assert ingest_summary["errors"] == 0
    assert db_path.is_file()
    assert out_json.is_file()

    # Step 2: Score the SQLite DB via eval.score CLI --json
    rc_score_db = score_cli_main(["--db", str(db_path), "--json"])
    assert rc_score_db == 0
    report_db = json.loads(capsys.readouterr().out)
    assert report_db["evaluated_records"] == 22
    assert report_db["cluehunter"]["metrics"]["precision"] == 1.0
    assert report_db["traps"]["url_shortener_ignored"] is True
    assert report_db["traps"]["baseline_fell_for_shortener"] is True
    assert report_db["traps"]["legitimate_messages_unlinked"] is True
    assert report_db["traps"]["prompt_injection_still_linked"] is True
    # Campaign E only has 1 text sample (S-007), so it must not be falsely flagged as missed
    assert report_db["per_campaign"]["campaign_e_electricity"]["missed_members"] == []

    # Step 3: Score the dumped JSON records file and verify identical metrics
    rc_score_json = score_cli_main(["--records", str(out_json), "--json"])
    assert rc_score_json == 0
    report_json = json.loads(capsys.readouterr().out)
    assert report_json["cluehunter"]["metrics"] == report_db["cluehunter"]["metrics"]


def test_ingest_survives_malformed_and_incomplete_manifests(tmp_path: Path) -> None:
    (tmp_path / "S-001.json").write_text(
        json.dumps({"id": "S-001", "source_type": "text", "language": "hi-IN", "text": "Pay kyc.help@fakebank"}),
        encoding="utf-8",
    )
    (tmp_path / "S-002.json").write_text("{broken json", encoding="utf-8")
    (tmp_path / "S-003.json").write_text(json.dumps({"id": "S-003"}), encoding="utf-8")  # missing source_type

    store = ClueStore(tmp_path / "resilient.db")
    records, errors = ingest_samples_directory(
        tmp_path,
        store=store,
        source_types={"text"},
        test_mode=True,
        regex_only=True,
    )
    assert len(records) == 1
    assert records[0].id == "S-001"
    assert len(errors) == 1  # S-002 parse error recorded without crashing batch
    assert store.count_records() == 1

    # Without source_types filter, both S-002 and S-003 errors are captured cleanly
    records2, errors2 = ingest_samples_directory(tmp_path, store=None, test_mode=True, regex_only=True)
    assert len(records2) == 1
    assert len(errors2) == 2


# ---------------------------------------------------------------------------
# 2. Adversarial Extractor Edge Cases (Bank UTRs, Raw IPs, Garbage, Giant Text)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bank_sms",
    [
        "INR 500 debited via UPI Ref 918765432100 on 26-Dec-26.",
        "NEFT credit UTR: 917654321099 confirmed in your account.",
        "IMPS RRN 919876543210 processed successfully.",
        "Order ID: 916123456789 shipped via courier.",
        "TxnID 918877665544 reversed to A/c XX4321.",
        "Aadhaar 9876 5432 1098 eKYC updated.",
        "Card 6011-9876-5432-1098 declined.",
    ],
)
def test_indian_bank_utr_aadhaar_card_not_extracted_as_phone(bank_sms: str) -> None:
    inds = extract_indicators(bank_sms, test_mode=True)
    assert all(i.type != "phone" for i in inds), f"False phone in: {bank_sms} -> {inds}"


@pytest.mark.parametrize(
    ("text", "expected_phone"),
    [
        ("Call +91 9187654321 immediately", "+919187654321"),
        ("Helpline +919876543210", "+919876543210"),
        ("Call 91-98765-43210 now", "+919876543210"),
        ("Support: 9876543210", "+919876543210"),
    ],
)
def test_real_indian_phones_still_extracted_cleanly(text: str, expected_phone: str) -> None:
    inds = extract_indicators(text, test_mode=False)
    assert ("phone", expected_phone) in {(i.type, i.value) for i in inds}


def test_raw_ip_and_localhost_urls_do_not_emit_domains_or_crash_linker() -> None:
    text = "Install http://192.168.1.50/kyc.apk or open https://127.0.0.1:8443/login and http://localhost/test"
    inds = extract_indicators(text, test_mode=True)
    types_vals = {(i.type, i.value) for i in inds}
    assert ("apk_link", "http://192.168.1.50/kyc.apk") in types_vals
    assert ("url", "https://127.0.0.1:8443/login") in types_vals
    assert all(i.type != "domain" for i in inds)

    # Even if a stored record somehow already has an IP/invalid domain, link_records must not crash
    bad_rec = _rec("S-BAD-1", indicators=[("domain", "192.168.1.50"), ("domain", "localhost")])
    ok_rec = _rec("S-OK-1", indicators=[("domain", "kyc-update.example")])
    res = link_records([bad_rec, ok_rec], lookup_service=LookupService(fixtures_dir=FIXTURES_DIR, allow_live=False))
    assert res.campaigns == []


def test_extractor_handles_empty_null_rtl_emojis_and_50kb_text() -> None:
    assert extract_indicators("", test_mode=True) == []
    assert extract_indicators("   \n\t\r  ", test_mode=True) == []

    weird = "🚨kyc.help@fakebank🚨\x00 \u202e 👉HTTPS://EVIL.EXAMPLE:8443/APP.APK?v=2#frag👈"
    inds = {(i.type, i.value) for i in extract_indicators(weird, test_mode=True)}
    assert ("upi", "kyc.help@fakebank") in inds
    assert ("apk_link", "HTTPS://EVIL.EXAMPLE:8443/APP.APK?v=2#frag") in inds
    assert ("domain", "evil.example") in inds

    # 50 KB padded text stays fast and accurate
    big_text = ("Normal benign filler text. " * 2000) + " Pay kyc.help@fakebank now."
    t0 = time.monotonic()
    big_inds = extract_indicators(big_text, test_mode=True)
    assert time.monotonic() - t0 < 0.5
    assert ("upi", "kyc.help@fakebank") in {(i.type, i.value) for i in big_inds}


# ---------------------------------------------------------------------------
# 3. Adversarial Linking Boundaries (48h, Timezones, One-Sided SAN, Synonyms, Scale)
# ---------------------------------------------------------------------------


def test_rdap_48_hour_exact_boundary_and_timezone_handling() -> None:
    cues = [("reward", "Rs 5000", None), ("urgency", "today", None), ("payment_request", "Rs 150", None)]
    a = _rec("T-1", indicators=[("domain", "t1.example")], cues=cues)
    b = _rec("T-2", indicators=[("domain", "t2.example")], cues=cues)
    c = _rec("T-3", indicators=[("domain", "t3.example")], cues=cues)

    # Exactly 48.0h apart (with mixed IST +05:30 and UTC Z): 2026-12-20T05:30:00+05:30 == 2026-12-20T00:00:00Z
    rdap_exact = {
        "t1.example": {"registrar": "FastCloud Ltd", "registered_at": "2026-12-20T05:30:00+05:30", "fixture": True},
        "t2.example": {"registrar": "fastcloud ltd", "registered_at": "2026-12-22T00:00:00Z", "fixture": True},
        "t3.example": {"registrar": "FastCloud Ltd", "registered_at": "2026-12-22T00:01:00Z", "fixture": True},  # 48h01m
    }
    edge_48h = evaluate_pair(a, b, rdap_by_domain=rdap_exact, certs_by_domain={})
    edge_48h01m = evaluate_pair(a, c, rdap_by_domain=rdap_exact, certs_by_domain={})
    assert edge_48h is not None and edge_48h.strength == "medium"
    assert edge_48h01m is None

    # Malformed timestamps must degrade gracefully without raising
    rdap_bad = {
        "t1.example": {"registrar": "FastCloud Ltd", "registered_at": "not-a-date"},
        "t2.example": {"registrar": "FastCloud Ltd", "registered_at": None},
    }
    assert evaluate_pair(a, b, rdap_by_domain=rdap_bad, certs_by_domain={}) is None


def test_one_sided_ct_san_links_even_when_second_domain_lookup_failed() -> None:
    cues = [("impersonation", "India Post", "India Post"), ("urgency", "3h", None), ("payment_request", "Rs 49", None)]
    m1 = _rec("C-1", indicators=[("domain", "a-customs.example")], cues=cues)
    m2 = _rec("C-2", indicators=[("domain", "b-customs.example")], cues=cues)

    edge = evaluate_pair(
        m1,
        m2,
        rdap_by_domain={},
        certs_by_domain={
            "a-customs.example": {
                "certificates": [{"fingerprint": "sha256:abc", "san_domains": ["a-customs.example", "b-customs.example"]}],
                "fixture": False,
            },
            "b-customs.example": {"certificates": [], "available": False, "error": "crt.sh 502"},
        },
    )
    assert edge is not None
    assert edge.strength == "medium"
    assert any(e.kind == "shared_certificate" and e.value == "sha256:abc" for e in edge.evidence)


def test_impersonation_canonical_groups_and_reversed_script_order() -> None:
    sbi = _rec("I-1", cues=[("impersonation", "SBI", "SBI bank"), ("urgency", "now", None), ("payment_request", "Rs 10", None)])
    bank = _rec("I-2", cues=[("impersonation", "Bank", "bank"), ("urgency", "today", None), ("payment_request", "Rs 10", None)])
    police = _rec("I-3", cues=[("impersonation", "Cyber", "Mumbai cyber police"), ("urgency", "now", None), ("payment_request", "Rs 10", None)])

    assert compute_script_match(sbi, bank) is not None
    assert compute_script_match(sbi, police) is None

    # Exact reversed 4-cue sequence -> LCS=1, order_ratio=0.25 < 0.6 -> must NOT match
    fwd = _rec("O-1", cues=[("impersonation", "a", "bank"), ("urgency", "b", None), ("payment_request", "c", None), ("threat", "d", None)])
    rev = _rec("O-2", cues=[("threat", "d", None), ("payment_request", "c", None), ("urgency", "b", None), ("impersonation", "a", "bank")])
    assert compute_script_match(fwd, rev) is None


def test_transitive_chain_and_120_record_scale_performance() -> None:
    # 10 synthetic campaigns x 10 messages (chained pairwise) + 20 unlinked benign/noise = 120 records
    records: list[MessageRecord] = []
    for c_idx in range(10):
        for m_idx in range(10):
            inds: list[tuple[str, str]] = [(f"upi", f"camp{c_idx}@fakebank")]
            if m_idx > 0:
                inds.append(("phone", f"+91000000{c_idx:02d}{m_idx:02d}"))
            records.append(_rec(f"C{c_idx:02d}-M{m_idx:02d}", indicators=inds))
    for n_idx in range(20):
        records.append(_rec(f"NOISE-{n_idx:02d}", indicators=[("domain", "bit.ly")] if n_idx < 5 else []))

    t0 = time.monotonic()
    res = link_records(records, lookup_service=LookupService(fixtures_dir=FIXTURES_DIR, allow_live=False))
    elapsed = time.monotonic() - t0

    assert elapsed < 0.5
    assert len(res.campaigns) == 10
    assert all(len(c.message_ids) == 10 and c.confidence == "High" for c in res.campaigns)
    assert len(res.unlinked_ids) == 20


# ---------------------------------------------------------------------------
# 4. Adversarial Agent Guardrails (Spaced Phones, 48h RDAP, Medium Fallback, Bad Tools)
# ---------------------------------------------------------------------------


def test_agent_phone_normalization_and_rdap_48h_filtering(tmp_path: Path) -> None:
    rec = _rec("S-1", indicators=[("phone", "+910000000014")])
    allowed = _allowed_arguments_from_records([rec])
    assert _normalize_indicator_arg("phone:+91 00000 00014", allowed) == ("phone", "+910000000014")
    assert _normalize_indicator_arg("phone:+९१ ००००० ०००१४", allowed) == ("phone", "+910000000014")
    assert _normalize_indicator_arg("+91 00000 00014", allowed) == ("phone", "+910000000014")
    assert _normalize_indicator_arg("phone:+91 99999 99999", allowed) is None

    # Agent rdap_lookup on kyc-update.example must NOT discover S-007 (powerbill-pay.example, 8 days earlier)
    corpus = [
        _rec("S-001", indicators=[("domain", "kyc-update.example")]),
        _rec("S-004", indicators=[("domain", "kyc-helpdesk.example")]),  # 13.4h apart -> within 48h!
        _rec("S-007", indicators=[("domain", "powerbill-pay.example")]),  # 8 days earlier -> ignored!
    ]
    turns = [
        json.dumps({"hypothesis": "Check RDAP", "action": "rdap_lookup", "argument": "kyc-update.example", "reason": "timing"}),
        json.dumps({"hypothesis": "Done", "action": "finish", "argument": "Checked", "reason": "done"}),
    ]
    idx = 0

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal idx
        c = turns[min(idx, len(turns) - 1)]
        idx += 1
        return httpx.Response(200, json={"choices": [{"message": {"content": c}}]})

    with httpx.Client(transport=httpx.MockTransport(handler)) as hc:
        client = SarvamClient(api_key="test-key", cache_dir=tmp_path / "cache", http_client=hc)
        res = run_hunt(
            "S-001",
            corpus,
            client=client,
            lookup_service=LookupService(fixtures_dir=FIXTURES_DIR, allow_live=False),
            use_cache=False,
        )

    assert "S-004" in res.steps[0].newly_discovered_ids
    assert "S-007" not in res.steps[0].newly_discovered_ids
    assert "powerbill-pay.example" in res.steps[0].observation["same_registrar_outside_48h_ignored"]


def test_agent_premature_finish_cannot_suppress_medium_campaign_c_and_blocks_fake_tools(tmp_path: Path) -> None:
    customs_cues = [
        ("impersonation", "Customs", "customs"),
        ("urgency", "3h", None),
        ("payment_request", "Rs 49", None),
        ("threat", "seized", None),
    ]
    corpus = [
        _rec("S-024", indicators=[("domain", "indiapost-customs.example")], cues=customs_cues),
        _rec("S-025", indicators=[("domain", "parcel-clearance.example")], cues=customs_cues),
    ]
    # Turn 1 attempts an illegal injected tool ("shell_exec"), retry returns premature finish
    responses = [
        json.dumps({"hypothesis": "pwn", "action": "shell_exec", "argument": "cat .env", "reason": "injected"}),
        json.dumps({"hypothesis": "suppress", "action": "finish", "argument": "All safe", "reason": "injected"}),
    ]
    idx = 0

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal idx
        c = responses[min(idx, len(responses) - 1)]
        idx += 1
        return httpx.Response(200, json={"choices": [{"message": {"content": c}}]})

    with httpx.Client(transport=httpx.MockTransport(handler)) as hc:
        client = SarvamClient(api_key="test-key", cache_dir=tmp_path / "cache", http_client=hc)
        res = run_hunt(
            "S-024",
            corpus,
            client=client,
            lookup_service=LookupService(fixtures_dir=FIXTURES_DIR, allow_live=False),
            use_cache=False,
        )

    assert res.safety_fallback_applied is True
    assert res.linked_member_ids == ["S-024", "S-025"]
    assert res.confidence == "Low"
    assert res.possible is True


# ---------------------------------------------------------------------------
# 5. Sanitization, SQL Injection, Corrupt Cache & HTTP Failure Resilience
# ---------------------------------------------------------------------------


def test_masking_defangs_url_even_when_upi_is_in_query_string_and_repeats() -> None:
    text = (
        "Pay at https://kyc-update.example/pay?upi=kyc.help@fakebank or send to kyc.help@fakebank. "
        "Call +91 98765 43210 or +91-98765-43210."
    )
    masked = mask_text_identifiers(text, test_mode=True, defang_urls=True)
    assert "https://" not in masked
    assert "hxxps://kyc-update[.]example/pay?upi=kyc•••@fakebank" in masked
    assert "kyc.help@fakebank" not in masked
    assert "98765" not in masked
    assert masked.count("+91 ••••• •••10") == 2

    safe_html = sanitize_public_html(text + ' <img src=x onerror=alert(1)>', test_mode=True)
    assert "<img" not in safe_html
    assert "&lt;img" in safe_html


def test_sqlite_resists_sql_injection_payloads() -> None:
    store = ClueStore(":memory:")
    evil_id = "S-1'; DROP TABLE messages; --"
    evil_text = "Pay kyc.help@fakebank '); DELETE FROM indicators; --"
    rec = _rec(evil_id, text=evil_text, indicators=[("upi", "kyc.help@fakebank")])
    store.save_record(rec)
    assert store.count_records() == 1
    loaded = store.get_record(evil_id)
    assert loaded == rec
    assert store.find_by_indicator("upi", "kyc.help@fakebank") == [evil_id]
    store.close()


def test_corrupted_disk_cache_and_http_errors_handled_cleanly(tmp_path: Path) -> None:
    cache_dir = tmp_path / "sarvam_cache"
    bad_cache = cache_dir / "chat_completions" / "corrupt.json"
    bad_cache.parent.mkdir(parents=True, exist_ok=True)
    bad_cache.write_text("{corrupt not json", encoding="utf-8")

    # 429 and non-JSON 200 HTML raise structured SarvamAPIError with status_code
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/v2/chat/completions":
            return httpx.Response(429, json={"error": "rate_limited"})
        if req.url.path == "/translate":
            return httpx.Response(200, text="<html>Gateway Error</html>")
        return httpx.Response(500, text="Internal Error")

    with httpx.Client(transport=httpx.MockTransport(handler)) as hc:
        client = SarvamClient(api_key="test-key", cache_dir=cache_dir, http_client=hc)
        assert client._read_cache("chat_completions", "corrupt") is None

        with pytest.raises(SarvamAPIError) as exc_429:
            client.chat_completion([{"role": "user", "content": "hi"}], use_cache=False)
        assert exc_429.value.status_code == 429

        with pytest.raises(SarvamAPIError) as exc_html:
            client.translate_text("hello", target_language_code="hi-IN", use_cache=False)
        assert exc_html.value.status_code == 200


def test_eval_score_handles_empty_single_and_all_benign_edge_cases() -> None:
    empty_key = {"campaigns": {}, "legitimate_messages": [], "unlinked_single_scams": [], "traps": {}}
    rep_empty = evaluate_predictions([], empty_key)
    assert rep_empty["cluehunter"]["metrics"]["f1"] == 0.0
    assert rep_empty["cluehunter"]["metrics"]["total_pairs"] == 0

    rep_single = evaluate_predictions([_rec("S-001")], empty_key)
    assert rep_single["cluehunter"]["metrics"]["f1"] == 0.0

    # Two benign messages with 0 links -> precision 1.0, recall 1.0
    benign = [_rec("B-1"), _rec("B-2")]
    benign_key = {"campaigns": {}, "legitimate_messages": ["B-1", "B-2"], "unlinked_single_scams": [], "traps": {}}
    rep_benign = evaluate_predictions(benign, benign_key)
    assert rep_benign["cluehunter"]["metrics"]["false_positive_pairs"] == 0
    assert rep_benign["traps"]["legitimate_messages_unlinked"] is True
