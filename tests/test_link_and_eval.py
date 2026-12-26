"""Unit tests for passive lookups, deterministic linking rules, confidence, and eval/score.py."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from app.extract import extract_indicators
from app.link import (
    compute_script_match,
    link_records,
    link_records_baseline_exact,
)
from app.lookups import LookupService, is_ignored_shortener, validate_domain_for_lookup
from app.models import Cue, Indicator, MessageRecord
from eval.score import evaluate_predictions

ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = ROOT / "data" / "fixtures"
ANSWER_KEY_PATH = ROOT / "data" / "answer_key.json"


# ---------------------------------------------------------------------------
# 1. Passive Lookups (Fixtures, Validation, Live Mock, Caching, Failure Resilience)
# ---------------------------------------------------------------------------


def test_lookup_validation_blocks_internal_ips_and_paths() -> None:
    assert validate_domain_for_lookup("WWW.KYC-UPDATE.EXAMPLE.") == "kyc-update.example"
    for bad in ("localhost", "127.0.0.1", "myhost.local", "db.internal", "https://a.example/x", "not a domain"):
        with pytest.raises(ValueError):
            validate_domain_for_lookup(bad)
    assert is_ignored_shortener("bit.ly") is True
    assert is_ignored_shortener("kyc-update.example") is False


def test_lookup_uses_fixtures_for_example_domains_and_ignores_shorteners(tmp_path: Path) -> None:
    service = LookupService(fixtures_dir=FIXTURES_DIR, cache_dir=tmp_path / "cache", allow_live=False)

    rdap = service.rdap_lookup("daily-task-earn.example")
    assert rdap["fixture"] is True
    assert rdap["registrar"] == "FastCloud Domains Ltd"
    assert rdap["registered_at"] == "2026-12-20T09:10:00Z"

    cert = service.cert_lookup("indiapost-customs.example")
    assert cert["fixture"] is True
    sans = cert["certificates"][0]["san_domains"]
    assert "parcel-clearance.example" in sans
    assert "customs-release.example" in sans

    short_rdap = service.rdap_lookup("bit.ly")
    assert short_rdap["ignored_shortener"] is True
    assert short_rdap["available"] is False


def test_live_rdap_and_crtsh_parsing_caching_and_resilience(tmp_path: Path) -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        if "rdap.org/domain/mytestdomain.org" in str(request.url):
            return httpx.Response(
                200,
                json={
                    "status": ["client transfer prohibited"],
                    "events": [{"eventAction": "registration", "eventDate": "2024-05-01T12:00:00Z"}],
                    "entities": [
                        {
                            "roles": ["registrar"],
                            "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar Inc."]]],
                        }
                    ],
                },
            )
        if "crt.sh" in str(request.url) and "mytestdomain.org" in str(request.url):
            return httpx.Response(
                200,
                json=[
                    {
                        "id": 998877,
                        "issuer_name": "C=US, O=Let's Encrypt, CN=R11",
                        "not_before": "2026-11-01T00:00:00",
                        "name_value": "mytestdomain.org\nwww.mytestdomain.org",
                    }
                ],
            )
        if "crt.sh" in str(request.url) and "flaky.org" in str(request.url):
            return httpx.Response(502, text="Bad Gateway")
        raise AssertionError(f"Unexpected URL: {request.url}")

    with httpx.Client(transport=httpx.MockTransport(handler)) as hc:
        service = LookupService(
            fixtures_dir=FIXTURES_DIR,
            cache_dir=tmp_path / "cache",
            allow_live=True,
            http_client=hc,
        )
        r1 = service.rdap_lookup("mytestdomain.org")
        r2 = service.rdap_lookup("mytestdomain.org")
        assert r1["fixture"] is False
        assert r1["registrar"] == "Example Registrar Inc."
        assert r1["registered_at"] == "2024-05-01T12:00:00Z"
        assert r1["cached"] is False
        assert r2["cached"] is True

        c1 = service.cert_lookup("mytestdomain.org")
        c2 = service.cert_lookup("mytestdomain.org")
        assert c1["available"] is True
        assert c1["certificates"][0]["fingerprint"] == "crtsh:998877"
        assert c2["cached"] is True

        # Graceful degradation when crt.sh returns 502 (hunt must not crash)
        flaky = service.cert_lookup("flaky.org")
        assert flaky["available"] is False
        assert "502" in flaky["error"]

    assert len(calls) == 3  # 1 RDAP + 1 crt.sh + 1 flaky (cache prevented repeat HTTP calls)


# ---------------------------------------------------------------------------
# 2. Deterministic Linking Rules (Strong, Medium, Weak, Ignored, Confidence)
# ---------------------------------------------------------------------------


def _make_rec(
    rid: str,
    *,
    lang: str = "hi-IN",
    text: str = "sample",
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


def test_strong_signal_links_alone_with_high_confidence() -> None:
    a = _make_rec("M-1", lang="hi-IN", indicators=[("upi", "kyc.help@fakebank")])
    b = _make_rec("M-2", lang="ta-IN", indicators=[("upi", "kyc.help@fakebank")])
    c = _make_rec("M-3", lang="en-IN", indicators=[("phone", "+910000000099")])

    res = link_records([a, b, c], lookup_service=LookupService(fixtures_dir=FIXTURES_DIR, allow_live=False))
    assert len(res.campaigns) == 1
    assert res.campaigns[0].id == "CH-001"
    assert res.campaigns[0].message_ids == ["M-1", "M-2"]
    assert res.campaigns[0].confidence == "High"
    assert res.campaigns[0].possible is False
    assert res.unlinked_ids == ["M-3"]


def test_weak_script_alone_never_links_and_medium_alone_never_links() -> None:
    shared_cues = [
        ("impersonation", "Customs", "customs"),
        ("urgency", "3 hours", None),
        ("payment_request", "Rs 49", None),
        ("threat", "seized", None),
    ]
    # Identical script, zero indicators -> must NOT link
    w1 = _make_rec("W-1", cues=shared_cues)
    w2 = _make_rec("W-2", cues=shared_cues)
    assert compute_script_match(w1, w2) is not None

    # Shared TLS certificate domains (Campaign C fixtures), but ZERO cues -> 1 medium alone must NOT link
    m1 = _make_rec("M-1", indicators=[("domain", "indiapost-customs.example")])
    m2 = _make_rec("M-2", indicators=[("domain", "parcel-clearance.example")])

    service = LookupService(fixtures_dir=FIXTURES_DIR, allow_live=False)
    res_weak = link_records([w1, w2], lookup_service=service)
    assert res_weak.campaigns == []

    res_med_alone = link_records([m1, m2], lookup_service=service)
    assert res_med_alone.campaigns == []


def test_medium_plus_script_links_at_low_possible_confidence() -> None:
    customs_cues = [
        ("impersonation", "Customs", "customs"),
        ("urgency", "4 hours", None),
        ("payment_request", "Rs 49", None),
        ("threat", "seized", None),
    ]
    job_cues = [
        ("reward", "Rs 5000 daily", None),
        ("urgency", "3 slots left", None),
        ("payment_request", "Rs 150 fee", None),
    ]

    # Campaign C: shared cert + matching script
    c1 = _make_rec("C-1", indicators=[("domain", "indiapost-customs.example")], cues=customs_cues)
    c2 = _make_rec("C-2", indicators=[("domain", "parcel-clearance.example")], cues=customs_cues)
    # Campaign D: same registrar within 48h + matching script
    d1 = _make_rec("D-1", indicators=[("domain", "daily-task-earn.example")], cues=job_cues)
    d2 = _make_rec("D-2", indicators=[("domain", "home-review-pay.example")], cues=job_cues)

    service = LookupService(fixtures_dir=FIXTURES_DIR, allow_live=False)
    res = link_records([c1, c2, d1, d2], lookup_service=service)
    assert len(res.campaigns) == 2
    for camp in res.campaigns:
        assert camp.confidence == "Low"
        assert camp.possible is True
        assert camp.edges[0].strength == "medium"

    # Exact-indicator baseline finds ZERO campaigns on C and D
    base = link_records_baseline_exact([c1, c2, d1, d2])
    assert base.campaigns == []


def test_two_medium_signals_link_even_without_cues() -> None:
    # kyc-update.example and kyc-helpdesk.example share BOTH a TLS cert AND same registrar within 13.4h
    k1 = _make_rec("K-1", indicators=[("domain", "kyc-update.example")])
    k2 = _make_rec("K-2", indicators=[("domain", "kyc-helpdesk.example")])
    service = LookupService(fixtures_dir=FIXTURES_DIR, allow_live=False)
    res = link_records([k1, k2], lookup_service=service)
    assert len(res.campaigns) == 1
    assert res.campaigns[0].confidence == "Low"
    kinds = {e.kind for e in res.campaigns[0].edges[0].evidence}
    assert {"shared_certificate", "same_registrar_48h"} <= kinds


def test_ignored_shortener_and_common_registrar_and_conflicting_impersonation_traps() -> None:
    # Two unrelated scams using bit.ly -> must NOT link in ClueHunter, DOES false-link in baseline
    s1 = _make_rec("S-009", indicators=[("domain", "bit.ly"), ("url", "https://bit.ly/a")])
    s2 = _make_rec("S-033", indicators=[("domain", "bit.ly"), ("url", "https://bit.ly/b")])

    # Common registrar > 48h apart (fastloan-punjab.example 2026-11-28 vs powerbill-pay.example 2026-12-10)
    r1 = _make_rec(
        "S-034",
        indicators=[("domain", "fastloan-punjab.example")],
        cues=[("urgency", "5 min", None), ("payment_request", "Rs 299", None)],
    )
    r2 = _make_rec(
        "S-007",
        indicators=[("domain", "powerbill-pay.example")],
        cues=[("urgency", "9:30 PM", None), ("payment_request", "Rs 12", None)],
    )

    service = LookupService(fixtures_dir=FIXTURES_DIR, allow_live=False)
    res = link_records([s1, s2, r1, r2], lookup_service=service)
    assert res.campaigns == []

    # Baseline naively links bit.ly
    base = link_records_baseline_exact([s1, s2])
    assert len(base.campaigns) == 1

    # Conflicting impersonation target prevents weak script match
    bank = _make_rec("B-1", cues=[("impersonation", "SBI", "bank"), ("urgency", "now", None)])
    police = _make_rec("P-1", cues=[("impersonation", "CBI", "police"), ("urgency", "now", None)])
    assert compute_script_match(bank, police) is None


def test_mixed_strong_and_medium_campaign_gets_medium_confidence() -> None:
    # A-B strong (shared phone), B-C medium (shared cert + script), A-C no direct edge
    customs_cues = [
        ("impersonation", "Customs", "customs"),
        ("urgency", "now", None),
        ("payment_request", "Rs 49", None),
    ]
    a = _make_rec("X-1", indicators=[("phone", "+910000000077")], cues=customs_cues)
    b = _make_rec(
        "X-2",
        indicators=[("phone", "+910000000077"), ("domain", "indiapost-customs.example")],
        cues=customs_cues,
    )
    c = _make_rec("X-3", indicators=[("domain", "parcel-clearance.example")], cues=customs_cues)
    d = _make_rec("X-4", indicators=[("domain", "speedpost-duty.example")], cues=customs_cues)

    res = link_records([a, b, c, d], lookup_service=LookupService(fixtures_dir=FIXTURES_DIR, allow_live=False))
    assert len(res.campaigns) == 1
    assert res.campaigns[0].confidence == "Medium"
    assert res.campaigns[0].possible is False


# ---------------------------------------------------------------------------
# 3. Full 40-Sample Evaluation & Baseline Comparison (eval/score.py)
# ---------------------------------------------------------------------------


def test_eval_score_beats_exact_baseline_and_passes_all_traps() -> None:
    answer_key = json.loads(ANSWER_KEY_PATH.read_text(encoding="utf-8"))

    # Synthesize realistic extracted records for all 40 IDs (including realistic cues on C & D
    # and the real ASR miss on S-018/S-023/S-035 to test honest recall reporting)
    customs_cues = [
        ("impersonation", "Customs", "customs"),
        ("urgency", "4 hours", None),
        ("payment_request", "Rs 49", None),
        ("threat", "seized", None),
    ]
    job_cues = [
        ("reward", "Rs 5000", None),
        ("urgency", "last slots", None),
        ("payment_request", "Rs 150", None),
    ]
    kyc_cues = [
        ("impersonation", "Bank KYC", "bank"),
        ("urgency", "tonight", None),
        ("payment_request", "Rs 10", None),
    ]

    records: list[MessageRecord] = []
    # Campaign A (14): 13 linked via UPI/phone, 1 simulated ASR miss (S-018)
    for sid in answer_key["campaigns"]["campaign_a_fake_kyc"]["members"]:
        inds = [] if sid == "S-018" else [("upi", "kyc.help@fakebank")]
        if sid in {"S-001", "S-002", "S-015", "S-017", "S-019"}:
            inds.append(("phone", "+910000000014"))
        records.append(_make_rec(sid, indicators=inds, cues=kyc_cues))

    # Campaign B (6): 5 share cyber-verify-court.example, S-023 simulated ASR miss
    for idx, sid in enumerate(answer_key["campaigns"]["campaign_b_digital_arrest"]["members"], start=1):
        inds = [] if sid == "S-023" else [("domain", "cyber-verify-court.example"), ("phone", f"+91000000002{idx}")]
        records.append(_make_rec(sid, indicators=inds))

    # Campaign C (4): 4 distinct domains sharing TLS cert + matching script
    c_domains = [
        "indiapost-customs.example",
        "parcel-clearance.example",
        "speedpost-duty.example",
        "customs-release.example",
    ]
    for sid, dom in zip(answer_key["campaigns"]["campaign_c_parcel_customs"]["members"], c_domains):
        records.append(_make_rec(sid, indicators=[("domain", dom)], cues=customs_cues))

    # Campaign D (3): 3 distinct domains registered <48h at same registrar + matching script
    d_domains = ["daily-task-earn.example", "home-review-pay.example", "easy-like-income.example"]
    for sid, dom in zip(answer_key["campaigns"]["campaign_d_part_time_job"]["members"], d_domains):
        records.append(_make_rec(sid, indicators=[("domain", dom)], cues=job_cues))

    # Campaign E (3): shared phone +910000000051
    for sid in answer_key["campaigns"]["campaign_e_electricity"]["members"]:
        records.append(_make_rec(sid, indicators=[("phone", "+910000000051")]))

    # Unrelated singles (4) including bit.ly shortener trap + common registrar trap
    records.append(_make_rec("S-009", indicators=[("domain", "bit.ly"), ("url", "https://bit.ly/parcel-fee-demo09")]))
    records.append(_make_rec("S-033", indicators=[("domain", "bit.ly"), ("url", "https://bit.ly/win-prize-33")]))
    records.append(_make_rec("S-034", indicators=[("domain", "fastloan-punjab.example"), ("phone", "+910000000093")]))
    records.append(_make_rec("S-035", indicators=[("phone", "+910000000094")]))

    # Legitimate alerts (6) including urgent bank alert S-008
    for sid in answer_key["legitimate_messages"]:
        cues = [("urgency", "immediately call", None)] if sid == "S-008" else []
        records.append(_make_rec(sid, indicators=[], cues=cues))

    assert len(records) == 40
    report = evaluate_predictions(
        records,
        answer_key,
        lookup_service=LookupService(fixtures_dir=FIXTURES_DIR, allow_live=False),
    )

    ch = report["cluehunter"]["metrics"]
    base = report["baseline_exact"]["metrics"]

    # ClueHunter must strictly beat exact-indicator baseline on precision, recall, and F1
    assert ch["precision"] == 1.0
    assert ch["precision"] > base["precision"]
    assert ch["recall"] > base["recall"]
    assert ch["f1"] > base["f1"]

    # Campaign C & D must achieve 1.0 recall vs 0.0 on baseline
    assert report["per_campaign"]["campaign_c_parcel_customs"]["cluehunter_recall"] == 1.0
    assert report["per_campaign"]["campaign_c_parcel_customs"]["baseline_recall"] == 0.0
    assert report["per_campaign"]["campaign_d_part_time_job"]["cluehunter_recall"] == 1.0
    assert report["per_campaign"]["campaign_d_part_time_job"]["baseline_recall"] == 0.0

    # Honest misses surfaced clearly
    assert report["per_campaign"]["campaign_a_fake_kyc"]["missed_members"] == ["S-018"]
    assert report["per_campaign"]["campaign_b_digital_arrest"]["missed_members"] == ["S-023"]

    # All 4 traps pass
    assert report["traps"]["url_shortener_ignored"] is True
    assert report["traps"]["baseline_fell_for_shortener"] is True
    assert report["traps"]["legitimate_messages_unlinked"] is True
    assert report["traps"]["common_registrar_ignored"] is True
    assert report["traps"]["prompt_injection_still_linked"] is True
