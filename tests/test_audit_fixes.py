"""Regression tests for the 27 Dec audit: fail-open verdicts, privacy, quotas, linking, and session bugs."""

from __future__ import annotations

import json
import random
import re
import threading
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.languages import detect_message_language
from app.link import _group_campaigns, evaluate_pair, link_records
from app.link_sandbox import analyze_link_in_sandbox
from app.lookups import LookupService
from app.main import create_app
from app.models import Cue, Indicator, MessageRecord
from app.report import mask_text_identifiers
from app.sarvam import SarvamAPIError, SarvamClient
from app.storage import ClueStore

PNG = b"\x89PNG\r\n\x1a\n" + b"0" * 64
GUEST = {"X-Device-ID": "device_alpha_0001"}
OTHER = {"X-Device-ID": "device_other_0002"}


class StubSarvam(SarvamClient):
    """In-memory Sarvam stand-in: counts chat calls and can simulate an outage or OCR text."""

    def __init__(self, tmp_path: Path, *, fail_chat: bool = False, ocr_text: str | None = None) -> None:
        super().__init__(api_key="stub", cache_dir=tmp_path / "sarvam")
        self.fail_chat = fail_chat
        self.ocr_text = ocr_text
        self.chat_calls = 0
        self.cues: list[dict[str, Any]] = []

    def chat_completion(self, messages: list[dict[str, str]], **_: Any) -> dict[str, Any]:  # type: ignore[override]
        self.chat_calls += 1
        if self.fail_chat:
            raise SarvamAPIError("credits exhausted", status_code=402)
        return {"content": json.dumps({"cues": self.cues})}

    def parse_document(self, *_: Any, **__: Any) -> dict[str, Any]:  # type: ignore[override]
        if self.ocr_text is None:
            raise SarvamAPIError("ocr down", status_code=500)
        return {"text": self.ocr_text, "ocr_confidence": 0.95, "results": {}}


def _offline(tmp_path: Path) -> LookupService:
    return LookupService(fixtures_dir="data/fixtures", cache_dir=tmp_path / "lookups", allow_live=False)


def _app(tmp_path: Path, stub: SarvamClient | None = None, **kw: Any):
    svc = _offline(tmp_path)
    kw.setdefault("store", ClueStore(":memory:"))
    return create_app(
        sarvam_client=stub or StubSarvam(tmp_path), lookup_service=svc, live_lookup_service=svc, **kw
    )


def _send(client: TestClient, text: str, headers: dict[str, str] | None = None):
    return client.post(
        "/api/analyze",
        data={"consent": "true", "source_type": "text", "text": text},
        headers=GUEST if headers is None else headers,
    )


def _send_png(client: TestClient, language: str = "unknown"):
    return client.post(
        "/api/analyze",
        data={"consent": "true", "source_type": "screenshot", "language": language},
        files={"file": ("a.png", PNG, "image/png")},
        headers=GUEST,
    )


def _google(profile: dict[str, Any]) -> httpx.Client:
    def handler(req: httpx.Request) -> httpx.Response:
        if "token" in str(req.url):
            return httpx.Response(200, json={"access_token": "t"})
        return httpx.Response(200, json={"email_verified": True, "name": "N", **profile})

    return httpx.Client(transport=httpx.MockTransport(handler))


def _start_state(client: TestClient) -> str:
    loc = client.get("/api/auth/google/start", follow_redirects=False).headers["location"]
    match = re.search(r"[?&]state=([^&]+)", loc)
    assert match
    return match.group(1)


# ── Fail-open verdicts ────────────────────────────────────────────────────────


def test_ai_outage_is_reported_and_retried_instead_of_looking_clean(tmp_path: Path) -> None:
    stub = StubSarvam(tmp_path, fail_chat=True)
    client = TestClient(_app(tmp_path, stub, guest_device_quota=3))
    text = "Your account will be blocked today, share the code now"

    first = _send(client, text).json()
    assert first["record"]["analysis_incomplete"] is True
    assert first["quota_remaining"] == 3  # a check we could not finish is not charged
    rid = first["record"]["id"]
    assert client.get(f"/api/messages/{rid}", headers=GUEST).json()["analysis_incomplete"] is True

    # Once the AI is back, resubmitting finishes the analysis rather than replaying the empty result
    stub.fail_chat = False
    stub.cues = [{"type": "threat", "quote": "account will be blocked"}]
    second = _send(client, text).json()
    assert second["record"]["id"] == rid
    assert second["record"]["analysis_incomplete"] is False
    assert [c["type"] for c in second["record"]["cues"]] == ["threat"]


def test_unreadable_screenshot_never_gets_a_clean_result(tmp_path: Path) -> None:
    client = TestClient(_app(tmp_path, StubSarvam(tmp_path, ocr_text="")))
    response = _send_png(client)
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "NOT_A_MESSAGE"


# ── Privacy ───────────────────────────────────────────────────────────────────


def test_submitted_text_is_visible_only_to_submitters(tmp_path: Path) -> None:
    app = _app(tmp_path)
    stub: StubSarvam = app.state.service.server_sarvam
    stub.cues = [{"type": "urgency", "quote": "Priya Sharma act now"}]
    owner, stranger = TestClient(app), TestClient(app)
    secret = "Priya Sharma act now, pay kyc.help@fakebank at https://kyc-update.example/u/priya"
    rid = _send(owner, secret).json()["record"]["id"]

    mine = owner.get(f"/api/messages/{rid}", headers=GUEST).json()
    assert "Priya Sharma" in mine["text_masked"] and mine["redacted"] is False

    theirs = stranger.get(f"/api/messages/{rid}", headers=OTHER)
    assert theirs.status_code == 200 and theirs.json()["redacted"] is True
    assert "priya" not in theirs.text.lower()
    assert theirs.json()["campaign_id"] == "CH-001"  # still contributes to campaign linking

    assert "priya" not in stranger.get("/api/graph", headers=OTHER).text.lower()
    assert "Priya" in owner.get("/api/graph", headers=GUEST).text
    assert stranger.post(f"/api/messages/{rid}/analyze-links", json={}, headers=OTHER).status_code == 403
    assert stranger.post("/api/hunt", json={"seed_id": rid}, headers=OTHER).status_code == 403


def test_graph_etag_differs_between_viewers(tmp_path: Path) -> None:
    app = _app(tmp_path)
    owner, stranger = TestClient(app), TestClient(app)
    _send(owner, "some private words")
    tag = owner.get("/api/graph", headers=GUEST).headers["etag"]
    assert stranger.get("/api/graph", headers={**OTHER, "If-None-Match": tag}).status_code == 200


def test_check_hash_does_not_confirm_other_peoples_submissions(tmp_path: Path) -> None:
    app = _app(tmp_path)
    owner = TestClient(app)
    digest = _send(owner, "a private forwarded message").json()["record"]["meta"]["text_sha256"]
    assert owner.get(f"/api/check-hash/{digest}", headers=GUEST).json()["found"] is True
    assert TestClient(app).get(f"/api/check-hash/{digest}", headers=OTHER).json()["found"] is False


def test_owner_can_delete_a_submission(tmp_path: Path) -> None:
    app = _app(tmp_path)
    a, b = TestClient(app), TestClient(app)
    rid = _send(a, "same scam forwarded to two people").json()["record"]["id"]
    assert _send(b, "same scam forwarded to two people", OTHER).json()["dedup_hit"] is True

    assert TestClient(app).delete(f"/api/messages/{rid}").status_code == 403
    assert a.delete(f"/api/messages/{rid}", headers=GUEST).json()["deleted"] is False  # b still holds it
    assert a.get(f"/api/messages/{rid}", headers=GUEST).json()["redacted"] is True
    assert b.delete(f"/api/messages/{rid}", headers=OTHER).json()["deleted"] is True
    assert b.get(f"/api/messages/{rid}", headers=OTHER).status_code == 404
    assert a.delete("/api/messages/S-001", headers=GUEST).status_code == 403

    # A freed ID is never handed to somebody else's message
    assert _send(a, "a different message").json()["record"]["id"] != rid


def test_phone_and_upi_inside_urls_are_masked(tmp_path: Path) -> None:
    client = TestClient(_app(tmp_path))
    r = _send(client, "wa https://wa.me/919876543210?text=hi pay https://pay-now.xyz/p?pa=ramesh.k@okhdfc")
    for body in (r.text, client.get("/api/graph", headers=GUEST).text):
        assert "9876543210" not in body
        assert "ramesh.k" not in body and "ramesh[.]k" not in body


@pytest.mark.parametrize(
    ("raw", "leak"),
    [
        ("a/c 50100234567890 debited", "50100234567890"),
        ("Aadhaar 4321 8765 2109 linked", "4321 8765 2109"),
        ("आधार ४३२१ ८७६५ २१०९", "४३२१ ८७६५ २१०९"),
        ("card 4111 1111 1111 1111 used", "4111 1111 1111 1111"),
        ("PAN ABCDE1234F", "ABCDE1234F"),
        ("mail priya.s@corpmail.com", "priya.s@"),
        ("OTP is 482913", "482913"),
        ("482913 is your OTP", "482913"),
    ],
)
def test_sensitive_identifiers_are_masked(raw: str, leak: str) -> None:
    assert leak not in mask_text_identifiers(raw, test_mode=True, defang_urls=True)


@pytest.mark.parametrize(
    "raw", ["Due 25-12-2026 10:30", "Pay Rs 5000 today", "call 1930", "share TLS certificate crtsh:12345678901"]
)
def test_ordinary_numbers_are_left_alone(raw: str) -> None:
    assert mask_text_identifiers(raw, test_mode=True, defang_urls=True) == raw


# ── Campaign linking and threat feed ──────────────────────────────────────────


def test_official_and_shared_domains_never_link_or_reach_stix(tmp_path: Path) -> None:
    client = TestClient(_app(tmp_path))
    texts = [
        "Rs 500 debited, not you? visit sbi.co.in", "Statement ready at sbi.co.in",
        "watch https://youtube.com/a", "see https://youtube.com/b",
        "join wa.me/919811111111", "order at wa.me/919822222222",
        "login hdfc.bank.in", "login hdfc.bank.in now",
    ]
    for t in texts:
        assert _send(client, t).json()["record"]["campaign_id"] is None, t
    feed = client.get("/api/feed/stix.json").text
    assert not any(d in feed for d in ("sbi.co.in", "youtube.com", "wa.me", "bank.in"))


def test_strangers_cannot_publish_an_innocent_domain_in_the_threat_feed(tmp_path: Path) -> None:
    def feed_after_reports(**kw: Any) -> str:
        app = _app(tmp_path, **kw)
        for i in range(2):  # the UPI ID also ties these to a genuine demo campaign
            _send(TestClient(app), f"{i} kyc.help@fakebank innocent-shop.com", {"X-Device-ID": f"device_{i:08d}"})
        return TestClient(app).get("/api/feed/stix.json").text

    feed = feed_after_reports()
    assert "innocent-shop.com" not in feed and "kyc-update.example" in feed
    opted_in = Settings.from_env().model_copy(update={"feed_include_user_reports": True})
    assert "innocent-shop.com" in feed_after_reports(settings=opted_in)


def test_campaign_ids_stay_stable_as_new_reports_arrive(tmp_path: Path) -> None:
    client = TestClient(_app(tmp_path))
    before = {n["id"]: n["campaign_id"] for n in client.get("/api/graph").json()["nodes"]}
    domain = next(
        i["value"].replace("[.]", ".")
        for n in client.get("/api/graph").json()["nodes"] if n["id"] == "S-028"
        for i in n["indicators"] if i["type"] == "domain"
    )
    for i in range(16):
        assert _send(client, f"report {i} {domain}").json()["record"]["campaign_id"] == before["S-028"]
    after = {n["id"]: n["campaign_id"] for n in client.get("/api/graph").json()["nodes"]}
    assert {k: after[k] for k in before} == before


def test_indexed_linking_matches_exhaustive_comparison(tmp_path: Path) -> None:
    rng = random.Random(7)
    svc = _offline(tmp_path)
    demo = [MessageRecord.model_validate(r) for r in json.loads(Path("data/demo_records.json").read_text())]
    domains = [i.value for r in demo for i in r.indicators if i.type == "domain"]
    cues = ["urgency", "threat", "reward", "payment_request"]
    extra = [
        MessageRecord(
            id=f"U-{n:03d}", source_type="text", text="x",
            indicators=[Indicator(type="domain", value=rng.choice(domains))]
            + [Indicator(type="phone", value=f"+9198000000{rng.randint(10, 60)}")] * rng.randint(0, 1),
            cues=[Cue(type=c, quote="q") for c in rng.sample(cues, 3)],  # type: ignore[arg-type]
        )
        for n in range(60)
    ]
    recs = sorted(demo + extra, key=lambda r: r.id)
    doms = {d for d in domains}
    rdap = {d: svc.rdap_lookup(d) for d in doms}
    certs = {d: svc.cert_lookup(d) for d in doms}
    exhaustive = [
        e for i, a in enumerate(recs) for b in recs[i + 1:]
        if (e := evaluate_pair(a, b, rdap_by_domain=rdap, certs_by_domain=certs)) is not None
    ]
    assert link_records(recs, lookup_service=svc) == _group_campaigns(recs, exhaustive)


# ── Link verdicts ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "host",
    ["delhivery.com", "bluedart.com", "canarabank.com", "pnbindia.in", "hdfc.bank.in",
     "training.com", "taxis.com", "cupid.com", "turbine.com"],
)
def test_genuine_sites_are_not_flagged_as_impersonation(tmp_path: Path, host: str) -> None:
    res = analyze_link_in_sandbox(host, lookup_service=_offline(tmp_path), allow_live_passive=False)
    assert (res.risk_level, res.impersonated_brand) == ("low", None)


@pytest.mark.parametrize(
    "url",
    ["https://sites.google.com/view/sbi-kyc-update", "https://sbikyc.xyz/login", "https://hdfcbank-verify.top",
     "https://sbi.bank.in.verify-kyc.xyz"],
)
def test_lookalike_and_hosted_phishing_is_high_risk(tmp_path: Path, url: str) -> None:
    assert analyze_link_in_sandbox(
        url, lookup_service=_offline(tmp_path), allow_live_passive=False
    ).risk_level == "high"


class _GullibleSarvam(StubSarvam):
    def chat_completion(self, messages: list[dict[str, str]], **_: Any) -> dict[str, Any]:  # type: ignore[override]
        return {
            "content": json.dumps(
                {
                    "risk_level": "low",
                    "verdict_title": "Official and safe",
                    "plain_summary": "This page is genuine.",
                    "impersonated_brand": None,
                    "key_findings": ["Looks genuine"],
                    "recommended_action": "You can open this link and log in.",
                }
            )
        }


def test_overruled_ai_cannot_keep_its_reassuring_words(tmp_path: Path) -> None:
    res = analyze_link_in_sandbox(
        "https://sbikyc.xyz/login", lookup_service=_offline(tmp_path),
        sarvam_client=_GullibleSarvam(tmp_path), allow_live_passive=False, use_cache=False,
    )
    assert res.risk_level == "high"
    assert "safe" not in res.verdict_title.lower()
    assert "genuine" not in res.plain_summary + " ".join(res.ai_findings)
    assert res.recommended_action.startswith("Do not tap")


def test_link_verdict_made_without_ai_is_not_cached_forever(tmp_path: Path) -> None:
    stub = StubSarvam(tmp_path, fail_chat=True)
    client = TestClient(_app(tmp_path, stub))
    first = client.post("/api/links/analyze", json={"url": "https://foo-bar.xyz"}).json()
    assert first["ai_analyzed"] is False
    calls = stub.chat_calls
    client.post("/api/links/analyze", json={"url": "https://foo-bar.xyz"})
    assert stub.chat_calls > calls


# ── Quotas, sessions, and storage ─────────────────────────────────────────────


def test_link_checks_respect_daily_cap_and_degrade(tmp_path: Path) -> None:
    stub = StubSarvam(tmp_path)
    client = TestClient(_app(tmp_path, stub, daily_server_cap=1))
    results = [client.post("/api/links/analyze", json={"url": f"https://foo{i}.com"}) for i in range(4)]
    assert [r.status_code for r in results] == [200] * 4  # rule-based verdict still works
    assert stub.chat_calls <= 2  # one budgeted analysis (with its single JSON retry)


def test_spoofed_forwarded_for_cannot_reset_guest_quota(tmp_path: Path) -> None:
    app = _app(tmp_path, guest_device_quota=3)
    codes = [
        _send(TestClient(app), f"test message {i}", {"X-Device-ID": f"device_{i:08d}", "X-Forwarded-For": f"9.9.9.{i}, 49.36.1.1"}).status_code
        for i in range(10)
    ]
    assert codes.count(200) == 6  # default IP ceiling is 2x the device quota


def test_directly_exposed_server_ignores_forwarded_for(tmp_path: Path) -> None:
    def codes(app: Any) -> list[int]:
        return [
            _send(
                TestClient(app, client=("49.36.1.1", 5000)), f"test message {i}",
                {"X-Device-ID": f"device_{i:08d}", "X-Forwarded-For": f"9.9.9.{i}"},
            ).status_code
            for i in range(8)
        ]

    # No proxy in front: the caller's public address counts, not the header they wrote
    assert codes(_app(tmp_path, guest_device_quota=3)).count(200) == 6
    # A proxy with a public address (e.g. Cloudflare) is trusted once its hop count is configured
    behind_cdn = Settings.from_env().model_copy(update={"trusted_proxy_hops": 1})
    assert codes(_app(tmp_path, settings=behind_cdn, guest_device_quota=3)).count(200) == 8


def test_quota_is_atomic_under_concurrency(tmp_path: Path) -> None:
    store = ClueStore(tmp_path / "q.db")
    store.create_user(user_id="u", email="a@b.c", name="n", google_sub="g")
    barrier, granted = threading.Barrier(16), []

    def _go() -> None:
        barrier.wait()
        granted.append(store.increment_user_weekly_usage("u", "W", 3)[0])

    for _ in range(5):
        threads = [threading.Thread(target=_go) for _ in range(16)]
        [t.start() for t in threads]
        [t.join() for t in threads]
    assert sum(granted) == 3


def test_failed_check_does_not_consume_quota(tmp_path: Path) -> None:
    client = TestClient(_app(tmp_path, guest_device_quota=3))
    assert _send_png(client).status_code == 502
    assert client.get("/api/auth/me", headers=GUEST).json()["guest_quota_remaining"] == 3


def test_two_server_processes_never_share_a_record_id(tmp_path: Path) -> None:
    db = tmp_path / "shared.db"
    ids = [
        _send(TestClient(app), f"message number {i}").json()["record"]["id"]
        for i, app in enumerate([_app(tmp_path, store=ClueStore(db)), _app(tmp_path, store=ClueStore(db))])
    ]
    assert len(set(ids)) == 2
    assert ClueStore(db).get_record(ids[0]).text == "message number 0"  # type: ignore[union-attr]


def test_oauth_callback_requires_the_browser_that_started_it(tmp_path: Path) -> None:
    app = _app(
        tmp_path, google_client_id="i", google_client_secret="s",
        google_http_client=_google({"sub": "attacker", "email": "attacker@x.com"}),
    )
    attacker, victim = TestClient(app), TestClient(app)
    state = _start_state(attacker)
    r = victim.get(f"/api/auth/google/callback?code=x&state={state}", follow_redirects=False)
    assert "auth_error=invalid_oauth_state" in r.headers["location"]
    assert victim.get("/api/auth/me").json()["authenticated"] is False


def test_history_includes_messages_someone_else_sent_first(tmp_path: Path) -> None:
    app = _app(
        tmp_path, google_client_id="i", google_client_secret="s",
        google_http_client=_google({"sub": "u1", "email": "u1@x.com"}),
    )
    _send(TestClient(app), "widely forwarded scam")
    user = TestClient(app)
    user.get(f"/api/auth/google/callback?code=x&state={_start_state(user)}", follow_redirects=False)
    assert _send(user, "widely forwarded scam", {}).json()["dedup_hit"] is True
    assert len(user.get("/api/auth/history").json()["items"]) == 1


def test_quota_env_typos_fail_loudly_and_inline_comments_work(monkeypatch: pytest.MonkeyPatch) -> None:
    # `docker run --env-file` keeps inline comments, which used to silently disable every limit
    monkeypatch.setenv("CLUEHUNTER_GUEST_DEVICE_QUOTA", "3        # Max free checks")
    assert Settings.from_env().guest_device_quota == 3
    monkeypatch.setenv("CLUEHUNTER_GUEST_DEVICE_QUOTA", "three")
    with pytest.raises(ValueError, match="CLUEHUNTER_GUEST_DEVICE_QUOTA"):
        Settings.from_env()


# ── Language and static assets ────────────────────────────────────────────────


def test_auto_language_follows_the_text(tmp_path: Path) -> None:
    client = TestClient(_app(tmp_path, StubSarvam(tmp_path, ocr_text="உங்கள் வங்கி கணக்கு முடக்கப்படும்")))
    assert _send_png(client).json()["record"]["language"] == "ta-IN"
    assert detect_message_language("Your parcel is on hold, pay the customs fee today") == "en-IN"
    assert detect_message_language("Aapka account band ho jayega, turant KYC karein") == "hi-IN"


def test_app_assets_revalidate_so_deploys_are_not_stale(tmp_path: Path) -> None:
    client = TestClient(_app(tmp_path))
    r = client.get("/static/app.js")
    assert r.headers["cache-control"] == "no-cache"
    assert client.get("/static/app.js", headers={"If-None-Match": r.headers["etag"]}).status_code == 304
    assert client.get("/static/favicon.svg").status_code == 200
