"""Demo labels in the public threat feed, and the page where a reviewer decides which reported sites go into it."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app import service as service_module
from app.auth import SESSION_COOKIE_NAME
from app.config import Settings
from tests.test_audit_fixes import _app, _send

@pytest.fixture(autouse=True)
def _ai_answers_link_checks(monkeypatch: pytest.MonkeyPatch) -> None:
    """Link checks are saved only when the AI took part, which the stand-in AI does not do."""
    original = service_module.analyze_link_in_sandbox

    def checked(*args: Any, **kwargs: Any) -> Any:
        page = {"ai_analyzed": True, "page_title": "Pay Ravi 9876543210", "page_summary": "Asks for a card."}
        return original(*args, **kwargs).model_copy(update=page)

    monkeypatch.setattr(service_module, "analyze_link_in_sandbox", checked)


SCAM = "Your KYC is blocked, call Ravi Menon on 9876543210 and pay at https://kyc-pay.top/u/ravi?id=77 today"


def _setup(tmp_path: Path, **settings: Any) -> tuple[Any, TestClient]:
    """The app, and a client signed in as the reviewer."""
    cfg = Settings.from_env().model_copy(update={"reviewer_emails": ["owner@site.in"], **settings})
    app = _app(tmp_path, settings=cfg)
    return app, _signed_in(app, "owner@site.in")


def _signed_in(app: Any, email: str) -> TestClient:
    svc = app.state.service
    svc.store.create_user(user_id=f"usr_{email}", email=email, name="N", google_sub=email)
    client = TestClient(app)
    client.cookies.set(SESSION_COOKIE_NAME, svc.auth._issue_session(f"usr_{email}"))
    return client


def _report(app: Any, text: str = SCAM, device: str = "device_00000001") -> str:
    reply = _send(TestClient(app), text, {"X-Device-ID": device})
    assert reply.status_code == 200, reply.text
    return reply.json()["record"]["id"]


def _sites(client: TestClient) -> dict[str, dict[str, Any]]:
    reply = client.get("/api/review/sites")
    assert reply.status_code == 200, reply.text
    return {item["site"]: item for item in reply.json()["items"]}


def _decide(client: TestClient, site: str, decision: str):
    return client.post("/api/review/sites", json={"site": site, "decision": decision})


def _feed(app: Any) -> list[dict[str, Any]]:
    return TestClient(app).get("/api/feed/stix.json").json()["objects"]


# ── Demo labels ───────────────────────────────────────────────────────────────


def test_everything_made_up_in_the_feed_says_so(tmp_path: Path) -> None:
    app, _ = _setup(tmp_path)
    shown = [o for o in _feed(app) if o["type"] in {"campaign", "indicator"}]
    assert len(shown) == 16
    for obj in shown:
        assert "synthetic-demo-data" in obj["labels"] and "demo" in obj["name"].lower()
        assert obj["description"].startswith("Synthetic demo data")
    for obj in shown:
        if obj["type"] == "indicator":
            assert obj["confidence"] == 0 and obj["indicator_types"] == ["unknown"]
    meta = TestClient(app).get("/api/feed/stix.json").json()["x_cluehunter_meta"]
    assert meta["demo_campaigns"] == 3 and meta["reviewed_sites"] == 0 and "synthetic" in meta["notice"]


# ── Who may review ────────────────────────────────────────────────────────────


def test_only_the_reviewer_can_open_or_use_the_page(tmp_path: Path) -> None:
    app, owner = _setup(tmp_path)
    _report(app)
    guest, other = TestClient(app), _signed_in(app, "someone@else.in")
    for client, status in ((guest, 401), (other, 403)):
        assert client.get("/api/review/sites").status_code == status
        assert _decide(client, "kyc-pay.top", "publish").status_code == status
        assert client.post("/api/review/sites/check", json={"site": "kyc-pay.top"}).status_code == status
        assert client.get("/api/auth/me").json()["can_review"] is False
    assert owner.get("/api/auth/me").json()["can_review"] is True
    assert not any("kyc-pay.top" in str(o) for o in _feed(app))


def test_nobody_is_a_reviewer_until_the_setting_is_filled_in(tmp_path: Path) -> None:
    _, client = _setup(tmp_path, reviewer_emails=[])
    assert client.get("/api/review/sites").status_code == 403


def test_reviewer_setting_ignores_capitals_and_spaces(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CLUEHUNTER_REVIEWER_EMAILS", " Owner@Site.in , second@site.in ,")
    assert Settings.from_env().reviewer_emails == ["owner@site.in", "second@site.in"]


def test_another_website_cannot_publish_through_the_reviewers_browser(tmp_path: Path) -> None:
    app, owner = _setup(tmp_path)
    _report(app)
    reply = owner.post(
        "/api/review/sites",
        json={"site": "kyc-pay.top", "decision": "publish"},
        headers={"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"},
    )
    assert reply.status_code == 403 and _sites(owner)["kyc-pay[.]top"]["decision"] is None


# ── What the reviewer sees ────────────────────────────────────────────────────


def test_the_reviewer_sees_the_site_and_never_the_message(tmp_path: Path) -> None:
    app, owner = _setup(tmp_path)
    _report(app)
    reply = owner.get("/api/review/sites")
    for private in ("Menon", "/u/ravi", "9876543210", "id=77", "KYC is", "U-0", "device_"):
        assert private not in reply.text
    item = _sites(owner)["kyc-pay[.]top"]
    assert item["people"] == 1 and item["reported_by_you"] is False and item["decision"] is None
    assert item["page_summary"] == "Asks for a card." and item["outdated"] is False
    assert item["risk_level"] in {"medium", "high"} and item["first_reported_at"].startswith("20")


def test_people_are_counted_once_and_the_reviewer_is_told_apart(tmp_path: Path) -> None:
    app, owner = _setup(tmp_path)
    _report(app, device="device_00000001")
    _report(app, "another text, same site https://kyc-pay.top/z", device="device_00000001")
    _report(app, device="device_00000002")
    assert _send(owner, "I got this too https://kyc-pay.top/q", {"X-Device-ID": "device_00000003"}).status_code == 200
    item = _sites(owner)["kyc-pay[.]top"]
    assert item["people"] == 3 and item["reported_by_you"] is True


def test_genuine_shared_and_demo_sites_are_never_offered(tmp_path: Path) -> None:
    app, owner = _setup(tmp_path)
    _report(app, "Update KYC now at hdfcbank.com or https://bit.ly/abc or wa.me/919811111111 or https://kyc-update.example/a")
    assert _sites(owner) == {}
    for site in ("hdfcbank.com", "bit.ly", "wa.me", "kyc-update.example", "never-reported.top", "not a site", "10.0.0.1"):
        assert _decide(owner, site, "publish").status_code in {400, 404}, site


# ── Deciding ──────────────────────────────────────────────────────────────────


def test_only_a_published_site_reaches_the_feed_and_undo_removes_it(tmp_path: Path) -> None:
    app, owner = _setup(tmp_path)
    _report(app)
    anyone = TestClient(app)
    before = anyone.get("/api/feed/stix.json").headers["etag"]
    assert "kyc-pay.top" not in str(_feed(app))

    assert _decide(owner, "kyc-pay[.]top", "publish").status_code == 200
    assert _sites(owner)["kyc-pay[.]top"]["decision"] == "publish"
    found = [o for o in _feed(app) if "kyc-pay.top" in o.get("pattern", "")]
    assert len(found) == 1
    entry = found[0]
    assert entry["pattern"] == "[domain-name:value = 'kyc-pay.top']"
    assert "reviewed-report" in entry["labels"] and "synthetic-demo-data" not in entry["labels"]
    assert entry["indicator_types"] == ["malicious-activity"] and entry["valid_from"] <= entry["created"]
    assert not any(private in str(_feed(app)) for private in ("ravi", "Ravi", "9876543210", "usr_", "owner@site.in"))
    reply = anyone.get("/api/feed/stix.json", headers={"If-None-Match": before})
    assert reply.status_code == 200 and reply.json()["x_cluehunter_meta"]["reviewed_sites"] == 1

    assert _decide(owner, "kyc-pay[.]top", "undo").status_code == 200
    assert "kyc-pay.top" not in str(_feed(app)) and _sites(owner)["kyc-pay[.]top"]["decision"] is None


def test_a_rejected_site_stays_out_even_when_all_reports_are_published(tmp_path: Path) -> None:
    app, owner = _setup(tmp_path, feed_include_user_reports=True)
    for i in range(2):
        _report(app, f"{i} kyc.help@fakebank pay at https://innocent-shop.com/a", device=f"device_{i:08d}")
    assert "innocent-shop.com" in str(_feed(app))
    assert _decide(owner, "innocent-shop.com", "reject").status_code == 200
    assert "innocent-shop.com" not in str(_feed(app))


def test_a_decision_outlives_the_message_it_came_from(tmp_path: Path) -> None:
    app, owner = _setup(tmp_path)
    mid = _report(app)
    _decide(owner, "kyc-pay.top", "publish")
    assert TestClient(app).delete(f"/api/messages/{mid}", headers={"X-Device-ID": "device_00000001"}).status_code == 200
    item = _sites(owner)["kyc-pay[.]top"]
    assert item["decision"] == "publish" and item["people"] == 0 and item["risk_level"] is None
    assert "kyc-pay.top" in str(_feed(app))
    assert _decide(owner, "kyc-pay.top", "undo").status_code == 200 and _sites(owner) == {}


def test_old_link_checks_are_pointed_out_and_can_be_repeated(tmp_path: Path) -> None:
    app, owner = _setup(tmp_path)
    _report(app)
    store = app.state.service.store
    with store._connect() as conn:
        digest = conn.execute("SELECT target_sha256 FROM link_analyses").fetchone()[0]
    old = store.get_link_analysis(digest)
    store.update_link_payload(digest, {**old, "rules_version": 1})
    assert _sites(owner)["kyc-pay[.]top"]["outdated"] is True
    reply = owner.post("/api/review/sites/check", json={"site": "kyc-pay.top"})
    assert reply.status_code == 200, reply.text
    assert _sites(owner)["kyc-pay[.]top"]["outdated"] is False
    assert owner.post("/api/review/sites/check", json={"site": "never-reported.top"}).status_code == 404


def test_a_link_that_was_never_checked_is_still_listed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    app, owner = _setup(tmp_path)
    _report(app)
    app.state.service.store.delete_link_analyses(
        [link["target_sha256"] for link in TestClient(app, headers={"X-Device-ID": "device_00000001"})
         .get("/api/messages/U-001").json()["link_analyses"]]
    )
    item = _sites(owner)["kyc-pay[.]top"]
    assert item["risk_level"] is None and item["outdated"] is True
