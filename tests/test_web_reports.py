"""Websites that were switched off, that could not be opened, or that people warn about online."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from app import service as service_module
from app.config import Settings
from app.link_sandbox import LinkAnalysisResult, _page_name, analyze_link_in_sandbox
from app.lookups import LookupService
from app.main import create_app
from app.storage import ClueStore
from tests.test_audit_fixes import GUEST, StubSarvam, _app, _offline, _send

SITE = "zorvani.com"
TRUECALLER = {
    "url": "https://www.truecaller.com/scam-checker/post/is-this-real-1?ref=9876543210",
    "title": "Is this real? Call 9876543210",
    "description": f"They tempt you with greed. This is a link https://www.{SITE}/?sr=ID1#/about",
}


class Net:
    """Stands in for the registry, the blocklist and the owner's Firecrawl."""

    def __init__(
        self, tmp_path: Path, *found: Any, days_old: int = 126, status: list[str] | None = None, reply: Any = None, key: str = ""
    ) -> None:
        self.found, self.days_old, self.status, self.reply = list(found), days_old, status or ["active"], reply
        self.registry_down = False
        self.searches: list[httpx.Request] = []
        self.lookups = LookupService(
            cache_dir=tmp_path / "lookups",
            http_client=httpx.Client(transport=httpx.MockTransport(self._answer), follow_redirects=True),
            search_url="http://firecrawl-api:3002/v2/",
            search_key=key,
        )

    def _answer(self, request: httpx.Request) -> httpx.Response:
        if request.url.host == "rdap.org":
            if self.registry_down:
                raise httpx.ConnectError("down")
            when = (datetime.now(timezone.utc) - timedelta(days=self.days_old, hours=1)).isoformat()
            events = [{"eventAction": "registration", "eventDate": when}]
            return httpx.Response(200, json={"events": events, "status": self.status})
        if request.url.host != "firecrawl-api":
            return httpx.Response(200, json={} if "dns" in request.url.host else [])
        self.searches.append(request)
        if isinstance(self.reply, Exception):
            raise self.reply
        return self.reply or httpx.Response(200, json={"success": True, "data": {"web": self.found}})

    def check(self, link: str = f"https://{SITE}/u/ravi", opened: dict[str, Any] | None = None) -> LinkAnalysisResult:
        page = {"executed": True, "reachable": False} if opened is None else opened
        return analyze_link_in_sandbox(
            link, lookup_service=self.lookups, active_sandbox=True, active_runner=lambda *_, **__: page, allow_live_passive=False
        )


def _opened(url: str = f"https://{SITE}/", status: int = 200) -> dict[str, Any]:
    signals = {"page_title": "Hello", "visible_text_snippet": "Hello and welcome"}
    return {"executed": True, "reachable": True, "final_url": url, "status_code": status, "signals": signals}


# ── Switched-off websites ─────────────────────────────────────────────────────


@pytest.mark.parametrize("status", ["client hold", "clientHold", "server hold", "redemption period", "pending delete"])
def test_a_switched_off_website_is_a_warning_sign(tmp_path: Path, status: str) -> None:
    result = Net(tmp_path, status=[status, "client transfer prohibited"]).check()
    assert result.switched_off is True and result.risk_level == "medium" and result.page_unread is False
    assert "switched it off" in result.plain_summary and f"{SITE.replace('.', '[.]')}" in result.plain_summary


def test_ordinary_registry_locks_mean_nothing(tmp_path: Path) -> None:
    locks = ["client transfer prohibited", "server delete prohibited", "client update prohibited", "auto renew period"]
    result = Net(tmp_path, status=locks).check(opened=_opened())
    assert result.switched_off is False and result.risk_level == "low"


def test_the_registry_is_asked_again_after_a_day_and_an_old_answer_beats_none(tmp_path: Path) -> None:
    net = Net(tmp_path)
    assert net.lookups.rdap_lookup(SITE)["status"] == ["active"]
    net.status = ["client hold"]
    assert net.lookups.rdap_lookup(SITE)["status"] == ["active"]
    for path in (tmp_path / "lookups" / "rdap").iterdir():
        saved = json.loads(path.read_text())
        path.write_text(json.dumps({**saved, "cached_at": "2026-01-01T00:00:00+00:00"}))
    net.registry_down = True
    assert net.lookups.rdap_lookup(SITE)["status"] == ["active"]
    net.registry_down = False
    assert net.lookups.rdap_lookup(SITE)["status"] == ["client hold"]


@pytest.mark.parametrize("trouble", [httpx.ReadTimeout("hangs"), httpx.Response(429), httpx.Response(502)])
@pytest.mark.parametrize(("name", "second"), [("zorvani.com", "rdap.verisign.com"), ("zorvani.top", "rdap.org")])
def test_a_registry_that_hangs_is_asked_a_second_time(tmp_path: Path, trouble: Any, name: str, second: str) -> None:
    asked: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        asked.append(request.url.host)
        if len(asked) > 1:
            return httpx.Response(200, json={"status": ["client hold"]})
        if isinstance(trouble, Exception):
            raise trouble
        return trouble

    lookups = LookupService(cache_dir=tmp_path, http_client=httpx.Client(transport=httpx.MockTransport(answer)))
    assert lookups.rdap_lookup(name)["status"] == ["client hold"] and asked == ["rdap.org", second]


def test_a_name_the_registry_does_not_know_is_asked_about_once(tmp_path: Path) -> None:
    asked: list[str] = []
    client = httpx.Client(transport=httpx.MockTransport(lambda r: asked.append(r.url.host) or httpx.Response(404)))
    assert "404" in LookupService(cache_dir=tmp_path, http_client=client).rdap_lookup(SITE)["error"] and asked == ["rdap.org"]


# ── Websites we could not open ────────────────────────────────────────────────


@pytest.mark.parametrize(
    "opened",
    [
        {"executed": True, "reachable": False},
        {"executed": False, "reachable": False},
        _opened(status=403),
        _opened("https://www.hdfcbank.com/"),
    ],
)
def test_an_unknown_website_we_could_not_open_is_never_called_clean(tmp_path: Path, opened: dict[str, Any]) -> None:
    result = Net(tmp_path).check(opened=opened)
    assert result.risk_level == "low" and result.page_unread is True
    assert "could not see the page" in result.plain_summary and "no scam signs" not in result.plain_summary


def test_old_known_and_opened_websites_are_not_held_back(tmp_path: Path) -> None:
    assert Net(tmp_path / "a").check(opened=_opened()).page_unread is False
    assert Net(tmp_path / "b", days_old=900).check().page_unread is False
    assert Net(tmp_path / "c").check("https://www.hdfcbank.com/").page_unread is False


def test_a_website_missed_while_the_opener_slept_is_opened_later(tmp_path: Path) -> None:
    svc = _app(tmp_path, active_sandbox_enabled=True).state.service
    row = {"rules_version": 99, "sandbox_mode": "passive_sandbox", "page_unread": True}
    assert svc._needs_recheck(row) is svc._opens_pages  # noqa: SLF001
    assert svc._needs_recheck({**row, "sandbox_mode": "active_sandbox"}) is False  # noqa: SLF001


# ── What people say online ────────────────────────────────────────────────────


def test_a_scam_post_counts_and_only_the_website_name_is_sent(tmp_path: Path) -> None:
    net = Net(tmp_path, TRUECALLER, key="secret-key")
    result = net.check(f"https://{SITE}/u/ravi?phone=9876543210", opened=_opened())
    assert result.risk_level == "medium" and "on Truecaller" in result.plain_summary
    [report] = result.web_reports
    assert report["url"] == "https://www.truecaller.com/scam-checker/post/is-this-real-1"
    assert "9876543210" not in report["title"]
    [search] = net.searches
    assert str(search.url) == "http://firecrawl-api:3002/v2/search" and search.headers["authorization"] == "Bearer secret-key"
    sent = search.content.decode()
    assert SITE in sent and "ravi" not in sent and "9876543210" not in sent


@pytest.mark.parametrize(
    "item",
    [
        {**TRUECALLER, "url": "https://recover-your-money.top/scam"},
        {**TRUECALLER, "url": "https://truecaller.com.evil.top/scam-checker/1"},
        {**TRUECALLER, "url": "http://www.truecaller.com/scam-checker/1"},
        {**TRUECALLER, "url": "javascript:alert(1)//truecaller.com/scam"},
        {**TRUECALLER, "url": "https://[bad"},
        {**TRUECALLER, "description": f"This is about not{SITE}, a scam"},
        {**TRUECALLER, "description": f"This is about {SITE}.in, a scam"},
        {**TRUECALLER, "url": "https://www.reddit.com/r/india/1", "title": "My shop", "description": f"I made {SITE}"},
        "not a result",
        {},
    ],
)
def test_other_search_results_are_ignored(tmp_path: Path, item: Any) -> None:
    result = Net(tmp_path, item).check(opened=_opened())
    assert result.web_reports == [] and result.risk_level == "low"


def test_the_name_on_the_page_is_looked_up_too_and_failed_searches_are_tried_again(tmp_path: Path) -> None:
    net = Net(tmp_path, {"url": "https://zorvanibank.com/", "title": "Zorvani Bank", "description": "Official website"})
    opened = _opened()
    opened["signals"] |= {"page_title": "Zorvani Bank | Log in"}
    net.check(opened=opened)
    assert sorted(json.loads(s.content)["query"] for s in net.searches) == [f'"{SITE}" scam', "Zorvani Bank official website"]
    found = net.lookups.web_research(SITE, page_name="Zorvani Bank")
    assert found["same_name"] == [{"found_on": "zorvanibank.com", "title": "Zorvani Bank", "text": "Official website"}]
    assert len(net.searches) == 2  # answered from the saved result
    broken = Net(tmp_path / "b", reply=httpx.Response(500))
    broken.lookups.web_research(SITE)
    broken.lookups.web_research(SITE)
    assert len(broken.searches) == 2


@pytest.mark.parametrize(
    ("signals", "name"),
    [
        ({"page_title": "Kaveri Microfinance - Instant loans"}, "Kaveri Microfinance"),
        ({"page_title": "Welcome to Acme Tools"}, "Acme Tools"),
        ({"page_title": "Login", "site_name": "Acme Tools"}, "Acme Tools"),
        ({"page_title": "Zorvani | Trade"}, ""),
        ({"page_title": "Home"}, ""), ({"page_title": "Sign in"}, ""), ({}, ""),
        ({"page_title": "Hello Ravi"}, ""), ({"page_title": "Welcome Sunita"}, ""), ({"page_title": "Call 9876543210"}, ""),
    ],
)
def test_only_a_company_name_is_taken_from_a_page(signals: dict[str, Any], name: str) -> None:
    assert _page_name(signals, SITE) == name


def test_posts_do_not_count_against_old_or_genuine_websites(tmp_path: Path) -> None:
    old = Net(tmp_path / "a", TRUECALLER, days_old=900).check(opened=_opened())
    assert old.web_reports == [] and old.risk_level == "low"
    net = Net(tmp_path / "b", TRUECALLER)
    for name in ("hdfcbank.com", "netbanking.hdfcbank.com", "bit.ly", "t.me", "vercel.app", "shop.example", "10.0.0.5", "localhost"):
        assert net.lookups.web_research(name)["mentions"] == []
    assert net.searches == []


@pytest.mark.parametrize(
    "reply",
    [
        httpx.ConnectError("down"),
        httpx.ReadTimeout("slow"),
        httpx.Response(500),
        httpx.Response(401, json={"success": False}),
        httpx.Response(302, headers={"location": "http://elsewhere.test/"}),
        httpx.Response(200, text="<html>"),
        httpx.Response(200, json=[]),
        httpx.Response(200, json={"success": True, "data": None}),
        httpx.Response(200, json={"success": True, "data": {"web": None}}),
        httpx.Response(200, json={"success": True, "data": {}}),
    ],
)
def test_a_broken_search_never_breaks_or_flags_a_check(tmp_path: Path, reply: Any) -> None:
    result = Net(tmp_path, reply=reply).check(opened=_opened())
    assert result.web_reports == [] and result.risk_level == "low"


def test_the_search_is_off_unless_it_is_set_up(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    net = Net(tmp_path, TRUECALLER)
    net.lookups.search_url = ""
    assert not any(net.lookups.web_research(SITE).values()) and net.searches == []
    monkeypatch.setenv("CLUEHUNTER_FIRECRAWL_URL", " http://firecrawl-api:3002 ")
    monkeypatch.setenv("CLUEHUNTER_FIRECRAWL_API_KEY", "secret-key")
    app = create_app(
        sarvam_client=StubSarvam(tmp_path), lookup_service=_offline(tmp_path), store=ClueStore(":memory:"), settings=Settings.from_env()
    )
    lookups = app.state.service.live_lookup
    assert (lookups.search_url, lookups.search_key) == ("http://firecrawl-api:3002", "secret-key")
    assert "secret-key" not in TestClient(app).get("/api/overview").text


def test_the_whole_way_from_a_message_to_the_answer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    net = Net(tmp_path, TRUECALLER, status=["client hold"])
    original = service_module.analyze_link_in_sandbox
    monkeypatch.setattr(
        service_module, "analyze_link_in_sandbox", lambda *a, **k: original(*a, **k).model_copy(update={"ai_analyzed": True})
    )
    app = create_app(
        sarvam_client=StubSarvam(tmp_path), lookup_service=_offline(tmp_path), live_lookup_service=net.lookups, store=ClueStore(":memory:")
    )
    reply = _send(TestClient(app), f"{SITE} someone sent me this, is it suspicious?", GUEST)
    assert reply.status_code == 200, reply.text
    [link] = TestClient(app, headers=GUEST).get("/api/messages/U-001").json()["link_analyses"]
    assert link["risk_level"] == "medium" and link["switched_off"] is True
    assert link["web_reports"][0]["source"] == "Truecaller"


TRUSTPILOT = {
    "url": f"https://nz.trustpilot.com/review/www.{SITE}?page=8",
    "title": f"Read Customer Service Reviews of {SITE}",
    "description": "Rated 1 out of 5 stars. It's totally fake app no contact number",
}


def test_bad_reviews_on_trustpilot_are_shown(tmp_path: Path) -> None:
    [report] = Net(tmp_path, TRUSTPILOT).check().web_reports
    assert report["source"] == "Trustpilot" and report["url"] == f"https://nz.trustpilot.com/review/www.{SITE}"


@pytest.mark.parametrize(
    ("site", "found"),
    [
        # A list of companies: the complaint is about another one.
        (SITE, {**TRUSTPILOT, "url": "https://www.trustpilot.com/categories/dns_provider", "description": f"SCAM. www.{SITE}"}),
        (SITE, {**TRUSTPILOT, "url": f"https://www.trustpilot.com/review/not{SITE}"}),
        (SITE, {**TRUSTPILOT, "description": "Reviewers had a great experience with this company."}),
        # The website's own name is not a complaint.
        ("cheatmeals.com", {"url": "https://www.trustpilot.com/review/cheatmeals.com", "title": "Reviews of cheatmeals.com"}),
    ],
)
def test_other_trustpilot_pages_are_ignored(tmp_path: Path, site: str, found: dict[str, str]) -> None:
    net = Net(tmp_path, found)
    assert net.check(f"https://{site}/").web_reports == [] and len(net.searches) == 1
