"""The separate page opener: its own server, the client that calls it, and links that try to fool either."""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Iterator

import httpx
import pytest
from fastapi.testclient import TestClient

from app import remote_opener
from app.link_sandbox import analyze_link_in_sandbox
from app.lookups import LookupService
from app.remote_opener import RemoteOpener
from tests.test_audit_fixes import _app

TOKEN = "t" * 40
AUTH = {"Authorization": f"Bearer {TOKEN}"}
OFFLINE = LookupService(allow_live=False)


def _start(port: int, token: str) -> subprocess.Popen[str]:
    env = {"PATH": os.environ["PATH"], "PORT": str(port), "CLUEHUNTER_OPENER_TOKEN": token}
    return subprocess.Popen([sys.executable, "-m", "opener.server"], env=env, stderr=subprocess.PIPE, text=True)


@pytest.fixture(scope="module")
def server() -> Iterator[httpx.Client]:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    process = _start(port, TOKEN)
    try:
        with httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=12) as client:
            for _ in range(100):
                try:
                    client.get("/health")
                    break
                except httpx.TransportError:
                    time.sleep(0.05)
            yield client
    finally:
        process.terminate()
        process.wait(timeout=5)


# ── The opener itself ─────────────────────────────────────────────────────────


def test_opener_answers_health_without_a_password_and_nothing_else(server: httpx.Client) -> None:
    assert server.get("/health").json() == {"service": "cluehunter-opener"}
    assert server.get("/").status_code == 404
    assert server.get("/open").status_code == 404
    assert server.post("/health", headers=AUTH).status_code == 404


@pytest.mark.parametrize("header", [{}, {"Authorization": "Bearer nope"}, {"Authorization": TOKEN}, {"Authorization": "Bearer"}])
def test_opener_needs_the_password(server: httpx.Client, header: dict[str, str]) -> None:
    assert server.post("/open", json={"url": "https://example.com"}, headers=header).status_code == 401


@pytest.mark.parametrize(
    "url",
    [
        "http://169.254.169.254/latest/meta-data", "http://127.0.0.1/", "http://10.0.0.5/", "http://[::1]/",
        "http://localhost/", "http://100.64.0.1/", "http://service.internal/", "http://127.0.0.1:10000/health",
        "file:///etc/passwd", "ftp://example.com/",
    ],
)
def test_opener_never_reaches_private_addresses(server: httpx.Client, url: str) -> None:
    result = server.post("/open", json={"url": url}, headers=AUTH).json()
    assert result["reachable"] is False and result["status_code"] is None and result["signals"] == {}


@pytest.mark.parametrize(
    ("body", "status"),
    [(b"{", 400), (b"[]", 400), (b'{"url": 5}', 400), (b'{"url": " "}', 400), (b"", 413), (b"x" * 5000, 413)],
)
def test_opener_refuses_odd_requests(server: httpx.Client, body: bytes, status: int) -> None:
    assert server.post("/open", content=body, headers=AUTH).status_code == status
    assert server.get("/health").status_code == 200


@pytest.mark.parametrize("token", ["", "short"])
def test_opener_will_not_start_without_a_real_password(token: str) -> None:
    process = _start(0, token)
    assert process.wait(timeout=10) == 1
    assert "CLUEHUNTER_OPENER_TOKEN" in process.stderr.read()  # type: ignore[union-attr]


# ── Calling it ────────────────────────────────────────────────────────────────


class FakeOpener:
    """Plays the remote service: asleep (Render's loading page), awake, or broken."""

    def __init__(self, *, asleep: bool = False, open_status: int = 200) -> None:
        self.asleep = asleep
        self.open_status = open_status
        self.opened: list[str] = []
        self.client = httpx.Client(transport=httpx.MockTransport(self._answer))

    def _answer(self, request: httpx.Request) -> httpx.Response:
        if self.asleep:
            return httpx.Response(200, html="<h1>Service waking up</h1>")
        if request.url.path == "/health":
            return httpx.Response(200, json={"service": "cluehunter-opener"})
        assert request.headers["Authorization"] == f"Bearer {TOKEN}"
        self.opened.append(request.content.decode())
        return httpx.Response(self.open_status, json=_opened("https://bit.ly/3abc", "https://hdfc-login.xyz/verify"))


def _opened(*urls: str, signals: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "executed": True,
        "reachable": True,
        "final_url": urls[-1],
        "redirect_chain": [{"hop": n, "url": u, "status": 200} for n, u in enumerate(urls)],
        "signals": signals or {},
    }


def test_a_sleeping_opener_never_holds_up_a_check(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(remote_opener, "FIRST_ANSWER_SECONDS", 0.2)
    fake = FakeOpener(asleep=True)
    opener = RemoteOpener("https://opener.test", TOKEN, http_client=fake.client)
    started = time.monotonic()
    results = [opener("https://bit.ly/3abc") for _ in range(4)]
    assert time.monotonic() - started < 1
    assert all(r["executed"] is False for r in results) and not opener.awake
    opener.close()


@pytest.mark.parametrize("status", [401, 500, 502])
def test_a_failing_opener_is_reported_as_not_opened(status: int) -> None:
    fake = FakeOpener(open_status=status)
    opener = RemoteOpener("https://opener.test/", TOKEN, http_client=fake.client)
    assert opener("https://bit.ly/3abc")["executed"] is False
    assert len(fake.opened) == 1 and not opener.awake
    opener.close()


@pytest.mark.parametrize(
    ("url", "token"),
    [("", TOKEN), ("http://opener.test", TOKEN), ("opener.test", TOKEN), ("https://opener.test", ""), ("https://opener.test", "short")],
)
def test_a_bad_setting_only_turns_the_opener_off(tmp_path: Path, url: str, token: str) -> None:
    app = _app(tmp_path, opener_url=url, opener_token=token)
    limits = TestClient(app).get("/api/overview").text
    assert '"active_sandbox_enabled":false' in limits


def test_site_uses_the_remote_opener_and_catches_up_after_it_wakes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(remote_opener, "FIRST_ANSWER_SECONDS", 0.2)
    monkeypatch.setattr("app.link_sandbox.run_isolated_active_subprocess", lambda *_, **__: pytest.fail("opened here"))
    fake = FakeOpener(asleep=True)
    app = _app(tmp_path, opener_url="https://opener.test", opener_token=TOKEN, opener_http_client=fake.client)
    client = TestClient(app)
    check = lambda: client.post("/api/links/analyze", json={"url": "https://bit.ly/3abc"}).json()  # noqa: E731

    asleep = check()
    assert asleep["sandbox_mode"] == "passive_sandbox" and asleep["risk_level"] == "medium"
    assert not fake.opened

    fake.asleep = False
    app.state.service._opener._awake_until = time.monotonic() + 60  # noqa: SLF001
    awake = check()
    assert awake["active_sandbox_executed"] is True
    assert awake["final_domain_defanged"] == "hdfc-login[.]xyz" and awake["risk_level"] == "high"
    assert TOKEN not in client.get("/api/overview").text


# ── Links that try to look genuine ────────────────────────────────────────────


def _risk(link: str, *stops: str, signals: dict[str, Any] | None = None) -> Any:
    runner = (lambda url, *, proxy_url="": _opened(*stops, signals=signals)) if stops else None
    return analyze_link_in_sandbox(
        link, lookup_service=OFFLINE, active_sandbox=bool(stops), active_runner=runner, allow_live_passive=False
    )


def test_sending_the_checker_to_the_real_bank_does_not_clear_a_scam() -> None:
    scam, bank = "https://hdfc-login.xyz/verify", "https://www.hdfcbank.com/"
    direct = _risk(scam, scam, bank, signals={"page_title": "HDFC Bank", "has_password_field": True})
    assert direct.risk_level == "high" and direct.page_title is None and direct.form_flags == []
    shortened = _risk("https://bit.ly/3abc", "https://bit.ly/3abc", scam, bank)
    assert shortened.risk_level == "high" and shortened.final_domain_defanged == "hdfc-login[.]xyz"


def test_a_short_link_that_really_goes_to_the_bank_is_fine() -> None:
    result = _risk("https://bit.ly/3abc", "https://bit.ly/3abc", "https://www.hdfcbank.com/")
    assert result.risk_level == "low" and result.final_domain_defanged == "hdfcbank[.]com"


@pytest.mark.parametrize(
    "link",
    [
        "https://www.google.com/url?q=https://hdfc-login.xyz/verify&sa=D",
        "https://www.google.com/url?sa=t&url=https%3A%2F%2Fhdfc-login.xyz%2Fverify",
        "https://www.google.com/amp/s/hdfc-login.xyz/verify",
    ],
)
def test_a_scam_wrapped_in_a_google_link_is_judged_by_where_it_leads(link: str) -> None:
    result = _risk(link)
    assert result.risk_level == "high" and result.final_domain_defanged == "hdfc-login[.]xyz"


@pytest.mark.parametrize(
    "link",
    [
        "https://www.google.com/search?q=hdfc+bank",
        "https://accounts.google.com/signin?continue=https://mail.google.com/",
        "https://www.irctc.co.in/nget/train-search",
    ],
)
def test_ordinary_genuine_links_stay_low_risk(link: str) -> None:
    assert _risk(link).risk_level == "low"
