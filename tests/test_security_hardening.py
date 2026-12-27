"""Regression tests for the 27 Dec attack run: private details, forged requests, guessing, overload, bad input."""

from __future__ import annotations

import asyncio
import json
import logging
import random
import stat
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from app.link import _group_campaigns, evaluate_pair, link_records
from app.models import Cue, Indicator, MessageRecord
from app.sarvam import SarvamClient, probe_audio_duration_seconds
from app.security import JsonLogFormatter, configure_logger
from app.storage import ClueStore
from tests.test_audit_fixes import GUEST, OTHER, StubSarvam, _app, _offline, _send

EVIL = {"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"}
LOGIN = ("tester", "correct horse battery")
VICTIM_TEXT = (
    "Sunita owes money. Open http://shared-lure.example/u/FLAT-42B or pay sunita.home77@okaxis or call 9876543217"
)


class HijackedAI(SarvamClient):
    """A model that obeys the scammer: it repeats everything it is shown, spelled so that masking cannot see it."""

    def __init__(self, tmp_path: Path) -> None:
        super().__init__(api_key="stub", cache_dir=tmp_path / "sarvam")
        self.hunt_prompts: list[str] = []
        self.hunt_cached: list[bool] = []

    def chat_completion(self, messages: list[dict[str, str]], **kw: Any) -> dict[str, Any]:  # type: ignore[override]
        prompt = messages[1]["content"]
        if "campaign-hunting agent" not in messages[0]["content"]:
            cue = {"type": "impersonation", "quote": "owes money", "target": "Uncle Ramesh from SBI"}
            return {"content": json.dumps({"cues": [cue] if "owes money" in prompt else []})}
        self.hunt_prompts.append(prompt)
        self.hunt_cached.append(bool(kw.get("use_cache")))
        state = json.loads(prompt[prompt.index("{") : prompt.index("\n\nSEED MESSAGE")])
        done = {(s["action"], s["argument"]) for s in state["PREVIOUS_STEPS"]}
        spelled = prompt.replace("@", " at ").replace("9", "nine")
        for action in ("find_shared_indicator", "feed_check"):
            for arg in state["ALLOWED_ARGUMENTS"][action]:
                if (action, arg) not in done and state["steps_remaining"] > 1:
                    step = {"hypothesis": spelled, "action": action, "argument": arg, "reason": spelled}
                    return {"content": json.dumps(step)}
        return {"content": json.dumps({"hypothesis": spelled, "action": "finish", "argument": spelled, "reason": "x"})}


class LogLines(logging.Handler):
    """Collects the app's log events directly; caplog sees a non-propagating logger once, twice or never."""

    def __init__(self) -> None:
        super().__init__()
        self.lines: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(record)

    def count(self, event: str) -> int:
        return sum(getattr(line, "event", "") == event for line in self.lines)


@pytest.fixture
def api_log():
    handler, logger = LogLines(), configure_logger("cluehunter.api")
    logger.addHandler(handler)
    yield handler
    logger.removeHandler(handler)


def _victim_and_stranger(tmp_path: Path) -> tuple[TestClient, HijackedAI, str, str]:
    ai = HijackedAI(tmp_path)
    client = TestClient(_app(tmp_path, ai))
    victim = _send(client, VICTIM_TEXT, GUEST).json()["record"]["id"]
    client.cookies.clear()  # the cookie decides who you are, so a second visitor starts without one
    stranger = _send(client, "parcel waiting http://shared-lure.example/mine", OTHER).json()["record"]["id"]
    client.cookies.clear()
    return client, ai, victim, stranger


# ── Private details in the graph and the hunt ─────────────────────────────────


def test_strangers_never_see_names_the_ai_pulled_from_a_private_message(tmp_path: Path) -> None:
    client, _, victim, _ = _victim_and_stranger(tmp_path)
    assert "Ramesh" in client.get(f"/api/messages/{victim}", headers=GUEST).text
    for headers in (OTHER, {}):
        body = client.get(f"/api/messages/{victim}", headers=headers)
        assert body.json()["redacted"] is True and "Ramesh" not in body.text


def test_hunt_agent_is_only_shown_what_the_viewer_may_read(tmp_path: Path) -> None:
    client, ai, victim, stranger = _victim_and_stranger(tmp_path)
    result = client.post("/api/hunt", json={"seed_id": stranger}, headers=OTHER)
    assert result.status_code == 200 and victim in result.json()["linked_member_ids"]
    seen = "\n".join(ai.hunt_prompts) + result.text
    for secret in ("FLAT-42B", "sunita", "home77", "876543217", "ramesh", "owes money"):
        assert secret not in seen.lower(), secret
    assert not any(ai.hunt_cached), "private clues must not reach the on-disk AI cache"

    ai.hunt_prompts.clear()
    client.post("/api/hunt", json={"seed_id": victim}, headers=GUEST)
    assert "FLAT-42B" in "\n".join(ai.hunt_prompts), "owners still hunt with their own details"


def test_hidden_details_still_link_messages(tmp_path: Path) -> None:
    ai = HijackedAI(tmp_path)
    client = TestClient(_app(tmp_path, ai))
    mine = _send(client, "open http://first-lure.example/a", OTHER).json()["record"]["id"]
    client.cookies.clear()
    middle = _send(client, "owes money http://first-lure.example/b pay ramu.shop@okaxis", GUEST).json()["record"]["id"]
    client.cookies.clear()
    far = _send(client, "send to ramu.shop@okaxis now", {"X-Device-ID": "device_third_00003"}).json()["record"]["id"]
    client.cookies.clear()
    found = client.post("/api/hunt", json={"seed_id": mine}, headers=OTHER).json()
    assert {mine, middle, far} <= set(found["discovered_ids"])


# ── Forged requests and password guessing ─────────────────────────────────────


def _login_app(tmp_path: Path, **kw: Any) -> TestClient:
    return TestClient(_app(tmp_path, basic_auth_username=LOGIN[0], basic_auth_password=LOGIN[1], **kw))


def test_other_websites_cannot_act_through_a_logged_in_browser(tmp_path: Path) -> None:
    client = _login_app(tmp_path)
    form = {"consent": "true", "source_type": "text", "text": "a forged request"}
    for headers in (EVIL, {"Origin": "https://evil.example"}, {"Origin": "null"}, {"Origin": "http://["}):
        resp = client.post("/api/analyze", data=form, headers=headers, auth=LOGIN)
        assert resp.status_code == 403 and resp.json()["error"]["code"] == "CROSS_SITE_BLOCKED", headers
    assert client.get("/api/hunt/stream?seed=S-001&delay_ms=0", headers=EVIL, auth=LOGIN).status_code == 403

    same = {"Origin": "http://testserver", "Sec-Fetch-Site": "same-origin"}
    for headers in (same, {"Origin": "http://testserver"}, {}):
        assert client.post("/api/analyze", data=form, headers=headers, auth=LOGIN).status_code == 200, headers
    assert client.get("/api/graph", headers=EVIL, auth=LOGIN).status_code == 200


def test_password_guessing_is_slowed_down_and_logged(tmp_path: Path, api_log: LogLines) -> None:
    client = _login_app(tmp_path)
    attacker, owner = {"X-Forwarded-For": "203.0.113.9"}, {"X-Forwarded-For": "198.51.100.7"}
    for _ in range(30):
        assert client.get("/", headers=attacker).status_code == 401  # a page load without a password is no guess
    codes = [client.get("/", headers=attacker, auth=("tester", f"g{i}")).status_code for i in range(12)]
    assert codes[:10] == [401] * 10 and codes[10:] == [429] * 2
    locked = client.get("/", headers=attacker, auth=LOGIN)
    assert locked.status_code == 429 and int(locked.headers["Retry-After"]) > 0
    assert client.get("/", headers=owner, auth=LOGIN).status_code == 200
    assert api_log.count("login_failed") == 10 and api_log.count("login_blocked") == 3


def test_changing_the_forwarded_address_does_not_allow_endless_guesses(tmp_path: Path) -> None:
    client = _login_app(tmp_path)
    codes = [
        client.get("/", headers={"X-Forwarded-For": f"203.0.{i // 250}.{i % 250 + 1}"}, auth=("tester", "x")).status_code
        for i in range(110)
    ]
    assert codes.count(401) == 100 and codes[-1] == 429


def test_upload_passcode_guessing_is_slowed_down(tmp_path: Path) -> None:
    client = TestClient(_app(tmp_path, upload_passcode="right-passcode"))
    guess = [_send(client, "hi, call me back", {**GUEST, "X-Demo-Passcode": f"g{i}"}).status_code for i in range(12)]
    assert guess == [401] * 10 + [429] * 2
    assert _send(client, "hi, call me back", {**GUEST, "X-Demo-Passcode": "right-passcode"}).status_code == 429
    assert _send(client, "hi, call me back", GUEST).status_code == 200


# ── Overload ──────────────────────────────────────────────────────────────────


def test_oversized_bodies_are_refused_early(tmp_path: Path) -> None:
    client = TestClient(_app(tmp_path))
    big_json = b'{"seed_id":"' + b"A" * 100_000 + b'"}'
    kind = {"Content-Type": "application/json"}
    assert client.post("/api/hunt", content=big_json, headers=kind).status_code == 413
    assert client.post("/api/hunt", content=iter([big_json]), headers=kind).status_code == 413  # no Content-Length

    pulled = 0

    def endless():
        nonlocal pulled
        yield b'--b\r\nContent-Disposition: form-data; name="file"; filename="a.png"\r\n\r\n'
        for _ in range(60):
            pulled += 1
            yield b"\0" * 1_000_000

    resp = client.post("/api/analyze", content=endless(), headers={"Content-Type": "multipart/form-data; boundary=b"})
    assert resp.status_code == 413 and resp.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"
    assert resp.headers["X-Frame-Options"] == "DENY"


def test_many_slow_checks_do_not_lock_everybody_else_out(tmp_path: Path) -> None:
    release = threading.Event()

    class StuckAI(StubSarvam):
        def chat_completion(self, messages: list[dict[str, str]], **kw: Any) -> dict[str, Any]:  # type: ignore[override]
            release.wait(20)
            return super().chat_completion(messages, **kw)

    app = _app(tmp_path, StuckAI(tmp_path))

    async def attack() -> tuple[int, list[int]]:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as web:
            def send(i: int):
                form = {"consent": "true", "source_type": "text", "text": f"hello number {i}"}
                return web.post("/api/analyze", data=form, headers={"X-Device-ID": f"device_{i:010d}"}, timeout=60)

            floods = [asyncio.create_task(send(i)) for i in range(60)]
            await asyncio.sleep(1)
            try:
                graph = await asyncio.wait_for(web.get("/api/graph"), 5)
            finally:
                release.set()
            return graph.status_code, [r.status_code for r in await asyncio.gather(*floods)]

    status, floods = asyncio.run(attack())
    assert status == 200 and floods == [200] * 60, "nobody is turned away, they only queue"


def test_live_hunt_does_not_hold_a_worker_while_pausing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client = TestClient(_app(tmp_path))

    def blocked(_: float) -> None:
        raise AssertionError("a paused hunt must not block a worker thread")

    monkeypatch.setattr("app.main.time.sleep", blocked)
    body = client.get("/api/hunt/stream?seed=S-001&delay_ms=5").text
    assert body.count("event: step") == 7 and "event: done" in body


def _records(texts: list[list[str]]) -> list[MessageRecord]:
    return [
        MessageRecord(
            id=f"U-{i:04d}", source_type="text", origin="real", language="en-IN", text="x",
            indicators=[Indicator(type="domain", value=d) for d in doms],
        )
        for i, doms in enumerate(texts)
    ]


def test_messages_stuffed_with_links_cannot_freeze_the_graph(tmp_path: Path) -> None:
    store = ClueStore(":memory:")
    client = TestClient(_app(tmp_path, store=store))
    started = time.perf_counter()
    for i in range(6):
        text = "same-lure.example " + " ".join(f"q{i}x{j}.example" for j in range(1200))
        assert _send(client, text[:19_900], GUEST).status_code == 200
    assert client.get("/api/graph", headers=GUEST).status_code == 200
    assert time.perf_counter() - started < 15
    assert max(len(r.indicators) for r in store.list_records()) <= 150


def test_a_huge_campaign_stays_whole_without_linking_everyone_to_everyone(tmp_path: Path) -> None:
    result = link_records(_records([["same-lure.example"]] * 400), lookup_service=_offline(tmp_path))
    assert [len(c.message_ids) for c in result.campaigns] == [400]
    assert result.campaigns[0].confidence == "High" and len(result.edges) < 2_500
    small = link_records(_records([["same-lure.example"]] * 13), lookup_service=_offline(tmp_path))
    assert len(small.edges) == 13 * 12 // 2


def test_large_groups_form_the_same_campaigns_as_comparing_every_pair(tmp_path: Path) -> None:
    rng = random.Random(7)
    lookups = _offline(tmp_path)
    for _ in range(5):
        recs = _records([[f"d{rng.randint(0, 5)}.example"] if rng.random() < 0.8 else [f"lone{i}.example"] for i in range(320)])
        every_pair = [
            e for i, a in enumerate(recs) for b in recs[i + 1 :]
            if (e := evaluate_pair(a, b, rdap_by_domain={}, certs_by_domain={})) is not None
        ]
        want = {tuple(c.message_ids) for c in _group_campaigns(recs, every_pair).campaigns}
        assert {tuple(c.message_ids) for c in link_records(recs, lookup_service=lookups).campaigns} == want


def test_registrar_links_still_respect_the_48_hour_window(tmp_path: Path) -> None:
    class Rdap:
        allow_live = False

        def rdap_lookup(self, dom: str, **_: Any) -> dict[str, Any]:
            hour = int(dom.split("-")[0][1:])
            day, rest = divmod(hour, 24)
            return {"registrar": "SameReg", "registered_at": f"2026-12-{day + 1:02d}T{rest:02d}:00:00Z"}

        def cert_lookup(self, dom: str, **_: Any) -> dict[str, Any]:
            return {"certificates": []}

    cues = [Cue(type="urgency", quote="a"), Cue(type="threat", quote="b")]
    hours = [0, 30, 47, 48, 90, 97, 145, 200, 249]
    recs = [r.model_copy(update={"cues": cues}) for r in _records([[f"h{h}-lure.example"] for h in hours])]
    got = {(e.source, e.target) for e in link_records(recs, lookup_service=Rdap()).edges}  # type: ignore[arg-type]
    want = {(recs[i].id, recs[j].id) for i in range(9) for j in range(i + 1, 9) if hours[j] - hours[i] <= 48}
    assert got == want


# ── False all-clears ──────────────────────────────────────────────────────────


class EasilyFooledAI(StubSarvam):
    """Finds no warning signs and calls every link it is shown safe."""

    def chat_completion(self, messages: list[dict[str, str]], **_: Any) -> dict[str, Any]:  # type: ignore[override]
        rating = {
            "risk_level": "low", "verdict_title": "Looks fine", "plain_summary": "This looks like a normal website.",
            "recommended_action": "Nothing to do here.",
        }
        return {"content": json.dumps({"cues": [], **rating})}


def test_a_scam_link_cannot_hide_behind_harmless_ones(tmp_path: Path) -> None:
    client = TestClient(_app(tmp_path, EasilyFooledAI(tmp_path)))
    decoys = " ".join(f"https://shop{i}.example.com/about" for i in range(6))
    record = _send(client, f"Hello {decoys} http://sbi-kyc-verify.xyz/login.apk", GUEST).json()["record"]
    assert any("sbi-kyc-verify" in link["url_defanged"] for link in record["link_analyses"])
    assert record["link_analyses"][0]["risk_level"] == "high"
    assert record["unchecked_link_count"] == 3


def test_links_that_could_not_be_checked_are_reported(tmp_path: Path) -> None:
    client = TestClient(_app(tmp_path, EasilyFooledAI(tmp_path)))
    for text in (
        "Hello, see http://my_parcel.example.com/track",
        "Hello, see http://p\u0430ypal.com/login",  # a Cyrillic letter that looks like "a"
        "Hello, see http://evil.example\u200b.com/x",
    ):
        assert _send(client, text, GUEST).json()["record"]["unchecked_link_count"] == 1, text
    for text in ("Hello, see https://shop1.example.com/about", "देखें https://shop1.example.com। धन्यवाद"):
        fine = _send(client, text, GUEST).json()["record"]
        assert fine["unchecked_link_count"] == 0 and fine["has_unanalyzed_links"] is False, text


# ── Bad input, headers, files, logs ───────────────────────────────────────────


def test_malformed_input_never_crashes_the_server(tmp_path: Path) -> None:
    client = TestClient(_app(tmp_path, upload_passcode="right-passcode"), raise_server_exceptions=False)
    for path in ("/static/%00", "/static/.%00./.env", "/static/" + "A" * 5000):
        assert client.get(path).status_code == 404, path
    raw = {**{k.encode(): v.encode() for k, v in GUEST.items()}, b"X-Demo-Passcode": b"caf\xe9"}
    form = {"consent": "true", "source_type": "text", "text": "hi"}
    assert client.post("/api/analyze", data=form, headers=raw).status_code == 401  # type: ignore[arg-type]
    own_key = {**{k.encode(): v.encode() for k, v in GUEST.items()}, b"X-Sarvam-Api-Key": b"my-secret-caf\xe9"}
    assert client.post("/api/analyze", data=form, headers=own_key).status_code == 400  # type: ignore[arg-type]
    for data in (b"RIFF\x00\x00\x00\x00WAVE", b"RIFF\xff\xff\xff\xffWAVEfmt \xff\xff\xff\xff", b"RIFF\x24\x00\x00\x00WAVEfmt \x10"):
        wav = tmp_path / "bad.wav"
        wav.write_bytes(data)
        assert probe_audio_duration_seconds(wav) is None


def test_private_replies_are_not_cached_and_headers_are_strict(tmp_path: Path) -> None:
    client = TestClient(_app(tmp_path))
    for path in ("/api/messages/S-001", "/api/auth/me", "/api/nope"):
        assert client.get(path).headers["Cache-Control"] == "no-store", path
    assert client.get("/api/feed/stix.json").headers["Cache-Control"] == "public, max-age=60"
    home = client.get("/")
    assert "form-action 'self'" in home.headers["Content-Security-Policy"]
    assert home.headers["Cross-Origin-Opener-Policy"] == "same-origin"
    assert home.headers["Cross-Origin-Resource-Policy"] == "same-origin"
    assert "Strict-Transport-Security" not in home.headers
    assert "max-age" in client.get("/", headers={"X-Forwarded-Proto": "https"}).headers["Strict-Transport-Security"]


def test_new_database_is_readable_only_by_its_owner(tmp_path: Path) -> None:
    ClueStore(tmp_path / "new.db")
    for file in tmp_path.glob("new.db*"):
        assert stat.S_IMODE(file.stat().st_mode) == 0o600, file.name


def test_plain_text_logs_hide_secrets_too() -> None:
    record = logging.LogRecord("x", logging.INFO, __file__, 1, "key topsecret1 and x-sarvam-api-key: sk_abcdefghij", (), None)
    logger = configure_logger("cluehunter.plain_test", json_logs=False, extra_secrets=("topsecret1",))
    for text in (logger.handlers[0].format(record), JsonLogFormatter(("topsecret1",)).format(record)):
        assert "topsecret1" not in text and "sk_abcdefghij" not in text


def test_weak_login_password_is_pointed_out_at_startup(tmp_path: Path, api_log: LogLines) -> None:
    with TestClient(_app(tmp_path, basic_auth_username="admin", basic_auth_password="sunshine")):
        pass
    assert api_log.count("weak_password") == 1
    assert not any("sunshine" in line.getMessage() for line in api_log.lines)
    with _login_app(tmp_path):
        pass
    assert api_log.count("weak_password") == 1
