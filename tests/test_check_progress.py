"""People wait 10 to 20 seconds for a result. The page shows what is really happening, as reported by the server."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app import service as service_module
from app.models import Cue
from app.progress import MAX_CHECKS, ProgressBoard
from tests.test_audit_fixes import GUEST, PNG, StubSarvam, _app, _send, _send_png

CHECK = "0b9d4c1e-6f1c-4f0e-9a4e-2f7f3b0c1d55"
WATCH = {**GUEST, "X-Check-ID": CHECK}
NOTHING = {"steps": [], "text": ""}


def _watched(app: Any, monkeypatch: pytest.MonkeyPatch, cues: list[Cue], trick: str | None = None) -> list[dict[str, Any]]:
    """Look at the progress from another connection while the AI is reading the wording."""
    seen: list[dict[str, Any]] = []

    def slow_ai(text: str, client: Any, *, meta_out: dict[str, Any], **_: Any) -> list[Cue]:
        seen.append(TestClient(app).get("/api/progress", headers={"X-Check-ID": CHECK}).json())
        meta_out.update(cues_failed=False, trick=trick)
        return cues

    monkeypatch.setattr(service_module, "extract_cues", slow_ai)
    return seen


def test_a_picture_shows_what_was_read_while_the_ai_is_still_thinking(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    app = _app(tmp_path, StubSarvam(tmp_path, ocr_text="Pay the fee today, call +91 98765 43210 or your parcel goes back"))
    cues = [Cue(type="payment_request", quote="Pay the fee"), Cue(type="urgency", quote="today")]
    seen = _watched(app, monkeypatch, cues, trick="parcel")
    reply = TestClient(app).post(
        "/api/analyze", data={"consent": "true", "source_type": "screenshot"}, files={"file": ("a.png", PNG, "image/png")}, headers=WATCH
    ).json()
    now = seen[0]
    assert [(s["id"], s["done"]) for s in now["steps"]] == [("read", True), ("clues", True), ("wording", False)]
    assert now["steps"][0]["words"] == 13 and now["steps"][0]["language"] == "English (India)"
    assert now["steps"][1]["phones"] == 1 and now["steps"][1]["links"] == 0
    assert now["text"].startswith("Pay the fee today") and "98765 43210" not in now["text"]  # masked like everywhere else
    steps = reply["steps"]
    assert [s["id"] for s in steps] == ["read", "clues", "wording", "decide"] and all(s["done"] for s in steps)
    assert steps[2]["signs"] == 2 and steps[2]["trick"] == "Parcel or courier fee"


def test_links_get_their_own_step_only_when_there_are_any(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    app = _app(tmp_path)
    _watched(app, monkeypatch, [])
    steps = _send(TestClient(app), "Look at this shop https://meadow-milk.example/offers today", WATCH).json()["steps"]
    assert [s["id"] for s in steps] == ["read", "clues", "wording", "links", "decide"]
    assert steps[1]["links"] == 1 and steps[3]["links"] == 1 and steps[3]["risky"] in (0, 1)


def test_an_ai_that_never_answered_is_not_shown_as_finding_nothing(tmp_path: Path) -> None:
    client = TestClient(_app(tmp_path, StubSarvam(tmp_path, fail_chat=True)))
    steps = _send(client, "Please pay the driver when he comes", WATCH).json()["steps"]
    assert next(s for s in steps if s["id"] == "wording")["failed"] is True


def test_nothing_is_left_behind_once_a_check_ends_or_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    app = _app(tmp_path)
    client = TestClient(app)
    _watched(app, monkeypatch, [])
    ask = lambda: client.get("/api/progress", headers={"X-Check-ID": CHECK}).json()  # noqa: E731
    assert _send(client, "See you at the station at six", WATCH).status_code == 200 and ask() == NOTHING
    broken = TestClient(_app(tmp_path, StubSarvam(tmp_path)))
    assert broken.post(
        "/api/analyze", data={"consent": "true", "source_type": "screenshot"}, files={"file": ("a.png", PNG, "image/png")}, headers=WATCH
    ).status_code >= 400
    assert broken.get("/api/progress", headers={"X-Check-ID": CHECK}).json() == NOTHING


def test_a_check_runs_normally_when_nobody_follows_it(tmp_path: Path) -> None:
    client = TestClient(_app(tmp_path, StubSarvam(tmp_path, ocr_text="See you at the station at six")))
    assert _send_png(client).status_code == 200
    first = _send(client, "Lunch at one tomorrow, bring the papers", {**GUEST, "X-Check-ID": "../short"})
    again = _send(client, "Lunch at one tomorrow, bring the papers", WATCH)
    assert first.status_code == 200 and first.json()["steps"]
    assert again.json()["dedup_hit"] is True and again.json()["steps"] == []  # nothing was checked this time
    assert client.get("/api/progress").json() == NOTHING


def test_two_checks_never_mix_and_old_ones_make_room() -> None:
    board = ProgressBoard()
    mine = board.open(CHECK)
    mine.start("read")
    mine.done(text="my message", words=2)
    other = board.open(CHECK)  # somebody reuses the number
    other.start("read")
    other.done(text="their message", words=9)
    assert board.snapshot(CHECK)["text"] == "my message"
    board.close(CHECK, other)
    assert board.snapshot(CHECK)["text"] == "my message"
    for i in range(MAX_CHECKS):
        board.open(f"{i:020d}")
    assert board.snapshot(CHECK) == NOTHING


@pytest.mark.skipif(shutil.which("node") is None, reason="needs Node.js")
def test_the_page_only_says_what_the_server_found() -> None:
    source = Path("web/app.js").read_text(encoding="utf-8")
    functions = "\n".join(
        re.search(rf"^  function {name}\(.*?^  }}$", source, re.S | re.M).group(0)  # type: ignore[union-attr]
        for name in ("stepFinding", "plural")
    )
    cases = [
        ({"id": "read", "words": 58, "language": "English (India)"}, "58 words in English"),
        ({"id": "read", "words": 1, "language": "Hindi"}, "1 word in Hindi"),
        ({"id": "clues", "phones": 1, "payment_ids": 0, "emails": 0, "links": 2}, "Found 1 phone number and 2 links"),
        ({"id": "clues", "phones": 2, "payment_ids": 1, "emails": 1, "links": 1}, "Found 2 phone numbers, 1 payment ID, 1 email address and 1 link"),
        ({"id": "clues", "phones": 0, "payment_ids": 0, "emails": 0, "links": 0}, "None in this message"),
        ({"id": "wording", "signs": 3, "trick": "Fake boss or teacher"}, "Found 3 warning signs, like the known trick “Fake boss or teacher”"),
        ({"id": "wording", "signs": 0, "trick": None}, "No warning signs in the wording"),
        ({"id": "wording", "failed": True, "signs": 0}, "The AI did not answer"),
        ({"id": "links", "links": 2, "risky": 1}, "Checked 2 links, 1 looks risky"),
        ({"id": "links", "links": 1, "risky": 0}, "Checked 1 link"),
        ({"id": "decide"}, ""),
    ]
    script = f"{functions}\nconsole.log(JSON.stringify({json.dumps([c for c, _ in cases])}.map(stepFinding)));"
    out = json.loads(subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True, timeout=20).stdout)
    assert out == [text for _, text in cases]
