"""'Seen before' counts: exact repeats, similar wording, and what they must never reveal or be fooled by."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from itertools import combinations
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.wording import SAME_WORDING, same_wording, wording_similarity, wording_sketch
from tests.test_audit_fixes import _app, _send

SCAM = (
    "Dear customer, your parcel is held at the depot because the address is wrong. "
    "Pay the small redelivery fee before tonight at https://parcel-fee.example/pay or it goes back to the sender."
)
SAME_WORDS_NEW_LINK = SCAM.replace("parcel-fee.example/pay", "depot-redelivery.example/now")
UNRELATED = "Hello aunty, dinner is at our place on Sunday evening. Please bring the big steel pot if you still have it."


def _people(app, count: int) -> list[TestClient]:
    """Separate browsers, so each one is a different person to the server."""
    return [TestClient(app, headers={"X-Device-ID": f"device_person_{i:04d}"}) for i in range(count)]


def _seen(client: TestClient, record_id: str) -> dict | None:
    return client.get(f"/api/messages/{record_id}").json()["seen_before"]


def test_exact_repeats_count_other_people_only(tmp_path: Path) -> None:
    a, b, c = _people(_app(tmp_path), 3)
    first = _send(a, SCAM, {}).json()["record"]
    assert first["seen_before"] == {"other_people": 0, "since": None, "similar_messages": 0}
    _send(a, SCAM, {})  # sending it twice yourself is not a second person
    assert _seen(a, first["id"])["other_people"] == 0

    # One other person: say so, but give no date that could point at them
    assert _send(b, SCAM, {}).json()["record"]["seen_before"] == {"other_people": 1, "since": None, "similar_messages": 0}
    assert _seen(a, first["id"])["other_people"] == 1
    third = _send(c, SCAM, {}).json()["record"]["seen_before"]
    assert third == {"other_people": 2, "since": datetime.now(timezone.utc).date().isoformat(), "similar_messages": 0}

    assert b.delete(f"/api/messages/{first['id']}").status_code == 200
    assert _seen(a, first["id"])["other_people"] == 1


def test_same_words_with_a_new_link_count_as_similar(tmp_path: Path) -> None:
    a, b, c = _people(_app(tmp_path), 3)
    first = _send(a, SCAM, {}).json()["record"]
    copy = _send(b, SAME_WORDS_NEW_LINK, {}).json()["record"]
    assert copy["id"] != first["id"] and copy["edges"] == []  # nothing in common except the wording
    assert copy["seen_before"]["similar_messages"] == 1 and copy["seen_before"]["other_people"] == 0
    assert _seen(a, first["id"])["similar_messages"] == 1
    assert _send(c, UNRELATED, {}).json()["record"]["seen_before"]["similar_messages"] == 0
    # Your own earlier copies are not other people's
    assert _send(a, SCAM.replace("parcel-fee", "parcel-duty"), {}).json()["record"]["seen_before"]["similar_messages"] == 1


def test_demo_messages_are_not_other_people(tmp_path: Path) -> None:
    a, b = _people(_app(tmp_path), 2)
    demo = {r["id"]: r for r in json.loads(Path("data/demo_records.json").read_text(encoding="utf-8"))}["S-003"]
    reworked = _send(a, demo["text"].replace("₹10", "₹25"), {}).json()["record"]
    assert reworked["campaign_id"] and reworked["seen_before"] == {"other_people": 0, "since": None, "similar_messages": 0}
    exact = _send(b, demo["text"], {}).json()["record"]
    assert exact["id"] == "S-003" and exact["seen_before"]["other_people"] == 0
    assert exact["seen_before"]["similar_messages"] == 1  # a's message is a real one
    assert _seen(a, "S-003")["other_people"] == 1


def test_counts_are_hidden_with_the_text(tmp_path: Path) -> None:
    a, stranger = _people(_app(tmp_path), 2)
    record_id = _send(a, SCAM, {}).json()["record"]["id"]
    hidden = stranger.get(f"/api/messages/{record_id}").json()
    assert hidden["redacted"] is True and hidden["seen_before"] is None


def test_wording_limit_sits_between_copies_and_different_messages() -> None:
    records = json.loads(Path("data/demo_records.json").read_text(encoding="utf-8"))
    sketches = [wording_sketch(r["text"]) for r in records]
    assert max(wording_similarity(x, y) for x, y in combinations(sketches, 2)) < SAME_WORDING

    original = wording_sketch(SCAM)
    lightly_edited = SCAM.replace("Dear customer", "Hello sir").replace("before tonight", "by 9 PM")
    for copy in (SAME_WORDS_NEW_LINK, SCAM.upper(), lightly_edited):
        assert same_wording(original, wording_sketch(copy)), copy
    assert not same_wording(original, wording_sketch(UNRELATED))


@pytest.mark.parametrize("text", ["", "ok", "Your OTP is 482913", "9" * 5000, "https://a.example/" + "x" * 5000])
def test_too_little_wording_never_matches(text: str) -> None:
    assert len(wording_sketch(text)) == 0 and not same_wording(wording_sketch(text), wording_sketch(text))
