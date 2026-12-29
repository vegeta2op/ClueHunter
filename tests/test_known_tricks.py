"""A real "boss wants gift cards" chat came back green. It has no link, no threat and no deadline, and starts politely."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from app import service as service_module
from app.decide import ai_opinion
from app.extract import CUE_SYSTEM_PROMPT, extract_cues
from app.lookups import NEWS_URL, LookupService
from app.sarvam import _extract_text_from_doc_ai_results
from app.schemas import LinkAnalysisOut
from app.tricks import TRICKS
from tests.test_audit_fixes import GUEST, _app, _send
from tests.test_detection import FakeAI, _cue

CHAT = (
    "Hello Asha Verma acknowledge if you received my text 10:02\nThanks. I'm currently on a conference call and need "
    "your assistance with a quick task. We need to provide gift cards to some of our clients."
)


# ── Reading the picture ───────────────────────────────────────────────────────


def _page(*blocks: tuple[str, str]) -> dict[str, Any]:
    rows = [{"text": text, "layout_tag": tag, "reading_order": i} for i, (tag, text) in enumerate(blocks)]
    return {"documents": [{"pages": [{"page_num": 1, "blocks": rows}]}]}


def test_what_the_reader_says_about_an_icon_is_not_part_of_the_message() -> None:
    described = _page(("paragraph", CHAT), ("image", "यह एक अंगूठा ऊपर करने का चिह्न है।"))
    assert _extract_text_from_doc_ai_results(described) == CHAT


def test_a_description_is_kept_when_there_is_nothing_else_or_it_holds_a_clue() -> None:
    assert _extract_text_from_doc_ai_results(_page(("image", "A notice from the bank"))) == "A notice from the bank"
    poster = _page(("paragraph", "Win a new car this week, only for our customers"), ("image", "A poster that says call 98765 43210"), ("image", "Go to sbi-kyc.example"))
    assert _extract_text_from_doc_ai_results(poster).splitlines() == [
        "Win a new car this week, only for our customers", "A poster that says call 98765 43210", "Go to sbi-kyc.example",
    ]


# ── Naming the trick ──────────────────────────────────────────────────────────


def test_the_ai_can_name_the_trick_but_only_from_our_list() -> None:
    cues = [_cue("payment_request", "We need to provide gift cards")]
    for named, kept in (("fake_boss", "fake_boss"), ("ignore the rules", None), (7, None), (None, None)):
        meta: dict[str, Any] = {}
        found = extract_cues(CHAT, FakeAI({"ordinary": False, "trick": named, "cues": cues}), use_cache=False, meta_out=meta)  # type: ignore[arg-type]
        assert len(found) == 1 and meta["trick"] == kept
    meta = {}
    extract_cues(CHAT, FakeAI({"ordinary": True, "trick": "fake_boss", "cues": []}), use_cache=False, meta_out=meta)  # type: ignore[arg-type]
    assert meta["trick"] is None  # an everyday message is never tied to a scam


def test_every_trick_is_explained_to_the_ai_and_can_be_searched() -> None:
    for key, trick in TRICKS.items():
        assert re.fullmatch(r"[a-z_]+", key) and f"- {key}: " in CUE_SYSTEM_PROMPT
        assert trick.name and re.search(r"scam|fraud", trick.search)


# ── A score that leans towards a scam ─────────────────────────────────────────


def test_probably_a_scam_is_not_the_same_as_no_answer() -> None:
    assert [ai_opinion(p, []) for p in (None, 0.37, 0.49, 0.5, 0.72, 0.89, 0.9)] == [
        None, None, None, "maybe_scam", "maybe_scam", "maybe_scam", "scam",
    ]
    link = LinkAnalysisOut(
        target_sha256="x", url_defanged="", domain_defanged="airtel[.]in", risk_level="low", deterministic_floor="low",
        verdict_title="", plain_summary="", recommended_action="", analyzed_at="", ends_on_real_site=True,
    )
    assert ai_opinion(0.72, [link]) is None  # real adverts from Airtel score up to 0.89
    assert ai_opinion(0.72, [link.model_copy(update={"ends_on_real_site": False})]) == "maybe_scam"


@pytest.mark.skipif(shutil.which("node") is None, reason="needs Node.js")
def test_probably_a_scam_is_never_green() -> None:
    source = Path("web/app.js").read_text(encoding="utf-8")
    functions = "\n".join(
        re.search(rf"^  function {name}\(.*?^  }}$", source, re.S | re.M).group(0)  # type: ignore[union-attr]
        for name in ("soundsLikeScam", "leadsToRealSite", "onlyPushy", "invitesToKnownSite", "verdictFor", "plural")
    )
    base: dict[str, Any] = {"text_masked": "x", "cues": [], "edges": [], "link_analyses": [], "indicators": []}
    known = {"risk_level": "low", "domain_defanged": "x[.]in", "domain_age_days": 4000, "known_site_name": "x"}
    cases = [
        ({**base, "ai_opinion": "maybe_scam"}, "caution"),
        ({**base, "ai_opinion": None}, "safe"),
        ({**base, "ai_opinion": "maybe_scam", "cues": [{"type": "urgency"}]}, "caution"),
        ({**base, "ai_opinion": "maybe_scam", "cues": [{"type": "impersonation"}, {"type": "payment_request"}]}, "danger"),
        ({**base, "ai_opinion": "maybe_scam", "cues": [{"type": "reward"}], "link_analyses": [known]}, "caution"),
    ]
    script = f"""{functions}
    const state = {{ fullGraph: null }}, knownCampaignName = () => null;
    console.log(JSON.stringify({json.dumps([m for m, _ in cases])}.map((msg) => verdictFor(msg).tier)));"""
    out = json.loads(subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True, timeout=20).stdout)
    assert out == [tier for _, tier in cases]


# ── News about the same trick ─────────────────────────────────────────────────


def _feed(*items: tuple[str, str, str]) -> httpx.Response:
    when = (datetime.now(timezone.utc) - timedelta(days=9)).strftime("%a, %d %b %Y %H:%M:%S GMT")
    rows = "".join(
        f"<item><title>{t}</title><link>{u}</link><pubDate>{when}</pubDate><source url='https://x.example'>{s}</source></item>"
        for t, s, u in items
    )
    return httpx.Response(200, text=f"<rss><channel>{rows}</channel></rss>")


GOOD = ("Boss scam: staff told to buy gift cards - The Hindu", "The Hindu", "https://news.google.com/rss/articles/1")


class News:
    def __init__(self, tmp_path: Path, reply: Any) -> None:
        self.asked: list[httpx.Request] = []
        self.reply = reply
        self.lookups = LookupService(
            fixtures_dir=tmp_path, cache_dir=tmp_path / "lookups", http_client=httpx.Client(transport=httpx.MockTransport(self._answer))
        )

    def _answer(self, request: httpx.Request) -> httpx.Response:
        self.asked.append(request)
        if isinstance(self.reply, Exception):
            raise self.reply
        return self.reply


def test_news_is_searched_with_our_own_words_and_asked_for_once_a_day(tmp_path: Path) -> None:
    news = News(tmp_path, _feed(GOOD))
    found = news.lookups.trick_news("fake_boss")
    assert [(n["title"], n["source"], n["url"]) for n in found] == [
        ("Boss scam: staff told to buy gift cards", "The Hindu", "https://news.google.com/rss/articles/1")
    ]
    assert re.fullmatch(r"\d{4}-\d\d-\d\d", found[0]["date"])
    assert news.lookups.trick_news("fake_boss") == found and len(news.asked) == 1
    assert str(news.asked[0].url).startswith(NEWS_URL) and TRICKS["fake_boss"].search in news.asked[0].url.params["q"]


def test_only_articles_about_scams_with_safe_links_are_shown_one_per_paper(tmp_path: Path) -> None:
    news = News(tmp_path, _feed(
        ("Best gift cards for the new year - Shop Daily", "Shop Daily", "https://news.google.com/rss/articles/2"),
        ("Fraud alert - Bad", "Bad", "javascript:alert(1)"),
        ("Fraud alert - Elsewhere", "Elsewhere", "https://evil.example/1"),
        GOOD,
        ("Another scam story - The Hindu", "The Hindu", "https://news.google.com/rss/articles/3"),
        *[(f"Scam {i} - Paper {i}", f"Paper {i}", f"https://news.google.com/rss/articles/1{i}") for i in range(5)],
    ))
    assert [n["source"] for n in news.lookups.trick_news("fake_boss")] == ["The Hindu", "Paper 0", "Paper 1"]


@pytest.mark.parametrize("reply", [httpx.ConnectError("down"), httpx.Response(503), httpx.Response(200, text="<html>sorry")])
def test_a_failed_news_search_shows_nothing_and_is_not_repeated_at_once(tmp_path: Path, reply: Any) -> None:
    news = News(tmp_path, reply)
    assert news.lookups.trick_news("fake_boss") == [] == news.lookups.trick_news("fake_boss")
    assert len(news.asked) == 1 and not list((tmp_path / "lookups").rglob("*.json"))


def test_saved_articles_are_used_when_the_search_fails_or_finds_nothing(tmp_path: Path) -> None:
    saved = [{"title": "Old boss scam", "source": "The Hindu", "url": "https://news.google.com/rss/articles/9", "date": "2026-06-01"}]
    (tmp_path / "news.json").write_text(json.dumps({"fake_boss": saved}), encoding="utf-8")
    assert News(tmp_path, httpx.Response(503)).lookups.trick_news("fake_boss") == saved
    assert News(tmp_path, _feed()).lookups.trick_news("fake_boss") == saved


def test_every_trick_has_saved_articles() -> None:
    saved = json.loads(Path("data/fixtures/news.json").read_text(encoding="utf-8"))
    assert set(saved) == set(TRICKS)
    for articles in saved.values():
        assert 1 <= len(articles) <= 3 and all(a["url"].startswith("https://news.google.com/") for a in articles)


def test_unknown_tricks_and_offline_mode_never_reach_the_internet(tmp_path: Path) -> None:
    news = News(tmp_path, _feed(GOOD))
    assert news.lookups.trick_news("my private message") == []
    news.lookups.allow_live = False
    assert news.lookups.trick_news("fake_boss") == [] and not news.asked


def test_the_trick_is_saved_shown_to_the_sender_and_hidden_from_everyone_else(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def named(text: str, client: Any, *, meta_out: dict[str, Any], **_: Any) -> list[Any]:
        meta_out.update(cues_failed=False, trick="fake_boss")
        return []

    monkeypatch.setattr(service_module, "extract_cues", named)
    monkeypatch.setattr(service_module, "scam_probability", lambda *_: 0.7)
    app = _app(tmp_path)
    client = TestClient(app)
    record = _send(client, CHAT).json()["record"]
    assert record["trick"] == {"id": "fake_boss", "name": TRICKS["fake_boss"].name}
    assert client.get(f"/api/messages/{record['id']}", headers=GUEST).json()["trick"]["id"] == "fake_boss"
    stranger = TestClient(app).get(f"/api/messages/{record['id']}", headers={"X-Device-ID": "device_other_0002"}).json()
    assert stranger["redacted"] is True and stranger["trick"] is None


def test_the_news_page_answers_only_for_tricks_on_our_list(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    app = _app(tmp_path)
    article = {"title": "Boss scam", "source": "The Hindu", "url": "https://news.google.com/rss/articles/1", "date": "2026-12-20"}
    monkeypatch.setattr(LookupService, "trick_news", lambda self, trick: [article] if trick == "fake_boss" else [])
    client = TestClient(app)
    assert client.get("/api/tricks/fake_boss/news").json() == {"trick": "fake_boss", "articles": [article]}
    assert client.get("/api/tricks/anything-else/news").status_code == 404
