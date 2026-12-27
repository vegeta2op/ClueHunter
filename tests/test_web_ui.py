"""Checks on the web UI's static files: fonts, text sizes, default theme, reporting links and example quotes."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from app.storage import ClueStore

WEB = Path("web")


@pytest.fixture(scope="module")
def client() -> TestClient:
    return TestClient(create_app(store=ClueStore(":memory:"), basic_auth_username="", basic_auth_password=""))


def _html() -> str:
    return (WEB / "index.html").read_text(encoding="utf-8")


def test_fonts_are_bundled_and_served(client: TestClient) -> None:
    css = (WEB / "fonts.css").read_text(encoding="utf-8")
    files = re.findall(r'url\("([^"]+)"\)', css)
    assert len(set(files)) == 11 and "/static/fonts.css" in _html()
    for name in files:
        assert client.get(f"/static/{name}").content[:4] == b"wOF2"
    assert (WEB / "fonts/OFL.txt").is_file()
    # A script's range must not claim spaces or digits, or every page would download every script
    script_ranges = re.findall(r"unicode-range: (U\+0[9A-D][^;]+);", css)
    assert len(script_ranges) == 9 and not any("U+20" in r for r in script_ranges)


def test_page_loads_nothing_from_other_sites() -> None:
    for name in ("index.html", "styles.css", "fonts.css"):
        text = (WEB / name).read_text(encoding="utf-8")
        assert not re.search(r'(src="|url\(["\']?|<link[^>]+href=")https?://', text), name


def test_only_four_text_sizes_and_none_tiny() -> None:
    css = (WEB / "styles.css").read_text(encoding="utf-8")
    screen_css = css.split("@media print")[0]
    used = set(re.findall(r"font-size:\s*([^;]+);", screen_css))
    assert used <= {"var(--t-s)", "var(--t-m)", "var(--t-l)", "var(--t-xl)", "inherit"}
    sizes = dict(re.findall(r"--(t-(?:s|m|l)):\s*(\d+)px", css))
    assert len(sizes) == 3 and min(map(int, sizes.values())) >= 14


def test_light_is_the_default_until_someone_chooses_dark() -> None:
    assert '<html lang="en" data-theme="light">' in _html()
    assert _html().index("/static/theme.js") < _html().index("<body>")
    app_js = (WEB / "app.js").read_text(encoding="utf-8")
    assert '"ch_theme_choice"' in app_js and '"ch_theme"' not in app_js


def test_official_reporting_links_can_be_used() -> None:
    app_js = (WEB / "app.js").read_text(encoding="utf-8")
    assert 'href="tel:1930"' in _html() and 'href="https://cybercrime.gov.in"' in _html()
    assert "tel:1930" in app_js and "https://cybercrime.gov.in" in app_js


def test_example_quotes_are_real_demo_text() -> None:
    records = {r["id"]: r for r in json.loads(Path("data/demo_records.json").read_text(encoding="utf-8"))}
    examples = re.findall(r'data-sample="([^"]+)"[^>]*>\s*<span class="bubble-text"[^>]*>([^<]+)<', _html())
    assert len(examples) == 4
    for sample_id, quote in examples:
        assert quote.strip() in json.dumps(records[sample_id], ensure_ascii=False), sample_id


def test_open_dropdowns_are_styled_not_just_the_closed_box() -> None:
    css = (WEB / "styles.css").read_text(encoding="utf-8")
    assert "@supports (appearance: base-select)" in css
    for part in ("::picker(select) {", "::picker-icon {", "option:checked {", "option::checkmark {"):
        assert part in css, part


def test_demo_data_can_be_hidden(client: TestClient) -> None:
    switch = re.search(r'<input[^>]+id="demo-toggle"[^>]*>', _html())
    assert switch and 'role="switch"' in switch[0] and " checked" in switch[0]  # on until someone turns it off
    app_js = (WEB / "app.js").read_text(encoding="utf-8")
    assert '"ch_show_demo"' in app_js
    # The switch hides messages by this label, so every built-in message must carry it
    nodes = client.get("/api/graph").json()["nodes"]
    assert len(nodes) == 40 and {n["origin"] for n in nodes} == {"synthetic"}
