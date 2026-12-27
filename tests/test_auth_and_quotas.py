"""Tests for Google-only OAuth 2.0 + PKCE auth, env-gated quotas (3/device, 15/week), and Simple/Advanced UI."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.sarvam import SarvamClient
from app.storage import ClueStore


def _mock_sarvam(tmp_path: Path) -> SarvamClient:
    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v2/chat/completions":
            return httpx.Response(
                200,
                json={"choices": [{"message": {"content": '{"cues": []}'}, "finish_reason": "stop"}]},
            )
        return httpx.Response(200, json={})

    return SarvamClient(
        api_key="test-server-key",
        cache_dir=tmp_path / "sarvam_cache",
        http_client=httpx.Client(transport=httpx.MockTransport(_handler)),
    )


def _mock_google_client(
    *,
    expected_challenge_box: dict[str, str],
    email: str = "ananya@example.com",
    name: str = "Ananya Verma",
    sub: str = "google-sub-1001",
    email_verified: bool = True,
    picture: str = "https://lh3.googleusercontent.com/a/avatar123",
) -> httpx.Client:
    def _handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.startswith("https://oauth2.googleapis.com/token"):
            form = parse_qs(request.content.decode("utf-8"))
            verifier = form.get("code_verifier", [""])[0]
            computed_challenge = (
                base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
                .rstrip(b"=")
                .decode("ascii")
            )
            assert computed_challenge == expected_challenge_box["challenge"], "PKCE verifier mismatch"
            assert form.get("client_id", [""])[0] == "test-google-cid"
            assert form.get("client_secret", [""])[0] == "test-google-secret"
            return httpx.Response(200, json={"access_token": "goog-access-token-xyz", "token_type": "Bearer"})

        if url.startswith("https://openidconnect.googleapis.com/v1/userinfo"):
            assert request.headers.get("authorization") == "Bearer goog-access-token-xyz"
            return httpx.Response(
                200,
                json={
                    "sub": sub,
                    "email": email,
                    "email_verified": email_verified,
                    "name": name,
                    "picture": picture,
                },
            )
        raise AssertionError(f"Unexpected Google OAuth URL: {url}")

    return httpx.Client(transport=httpx.MockTransport(_handler))


def _do_google_login(client: TestClient, challenge_box: dict[str, str]) -> str:
    r_start = client.get("/api/auth/google/start", follow_redirects=False)
    assert r_start.status_code == 302
    loc = r_start.headers["location"]
    parsed = urlparse(loc)
    assert parsed.netloc == "accounts.google.com"
    qs = parse_qs(parsed.query)
    assert qs["code_challenge_method"] == ["S256"]
    assert qs["scope"] == ["openid email profile"]
    state = qs["state"][0]
    challenge_box["challenge"] = qs["code_challenge"][0]

    r_cb = client.get(f"/api/auth/google/callback?code=code-ok&state={state}", follow_redirects=False)
    assert r_cb.status_code == 302
    assert r_cb.headers["location"] == "/"
    assert "cluehunter_session=" in r_cb.headers.get("set-cookie", "")
    assert "HttpOnly" in r_cb.headers.get("set-cookie", "")
    return state


def test_google_oauth_pkce_full_flow_preferences_history_and_logout(tmp_path: Path) -> None:
    challenge_box: dict[str, str] = {}
    app = create_app(
        store=ClueStore(":memory:"),
        sarvam_client=_mock_sarvam(tmp_path),
        google_client_id="test-google-cid",
        google_client_secret="test-google-secret",
        google_http_client=_mock_google_client(expected_challenge_box=challenge_box),
        guest_device_quota=3,
        user_weekly_quota=15,
    )
    client = TestClient(app)

    # Zero basic email/password signup routes exist
    assert client.post("/api/auth/signup", json={"email": "a@b.com", "password": "password123", "name": "A"}).status_code == 404
    assert client.post("/api/auth/login", json={"email": "a@b.com", "password": "password123"}).status_code == 404

    # Signed-out state
    r_me0 = client.get("/api/auth/me")
    assert r_me0.status_code == 200
    assert r_me0.json()["authenticated"] is False
    assert r_me0.json()["google_oauth_enabled"] is True

    # Complete Google OAuth 2.0 + PKCE login
    used_state = _do_google_login(client, challenge_box)

    # Replaying the exact same OAuth state fails CSRF/replay protection
    r_replay = client.get(
        f"/api/auth/google/callback?code=code-ok&state={used_state}",
        headers={"Accept": "application/json"},
        follow_redirects=False,
    )
    assert r_replay.status_code == 400
    assert r_replay.json()["error"]["code"] == "INVALID_OAUTH_STATE"

    # Authenticated /api/auth/me
    r_me1 = client.get("/api/auth/me")
    me = r_me1.json()
    assert me["authenticated"] is True
    assert me["user"]["email"] == "ananya@example.com"
    assert me["user"]["auth_provider"] == "google"
    assert me["user"]["preferred_view"] == "simple"
    assert me["user_weekly_quota_limit"] == 15
    assert me["user_weekly_quota_remaining"] == 15

    # Persist preferred_view="advanced"
    r_pref = client.patch("/api/auth/preferences", json={"preferred_view": "advanced"})
    assert r_pref.status_code == 200
    assert r_pref.json()["preferred_view"] == "advanced"
    assert client.get("/api/auth/me").json()["user"]["preferred_view"] == "advanced"

    # Submit a message while signed in -> uses session auth, appears in user's history, NEVER leaks email publicly
    r_an = client.post(
        "/api/analyze",
        data={"consent": "true", "source_type": "text", "text": "Urgent KYC verify via kyc.help@fakebank now!"},
    )
    assert r_an.status_code == 200
    an = r_an.json()
    assert an["auth_mode"] == "session"
    assert an["quota_remaining"] == 14
    rec_id = an["record"]["id"]

    r_hist = client.get("/api/auth/history")
    assert r_hist.status_code == 200
    assert any(item["id"] == rec_id for item in r_hist.json()["items"])

    assert "ananya@example.com" not in client.get("/api/graph").text
    assert "ananya@example.com" not in client.get(f"/api/messages/{rec_id}").text

    # Logout revokes server session cleanly
    assert client.post("/api/auth/logout").status_code == 200
    assert client.get("/api/auth/me").json()["authenticated"] is False
    assert client.get("/api/auth/history").status_code == 401


def test_google_oauth_unconfigured_and_unverified_email_handled_cleanly(tmp_path: Path) -> None:
    app_no_oauth = create_app(store=ClueStore(":memory:"), sarvam_client=_mock_sarvam(tmp_path))
    c_no = TestClient(app_no_oauth)

    # Browser navigation redirects cleanly instead of 500
    r_nav = c_no.get("/api/auth/google/start", headers={"Accept": "text/html"}, follow_redirects=False)
    assert r_nav.status_code == 302
    assert r_nav.headers["location"] == "/?auth_error=google_not_configured"

    # JSON API client receives structured 503
    r_api = c_no.get("/api/auth/google/start", headers={"Accept": "application/json"}, follow_redirects=False)
    assert r_api.status_code == 503
    assert r_api.json()["error"]["code"] == "GOOGLE_OAUTH_NOT_CONFIGURED"

    # Unverified Google email rejected
    box: dict[str, str] = {}
    app_unver = create_app(
        store=ClueStore(":memory:"),
        sarvam_client=_mock_sarvam(tmp_path),
        google_client_id="test-google-cid",
        google_client_secret="test-google-secret",
        google_http_client=_mock_google_client(expected_challenge_box=box, email_verified=False),
    )
    c_unver = TestClient(app_unver)
    r_s = c_unver.get("/api/auth/google/start", follow_redirects=False)
    qs = parse_qs(urlparse(r_s.headers["location"]).query)
    box["challenge"] = qs["code_challenge"][0]
    r_cb = c_unver.get(
        f"/api/auth/google/callback?code=c&state={qs['state'][0]}",
        headers={"Accept": "application/json"},
        follow_redirects=False,
    )
    assert r_cb.status_code == 400
    assert r_cb.json()["error"]["code"] == "GOOGLE_UNVERIFIED_EMAIL"


def test_limits_do_not_exist_when_env_vars_are_not_set(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "CLUEHUNTER_GUEST_DEVICE_QUOTA",
        "CLUEHUNTER_GUEST_IP_CAP",
        "CLUEHUNTER_USER_WEEKLY_QUOTA",
        "CLUEHUNTER_RATE_LIMIT_MAX",
        "CLUEHUNTER_DAILY_SERVER_CAP",
    ):
        monkeypatch.delenv(var, raising=False)

    cfg = Settings.from_env()
    assert cfg.guest_device_quota is None
    assert cfg.user_weekly_quota is None
    assert cfg.rate_limit_max is None
    assert cfg.daily_server_cap is None

    app = create_app(settings=cfg, store=ClueStore(":memory:"), sarvam_client=_mock_sarvam(tmp_path))
    client = TestClient(app)

    me = client.get("/api/auth/me", headers={"X-Device-ID": "dev_unlimited_12345"}).json()
    assert me["guest_quota_limit"] is None
    assert me["guest_quota_remaining"] is None
    assert me["user_weekly_quota_limit"] is None

    # 5 consecutive novel guest checks all succeed with NO quota cap!
    for i in range(5):
        r = client.post(
            "/api/analyze",
            data={"consent": "true", "source_type": "text", "text": f"Unlimited check #{i} kyc.help@fakebank"},
            headers={"X-Device-ID": "dev_unlimited_12345"},
        )
        assert r.status_code == 200
        assert r.json()["auth_mode"] == "guest"
        assert r.json()["quota_remaining"] is None


def test_guest_3_check_limit_per_ip_plus_device_id_and_cookie_anchor(tmp_path: Path) -> None:
    sarvam = _mock_sarvam(tmp_path)
    app = create_app(
        store=ClueStore(":memory:"),
        sarvam_client=sarvam,
        byok_client_factory=lambda k: _mock_sarvam(tmp_path / f"byok_{k}"),
        guest_device_quota=3,
        guest_ip_cap=6,
        user_weekly_quota=15,
    )
    client_a = TestClient(app)
    dev_a = {"X-Device-ID": "device_alpha_0001", "X-Forwarded-For": "203.0.113.50"}

    # 3 novel checks allowed on Device A
    for idx, expected_rem in enumerate((2, 1, 0), start=1):
        r = client_a.post(
            "/api/analyze",
            data={"consent": "true", "source_type": "text", "text": f"Guest novel scam #{idx} kyc.help@fakebank"},
            headers=dev_a,
        )
        assert r.status_code == 200
        assert r.json()["auth_mode"] == "guest"
        assert r.json()["quota_remaining"] == expected_rem

    # Deduplicated file check still costs 0 checks even at 0/3 remaining!
    s001_bytes = Path("data/samples/S-001.png").read_bytes()
    r_dedup = client_a.post(
        "/api/analyze",
        data={"consent": "true", "source_type": "screenshot", "language": "hi-IN"},
        files={"file": ("S-001.png", s001_bytes, "image/png")},
        headers=dev_a,
    )
    assert r_dedup.status_code == 200 and r_dedup.json()["dedup_hit"] is True

    # 4th novel check on Device A blocked -> 429 GUEST_QUOTA_EXCEEDED
    r4 = client_a.post(
        "/api/analyze",
        data={"consent": "true", "source_type": "text", "text": "Guest 4th check blocked"},
        headers=dev_a,
    )
    assert r4.status_code == 429
    assert r4.json()["error"]["code"] == "GUEST_QUOTA_EXCEEDED"

    # Rotating X-Device-ID header while browser holds HttpOnly cluehunter_device cookie STILL blocked!
    r_spoof = client_a.post(
        "/api/analyze",
        data={"consent": "true", "source_type": "text", "text": "Spoofed device header"},
        headers={"X-Device-ID": "device_spoofed_9999", "X-Forwarded-For": "203.0.113.50"},
    )
    assert r_spoof.status_code == 429

    # A second device on the same home Wi-Fi IP gets its own 3 checks (up to guest_ip_cap=6)
    client_b = TestClient(app)
    r_b1 = client_b.post(
        "/api/analyze",
        data={"consent": "true", "source_type": "text", "text": "Family member device check 1"},
        headers={"X-Device-ID": "device_beta_0002", "X-Forwarded-For": "203.0.113.50"},
    )
    assert r_b1.status_code == 200 and r_b1.json()["quota_remaining"] == 2

    # BYOK still works even after Device A exhausted guest quota
    r_byok = client_a.post(
        "/api/analyze",
        data={"consent": "true", "source_type": "text", "text": "Device A using own BYOK key"},
        headers={**dev_a, "X-Sarvam-Api-Key": "byok-personal-key-1234"},
    )
    assert r_byok.status_code == 200 and r_byok.json()["auth_mode"] == "byok"


def test_signed_in_google_user_15_weekly_quota(tmp_path: Path) -> None:
    box: dict[str, str] = {}
    app = create_app(
        store=ClueStore(":memory:"),
        sarvam_client=_mock_sarvam(tmp_path),
        byok_client_factory=lambda k: _mock_sarvam(tmp_path / f"byok_{k}"),
        google_client_id="test-google-cid",
        google_client_secret="test-google-secret",
        google_http_client=_mock_google_client(expected_challenge_box=box),
        guest_device_quota=3,
        user_weekly_quota=15,
    )
    client = TestClient(app)
    _do_google_login(client, box)

    for i in range(1, 16):
        r = client.post(
            "/api/analyze",
            data={"consent": "true", "source_type": "text", "text": f"Weekly check #{i} unique scam message"},
        )
        assert r.status_code == 200, f"Check {i} failed: {r.text}"
        assert r.json()["auth_mode"] == "session"
        assert r.json()["quota_remaining"] == 15 - i

    # 16th novel check in the same ISO week -> 429 WEEKLY_QUOTA_EXCEEDED
    r16 = client.post(
        "/api/analyze",
        data={"consent": "true", "source_type": "text", "text": "Weekly check #16 should hit weekly limit"},
    )
    assert r16.status_code == 429
    assert r16.json()["error"]["code"] == "WEEKLY_QUOTA_EXCEEDED"

    # BYOK still bypasses the weekly limit cleanly
    r_byok = client.post(
        "/api/analyze",
        data={"consent": "true", "source_type": "text", "text": "Weekly check #17 via BYOK"},
        headers={"X-Sarvam-Api-Key": "byok-weekly-bypass-9999"},
    )
    assert r_byok.status_code == 200 and r_byok.json()["auth_mode"] == "byok"


def test_dual_view_tasteskill_ui_audit_and_google_only_controls(tmp_path: Path) -> None:
    app = create_app(store=ClueStore(":memory:"), sarvam_client=_mock_sarvam(tmp_path))
    client = TestClient(app)

    html = client.get("/").text
    assert 'id="simple-view"' in html
    assert 'id="advanced-view"' in html
    assert 'id="btn-view-simple"' in html
    assert 'id="btn-view-advanced"' in html
    assert 'href="/api/auth/google/start"' in html
    # Google-only: no basic email/password signup form anywhere in HTML
    assert "/api/auth/signup" not in html
    assert "/api/auth/login" not in html
    assert 'type="email"' not in html

    css = Path("web/styles.css").read_text(encoding="utf-8")
    assert "100dvh" in css
    assert '[data-theme="dark"]' in css
    assert "#000000" not in css.lower()  # tasteskill.dev: zero pure black

    # Simple View spacious 2-column & honest 3-tier severity regression checks
    assert 'id="adv-upload-modal"' in html
    assert 'id="btn-check-another"' in html
    assert "content_sha256" not in html
    assert "env vars" not in html.lower()
    assert all(f".verdict-{tier} " in css for tier in ("danger", "caution", "safe"))
    app_js = Path("web/app.js").read_text(encoding="utf-8")
    assert "verdict-${verdict.tier}" in app_js
    assert "Be careful. This looks suspicious." in app_js
    assert "renderHighlightedText" in app_js
    assert "/analyze-links" in app_js
    assert "(content_sha256)" not in app_js
    assert "0 KB uploaded" not in app_js
    assert "env vars" not in app_js.lower()


def test_optional_local_basic_auth_gate_and_health_exemption(tmp_path: Path) -> None:
    app = create_app(
        store=ClueStore(":memory:"),
        sarvam_client=_mock_sarvam(tmp_path),
        basic_auth_username="localadmin",
        basic_auth_password="super-local-password",
    )
    client = TestClient(app)

    # Health & readiness probes stay exempt so Docker HEALTHCHECK works cleanly
    assert client.get("/health").status_code == 200
    assert client.get("/ready").status_code == 200

    # UI and API routes reject unauthenticated requests with RFC 7617 WWW-Authenticate header
    r_no_auth = client.get("/")
    assert r_no_auth.status_code == 401
    assert 'Basic realm="ClueHunter"' in r_no_auth.headers.get("www-authenticate", "")
    assert r_no_auth.json()["error"]["code"] == "BASIC_AUTH_REQUIRED"
    assert client.get("/api/graph").status_code == 401

    # Wrong credentials or malformed base64 rejected
    wrong_hdr = {"Authorization": "Basic " + base64.b64encode(b"localadmin:wrongpass").decode()}
    assert client.get("/api/graph", headers=wrong_hdr).status_code == 401
    assert client.get("/api/graph", headers={"Authorization": "Basic !!!not-base64!!!"}).status_code == 401

    # Valid Basic Auth unlocks UI, API, and POST /api/analyze directly
    good_hdr = {"Authorization": "Basic " + base64.b64encode(b"localadmin:super-local-password").decode()}
    assert client.get("/", headers=good_hdr).status_code == 200
    assert client.get("/api/graph", headers=good_hdr).status_code == 200

    r_an = client.post(
        "/api/analyze",
        data={"consent": "true", "source_type": "text", "text": "Local self-hosted check kyc.help@fakebank"},
        headers=good_hdr,
    )
    assert r_an.status_code == 200
    assert r_an.json()["auth_mode"] == "basic_auth"


def test_partial_basic_auth_env_stays_disabled(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CLUEHUNTER_BASIC_AUTH_USERNAME", "onlyuser")
    monkeypatch.delenv("CLUEHUNTER_BASIC_AUTH_PASSWORD", raising=False)
    cfg = Settings.from_env()
    assert cfg.basic_auth_enabled is False

    client = TestClient(create_app(settings=cfg, store=ClueStore(":memory:"), sarvam_client=_mock_sarvam(tmp_path)))
    assert client.get("/").status_code == 200

