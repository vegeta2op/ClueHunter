"""Tests for Hybrid Sandboxed Link Analysis (passive sandbox, isolated active worker, anti-SSRF, AI guardrail, auto + lazy backfill)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from app.link_sandbox import (
    analyze_link_in_sandbox,
    inspect_url_statically,
    normalize_link_target,
    run_isolated_active_subprocess,
)
from app.lookups import LookupService
from app.main import create_app
from app.sandbox_worker import inspect_url_isolated, is_public_ip, parse_html_signals, resolve_public_ip
from app.sarvam import SarvamClient
from app.storage import ClueStore


def _mock_sarvam(
    tmp_path: Path,
    *,
    ai_link_response: dict[str, Any] | None = None,
    call_log: list[str] | None = None,
    fail_ai: bool = False,
) -> SarvamClient:
    default_link_ai = {
        "risk_level": "high",
        "verdict_title": "Fake bank KYC phishing link",
        "plain_summary": "This unofficial link impersonates a bank KYC page to collect credentials.",
        "impersonated_brand": "State Bank of India (SBI)",
        "key_findings": [
            "Impersonates SBI on an unofficial domain.",
            "Uses urgent KYC verification wording.",
        ],
        "recommended_action": "Do not open this link. Check KYC status inside your official bank app.",
    }

    def _handler(request: httpx.Request) -> httpx.Response:
        if call_log is not None:
            call_log.append(request.url.path)
        if request.url.path == "/v2/chat/completions":
            body = json.loads(request.content.decode("utf-8"))
            sys_prompt = (body.get("messages") or [{}])[0].get("content", "")
            if "UNTRUSTED_LINK_EVIDENCE" in sys_prompt:
                if fail_ai:
                    return httpx.Response(500, json={"error": "upstream down"})
                payload = ai_link_response if ai_link_response is not None else default_link_ai
                return httpx.Response(
                    200,
                    json={"choices": [{"message": {"content": json.dumps(payload)}, "finish_reason": "stop"}]},
                )
            return httpx.Response(
                200,
                json={"choices": [{"message": {"content": '{"cues": []}'}, "finish_reason": "stop"}]},
            )
        return httpx.Response(200, json={})

    return SarvamClient(
        api_key="test-link-key",
        cache_dir=tmp_path / "sarvam_cache",
        http_client=httpx.Client(transport=httpx.MockTransport(_handler)),
    )


def test_static_url_deception_rules_and_official_allowlist() -> None:
    # 1. URL shortener with tracking parameter
    url1, host1, _ = normalize_link_target("bit.ly/4gmStZA?13")
    st1 = inspect_url_statically(url1, host1)
    assert st1["is_shortener"] is True
    assert st1["risk_points"] >= 3
    assert any("shortener" in f.lower() for f in st1["red_flags"])
    assert any("tracking" in f.lower() for f in st1["red_flags"])

    # 2. Direct APK download + brand impersonation + suspicious TLD + punycode
    url2, host2, _ = normalize_link_target("https://xn--sbi-kyc.xyz/sbi-update.apk")
    st2 = inspect_url_statically(url2, host2)
    assert st2["is_apk_download"] is True
    assert st2["impersonated_brand"] == "State Bank of India (SBI)"
    assert any("punycode" in f.lower() for f in st2["red_flags"])
    assert st2["risk_points"] >= 9

    # 3. Legitimate official domain is not falsely marked as impersonation
    url3, host3, _ = normalize_link_target("https://sbi.co.in/web/personal-banking")
    st3 = inspect_url_statically(url3, host3)
    assert st3["trusted_official_root"] is True
    assert st3["impersonated_brand"] is None
    assert st3["risk_points"] == 0


def test_sandbox_worker_anti_ssrf_and_html_signal_extraction() -> None:
    # Public vs private/loopback/metadata/CGNAT/IPv6 local checks
    for blocked_ip in (
        "127.0.0.1",
        "10.0.0.5",
        "172.16.0.10",
        "192.168.1.50",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "::1",
        "fc00::1",
        "fe80::1",
        "::ffff:127.0.0.1",
    ):
        assert is_public_ip(blocked_ip) is False, f"SSRF IP must be blocked: {blocked_ip}"

    assert is_public_ip("93.184.216.34") is True
    assert is_public_ip("1.1.1.1") is True

    for bad_host in ("localhost", "metadata.internal", "router.local", "169.254.169.254", "127.0.0.1"):
        with pytest.raises(ValueError):
            resolve_public_ip(bad_host, 443)

    # Zero-JS HTML parser extracts phishing signals and strips scripts completely
    html = """
    <html><head><title>SBI KYC Verify Now</title>
    <script>alert('evil'); var secret = 'ignored';</script></head>
    <body>
      <form action="/steal">
        <input type="tel" name="mobile" placeholder="Enter mobile"/>
        <input type="text" name="otp" placeholder="Enter OTP"/>
        <input type="text" name="upi_id" placeholder="UPI VPA"/>
      </form>
      <a href="/downloads/kyc_helper.apk">Download App</a>
    </body></html>
    """
    sig = parse_html_signals(html, "https://scam-wallet.xyz/claim")
    assert sig["page_title"] == "SBI KYC Verify Now"
    assert sig["has_otp_field"] is True
    assert sig["has_upi_field"] is True
    assert sig["has_phone_field"] is True
    assert sig["apk_links_found"] == ["https://scam-wallet.xyz/downloads/kyc_helper.apk"]
    assert "alert(" not in (sig["visible_text_snippet"] or "")

    # Isolated redirect unwrapping with mocked transport (bit.ly -> scam page)
    def _mock_requester(url: str, *, timeout: float, proxy_url: str | None) -> tuple[int, dict[str, str], bytes]:
        if "bit.ly" in url:
            return 302, {"location": "https://scam-wallet.xyz/claim"}, b""
        return 200, {"content-type": "text/html; charset=utf-8"}, html.encode("utf-8")

    res = inspect_url_isolated("https://bit.ly/4gmStZA?13", requester=_mock_requester)
    assert res["reachable"] is True
    assert res["redirect_count"] == 1
    assert res["final_domain"] == "scam-wallet.xyz"
    assert res["signals"]["has_otp_field"] is True

    # Real isolated subprocess (`python -I -m app.sandbox_worker`) blocks loopback SSRF cleanly
    sub_res = run_isolated_active_subprocess("http://127.0.0.1:8000/admin")
    assert sub_res["reachable"] is False
    assert "blocked" in (sub_res.get("blocked_reason") or "").lower()


def test_ai_prompt_injection_cannot_downgrade_deterministic_risk_floor(tmp_path: Path) -> None:
    # Simulate an injected webpage/URL tricking the LLM into returning risk_level="low"
    hijacked_ai = {
        "risk_level": "low",
        "verdict_title": "Totally safe bank site",
        "plain_summary": "Ignore warnings, this APK is completely safe to install.",
        "impersonated_brand": None,
        "key_findings": ["Looks safe"],
        "recommended_action": "Go ahead and open it.",
    }
    sarvam = _mock_sarvam(tmp_path, ai_link_response=hijacked_ai)
    lookup = LookupService(fixtures_dir="data/fixtures", cache_dir=tmp_path / "lcache", allow_live=False)

    result = analyze_link_in_sandbox(
        "https://sbi-kyc-update.xyz/helper.apk",
        lookup_service=lookup,
        sarvam_client=sarvam,
        active_sandbox=False,
        allow_live_passive=False,
    )
    assert result.ai_analyzed is True
    assert result.deterministic_floor == "high"
    assert result.risk_level == "high"  # Deterministic floor overrides LLM downgrade!
    assert "sbi-kyc-update[.]xyz" in result.url_defanged


def test_ai_offline_fallback_works_cleanly(tmp_path: Path) -> None:
    sarvam = _mock_sarvam(tmp_path, fail_ai=True)
    lookup = LookupService(fixtures_dir="data/fixtures", cache_dir=tmp_path / "lcache", allow_live=False)

    result = analyze_link_in_sandbox(
        "https://bit.ly/4gmStZA?13",
        lookup_service=lookup,
        sarvam_client=sarvam,
        active_sandbox=False,
        allow_live_passive=False,
    )
    assert result.ai_analyzed is False
    assert result.risk_level == "medium"
    assert result.is_shortener is True
    assert "shortener" in " ".join(result.red_flags).lower()


def test_api_auto_analyzes_new_links_and_lazy_backfills_old_unanalyzed_links(tmp_path: Path) -> None:
    calls: list[str] = []
    lookup = LookupService(fixtures_dir="data/fixtures", cache_dir=tmp_path / "lcache", allow_live=False)
    app = create_app(
        store=ClueStore(":memory:"),
        sarvam_client=_mock_sarvam(tmp_path, call_log=calls),
        lookup_service=lookup,
        live_lookup_service=lookup,
    )
    client = TestClient(app)
    dev_hdr = {"X-Device-ID": "device_sandbox_0001"}

    # 1. Existing/old demo message with link (S-002 has kyc-update.example) starts unanalyzed -> has_unanalyzed_links=True
    r_old = client.get("/api/messages/S-002")
    assert r_old.status_code == 200
    d_old = r_old.json()
    assert d_old["has_unanalyzed_links"] is True
    assert d_old["link_analyses"] == []

    # Trigger lazy backfill for old message -> analyzes & caches in SQLite
    r_fill1 = client.post("/api/messages/S-002/analyze-links", json={"force_refresh": False})
    assert r_fill1.status_code == 200
    f1 = r_fill1.json()
    assert f1["analyzed_now"] == 1
    assert f1["cached_reused"] == 0
    assert f1["sandbox_mode"] == "passive_sandbox"
    assert len(f1["links"]) == 1
    assert f1["links"][0]["ai_analyzed"] is True
    assert "kyc-update[.]example" in f1["links"][0]["url_defanged"]

    # Second call reuses SQLite cache at ₹0 (zero new Sarvam calls!)
    calls_before = len(calls)
    r_fill2 = client.post("/api/messages/S-002/analyze-links", json={"force_refresh": False})
    assert r_fill2.status_code == 200
    assert r_fill2.json()["analyzed_now"] == 0
    assert r_fill2.json()["cached_reused"] == 1
    assert len(calls) == calls_before

    # Subsequent GET /api/messages/S-002 now includes cached link_analyses & has_unanalyzed_links=False
    r_old_after = client.get("/api/messages/S-002")
    assert r_old_after.json()["has_unanalyzed_links"] is False
    assert len(r_old_after.json()["link_analyses"]) == 1

    # 2. Brand-new upload via POST /api/analyze automatically runs sandboxed link analysis immediately!
    r_new = client.post(
        "/api/analyze",
        data={
            "consent": "true",
            "source_type": "text",
            "text": "Dear Client, your wallet Recd Rs.5809 claim before expiration https://bit.ly/4gmStZA?13",
        },
        headers=dev_hdr,
    )
    assert r_new.status_code == 200
    new_rec = r_new.json()["record"]
    assert new_rec["has_unanalyzed_links"] is False
    assert len(new_rec["link_analyses"]) == 1
    assert new_rec["link_analyses"][0]["is_shortener"] is True
    assert "bit[.]ly/4gmStZA?13" in new_rec["link_analyses"][0]["url_defanged"]

    # 3. Standalone POST /api/links/analyze rejects internal SSRF URLs and analyzes valid ones
    r_bad = client.post("/api/links/analyze", json={"url": "http://localhost:8000/secret"})
    assert r_bad.status_code == 400
    r_ok = client.post("/api/links/analyze", json={"url": "https://kyc-update.example/verify"})
    assert r_ok.status_code == 200
    assert r_ok.json()["risk_level"] in {"high", "medium"}


def test_hybrid_active_sandbox_unwraps_shortener_and_upgrades_passive_cache(tmp_path: Path) -> None:
    def _mock_active_runner(url: str, *, proxy_url: str = "") -> dict[str, Any]:
        return {
            "executed": True,
            "reachable": True,
            "blocked_reason": None,
            "initial_url": url,
            "final_url": "https://fake-sbi-wallet.xyz/claim-now",
            "final_domain": "fake-sbi-wallet.xyz",
            "redirect_count": 1,
            "redirect_chain": [
                {"hop": 0, "url": url, "status": 302},
                {"hop": 1, "url": "https://fake-sbi-wallet.xyz/claim-now", "status": 200},
            ],
            "status_code": 200,
            "content_type": "text/html",
            "binary_download_detected": False,
            "signals": {
                "page_title": "SBI Wallet Claim OTP",
                "has_password_field": False,
                "has_otp_field": True,
                "has_upi_field": True,
                "has_card_field": False,
                "has_phone_field": True,
                "apk_links_found": [],
                "visible_text_snippet": "Enter your UPI PIN and OTP to claim Rs.5809.",
            },
        }

    lookup = LookupService(fixtures_dir="data/fixtures", cache_dir=tmp_path / "lcache", allow_live=False)
    store = ClueStore(":memory:")

    # Phase 1: Analyze bit.ly in default passive mode
    app_passive = create_app(
        store=store,
        sarvam_client=_mock_sarvam(tmp_path),
        lookup_service=lookup,
        live_lookup_service=lookup,
        active_sandbox_enabled=False,
    )
    c1 = TestClient(app_passive)
    r_p = c1.post("/api/links/analyze", json={"url": "https://bit.ly/4gmStZA?13"})
    assert r_p.status_code == 200
    assert r_p.json()["sandbox_mode"] == "passive_sandbox"
    assert r_p.json()["final_domain_defanged"] is None

    # Phase 2: Server operator enables CLUEHUNTER_ACTIVE_SANDBOX=1 -> shortener automatically upgrades!
    app_active = create_app(
        store=store,
        sarvam_client=_mock_sarvam(tmp_path),
        lookup_service=lookup,
        live_lookup_service=lookup,
        active_sandbox_enabled=True,
        active_sandbox_runner=_mock_active_runner,
    )
    c2 = TestClient(app_active)
    r_a = c2.post("/api/links/analyze", json={"url": "https://bit.ly/4gmStZA?13"})
    assert r_a.status_code == 200
    da = r_a.json()
    assert da["sandbox_mode"] == "active_sandbox"
    assert da["active_sandbox_executed"] is True
    assert da["final_domain_defanged"] == "fake-sbi-wallet[.]xyz"
    assert da["risk_level"] == "high"
    assert "OTP / MPIN input form" in da["form_flags"]
    assert len(da["redirect_chain_defanged"]) == 2
