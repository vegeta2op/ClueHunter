"""Google-only OAuth 2.0 + PKCE (RFC 7636) authentication & server-backed HttpOnly sessions.

Design choices:
- Zero local passwords stored anywhere (Google-only sign-in / sign-up eliminates password breaches).
- Cryptographically random session tokens stored only as SHA-256 digests in SQLite.
- Single-use OAuth state + S256 PKCE code_verifier prevent CSRF and authorization-code interception.
- Uses stdlib + httpx only (zero extra C crypto packages, multi-arch slim Docker friendly).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlencode

import httpx

from app.config import Settings
from app.schemas import AuthStateResponse, UserOut
from app.storage import ClueStore

SESSION_COOKIE_NAME = "cluehunter_session"
DEVICE_COOKIE_NAME = "cluehunter_device"
OAUTH_STATE_COOKIE_NAME = "cluehunter_oauth_state"
DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{12,64}$")

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO_URL = "https://openidconnect.googleapis.com/v1/userinfo"


class AuthServiceError(Exception):
    """Auth-layer error mapped cleanly to structured ErrorResponse payloads."""

    def __init__(self, message: str, *, status_code: int = 400, code: str = "AUTH_ERROR") -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code


def _hash_session_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _pkce_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _to_user_out(row: dict[str, Any]) -> UserOut:
    pref = row.get("preferred_view")
    return UserOut(
        id=str(row["id"]),
        email=str(row["email"]),
        name=str(row["name"]),
        avatar_url=row.get("avatar_url"),
        auth_provider="google",
        preferred_view="advanced" if pref == "advanced" else "simple",
    )


class AuthService:
    """Handles Google OAuth 2.0 + PKCE sign-in/sign-up, HttpOnly sessions, preferences, and daily user quotas."""

    def __init__(
        self,
        *,
        store: ClueStore,
        settings: Settings,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.store = store
        self.settings = settings
        self._http_client = http_client

    @property
    def google_oauth_enabled(self) -> bool:
        return bool(self.settings.google_client_id and self.settings.google_client_secret)

    def _issue_session(self, user_id: str) -> str:
        raw_token = secrets.token_urlsafe(32)
        expires_at = (datetime.now(timezone.utc) + timedelta(days=self.settings.session_ttl_days)).isoformat()
        self.store.create_session(
            token_sha256=_hash_session_token(raw_token),
            user_id=user_id,
            expires_at=expires_at,
        )
        return raw_token

    def resolve_session_user(self, raw_cookie: str | None) -> UserOut | None:
        if not raw_cookie or len(raw_cookie) < 16:
            return None
        row = self.store.get_user_by_session_sha256(_hash_session_token(raw_cookie.strip()))
        return _to_user_out(row) if row is not None else None

    def logout(self, raw_cookie: str | None) -> None:
        if raw_cookie:
            self.store.delete_session(_hash_session_token(raw_cookie.strip()))

    def update_preferences(self, *, user_id: str, preferred_view: str) -> UserOut:
        if preferred_view not in {"simple", "advanced"}:
            raise AuthServiceError("preferred_view must be 'simple' or 'advanced'.", status_code=400)
        row = self.store.update_user_preferred_view(user_id, preferred_view)
        if row is None:
            raise AuthServiceError("User account not found.", status_code=404, code="NOT_FOUND")
        return _to_user_out(row)

    @staticmethod
    def current_iso_week() -> str:
        return datetime.now(timezone.utc).strftime("%G-W%V")

    @staticmethod
    def normalize_device_id(raw_device_id: str | None) -> str | None:
        cleaned = (raw_device_id or "").strip()
        if cleaned and DEVICE_ID_RE.match(cleaned):
            return cleaned
        return None

    @staticmethod
    def guest_usage_keys(*, client_ip: str, device_id: str) -> tuple[str, str]:
        dev_key = hashlib.sha256(f"dev:{client_ip}|{device_id}".encode("utf-8")).hexdigest()
        # Indian mobile carriers put thousands of people behind one IP, so its ceiling resets every UTC day
        today = datetime.now(timezone.utc).date().isoformat()
        ip_key = hashlib.sha256(f"ip:{client_ip}|{today}".encode("utf-8")).hexdigest()
        return dev_key, ip_key

    @staticmethod
    def device_owner_key(device_id: str) -> str:
        return f"dev:{hashlib.sha256(f'owner:{device_id}'.encode('utf-8')).hexdigest()}"

    def _effective_guest_ip_cap(self) -> int | None:
        if self.settings.guest_ip_cap is not None:
            return self.settings.guest_ip_cap
        if self.settings.guest_device_quota is not None:
            return max(self.settings.guest_device_quota * 2, self.settings.guest_device_quota)
        return None

    def get_guest_quota_remaining(self, *, client_ip: str, device_id: str | None) -> int | None:
        dev_limit = self.settings.guest_device_quota
        if dev_limit is None:
            return None
        ip_limit = self._effective_guest_ip_cap()
        dev_key, ip_key = self.guest_usage_keys(client_ip=client_ip, device_id=device_id or "")
        ip_rem = max(0, ip_limit - self.store.get_guest_usage(ip_key)) if ip_limit is not None else dev_limit
        if not device_id:
            return min(dev_limit, ip_rem)
        dev_rem = max(0, dev_limit - self.store.get_guest_usage(dev_key))
        return min(dev_rem, ip_rem)

    def consume_guest_quota(self, *, client_ip: str, device_id: str) -> tuple[bool, int | None]:
        dev_limit = self.settings.guest_device_quota
        if dev_limit is None:
            return True, None
        ip_limit = self._effective_guest_ip_cap() or (dev_limit * 2)
        dev_key, ip_key = self.guest_usage_keys(client_ip=client_ip, device_id=device_id)
        allowed, used = self.store.consume_guest_usage(
            device_key_sha256=dev_key,
            device_limit=dev_limit,
            ip_key_sha256=ip_key,
            ip_limit=ip_limit,
        )
        rem = max(0, dev_limit - used)
        return allowed, rem

    def refund_guest_quota(self, *, client_ip: str, device_id: str) -> None:
        self.store.refund_guest_usage(*self.guest_usage_keys(client_ip=client_ip, device_id=device_id))

    def refund_user_weekly_quota(self, user_id: str) -> None:
        self.store.refund_user_weekly_usage(user_id, self.current_iso_week())

    def get_auth_state(
        self,
        raw_cookie: str | None,
        *,
        client_ip: str = "unknown",
        device_id: str | None = None,
    ) -> AuthStateResponse:
        user = self.resolve_session_user(raw_cookie)
        remaining_weekly: int | None = None
        if user is not None and self.settings.user_weekly_quota is not None:
            week = self.current_iso_week()
            used = self.store.get_user_weekly_usage(user.id, week)
            remaining_weekly = max(0, self.settings.user_weekly_quota - used)
        guest_rem = self.get_guest_quota_remaining(client_ip=client_ip, device_id=device_id)
        return AuthStateResponse(
            authenticated=user is not None,
            user=user,
            google_oauth_enabled=self.google_oauth_enabled,
            guest_quota_limit=self.settings.guest_device_quota,
            guest_quota_remaining=guest_rem,
            user_weekly_quota_limit=self.settings.user_weekly_quota,
            user_weekly_quota_remaining=remaining_weekly,
        )

    def consume_user_weekly_quota(self, user_id: str) -> tuple[bool, int | None]:
        limit = self.settings.user_weekly_quota
        if limit is None:
            return True, None
        week = self.current_iso_week()
        allowed, used = self.store.increment_user_weekly_usage(user_id, week, limit)
        rem = max(0, limit - used)
        return allowed, rem

    # ── Google OAuth 2.0 Authorization Code + PKCE (RFC 7636) ─────────────────

    def start_google_oauth(self, *, callback_url: str) -> tuple[str, str]:
        """Return ``(google_auth_url, state)``; the caller must also store ``state`` in the browser."""
        if not self.google_oauth_enabled:
            raise AuthServiceError(
                "Google sign-in is not configured on this server (set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET).",
                status_code=503,
                code="GOOGLE_OAUTH_NOT_CONFIGURED",
            )
        redirect_uri = self.settings.google_redirect_uri or callback_url
        state = secrets.token_urlsafe(24)
        code_verifier = secrets.token_urlsafe(48)
        expires_at = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()

        self.store.save_oauth_state(
            state=state,
            code_verifier=code_verifier,
            redirect_uri=redirect_uri,
            expires_at=expires_at,
        )
        params = {
            "client_id": self.settings.google_client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": "openid email profile",
            "state": state,
            "code_challenge": _pkce_challenge(code_verifier),
            "code_challenge_method": "S256",
            "access_type": "online",
            "prompt": "select_account",
        }
        return f"{GOOGLE_AUTH_URL}?{urlencode(params)}", state

    def complete_google_oauth(self, *, code: str, state: str, browser_state: str | None) -> tuple[UserOut, str]:
        if not self.google_oauth_enabled:
            raise AuthServiceError(
                "Google sign-in is not configured on this server.",
                status_code=503,
                code="GOOGLE_OAUTH_NOT_CONFIGURED",
            )
        # The state must come back to the browser that started sign-in. Otherwise an attacker could send a victim
        # their own callback link and have the victim submit messages into the attacker's account.
        same_browser = hmac.compare_digest((browser_state or "").encode("utf-8"), state.encode("utf-8"))
        saved = self.store.consume_oauth_state(state) if same_browser else None
        if saved is None:
            raise AuthServiceError(
                "Google sign-in session expired or failed CSRF validation. Please try signing in again.",
                status_code=400,
                code="INVALID_OAUTH_STATE",
            )

        own_client = self._http_client is None
        client = self._http_client or httpx.Client(timeout=12.0)
        try:
            token_resp = client.post(
                GOOGLE_TOKEN_URL,
                data={
                    "client_id": self.settings.google_client_id,
                    "client_secret": self.settings.google_client_secret,
                    "code": code,
                    "code_verifier": saved["code_verifier"],
                    "grant_type": "authorization_code",
                    "redirect_uri": saved["redirect_uri"],
                },
                headers={"Accept": "application/json"},
            )
            if token_resp.status_code >= 400:
                raise AuthServiceError(
                    "Google token exchange failed. Please retry sign-in.",
                    status_code=502,
                    code="GOOGLE_TOKEN_EXCHANGE_FAILED",
                )
            token_data = token_resp.json()
            access_token = str(token_data.get("access_token") or "").strip()
            if not access_token:
                raise AuthServiceError(
                    "Google did not return an access token.",
                    status_code=502,
                    code="GOOGLE_TOKEN_MISSING",
                )

            info_resp = client.get(
                GOOGLE_USERINFO_URL,
                headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
            )
            if info_resp.status_code >= 400:
                raise AuthServiceError(
                    "Could not fetch verified Google profile.",
                    status_code=502,
                    code="GOOGLE_USERINFO_FAILED",
                )
            profile = info_resp.json()
        except httpx.HTTPError as exc:
            raise AuthServiceError(
                f"Network error contacting Google OAuth: {exc}",
                status_code=502,
                code="GOOGLE_NETWORK_ERROR",
            ) from exc
        finally:
            if own_client:
                client.close()

        google_sub = str(profile.get("sub") or "").strip()
        email = str(profile.get("email") or "").strip().lower()
        email_verified = profile.get("email_verified") in (True, "true")
        name = str(profile.get("name") or email.split("@")[0] or "ClueHunter User").strip()[:80]
        picture = str(profile.get("picture") or "").strip() or None
        if picture and not picture.startswith("https://lh3.googleusercontent.com/"):
            picture = None

        if not google_sub or not email or not email_verified:
            raise AuthServiceError(
                "Google account must have a verified email address.",
                status_code=400,
                code="GOOGLE_UNVERIFIED_EMAIL",
            )

        row = self.store.get_user_by_google_sub(google_sub)
        if row is None:
            user_id = f"usr_{uuid.uuid4().hex[:16]}"
            row = self.store.create_user(
                user_id=user_id,
                email=email,
                name=name,
                google_sub=google_sub,
                avatar_url=picture,
                preferred_view="simple",
            )
        else:
            row = self.store.update_user_google_profile(
                str(row["id"]),
                email=email,
                name=name,
                avatar_url=picture,
            )

        assert row is not None
        token = self._issue_session(str(row["id"]))
        return _to_user_out(row), token
