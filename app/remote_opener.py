"""Asks the page opener (opener/server.py) on another machine to open a link.

Free hosts put a quiet service to sleep and need about a minute to start it again, so this never waits for a sleeping
opener: the check goes ahead without opening the page, and the opener is woken for the next one.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Any
from urllib.parse import urlparse

import httpx

logger = logging.getLogger("cluehunter.api")

AWAKE_SECONDS = 13 * 60  # Render's free plan sleeps after 15 quiet minutes
WAKE_ATTEMPT_SECONDS = 100
FIRST_ANSWER_SECONDS = 3.0
MAX_RESULT_BYTES = 64 * 1024
MIN_TOKEN_CHARS = 32


class RemoteOpener:
    def __init__(self, base_url: str, token: str, *, http_client: httpx.Client | None = None) -> None:
        self._base = base_url.rstrip("/")
        self._headers = {"Authorization": f"Bearer {token}"}
        self._client = http_client or httpx.Client(timeout=httpx.Timeout(12.0, connect=4.0))
        self._lock = threading.Lock()
        self._awake_until = 0.0
        self._waking = False
        self._answered = threading.Event()
        self._closed = threading.Event()

    @classmethod
    def from_settings(cls, base_url: str, token: str, *, http_client: httpx.Client | None = None) -> RemoteOpener | None:
        """``None`` when not set up. A bad setting must not take the whole site down, so it is only logged."""
        if not base_url:
            return None
        parsed = urlparse(base_url)
        is_local = parsed.hostname in {"localhost", "127.0.0.1"}
        if not parsed.hostname or not (parsed.scheme == "https" or (parsed.scheme == "http" and is_local)):
            logger.error("CLUEHUNTER_OPENER_URL must start with https://, so the page opener is off.")
            return None
        if len(token) < MIN_TOKEN_CHARS:
            logger.error("CLUEHUNTER_OPENER_TOKEN is missing or shorter than 32 characters, so the page opener is off.")
            return None
        return cls(base_url, token, http_client=http_client)

    @property
    def awake(self) -> bool:
        return time.monotonic() < self._awake_until

    def close(self) -> None:
        self._closed.set()
        self._client.close()

    def wake(self) -> bool:
        """Start waking the opener in the background. ``True`` if this call started it."""
        with self._lock:
            if self.awake or self._waking or self._closed.is_set():
                return False
            self._waking = True
            self._answered.clear()
        threading.Thread(target=self._wake, name="wake-page-opener", daemon=True).start()
        return True

    def _wake(self) -> None:
        deadline = time.monotonic() + WAKE_ATTEMPT_SECONDS
        try:
            while not self._closed.is_set() and time.monotonic() < deadline:
                if self._is_up():
                    self._awake_until = time.monotonic() + AWAKE_SECONDS
                    self._answered.set()
                    return
                self._closed.wait(3.0)
        finally:
            self._waking = False

    def _is_up(self) -> bool:
        try:
            # Render holds this request, or answers with its own loading page, while the service starts
            reply = self._client.get(f"{self._base}/health", timeout=httpx.Timeout(70.0, connect=4.0))
            return reply.status_code == 200 and reply.json() == {"service": "cluehunter-opener"}
        except (httpx.HTTPError, ValueError, RuntimeError):
            return False

    def __call__(self, url: str, *, proxy_url: str = "") -> dict[str, Any]:
        """Same result as ``run_isolated_active_subprocess``. It never falls back to opening the page here."""
        if not self.awake and not (self.wake() and self._answered.wait(FIRST_ANSWER_SECONDS)):
            return _not_opened("The page opener is starting.")
        try:
            reply = self._client.post(f"{self._base}/open", json={"url": url}, headers=self._headers)
            if reply.status_code == 401:
                logger.error("The page opener refused CLUEHUNTER_OPENER_TOKEN. Use the same value in both places.")
            result = reply.json() if reply.status_code == 200 and len(reply.content) <= MAX_RESULT_BYTES else None
        except (httpx.HTTPError, ValueError, RuntimeError):
            result = None
        if not isinstance(result, dict) or not isinstance(result.get("executed"), bool):
            self._awake_until = 0.0  # ask again before the next link instead of waiting on it each time
            return _not_opened("The page opener did not answer.")
        self._awake_until = time.monotonic() + AWAKE_SECONDS
        return result


def _not_opened(reason: str) -> dict[str, Any]:
    return {"executed": False, "reachable": False, "blocked_reason": reason}
