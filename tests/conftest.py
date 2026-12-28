"""Shared pytest fixtures: isolate tests from developer-local .env auth/quota settings."""

from __future__ import annotations

import os
from typing import Any

import pytest

from app.sarvam import SarvamAPIError, SarvamClient


_ISOLATED_ENV_PREFIXES = ("CLUEHUNTER_", "GOOGLE_")


@pytest.fixture(autouse=True)
def _isolate_cluehunter_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prevent local .env values (e.g. Basic Auth or demo quotas) from leaking into unit tests."""
    for key in list(os.environ.keys()):
        if key.startswith(_ISOLATED_ENV_PREFIXES):
            monkeypatch.delenv(key, raising=False)


@pytest.fixture(autouse=True)
def _no_decision_model(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep tests off the network. A test about the decision model brings its own answer."""
    real = SarvamClient.decide

    def decide(self: SarvamClient, *args: Any, **kwargs: Any) -> dict[str, Any]:
        if getattr(self, "answers_decisions", False):
            return real(self, *args, **kwargs)
        raise SarvamAPIError("The decision model is off in tests")

    monkeypatch.setattr(SarvamClient, "decide", decide)
