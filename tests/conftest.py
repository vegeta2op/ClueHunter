"""Shared pytest fixtures: isolate tests from developer-local .env auth/quota settings."""

from __future__ import annotations

import os
import pytest


_ISOLATED_ENV_PREFIXES = ("CLUEHUNTER_", "GOOGLE_")


@pytest.fixture(autouse=True)
def _isolate_cluehunter_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prevent local .env values (e.g. Basic Auth or demo quotas) from leaking into unit tests."""
    for key in list(os.environ.keys()):
        if key.startswith(_ISOLATED_ENV_PREFIXES):
            monkeypatch.delenv(key, raising=False)
