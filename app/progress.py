"""What a running check has finished so far, so the page can show real progress instead of a guess.

Kept in memory only, under a random number the browser picks for each check, and thrown away as soon as the check ends.
That needs a single server process, which is also what SQLite wants here. With several, the page just shows less.
"""

from __future__ import annotations

import re
import threading
import time
from typing import Any

MAX_CHECKS = 200  # more than can run at once; the oldest go first
MAX_TEXT_CHARS = 700
_CHECK_ID_RE = re.compile(r"[A-Za-z0-9-]{20,64}")


class CheckProgress:
    """The steps of one check: at most one is running, and it is the last."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._steps: list[dict[str, Any]] = []
        self._started = 0.0
        self._text = ""

    def start(self, step: str) -> None:
        with self._lock:
            self._started = time.monotonic()
            self._steps.append({"id": step, "done": False, "seconds": 0.0})

    def done(self, *, text: str = "", **found: Any) -> None:
        """Finish the running step. ``text`` is what was read, already masked."""
        with self._lock:
            self._steps[-1].update(found, done=True, seconds=round(time.monotonic() - self._started, 1))
            self._text = text[:MAX_TEXT_CHARS] or self._text

    def steps(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(step) for step in self._steps]

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {"steps": [dict(step) for step in self._steps], "text": self._text}


class ProgressBoard:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._checks: dict[str, CheckProgress] = {}

    def open(self, check_id: str | None) -> CheckProgress:
        """Without a usable number the check runs as usual and nobody can follow it."""
        progress = CheckProgress()
        if check_id and _CHECK_ID_RE.fullmatch(check_id):
            with self._lock:
                if check_id not in self._checks:  # never show one check to whoever follows another
                    while len(self._checks) >= MAX_CHECKS:
                        self._checks.pop(next(iter(self._checks)))
                    self._checks[check_id] = progress
        return progress

    def close(self, check_id: str | None, progress: CheckProgress) -> None:
        with self._lock:
            if check_id and self._checks.get(check_id) is progress:
                del self._checks[check_id]

    def snapshot(self, check_id: str | None) -> dict[str, Any]:
        with self._lock:
            progress = self._checks.get(check_id or "")
        return progress.snapshot() if progress else {"steps": [], "text": ""}
