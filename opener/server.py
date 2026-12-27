"""Opens suspicious pages on a separate machine, so ClueHunter's own server never contacts them.

Runs on its own (see opener/Dockerfile) with the standard library only: no database, no API keys, no other secrets
than its own password. Each request is handled by a forked child with memory and CPU limits that is killed after
``HARD_LIMIT_SECONDS``. The page rules (public addresses only, no JavaScript, no cookies, no downloads) are the ones
in app/sandbox_worker.py.
"""

from __future__ import annotations

import hmac
import json
import os
import signal
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ForkingMixIn
from typing import Any

from app.sandbox_worker import apply_process_rlimits, inspect_url_isolated

TOKEN_VARIABLE = "CLUEHUNTER_OPENER_TOKEN"
MIN_TOKEN_CHARS = 32
MAX_REQUEST_BYTES = 4_096
HARD_LIMIT_SECONDS = 10
PAGE_TIMEOUT_SECONDS = 3.0


class OpenerHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "cluehunter-opener"
    sys_version = ""
    timeout = 5
    token = b""

    def setup(self) -> None:
        signal.alarm(HARD_LIMIT_SECONDS)  # the default action ends this child, whatever it is stuck on
        super().setup()

    def _reply(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def do_GET(self) -> None:
        if self.path == "/health":
            self._reply(200, {"service": "cluehunter-opener"})
        else:
            self._reply(404, {"error": "not found"})

    def do_POST(self) -> None:
        if self.path != "/open":
            return self._reply(404, {"error": "not found"})
        supplied = self.headers.get("Authorization", "").encode("utf-8", "replace")
        if not hmac.compare_digest(supplied, b"Bearer " + self.token):
            return self._reply(401, {"error": "wrong password"})
        length = self.headers.get("Content-Length", "")
        if not (length.isascii() and length.isdigit()) or not 0 < int(length) <= MAX_REQUEST_BYTES:
            return self._reply(413, {"error": "bad request size"})
        try:
            url = json.loads(self.rfile.read(int(length)))["url"]
        except (ValueError, KeyError, TypeError):
            url = None
        if not isinstance(url, str) or not url.strip():
            return self._reply(400, {"error": "send {\"url\": \"...\"}"})
        apply_process_rlimits()
        self._reply(200, inspect_url_isolated(url, timeout=PAGE_TIMEOUT_SECONDS))

    def log_message(self, *_: Any) -> None:
        """Log nothing: the addresses people check are private."""


class OpenerServer(ForkingMixIn, HTTPServer):
    max_children = 8

    def handle_error(self, *_: Any) -> None:
        error = sys.exc_info()[0]
        print(f"request failed: {error.__name__ if error else 'unknown'}", file=sys.stderr, flush=True)


def main() -> int:
    token = os.environ.get(TOKEN_VARIABLE, "").strip()
    if len(token) < MIN_TOKEN_CHARS:
        print(f"Set {TOKEN_VARIABLE} to a random password of at least {MIN_TOKEN_CHARS} characters.", file=sys.stderr)
        return 1
    OpenerHandler.token = token.encode("utf-8")
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    server = OpenerServer(("0.0.0.0", int(os.environ.get("PORT", "10000"))), OpenerHandler)
    print("opener ready", flush=True)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
