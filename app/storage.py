"""Zero-setup SQLite persistence (WAL mode + VirusTotal-style 2-tier SHA-256 deduplication)."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
import unicodedata
from collections import defaultdict
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from app.models import Cue, Indicator, MessageRecord

DEFAULT_DB_PATH = Path("cluehunter.db")

_SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS messages (
    id TEXT PRIMARY KEY,
    source_type TEXT NOT NULL,
    origin TEXT NOT NULL,
    language TEXT NOT NULL,
    text TEXT NOT NULL,
    created_at TEXT NOT NULL,
    content_sha256 TEXT,
    text_sha256 TEXT,
    submission_count INTEGER NOT NULL DEFAULT 1,
    last_seen_at TEXT NOT NULL DEFAULT '',
    ocr_confidence REAL,
    submitted_by_user_id TEXT
);

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    google_sub TEXT UNIQUE NOT NULL,
    avatar_url TEXT,
    auth_provider TEXT NOT NULL DEFAULT 'google',
    preferred_view TEXT NOT NULL DEFAULT 'simple',
    created_at TEXT NOT NULL,
    last_login_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token_sha256 TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_user_id
    ON sessions(user_id);

CREATE TABLE IF NOT EXISTS oauth_states (
    state TEXT PRIMARY KEY,
    code_verifier TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_weekly_usage (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    usage_week TEXT NOT NULL,
    count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (user_id, usage_week)
);

CREATE TABLE IF NOT EXISTS guest_device_usage (
    key_sha256 TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    count INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS indicators (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    type TEXT NOT NULL,
    value TEXT NOT NULL,
    method TEXT NOT NULL,
    UNIQUE(message_id, type, value)
);

CREATE INDEX IF NOT EXISTS idx_indicators_type_value
    ON indicators(type, value);

CREATE TABLE IF NOT EXISTS cues (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    type TEXT NOT NULL,
    quote TEXT NOT NULL,
    target TEXT
);

CREATE INDEX IF NOT EXISTS idx_cues_message_id
    ON cues(message_id);

CREATE TABLE IF NOT EXISTS link_analyses (
    target_sha256 TEXT PRIMARY KEY,
    normalized_target TEXT NOT NULL,
    sandbox_mode TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    analyzed_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_link_analyses_analyzed_at
    ON link_analyses(analyzed_at);
"""


def compute_bytes_sha256(data: bytes) -> str:
    """Compute hex SHA-256 digest of raw file bytes."""
    return hashlib.sha256(data).hexdigest()


def compute_text_sha256(text: str) -> str:
    """Compute hex SHA-256 digest of NFC-normalized, whitespace-collapsed text."""
    normalized = re.sub(r"\s+", " ", unicodedata.normalize("NFC", text)).strip()
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


class ClueStore:
    """Thin SQLite store for extracted ClueHunter records (file WAL mode or ':memory:')."""

    def __init__(self, db_path: str | Path = DEFAULT_DB_PATH) -> None:
        self._is_memory = str(db_path) == ":memory:"
        self.db_path = Path(db_path)
        self._memory_conn: sqlite3.Connection | None = None
        self._memory_lock = threading.Lock()
        if self._is_memory:
            self._memory_conn = self._open_connection()
        else:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _open_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            ":memory:" if self._is_memory else str(self.db_path),
            timeout=5.0,
            check_same_thread=not self._is_memory,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA busy_timeout = 5000;")
        if not self._is_memory:
            conn.execute("PRAGMA journal_mode = WAL;")
        return conn

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        if self._memory_conn is not None:
            with self._memory_lock:
                with self._memory_conn:
                    yield self._memory_conn
            return
        conn = self._open_connection()
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def close(self) -> None:
        if self._memory_conn is not None:
            self._memory_conn.close()
            self._memory_conn = None

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(_SCHEMA_SQL)
            # Safe forward migration for legacy Day 2 databases missing dedup columns
            cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(messages)").fetchall()
            }
            migrations = [
                ("content_sha256", "ALTER TABLE messages ADD COLUMN content_sha256 TEXT"),
                ("text_sha256", "ALTER TABLE messages ADD COLUMN text_sha256 TEXT"),
                ("submission_count", "ALTER TABLE messages ADD COLUMN submission_count INTEGER NOT NULL DEFAULT 1"),
                ("last_seen_at", "ALTER TABLE messages ADD COLUMN last_seen_at TEXT NOT NULL DEFAULT ''"),
                ("ocr_confidence", "ALTER TABLE messages ADD COLUMN ocr_confidence REAL"),
                ("submitted_by_user_id", "ALTER TABLE messages ADD COLUMN submitted_by_user_id TEXT"),
            ]
            for col_name, ddl in migrations:
                if col_name not in cols:
                    conn.execute(ddl)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_messages_content_sha256 ON messages(content_sha256)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_messages_text_sha256 ON messages(text_sha256)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_messages_submitted_by_user_id ON messages(submitted_by_user_id)")

    def save_record(
        self,
        record: MessageRecord,
        *,
        content_sha256: str | None = None,
        text_sha256: str | None = None,
        ocr_confidence: float | None = None,
        submission_count: int = 1,
        submitted_by_user_id: str | None = None,
    ) -> None:
        """Insert or replace a MessageRecord with its indicators, cues, and SHA-256 dedup metadata."""
        now = datetime.now(timezone.utc).isoformat()
        resolved_text_sha = text_sha256 or (compute_text_sha256(record.text) if record.text.strip() else None)
        resolved_content_sha = content_sha256 or (
            resolved_text_sha if record.source_type == "text" else None
        )

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO messages (
                    id, source_type, origin, language, text, created_at,
                    content_sha256, text_sha256, submission_count, last_seen_at,
                    ocr_confidence, submitted_by_user_id
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    source_type = excluded.source_type,
                    origin = excluded.origin,
                    language = excluded.language,
                    text = excluded.text,
                    created_at = excluded.created_at,
                    content_sha256 = COALESCE(excluded.content_sha256, messages.content_sha256),
                    text_sha256 = COALESCE(excluded.text_sha256, messages.text_sha256),
                    submission_count = MAX(messages.submission_count, excluded.submission_count),
                    last_seen_at = excluded.last_seen_at,
                    ocr_confidence = COALESCE(excluded.ocr_confidence, messages.ocr_confidence),
                    submitted_by_user_id = COALESCE(excluded.submitted_by_user_id, messages.submitted_by_user_id)
                """,
                (
                    record.id,
                    record.source_type,
                    record.origin,
                    record.language,
                    record.text,
                    now,
                    resolved_content_sha,
                    resolved_text_sha,
                    max(1, int(submission_count)),
                    now,
                    ocr_confidence,
                    submitted_by_user_id,
                ),
            )
            conn.execute("DELETE FROM indicators WHERE message_id = ?", (record.id,))
            conn.execute("DELETE FROM cues WHERE message_id = ?", (record.id,))

            conn.executemany(
                "INSERT INTO indicators (message_id, type, value, method) VALUES (?, ?, ?, ?)",
                [(record.id, ind.type, ind.value, ind.method) for ind in record.indicators],
            )
            conn.executemany(
                "INSERT INTO cues (message_id, type, quote, target) VALUES (?, ?, ?, ?)",
                [(record.id, cue.type, cue.quote, cue.target) for cue in record.cues],
            )

    def get_record(self, record_id: str) -> MessageRecord | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM messages WHERE id = ?", (record_id,)).fetchone()
            if row is None:
                return None
            ind_rows = conn.execute(
                "SELECT type, value, method FROM indicators WHERE message_id = ? ORDER BY id",
                (record_id,),
            ).fetchall()
            cue_rows = conn.execute(
                "SELECT type, quote, target FROM cues WHERE message_id = ? ORDER BY id",
                (record_id,),
            ).fetchall()

        return MessageRecord(
            id=row["id"],
            source_type=row["source_type"],
            origin=row["origin"],
            language=row["language"],
            text=row["text"],
            indicators=[Indicator(**dict(r)) for r in ind_rows],
            cues=[Cue(**dict(r)) for r in cue_rows],
        )

    def get_record_meta(self, record_id: str) -> dict[str, Any] | None:
        """Return VirusTotal-style dedup & clarity metadata for ``record_id``."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT id, content_sha256, text_sha256, submission_count,
                       created_at, last_seen_at, ocr_confidence
                FROM messages WHERE id = ?
                """,
                (record_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_record_metas(self) -> dict[str, dict[str, Any]]:
        """Bulk-load dedup & clarity metadata for all messages in a single query (avoids N+1)."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, content_sha256, text_sha256, submission_count,
                       created_at, last_seen_at, ocr_confidence
                FROM messages
                """
            ).fetchall()
        return {str(row["id"]): dict(row) for row in rows}

    def ping(self) -> bool:
        """Lightweight DB connectivity check for readiness probes."""
        try:
            with self._connect() as conn:
                row = conn.execute("SELECT 1 AS ok").fetchone()
            return bool(row and row["ok"] == 1)
        except sqlite3.Error:
            return False

    def find_by_content_sha256(self, digest: str) -> MessageRecord | None:
        cleaned = digest.strip().lower()
        if not cleaned:
            return None
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id FROM messages WHERE content_sha256 = ? ORDER BY created_at LIMIT 1",
                (cleaned,),
            ).fetchone()
        return self.get_record(row["id"]) if row is not None else None

    def find_by_text_sha256(self, digest: str) -> MessageRecord | None:
        cleaned = digest.strip().lower()
        if not cleaned:
            return None
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id FROM messages WHERE text_sha256 = ? ORDER BY created_at LIMIT 1",
                (cleaned,),
            ).fetchone()
        return self.get_record(row["id"]) if row is not None else None

    def increment_submission(self, record_id: str) -> int:
        """Increment ``submission_count`` and update ``last_seen_at`` on a dedup hit."""
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE messages
                SET submission_count = submission_count + 1,
                    last_seen_at = ?
                WHERE id = ?
                """,
                (now, record_id),
            )
            row = conn.execute(
                "SELECT submission_count FROM messages WHERE id = ?",
                (record_id,),
            ).fetchone()
        if row is None:
            raise KeyError(f"Message '{record_id}' not found")
        return int(row["submission_count"])

    def list_records(self) -> list[MessageRecord]:
        """Bulk-load all MessageRecords, indicators, and cues in 3 queries on 1 connection (zero N+1)."""
        with self._connect() as conn:
            msg_rows = conn.execute("SELECT * FROM messages ORDER BY id").fetchall()
            ind_rows = conn.execute(
                "SELECT message_id, type, value, method FROM indicators ORDER BY id"
            ).fetchall()
            cue_rows = conn.execute(
                "SELECT message_id, type, quote, target FROM cues ORDER BY id"
            ).fetchall()

        inds_by_msg: dict[str, list[Indicator]] = defaultdict(list)
        for r in ind_rows:
            inds_by_msg[str(r["message_id"])].append(
                Indicator(type=r["type"], value=r["value"], method=r["method"])
            )

        cues_by_msg: dict[str, list[Cue]] = defaultdict(list)
        for r in cue_rows:
            cues_by_msg[str(r["message_id"])].append(
                Cue(type=r["type"], quote=r["quote"], target=r["target"])
            )

        return [
            MessageRecord(
                id=str(row["id"]),
                source_type=row["source_type"],
                origin=row["origin"],
                language=row["language"],
                text=row["text"],
                indicators=inds_by_msg.get(str(row["id"]), []),
                cues=cues_by_msg.get(str(row["id"]), []),
            )
            for row in msg_rows
        ]

    def find_by_indicator(self, ind_type: str, value: str) -> list[str]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT message_id FROM indicators WHERE type = ? AND value = ? ORDER BY message_id",
                (ind_type, value),
            ).fetchall()
        return [r["message_id"] for r in rows]

    def count_records(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM messages").fetchone()
            return int(row["cnt"])

    def list_record_ids_for_user(self, user_id: str, *, limit: int = 25) -> list[str]:
        """Return most recent message IDs submitted by a specific signed-in user."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id FROM messages
                WHERE submitted_by_user_id = ?
                ORDER BY last_seen_at DESC, created_at DESC
                LIMIT ?
                """,
                (user_id, max(1, int(limit))),
            ).fetchall()
        return [str(r["id"]) for r in rows]

    # ── User Accounts, Server-Backed Sessions, OAuth PKCE States & Per-User Quota ──

    def create_user(
        self,
        *,
        user_id: str,
        email: str,
        name: str,
        google_sub: str,
        avatar_url: str | None = None,
        preferred_view: str = "simple",
    ) -> dict[str, Any]:
        now = datetime.now(timezone.utc).isoformat()
        norm_email = email.strip().lower()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO users (
                    id, email, name, google_sub, avatar_url,
                    auth_provider, preferred_view, created_at, last_login_at
                )
                VALUES (?, ?, ?, ?, ?, 'google', ?, ?, ?)
                """,
                (
                    user_id,
                    norm_email,
                    name.strip(),
                    google_sub,
                    avatar_url,
                    preferred_view,
                    now,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return dict(row)

    def get_user_by_id(self, user_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return dict(row) if row is not None else None

    def get_user_by_google_sub(self, google_sub: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE google_sub = ?", (google_sub,)).fetchone()
        return dict(row) if row is not None else None

    def update_user_google_profile(
        self,
        user_id: str,
        *,
        email: str,
        name: str,
        avatar_url: str | None = None,
    ) -> dict[str, Any] | None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE users
                SET email = ?,
                    name = ?,
                    avatar_url = COALESCE(?, avatar_url),
                    last_login_at = ?
                WHERE id = ?
                """,
                (email.strip().lower(), name.strip(), avatar_url, now, user_id),
            )
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return dict(row) if row is not None else None

    def update_user_preferred_view(self, user_id: str, preferred_view: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            conn.execute("UPDATE users SET preferred_view = ? WHERE id = ?", (preferred_view, user_id))
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return dict(row) if row is not None else None

    def create_session(self, *, token_sha256: str, user_id: str, expires_at: str) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
            conn.execute(
                """
                INSERT INTO sessions (token_sha256, user_id, created_at, expires_at, last_seen_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (token_sha256, user_id, now, expires_at, now),
            )

    def get_user_by_session_sha256(self, token_sha256: str) -> dict[str, Any] | None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT u.* FROM sessions s
                JOIN users u ON u.id = s.user_id
                WHERE s.token_sha256 = ? AND s.expires_at > ?
                """,
                (token_sha256, now),
            ).fetchone()
            if row is not None:
                conn.execute("UPDATE sessions SET last_seen_at = ? WHERE token_sha256 = ?", (now, token_sha256))
        return dict(row) if row is not None else None

    def delete_session(self, token_sha256: str) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM sessions WHERE token_sha256 = ?", (token_sha256,))

    def save_oauth_state(
        self,
        *,
        state: str,
        code_verifier: str,
        redirect_uri: str,
        expires_at: str,
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute("DELETE FROM oauth_states WHERE expires_at <= ?", (now,))
            conn.execute(
                """
                INSERT INTO oauth_states (state, code_verifier, redirect_uri, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (state, code_verifier, redirect_uri, now, expires_at),
            )

    def consume_oauth_state(self, state: str) -> dict[str, Any] | None:
        """Atomically fetch and delete an unexpired OAuth PKCE state (prevents CSRF & replay)."""
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM oauth_states WHERE state = ? AND expires_at > ?",
                (state, now),
            ).fetchone()
            if row is not None:
                conn.execute("DELETE FROM oauth_states WHERE state = ?", (state,))
        return dict(row) if row is not None else None

    def get_user_weekly_usage(self, user_id: str, usage_week: str) -> int:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT count FROM user_weekly_usage WHERE user_id = ? AND usage_week = ?",
                (user_id, usage_week),
            ).fetchone()
        return int(row["count"]) if row is not None else 0

    def increment_user_weekly_usage(self, user_id: str, usage_week: str, limit: int) -> tuple[bool, int]:
        """Atomically increment per-user weekly count if below ``limit``. Returns ``(allowed, count)``."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT count FROM user_weekly_usage WHERE user_id = ? AND usage_week = ?",
                (user_id, usage_week),
            ).fetchone()
            current = int(row["count"]) if row is not None else 0
            if current >= limit:
                return False, current
            new_count = current + 1
            conn.execute(
                """
                INSERT INTO user_weekly_usage (user_id, usage_week, count)
                VALUES (?, ?, ?)
                ON CONFLICT(user_id, usage_week) DO UPDATE SET count = excluded.count
                """,
                (user_id, usage_week, new_count),
            )
            return True, new_count

    def get_guest_usage(self, key_sha256: str) -> int:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT count FROM guest_device_usage WHERE key_sha256 = ?",
                (key_sha256,),
            ).fetchone()
        return int(row["count"]) if row is not None else 0

    def consume_guest_usage(
        self,
        *,
        device_key_sha256: str,
        device_limit: int,
        ip_key_sha256: str,
        ip_limit: int,
    ) -> tuple[bool, int]:
        """Atomically check & increment BOTH (IP + Device ID) and IP guest quotas in one transaction."""
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            dev_row = conn.execute(
                "SELECT count FROM guest_device_usage WHERE key_sha256 = ?",
                (device_key_sha256,),
            ).fetchone()
            ip_row = conn.execute(
                "SELECT count FROM guest_device_usage WHERE key_sha256 = ?",
                (ip_key_sha256,),
            ).fetchone()
            dev_count = int(dev_row["count"]) if dev_row is not None else 0
            ip_count = int(ip_row["count"]) if ip_row is not None else 0
            if dev_count >= device_limit or ip_count >= ip_limit:
                return False, dev_count

            new_dev = dev_count + 1
            new_ip = ip_count + 1
            conn.execute(
                """
                INSERT INTO guest_device_usage (key_sha256, kind, count, updated_at)
                VALUES (?, 'device', ?, ?)
                ON CONFLICT(key_sha256) DO UPDATE SET count = excluded.count, updated_at = excluded.updated_at
                """,
                (device_key_sha256, new_dev, now),
            )
            conn.execute(
                """
                INSERT INTO guest_device_usage (key_sha256, kind, count, updated_at)
                VALUES (?, 'ip', ?, ?)
                ON CONFLICT(key_sha256) DO UPDATE SET count = excluded.count, updated_at = excluded.updated_at
                """,
                (ip_key_sha256, new_ip, now),
            )
            return True, new_dev

    # ── Sandboxed Link Analysis Cache ─────────────────────────────────────────

    def save_link_analysis(
        self,
        *,
        target_sha256: str,
        normalized_target: str,
        sandbox_mode: str,
        risk_level: str,
        payload: dict[str, Any],
        analyzed_at: str,
    ) -> None:
        """Upsert a sandboxed link analysis JSON record keyed by canonical target SHA-256."""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO link_analyses (
                    target_sha256, normalized_target, sandbox_mode,
                    risk_level, payload_json, analyzed_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(target_sha256) DO UPDATE SET
                    normalized_target = excluded.normalized_target,
                    sandbox_mode = excluded.sandbox_mode,
                    risk_level = excluded.risk_level,
                    payload_json = excluded.payload_json,
                    analyzed_at = excluded.analyzed_at
                """,
                (
                    target_sha256,
                    normalized_target,
                    sandbox_mode,
                    risk_level,
                    json.dumps(payload, ensure_ascii=False),
                    analyzed_at,
                ),
            )

    def get_link_analysis(self, target_sha256: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM link_analyses WHERE target_sha256 = ?",
                (target_sha256,),
            ).fetchone()
        if row is None:
            return None
        try:
            data = json.loads(row["payload_json"])
            return data if isinstance(data, dict) else None
        except json.JSONDecodeError:
            return None

    def get_link_analyses_bulk(self, target_sha256s: list[str]) -> dict[str, dict[str, Any]]:
        """Bulk-load cached link analyses for a list of target SHA-256 keys in one query."""
        unique = [k for k in dict.fromkeys(target_sha256s) if k]
        if not unique:
            return {}
        placeholders = ",".join("?" for _ in unique)
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT target_sha256, payload_json FROM link_analyses WHERE target_sha256 IN ({placeholders})",
                tuple(unique),
            ).fetchall()
        out: dict[str, dict[str, Any]] = {}
        for row in rows:
            try:
                parsed = json.loads(row["payload_json"])
                if isinstance(parsed, dict):
                    out[str(row["target_sha256"])] = parsed
            except json.JSONDecodeError:
                continue
        return out
