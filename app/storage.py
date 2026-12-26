"""Zero-setup SQLite persistence (WAL mode + VirusTotal-style 2-tier SHA-256 deduplication)."""

from __future__ import annotations

import hashlib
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
    ocr_confidence REAL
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
            ]
            for col_name, ddl in migrations:
                if col_name not in cols:
                    conn.execute(ddl)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_messages_content_sha256 ON messages(content_sha256)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_messages_text_sha256 ON messages(text_sha256)")

    def save_record(
        self,
        record: MessageRecord,
        *,
        content_sha256: str | None = None,
        text_sha256: str | None = None,
        ocr_confidence: float | None = None,
        submission_count: int = 1,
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
                    content_sha256, text_sha256, submission_count, last_seen_at, ocr_confidence
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    ocr_confidence = COALESCE(excluded.ocr_confidence, messages.ocr_confidence)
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
