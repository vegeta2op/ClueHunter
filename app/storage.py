"""Zero-setup SQLite persistence for validated ClueHunter MessageRecords."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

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
    created_at TEXT NOT NULL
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


class ClueStore:
    """Thin SQLite store for extracted ClueHunter records (supports file paths and ':memory:')."""

    def __init__(self, db_path: str | Path = DEFAULT_DB_PATH) -> None:
        self._is_memory = str(db_path) == ":memory:"
        self.db_path = Path(db_path)
        self._memory_conn: sqlite3.Connection | None = None
        if self._is_memory:
            self._memory_conn = self._open_connection()
        else:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _open_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(":memory:" if self._is_memory else str(self.db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        if self._memory_conn is not None:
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

    def save_record(self, record: MessageRecord) -> None:
        """Insert or replace a MessageRecord with all of its indicators and cues."""
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO messages (id, source_type, origin, language, text, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    source_type = excluded.source_type,
                    origin = excluded.origin,
                    language = excluded.language,
                    text = excluded.text,
                    created_at = excluded.created_at
                """,
                (record.id, record.source_type, record.origin, record.language, record.text, now),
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

    def list_records(self) -> list[MessageRecord]:
        with self._connect() as conn:
            ids = [r["id"] for r in conn.execute("SELECT id FROM messages ORDER BY id").fetchall()]
        records: list[MessageRecord] = []
        for record_id in ids:
            rec = self.get_record(record_id)
            if rec is not None:
                records.append(rec)
        return records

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
