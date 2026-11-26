"""SQLite storage for the knowledge layer.

Why SQLite and not Postgres + a vector database: this engine is designed to
run locally, on one analyst's machine, with no infrastructure to stand up.
SQLite ships with Python, and its FTS5 extension gives full-text search --
which is what the RAG retriever (ai/retriever.py) searches over. That makes
the entire knowledge + retrieval stack dependency-free and, more
importantly, *inspectable*: a reviewer can open the .db file and read
exactly what the AI was allowed to see.

The trade-off, stated rather than hidden: FTS5 is keyword matching, not
semantic embedding search. A query phrased with different vocabulary than
the playbook will retrieve less well than a vector index would. That is an
acceptable cost here because the primary retrieval path is not fuzzy at
all -- an alert carries its `rule_id`, and a playbook is linked to that
same `rule_id`, so the most important lookup is an exact join. Full-text
search is the fallback for everything else.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS alerts (
    alert_id         TEXT PRIMARY KEY,
    rule_id          TEXT NOT NULL,
    rule_title       TEXT NOT NULL,
    severity         TEXT NOT NULL,
    description      TEXT NOT NULL DEFAULT '',
    mitre_techniques TEXT NOT NULL DEFAULT '[]',
    tags             TEXT NOT NULL DEFAULT '[]',
    matched_event    TEXT NOT NULL DEFAULT '{}',
    context          TEXT NOT NULL DEFAULT '{}',
    created_at       TEXT NOT NULL,
    phase            TEXT NOT NULL DEFAULT 'detection',
    status           TEXT NOT NULL DEFAULT 'new'
);
CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_rule    ON alerts(rule_id);
CREATE INDEX IF NOT EXISTS idx_alerts_status  ON alerts(status);

CREATE TABLE IF NOT EXISTS playbooks (
    id              TEXT PRIMARY KEY,
    rule_id         TEXT,
    title           TEXT NOT NULL,
    summary         TEXT NOT NULL DEFAULT '',
    phase           TEXT NOT NULL,
    steps           TEXT NOT NULL DEFAULT '[]',
    contact_roles   TEXT NOT NULL DEFAULT '[]',
    report_template TEXT NOT NULL DEFAULT '',
    tags            TEXT NOT NULL DEFAULT '[]',
    author          TEXT NOT NULL DEFAULT '',
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_playbooks_rule ON playbooks(rule_id);

CREATE TABLE IF NOT EXISTS contacts (
    id               TEXT PRIMARY KEY,
    role_name        TEXT NOT NULL,
    display_name     TEXT NOT NULL,
    channel          TEXT NOT NULL,
    escalation_order INTEGER NOT NULL DEFAULT 1,
    threat_tags      TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS articles (
    id          TEXT PRIMARY KEY,
    title       TEXT NOT NULL,
    body        TEXT NOT NULL DEFAULT '',
    phase       TEXT,
    tags        TEXT NOT NULL DEFAULT '[]',
    author      TEXT NOT NULL DEFAULT '',
    author_role TEXT NOT NULL DEFAULT 'knowledge_winner',
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS incidents (
    id          TEXT PRIMARY KEY,
    alert_id    TEXT NOT NULL,
    rule_id     TEXT NOT NULL,
    title       TEXT NOT NULL,
    phase       TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'triaged',
    assigned_to TEXT NOT NULL DEFAULT '',
    notes       TEXT NOT NULL DEFAULT '',
    report      TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_incidents_alert ON incidents(alert_id);

CREATE TABLE IF NOT EXISTS action_log (
    id               TEXT PRIMARY KEY,
    action_name      TEXT NOT NULL,
    alert_id         TEXT,
    executed_by      TEXT NOT NULL,
    executed_by_role TEXT NOT NULL,
    parameters       TEXT NOT NULL DEFAULT '{}',
    result           TEXT NOT NULL DEFAULT '',
    succeeded        INTEGER NOT NULL DEFAULT 1,
    executed_at      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_action_log_alert ON action_log(alert_id);

-- The RAG corpus. One row per retrievable document, regardless of which
-- table it came from, so the retriever has a single place to search and
-- the AI layer needs no knowledge of the underlying schema.
CREATE VIRTUAL TABLE IF NOT EXISTS knowledge_fts USING fts5(
    doc_type UNINDEXED,
    doc_id   UNINDEXED,
    title,
    body,
    tags
);
"""


class Database:
    """Thin connection holder.

    One connection guarded by a lock, rather than a per-request connection
    pool: writes here are low-volume (a human triaging alerts, an engine
    appending a few alerts a minute) and a single serialized writer removes
    every "database is locked" failure mode at effectively no cost. FastAPI
    runs these sync calls in its threadpool, hence `check_same_thread=False`
    plus the explicit lock.
    """

    def __init__(self, path: Path | str = ":memory:") -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(SCHEMA)
        self._conn.commit()

    @contextmanager
    def write(self) -> Iterator[sqlite3.Connection]:
        """Serialized write transaction; commits on success, rolls back on error."""
        with self._lock:
            try:
                yield self._conn
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def query(self, sql: str, params: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, params).fetchall()

    def query_one(self, sql: str, params: tuple[Any, ...] = ()) -> sqlite3.Row | None:
        with self._lock:
            row: sqlite3.Row | None = self._conn.execute(sql, params).fetchone()
            return row

    def close(self) -> None:
        with self._lock:
            self._conn.close()


def dumps(value: Any) -> str:
    """JSON-encode a list/dict column. Centralized so the encoding used on
    write always matches the one assumed on read."""
    return json.dumps(value, default=str)


def loads(value: str | None, fallback: Any) -> Any:
    """Decode a JSON column, tolerating NULL and corruption.

    A knowledge record with one unreadable JSON column should degrade to a
    partially-populated record, not take down the whole listing endpoint --
    the same per-record error isolation the ingestion and rule-loading
    layers already apply.
    """
    if not value:
        return fallback
    try:
        return json.loads(value)
    except json.JSONDecodeError:
        return fallback
