from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Generator

DEFAULT_DB = Path.home() / ".local" / "share" / "cairn" / "cairn.db"

_db_path: Path | None = None

SCHEMA = """\
CREATE TABLE IF NOT EXISTS settings (
    intent_timeout INTEGER NOT NULL DEFAULT 15,
    reason_timeout INTEGER NOT NULL DEFAULT 15
);

INSERT OR IGNORE INTO settings (rowid, intent_timeout, reason_timeout) VALUES (1, 15, 15);

CREATE TABLE IF NOT EXISTS categories (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL,
    workdir TEXT,
    category_id TEXT REFERENCES categories(id) ON DELETE SET NULL,
    pause_reason TEXT,
    reason_worker TEXT,
    reason_trigger TEXT,
    reason_started_at TEXT,
    reason_last_heartbeat_at TEXT,
    active_elapsed_ms INTEGER NOT NULL DEFAULT 0,
    active_started_at TEXT,
    high_risk_gate INTEGER NOT NULL DEFAULT 0,
    max_sessions INTEGER,
    escalated INTEGER NOT NULL DEFAULT 0,
    focus_mode INTEGER NOT NULL DEFAULT 0,
    preferred_bootstrap_worker TEXT,
    task_mode TEXT NOT NULL DEFAULT 'ctf_flag'
);

CREATE TABLE IF NOT EXISTS facts (
    id TEXT NOT NULL,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    description TEXT NOT NULL,
    PRIMARY KEY (id, project_id)
);

CREATE TABLE IF NOT EXISTS intents (
    id TEXT NOT NULL,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    to_fact_id TEXT,
    description TEXT NOT NULL,
    creator TEXT NOT NULL,
    worker TEXT,
    last_heartbeat_at TEXT,
    created_at TEXT NOT NULL,
    concluded_at TEXT,
    cancelled_at TEXT,
    cancel_reason TEXT,
    cancelled_by TEXT,
    approval_status TEXT,
    PRIMARY KEY (id, project_id)
);

CREATE TABLE IF NOT EXISTS intent_sources (
    intent_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    fact_id TEXT NOT NULL,
    PRIMARY KEY (intent_id, project_id, fact_id),
    FOREIGN KEY (intent_id, project_id) REFERENCES intents(id, project_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS hints (
    id TEXT NOT NULL,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    content TEXT NOT NULL,
    creator TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (id, project_id)
);

CREATE TABLE IF NOT EXISTS counters (
    name TEXT PRIMARY KEY,
    value INTEGER NOT NULL DEFAULT 0
);

INSERT OR IGNORE INTO counters (name, value) VALUES ('project', 0);
INSERT OR IGNORE INTO counters (name, value) VALUES ('category', 0);

CREATE TABLE IF NOT EXISTS scoped_counters (
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    value INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (project_id, kind)
);

CREATE TABLE IF NOT EXISTS execution_records (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    intent_id TEXT,
    worker TEXT NOT NULL,
    phase TEXT NOT NULL,
    status TEXT NOT NULL,
    output_visibility TEXT NOT NULL DEFAULT 'visible',
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    duration_ms INTEGER NOT NULL,
    returncode INTEGER NOT NULL,
    timed_out INTEGER NOT NULL DEFAULT 0,
    cancelled INTEGER NOT NULL DEFAULT 0,
    cancel_reason TEXT,
    session_id TEXT,
    stdout_preview TEXT NOT NULL,
    stderr_preview TEXT NOT NULL,
    stdout TEXT NOT NULL,
    stderr TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_execution_records_project_finished
    ON execution_records(project_id, finished_at DESC);

CREATE TABLE IF NOT EXISTS worker_status (
    worker TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    phase TEXT NOT NULL DEFAULT '',
    error_summary TEXT NOT NULL DEFAULT '',
    last_seen_at TEXT NOT NULL,
    cooldown_until TEXT,
    meta_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS intent_steers (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    intent_id TEXT NOT NULL,
    session_id TEXT,
    creator TEXT NOT NULL DEFAULT 'human',
    content TEXT NOT NULL,
    delivery_mode TEXT NOT NULL DEFAULT 'steer',
    status TEXT NOT NULL DEFAULT 'queued',
    fallback_hint_id TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_intent_steers_lookup
    ON intent_steers(project_id, intent_id, status, created_at);

CREATE TABLE IF NOT EXISTS intent_approvals (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    intent_id TEXT NOT NULL,
    session_id TEXT,
    tool_name TEXT NOT NULL DEFAULT 'bash',
    command_preview TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL,
    resolved_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_intent_approvals_lookup
    ON intent_approvals(project_id, intent_id, status, created_at);
"""


def _migrate(conn: sqlite3.Connection) -> None:
    tables = {
        row["name"]
        for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
    }
    project_columns = {
        row["name"]
        for row in conn.execute("PRAGMA table_info(projects)").fetchall()
    }
    if "workdir" not in project_columns:
        conn.execute("ALTER TABLE projects ADD COLUMN workdir TEXT")
    if "category_id" not in project_columns:
        conn.execute(
            "ALTER TABLE projects ADD COLUMN category_id TEXT REFERENCES categories(id) ON DELETE SET NULL"
        )
    if "pause_reason" not in project_columns:
        conn.execute("ALTER TABLE projects ADD COLUMN pause_reason TEXT")
    if "active_elapsed_ms" not in project_columns:
        conn.execute("ALTER TABLE projects ADD COLUMN active_elapsed_ms INTEGER NOT NULL DEFAULT 0")
    if "active_started_at" not in project_columns:
        conn.execute("ALTER TABLE projects ADD COLUMN active_started_at TEXT")
    if "high_risk_gate" not in project_columns:
        conn.execute("ALTER TABLE projects ADD COLUMN high_risk_gate INTEGER NOT NULL DEFAULT 0")
    if "max_sessions" not in project_columns:
        conn.execute("ALTER TABLE projects ADD COLUMN max_sessions INTEGER")
    if "escalated" not in project_columns:
        conn.execute("ALTER TABLE projects ADD COLUMN escalated INTEGER NOT NULL DEFAULT 0")
    if "focus_mode" not in project_columns:
        conn.execute("ALTER TABLE projects ADD COLUMN focus_mode INTEGER NOT NULL DEFAULT 0")
    if "preferred_bootstrap_worker" not in project_columns:
        conn.execute("ALTER TABLE projects ADD COLUMN preferred_bootstrap_worker TEXT")
    if "task_mode" not in project_columns:
        conn.execute("ALTER TABLE projects ADD COLUMN task_mode TEXT NOT NULL DEFAULT 'ctf_flag'")
    if "intents" in tables:
        intent_columns = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(intents)").fetchall()
        }
        if "cancelled_at" not in intent_columns:
            conn.execute("ALTER TABLE intents ADD COLUMN cancelled_at TEXT")
        if "cancel_reason" not in intent_columns:
            conn.execute("ALTER TABLE intents ADD COLUMN cancel_reason TEXT")
        if "cancelled_by" not in intent_columns:
            conn.execute("ALTER TABLE intents ADD COLUMN cancelled_by TEXT")
        if "approval_status" not in intent_columns:
            conn.execute("ALTER TABLE intents ADD COLUMN approval_status TEXT")
    conn.execute(
        "UPDATE projects SET active_started_at = created_at WHERE status = 'active' AND active_started_at IS NULL"
    )
    if "execution_records" in tables:
        conn.execute(
            """
            UPDATE projects
            SET active_elapsed_ms = COALESCE(
                (SELECT SUM(duration_ms) FROM execution_records WHERE project_id = projects.id),
                0
            )
            WHERE status IN ('stopped', 'completed') AND active_elapsed_ms = 0
            """
        )
    if "execution_records" in tables:
        execution_columns = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(execution_records)").fetchall()
        }
        if "output_visibility" not in execution_columns:
            conn.execute(
                "ALTER TABLE execution_records ADD COLUMN output_visibility TEXT NOT NULL DEFAULT 'visible'"
            )
    if "worker_status" in tables:
        worker_status_columns = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(worker_status)").fetchall()
        }
        if "meta_json" not in worker_status_columns:
            conn.execute(
                "ALTER TABLE worker_status ADD COLUMN meta_json TEXT NOT NULL DEFAULT '{}'"
            )


def configure(path: Path) -> None:
    global _db_path
    if _db_path is not None:
        return
    _db_path = path
    _db_path.parent.mkdir(parents=True, exist_ok=True)
    with get_conn() as conn:
        conn.executescript(SCHEMA)
        _migrate(conn)


@contextmanager
def get_conn() -> Generator[sqlite3.Connection, None, None]:
    assert _db_path is not None
    conn = sqlite3.connect(str(_db_path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
