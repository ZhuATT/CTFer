from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from cairn.server import db
from cairn.server.app import app


def _setup_client(tmp_path: Path, monkeypatch) -> TestClient:
    db_path = tmp_path / "timer_test.db"
    monkeypatch.setattr(db, "_db_path", None)
    db.configure(db_path)
    return TestClient(app)


def test_a18_project_timer_lifecycle(tmp_path: Path, monkeypatch) -> None:
    client = _setup_client(tmp_path, monkeypatch)

    # 1. Create active project -> elapsed=0, started!=None
    r = client.post("/projects", json={"title": "t1", "origin": "http://127.0.0.1", "goal": "find flag"})
    assert r.status_code == 201
    proj = r.json()["project"]
    pid = proj["id"]
    assert proj["status"] == "active"
    assert proj["active_elapsed_ms"] == 0
    assert proj["active_started_at"] is not None

    # 2. Simulate 5s elapsed in DB, then stop -> elapsed >= 5000, started=None
    past_iso = (datetime.now(timezone.utc) - timedelta(seconds=5)).isoformat()
    with db.get_conn() as conn:
        conn.execute("UPDATE projects SET active_started_at = ? WHERE id = ?", (past_iso, pid))

    r_stop = client.put(f"/projects/{pid}/status", json={"status": "stopped"})
    assert r_stop.status_code == 200
    stopped = r_stop.json()
    assert stopped["status"] == "stopped"
    assert stopped["active_elapsed_ms"] >= 3900
    assert stopped["active_started_at"] is None
    elapsed_after_stop = stopped["active_elapsed_ms"]

    # 3. Resume -> keeps old elapsed, sets new started_at
    r_resume = client.put(f"/projects/{pid}/status", json={"status": "active"})
    assert r_resume.status_code == 200
    resumed = r_resume.json()
    assert resumed["status"] == "active"
    assert resumed["active_elapsed_ms"] == elapsed_after_stop
    assert resumed["active_started_at"] is not None

    # 4. Simulate another 3s, create fact, then complete -> accumulates and stops timer
    past_iso2 = (datetime.now(timezone.utc) - timedelta(seconds=3)).isoformat()
    with db.get_conn() as conn:
        conn.execute("UPDATE projects SET active_started_at = ? WHERE id = ?", (past_iso2, pid))
    fid = "origin"
    rc = client.post(
        f"/projects/{pid}/complete",
        json={"from": [fid], "description": "done", "worker": "w1"},
    )
    assert rc.status_code == 200

    r_get = client.get(f"/projects/{pid}")
    assert r_get.status_code == 200
    completed = r_get.json()["project"]
    assert completed["status"] == "completed"
    assert completed["active_elapsed_ms"] >= elapsed_after_stop + 1900
    assert completed["active_started_at"] is None
    elapsed_after_complete = completed["active_elapsed_ms"]

    # 5. Reopen -> keeps accumulated elapsed and restarts timer
    rr = client.post(f"/projects/{pid}/reopen", json={"description": "reopen", "creator": "human"})
    assert rr.status_code == 200
    reopened = rr.json()["project"]
    assert reopened["status"] == "active"
    assert reopened["active_elapsed_ms"] == elapsed_after_complete
    assert reopened["active_started_at"] is not None

    # 6. List endpoint exposes timer fields
    rl = client.get("/projects")
    assert rl.status_code == 200
    items = rl.json()
    assert len(items) == 1
    assert items[0]["active_elapsed_ms"] == elapsed_after_complete
    assert items[0]["active_started_at"] is not None


def test_a18_migrate_legacy_db_backfills_timer(tmp_path: Path) -> None:
    legacy_db = tmp_path / "legacy.db"
    conn = sqlite3.connect(legacy_db)
    conn.row_factory = sqlite3.Row
    conn.executescript(
        """
        CREATE TABLE categories (id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL);
        CREATE TABLE projects (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'active',
            created_at TEXT NOT NULL,
            workdir TEXT,
            category_id TEXT
        );
        CREATE TABLE execution_records (
            id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL,
            intent_id TEXT,
            worker TEXT NOT NULL,
            phase TEXT NOT NULL,
            status TEXT NOT NULL,
            started_at TEXT NOT NULL,
            finished_at TEXT NOT NULL,
            duration_ms INTEGER NOT NULL,
            stdout_preview TEXT NOT NULL DEFAULT '',
            stderr_preview TEXT NOT NULL DEFAULT ''
        );
        INSERT INTO projects (id, title, status, created_at) VALUES ('p1', 'ActiveLegacy', 'active', '2026-12-01T00:00:00+00:00');
        INSERT INTO projects (id, title, status, created_at) VALUES ('p2', 'StoppedLegacy', 'stopped', '2026-12-01T00:00:00+00:00');
        INSERT INTO execution_records (id, project_id, worker, phase, status, started_at, finished_at, duration_ms)
        VALUES ('e1', 'p2', 'w1', 'explore', 'success', '2026-12-01T00:00:00+00:00', '2026-12-01T00:00:01+00:00', 1234);
        """
    )
    db._migrate(conn)
    p1 = conn.execute("SELECT active_elapsed_ms, active_started_at FROM projects WHERE id='p1'").fetchone()
    p2 = conn.execute("SELECT active_elapsed_ms, active_started_at FROM projects WHERE id='p2'").fetchone()
    assert p1["active_elapsed_ms"] == 0
    assert p1["active_started_at"] == "2026-12-01T00:00:00+00:00"
    assert p2["active_elapsed_ms"] == 1234
    assert p2["active_started_at"] is None
    conn.close()


def test_a18_index_html_ui8_to_ui11_assertions() -> None:
    html = Path("/home/user/a/Cairn/cairn/src/cairn/server/static/index.html").read_text(encoding="utf-8")
    # UI-8: timeline summary card must not be sticky top-0
    assert "sticky top-0 z-10 rounded-2xl" not in html
    # UI-9: running card uses unified white/dark-mode panel with sky left border
    assert "border-l-sky-500 bg-white" in html and "border-l-amber-500" in html
    assert '<div class="rounded-2xl border border-sky-200 bg-sky-50/70' not in html
    # UI-10: timer helper present
    assert "formatProjectElapsed(" in html
    # UI-11: pause_reason ack persistence present
    assert "cairn_acked_pause_reasons" in html
    assert "ackPauseReason(" in html
