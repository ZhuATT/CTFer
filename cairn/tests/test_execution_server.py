from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from cairn.server import db
from cairn.server.models import CreateExecutionRecordRequest
from cairn.server.routers import projects


class ExecutionServerSchemaTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tempdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tempdir.name) / "cairn.db"
        db._db_path = None
        db.configure(self.db_path)

    def tearDown(self) -> None:
        db._db_path = None
        self._tempdir.cleanup()

    def test_execution_table_exists_after_configure(self) -> None:
        with db.get_conn() as conn:
            row = conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'execution_records'"
            ).fetchone()
        self.assertIsNotNone(row)

    def test_execution_request_defaults_output_visibility_to_visible(self) -> None:
        body = CreateExecutionRecordRequest.model_validate(
            {
                "worker": "mock-observer-1",
                "phase": "bootstrap",
                "status": "success",
                "started_at": "2026-05-17T00:00:00Z",
                "finished_at": "2026-05-17T00:00:01Z",
                "duration_ms": 1,
                "returncode": 0,
            }
        )

        self.assertEqual(body.output_visibility, "visible")

    def test_execution_table_migrates_output_visibility_column(self) -> None:
        legacy_db = Path(self._tempdir.name) / "legacy.db"
        conn = sqlite3.connect(legacy_db)
        try:
            conn.executescript(
                """
                CREATE TABLE projects (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'active',
                    created_at TEXT NOT NULL,
                    workdir TEXT,
                    reason_worker TEXT,
                    reason_trigger TEXT,
                    reason_started_at TEXT,
                    reason_last_heartbeat_at TEXT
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
                """
            )
            conn.commit()
        finally:
            conn.close()

        db._db_path = None
        db.configure(legacy_db)

        conn = sqlite3.connect(legacy_db)
        try:
            columns = {row[1] for row in conn.execute("PRAGMA table_info(execution_records)").fetchall()}
        finally:
            conn.close()

        self.assertIn("output_visibility", columns)

    def test_execution_preview_is_compacted_and_truncated(self) -> None:
        from cairn.server.services import build_execution_preview

        text = "line1\n\nline2    line3"
        self.assertEqual(build_execution_preview(text, limit=12), "line1 line2...")


class ExecutionServerApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tempdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tempdir.name) / "cairn.db"
        db._db_path = None
        db.configure(self.db_path)
        self.project = projects.create_project(
            projects.CreateProjectRequest.model_validate(
                {"title": "demo", "origin": "start", "goal": "finish"}
            )
        )

    def tearDown(self) -> None:
        db._db_path = None
        self._tempdir.cleanup()

    def test_create_list_and_detail_execution_records(self) -> None:
        from cairn.server.routers.executions import (
            create_execution_record,
            get_execution_record,
            list_execution_records,
        )

        created = create_execution_record(
            self.project.project.id,
            CreateExecutionRecordRequest.model_validate(
                {
                    "intent_id": "i001",
                    "worker": "mock-observer-1",
                    "phase": "explore_execute",
                    "status": "failed",
                    "output_visibility": "visible",
                    "started_at": "2026-05-16T10:44:02Z",
                    "finished_at": "2026-05-16T10:44:26Z",
                    "duration_ms": 23969,
                    "returncode": 1,
                    "timed_out": False,
                    "cancelled": False,
                    "cancel_reason": None,
                    "session_id": "sess-1",
                    "stdout": "stdout-full",
                    "stderr": "stderr-full",
                }
            ),
        )
        self.assertEqual(created.stdout, "stdout-full")

        listing = list_execution_records(self.project.project.id)
        body = listing.model_dump()
        self.assertEqual(body["total"], 1)
        self.assertNotIn("stdout", body["items"][0])
        self.assertEqual(body["items"][0]["output_visibility"], "visible")
        self.assertEqual(body["items"][0]["stdout_preview"], "stdout-full")
        self.assertEqual(body["items"][0]["stderr_preview"], "stderr-full")

        detail = get_execution_record(self.project.project.id, body["items"][0]["id"])
        self.assertEqual(detail.output_visibility, "visible")
        self.assertEqual(detail.stdout, "stdout-full")
        self.assertEqual(detail.stderr, "stderr-full")

    def test_execution_listing_orders_by_finished_at_desc(self) -> None:
        from cairn.server.routers.executions import create_execution_record, list_execution_records

        for phase, finished_at in (
            ("bootstrap", "2026-05-16T10:44:26Z"),
            ("explore_execute", "2026-05-16T10:45:26Z"),
        ):
            create_execution_record(
                self.project.project.id,
                CreateExecutionRecordRequest.model_validate(
                    {
                        "intent_id": "i001",
                        "worker": "mock-observer-1",
                        "phase": phase,
                        "status": "success",
                        "output_visibility": "visible",
                        "started_at": "2026-05-16T10:44:02Z",
                        "finished_at": finished_at,
                        "duration_ms": 1000,
                        "returncode": 0,
                        "timed_out": False,
                        "cancelled": False,
                        "session_id": None,
                        "stdout": f"{phase}-stdout",
                        "stderr": "",
                    }
                ),
            )

        listing = list_execution_records(self.project.project.id)
        self.assertEqual(
            [item.phase for item in listing.items],
            ["explore_execute", "bootstrap"],
        )


if __name__ == "__main__":
    unittest.main()
