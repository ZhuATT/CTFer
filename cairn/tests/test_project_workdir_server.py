from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from fastapi import HTTPException
from pydantic import ValidationError
from unittest.mock import patch

from cairn.server import db
from cairn.server.models import CreateProjectRequest
from cairn.server.routers import projects


class ProjectWorkdirServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tempdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tempdir.name) / "cairn.db"
        db._db_path = None
        db.configure(self.db_path)

    def tearDown(self) -> None:
        db._db_path = None
        self._tempdir.cleanup()

    def test_create_project_request_accepts_none_workdir(self) -> None:
        body = CreateProjectRequest.model_validate(
            {
                "title": "demo",
                "origin": "start",
                "goal": "finish",
                "workdir": None,
            }
        )

        self.assertIsNone(body.workdir)

    def test_create_project_request_normalizes_blank_workdir_to_none(self) -> None:
        body = CreateProjectRequest.model_validate(
            {
                "title": "demo",
                "origin": "start",
                "goal": "finish",
                "workdir": "   ",
            }
        )

        self.assertIsNone(body.workdir)

    def test_create_project_request_rejects_relative_workdir(self) -> None:
        with self.assertRaises(ValidationError):
            CreateProjectRequest.model_validate(
                {
                    "title": "demo",
                    "origin": "start",
                    "goal": "finish",
                    "workdir": "relative/path",
                }
            )

    def test_create_project_request_normalizes_windows_and_wsl_paths(self) -> None:
        cases = [
            (r"C:\repo\demo", "/mnt/c/repo/demo"),
            (r'"D:\Downloads\hacker\"', "/mnt/d/Downloads/hacker"),
            (r"E:\\", "/mnt/e"),
            (r"\\wsl.localhost\Ubuntu-22.04\home\user\AWDP", "/home/user/AWDP"),
            (r"\\wsl$\Ubuntu\home\user\\", "/home/user"),
            (r"\\wsl.localhost\Ubuntu-22.04", "/"),
            (r"\home\user\ctfwork\AWDP", "/home/user/ctfwork/AWDP"),
            (r"/home/user\ctfwork/AWDP/", "/home/user/ctfwork/AWDP"),
        ]
        for raw, expected in cases:
            body = CreateProjectRequest.model_validate(
                {
                    "title": "demo",
                    "origin": "start",
                    "goal": "finish",
                    "workdir": raw,
                }
            )
            self.assertEqual(body.workdir, expected, f"failed for raw={raw!r}")

    def test_create_project_request_rejects_non_wsl_unc_and_relative_paths(self) -> None:
        for bad in (r".\AWDP", "C:relative", r"\\192.168.1.1\share", "//server/dir"):
            with self.assertRaises(ValidationError, msg=f"expected rejection for {bad!r}"):
                CreateProjectRequest.model_validate(
                    {
                        "title": "demo",
                        "origin": "start",
                        "goal": "finish",
                        "workdir": bad,
                    }
                )

    def test_create_project_persists_and_returns_workdir(self) -> None:
        expected_workdir = "/repo/demo"

        with patch("cairn.server.routers.projects.validate_project_workdir", return_value=expected_workdir):
            created = projects.create_project(
                CreateProjectRequest.model_validate(
                    {
                        "title": "demo",
                        "origin": "start",
                        "goal": "finish",
                        "workdir": expected_workdir,
                    }
                )
            )

        self.assertEqual(created.project.workdir, expected_workdir)

        listed = projects.list_projects()
        self.assertEqual(listed[0].workdir, expected_workdir)

        detail = projects.get_project(created.project.id)
        self.assertEqual(detail.project.workdir, expected_workdir)

    def test_create_project_persists_and_returns_category_id(self) -> None:
        from cairn.server.models import CreateCategoryRequest
        from cairn.server.routers import categories

        category = categories.create_category(CreateCategoryRequest.model_validate({"name": "AI"}))

        created = projects.create_project(
            CreateProjectRequest.model_validate(
                {
                    "title": "demo",
                    "origin": "start",
                    "goal": "finish",
                    "category_id": category.id,
                }
            )
        )

        self.assertEqual(created.project.category_id, category.id)

        listed = projects.list_projects()
        self.assertEqual(listed[0].category_id, category.id)

        detail = projects.get_project(created.project.id)
        self.assertEqual(detail.project.category_id, category.id)

    def test_create_project_rejects_nonexistent_workdir(self) -> None:
        with patch("cairn.server.routers.projects.validate_project_workdir", side_effect=HTTPException(400, "workdir does not exist")):
            with self.assertRaises(HTTPException) as ctx:
                projects.create_project(
                    CreateProjectRequest.model_validate(
                        {
                            "title": "demo",
                            "origin": "start",
                            "goal": "finish",
                            "workdir": "/repo/missing",
                        }
                    )
                )

        self.assertEqual(ctx.exception.status_code, 400)
        self.assertEqual(ctx.exception.detail, "workdir does not exist")

    def test_create_project_rejects_file_workdir(self) -> None:
        with patch("cairn.server.routers.projects.validate_project_workdir", side_effect=HTTPException(400, "workdir is not a directory")):
            with self.assertRaises(HTTPException) as ctx:
                projects.create_project(
                    CreateProjectRequest.model_validate(
                        {
                            "title": "demo",
                            "origin": "start",
                            "goal": "finish",
                            "workdir": "/repo/file.txt",
                        }
                    )
                )

        self.assertEqual(ctx.exception.status_code, 400)
        self.assertEqual(ctx.exception.detail, "workdir is not a directory")

    def test_create_project_rejects_non_writable_workdir(self) -> None:
        with patch("cairn.server.routers.projects.validate_project_workdir", side_effect=HTTPException(400, "workdir is not writable")):
            with self.assertRaises(HTTPException) as ctx:
                projects.create_project(
                    CreateProjectRequest.model_validate(
                        {
                            "title": "demo",
                            "origin": "start",
                            "goal": "finish",
                            "workdir": "/repo/readonly",
                        }
                    )
                )

        self.assertEqual(ctx.exception.status_code, 400)
        self.assertEqual(ctx.exception.detail, "workdir is not writable")

    def test_configure_migrates_existing_projects_table_with_workdir_column(self) -> None:
        db._db_path = None
        old_db_path = Path(self._tempdir.name) / "legacy.db"
        conn = sqlite3.connect(old_db_path)
        try:
            conn.executescript(
                """
                CREATE TABLE projects (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'active',
                    created_at TEXT NOT NULL,
                    reason_worker TEXT,
                    reason_trigger TEXT,
                    reason_started_at TEXT,
                    reason_last_heartbeat_at TEXT
                );
                """
            )
            conn.commit()
        finally:
            conn.close()

        db.configure(old_db_path)

        conn = sqlite3.connect(old_db_path)
        try:
            columns = {
                row[1]
                for row in conn.execute("PRAGMA table_info(projects)").fetchall()
            }
        finally:
            conn.close()

        self.assertIn("workdir", columns)
