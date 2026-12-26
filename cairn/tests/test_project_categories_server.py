from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from fastapi import HTTPException

from cairn.server import db
from cairn.server.models import CreateProjectRequest
from cairn.server.routers import projects


class ProjectCategoriesSchemaTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tempdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tempdir.name) / "cairn.db"
        db._db_path = None
        db.configure(self.db_path)

    def tearDown(self) -> None:
        db._db_path = None
        self._tempdir.cleanup()

    def test_create_project_request_accepts_none_category(self) -> None:
        body = CreateProjectRequest.model_validate(
            {
                "title": "demo",
                "origin": "origin",
                "goal": "goal",
                "category_id": None,
            }
        )
        self.assertIsNone(body.category_id)

    def test_database_contains_categories_table_and_project_category_column(self) -> None:
        with db.get_conn() as conn:
            categories = conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'categories'"
            ).fetchone()
            project_columns = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(projects)").fetchall()
            }

        self.assertIsNotNone(categories)
        self.assertIn("category_id", project_columns)

    def test_migrate_existing_projects_table_adds_category_id(self) -> None:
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
                """
            )
            conn.commit()
        finally:
            conn.close()

        db._db_path = None
        db.configure(legacy_db)

        conn = sqlite3.connect(legacy_db)
        try:
            columns = {row[1] for row in conn.execute("PRAGMA table_info(projects)").fetchall()}
        finally:
            conn.close()

        self.assertIn("category_id", columns)


class ProjectCategoriesApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tempdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tempdir.name) / "cairn.db"
        db._db_path = None
        db.configure(self.db_path)

    def tearDown(self) -> None:
        db._db_path = None
        self._tempdir.cleanup()

    def test_create_list_rename_delete_category_and_reset_projects_to_uncategorized(self) -> None:
        from cairn.server.models import (
            CreateCategoryRequest,
            UpdateCategoryRequest,
            UpdateProjectCategoryRequest,
        )
        from cairn.server.routers.categories import (
            create_category,
            delete_category,
            list_categories,
            update_category,
        )
        from cairn.server.routers.projects import update_project_category

        created = create_category(CreateCategoryRequest.model_validate({"name": "Web"}))
        self.assertEqual(created.name, "Web")

        project = projects.create_project(
            CreateProjectRequest.model_validate(
                {"title": "demo", "origin": "origin", "goal": "goal", "category_id": created.id}
            )
        )
        self.assertEqual(project.project.category_id, created.id)

        updated = update_category(created.id, UpdateCategoryRequest.model_validate({"name": "WEB"}))
        self.assertEqual(updated.name, "WEB")

        moved = update_project_category(
            project.project.id,
            UpdateProjectCategoryRequest.model_validate({"category_id": None}),
        )
        self.assertIsNone(moved.category_id)

        update_project_category(
            project.project.id,
            UpdateProjectCategoryRequest.model_validate({"category_id": created.id}),
        )
        delete_category(created.id)

        detail = projects.get_project(project.project.id)
        self.assertIsNone(detail.project.category_id)
        self.assertEqual(list_categories().total, 0)

    def test_category_name_must_be_globally_unique(self) -> None:
        from cairn.server.models import CreateCategoryRequest
        from cairn.server.routers.categories import create_category

        create_category(CreateCategoryRequest.model_validate({"name": "AI"}))
        with self.assertRaises(HTTPException):
            create_category(CreateCategoryRequest.model_validate({"name": "AI"}))
