from __future__ import annotations

import tempfile
import time
import unittest
from concurrent.futures import Future
from pathlib import Path
from unittest.mock import MagicMock

from cairn.dispatcher.models import RunningTask
from cairn.dispatcher.runtime.cancellation import TaskCancellation
from cairn.dispatcher.scheduler.loop import DispatcherLoop
from cairn.server import db
from cairn.server.models import CreateProjectRequest
from cairn.server.routers import projects


class PreferredBootstrapWorkerServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tempdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tempdir.name) / "cairn.db"
        db._db_path = None
        db.configure(self.db_path)

    def tearDown(self) -> None:
        db._db_path = None
        self._tempdir.cleanup()

    def test_create_project_persists_and_normalizes_preferred_bootstrap_worker(self) -> None:
        p1 = projects.create_project(
            CreateProjectRequest.model_validate(
                {
                    "title": "p1",
                    "origin": "origin",
                    "goal": "goal",
                    "preferred_bootstrap_worker": "  w1  ",
                }
            )
        )
        self.assertEqual(p1.project.preferred_bootstrap_worker, "w1")
        self.assertEqual(projects.get_project(p1.project.id).project.preferred_bootstrap_worker, "w1")

        p2 = projects.create_project(
            CreateProjectRequest.model_validate(
                {
                    "title": "p2",
                    "origin": "origin",
                    "goal": "goal",
                    "preferred_bootstrap_worker": "   ",
                }
            )
        )
        self.assertIsNone(p2.project.preferred_bootstrap_worker)
        self.assertIsNone(projects.get_project(p2.project.id).project.preferred_bootstrap_worker)

        p3 = projects.create_project(
            CreateProjectRequest.model_validate(
                {
                    "title": "p3",
                    "origin": "origin",
                    "goal": "goal",
                }
            )
        )
        self.assertIsNone(p3.project.preferred_bootstrap_worker)

        listed = {item.id: item for item in projects.list_projects()}
        self.assertEqual(listed[p1.project.id].preferred_bootstrap_worker, "w1")
        self.assertIsNone(listed[p2.project.id].preferred_bootstrap_worker)
        self.assertIsNone(listed[p3.project.id].preferred_bootstrap_worker)


class PreferredBootstrapWorkerSchedulerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tempdir = tempfile.TemporaryDirectory()
        self.cfg_path = Path(self._tempdir.name) / "dispatch.yaml"
        self.cfg_path.write_text(
            """
server: "http://127.0.0.1:8080"
execution_mode: "local"
workspace_root: "/tmp"
runtime:
  interval: 1
  max_workers: 4
  max_running_projects: 2
  max_project_workers: 2
  healthcheck_timeout: 10
  prompt_group: "ctf-web"
tasks:
  bootstrap: { timeout: 60, conclude_timeout: 10 }
  reason: { timeout: 60, max_intents: 2 }
  explore: { timeout: 60, conclude_timeout: 10 }
workers:
  - name: "w2"
    type: "pi"
    task_types: ["bootstrap", "explore"]
    max_running: 1
    priority: 0
  - name: "w1"
    type: "pi"
    task_types: ["bootstrap", "explore"]
    max_running: 1
    priority: 5
""",
            encoding="utf-8",
        )
        self.loop = DispatcherLoop(self.cfg_path)
        self.loop.client = MagicMock()

    def tearDown(self) -> None:
        self.loop.close()
        self._tempdir.cleanup()

    def test_select_worker_respects_preferred_worker_without_fallback(self) -> None:
        sel_default = self.loop._select_worker("proj_1", "bootstrap", preferred_worker=None)
        self.assertIsNotNone(sel_default.worker)
        self.assertEqual(sel_default.worker.name, "w2")

        sel_w1 = self.loop._select_worker("proj_1", "bootstrap", preferred_worker="w1")
        self.assertIsNotNone(sel_w1.worker)
        self.assertEqual(sel_w1.worker.name, "w1")

        running_fut: Future[str] = Future()
        self.loop.futures[running_fut] = RunningTask("proj_other", "bootstrap", "w1", TaskCancellation(), intent_id="i001")
        sel_busy = self.loop._select_worker("proj_1", "bootstrap", preferred_worker="w1")
        self.assertIsNone(sel_busy.worker)
        self.assertTrue(sel_busy.blocked_busy)
        self.loop.futures.clear()

        self.loop.worker_unhealthy_until["w1"] = time.time() + 30.0
        sel_cooldown = self.loop._select_worker("proj_1", "bootstrap", preferred_worker="w1")
        self.assertIsNone(sel_cooldown.worker)
        self.assertTrue(sel_cooldown.blocked_unhealthy)
        self.loop.worker_unhealthy_until.clear()

        sel_missing = self.loop._select_worker("proj_1", "bootstrap", preferred_worker="nonexistent")
        self.assertIsNone(sel_missing.worker)

