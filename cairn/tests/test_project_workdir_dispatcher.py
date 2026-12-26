from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from cairn.dispatcher.config import DispatchConfig, WorkerConfig
from cairn.dispatcher.runtime.cancellation import TaskCancellation
from cairn.dispatcher.runtime.process import ProcessResult
from cairn.server.models import Intent, ProjectDetail


def make_config(*, execution_mode: str = "local", workspace_root: str = "./workspaces") -> DispatchConfig:
    return DispatchConfig.model_validate(
        {
            "server": "http://127.0.0.1:8080",
            "execution_mode": execution_mode,
            "runtime": {
                "interval": 3,
                "max_workers": 4,
                "max_running_projects": 2,
                "max_project_workers": 4,
                "healthcheck_timeout": 2,
                "prompt_group": "mock",
            },
            "tasks": {
                "bootstrap": {"timeout": 9, "conclude_timeout": 5},
                "reason": {"timeout": 5, "max_intents": 3},
                "explore": {"timeout": 9, "conclude_timeout": 5},
            },
            "container": None if execution_mode == "local" else {
                "image": "ghcr.io/oritera/cairn-worker-container:latest",
                "network_mode": "host",
                "completed_action": "stop",
                "cap_add": [],
            },
            "workspace_root": workspace_root if execution_mode == "local" else None,
            "common_env": {},
            "workers": [
                {
                    "name": "mock-observer-1",
                    "type": "mock",
                    "task_types": ["reason", "explore", "bootstrap"],
                    "max_running": 1,
                    "priority": 0,
                    "env": {},
                }
            ],
        }
    )


def make_worker() -> WorkerConfig:
    return WorkerConfig.model_validate(
        {
            "name": "mock-observer-1",
            "type": "mock",
            "task_types": ["reason", "explore", "bootstrap"],
            "max_running": 1,
            "priority": 0,
            "env": {},
        }
    )


def make_project(*, workdir: str | None) -> ProjectDetail:
    return ProjectDetail.model_validate(
        {
            "project": {
                "id": "demo/project",
                "title": "demo",
                "status": "active",
                "created_at": "2025-01-01T00:00:00Z",
                "reason": None,
                "workdir": workdir,
            },
            "facts": [
                {"id": "origin", "description": "origin"},
                {"id": "goal", "description": "goal"},
            ],
            "intents": [],
            "hints": [],
        }
    )


def make_intent() -> Intent:
    return Intent.model_validate(
        {
            "id": "intent-1",
            "from": ["origin"],
            "to": None,
            "description": "explore",
            "creator": "worker",
            "worker": None,
            "last_heartbeat_at": None,
            "created_at": "2025-01-01T00:00:00Z",
            "concluded_at": None,
        }
    )


class ProjectWorkdirDispatcherTests(unittest.TestCase):
    def test_resolve_project_workdir_returns_none_outside_local_mode(self) -> None:
        from cairn.dispatcher.tasks.common import resolve_project_workdir

        with tempfile.TemporaryDirectory() as tmpdir:
            project = make_project(workdir="/repo/demo")
            config = make_config(execution_mode="container")

            resolved = resolve_project_workdir(config, project)

        self.assertIsNone(resolved)

    def test_resolve_project_workdir_returns_none_when_project_has_no_workdir(self) -> None:
        from cairn.dispatcher.tasks.common import resolve_project_workdir

        config = make_config()

        resolved = resolve_project_workdir(config, make_project(workdir=None))

        self.assertIsNone(resolved)

    def test_resolve_project_workdir_returns_existing_directory(self) -> None:
        from cairn.dispatcher.tasks.common import resolve_project_workdir

        with tempfile.TemporaryDirectory() as tmpdir:
            config = make_config()
            project = make_project(workdir="/repo/demo")

            with patch("cairn.dispatcher.tasks.common.Path.resolve", return_value=Path(tmpdir)):
                resolved = resolve_project_workdir(config, project)

        self.assertEqual(resolved, "/repo/demo")

    def test_resolve_project_workdir_rejects_missing_directory(self) -> None:
        from cairn.dispatcher.tasks.common import resolve_project_workdir

        with tempfile.TemporaryDirectory() as tmpdir:
            config = make_config()
            project = make_project(workdir="/repo/missing")

            with (
                patch("cairn.dispatcher.tasks.common.Path.resolve", side_effect=FileNotFoundError()),
                self.assertRaises(ValueError),
            ):
                resolve_project_workdir(config, project)

    def test_resolve_project_workdir_rejects_non_writable_directory(self) -> None:
        from cairn.dispatcher.tasks.common import resolve_project_workdir

        with tempfile.TemporaryDirectory() as tmpdir:
            config = make_config()
            project = make_project(workdir="/repo/readonly")

            with (
                patch("cairn.dispatcher.tasks.common.Path.resolve", return_value=Path(tmpdir)),
                patch("cairn.dispatcher.tasks.common.os.access", side_effect=lambda path, mode: False if mode != os.F_OK else True),
                self.assertRaises(ValueError),
            ):
                resolve_project_workdir(config, project)

    def test_run_bootstrap_task_forwards_workdir_to_healthcheck_and_worker(self) -> None:
        from cairn.dispatcher.tasks.bootstrap import run_bootstrap_task
        from cairn.dispatcher.tasks.common import HealthcheckRun

        with tempfile.TemporaryDirectory() as tmpdir:
            config = make_config(workspace_root=tmpdir)
            worker = make_worker()
            project = make_project(workdir="/repo/demo")
            intent = make_intent()
            workdirs: list[str | None] = []

            def fake_run_healthcheck(*args, **kwargs):
                workdirs.append(kwargs.get("workdir"))
                return HealthcheckRun(ProcessResult(returncode=0, stdout="ok", stderr=""), duration_ms=1)

            def fake_run_worker_process(*args, **kwargs):
                workdirs.append(kwargs.get("workdir"))
                return ProcessResult(
                    returncode=0,
                    stdout=json.dumps(
                        {
                            "fact": {"description": "fact"},
                            "complete": {"description": "complete"},
                        }
                    ),
                    stderr="",
                )

            fake_driver = SimpleNamespace(
                build_healthcheck=lambda worker_config: ["healthcheck"],
                prepare_session=lambda: None,
                build_execute=lambda worker_config, prompt, session: SimpleNamespace(argv=["run"], session=session),
                extract_session=lambda session, stderr: session,
            )
            client = SimpleNamespace(
                conclude=lambda *args, **kwargs: SimpleNamespace(
                    ok=True,
                    status_code=200,
                    text="",
                    data={"fact": {"id": "fact-1"}},
                ),
                complete=lambda *args, **kwargs: SimpleNamespace(ok=True, status_code=200, text=""),
                release=lambda *args, **kwargs: SimpleNamespace(ok=True, status_code=200, text=""),
            )
            runtime_executor = SimpleNamespace(ensure_running=lambda project_id: f"context-{project_id}")

            with (
                patch("cairn.dispatcher.tasks.bootstrap.get_driver", return_value=fake_driver),
                patch("cairn.dispatcher.tasks.bootstrap.resolve_project_workdir", return_value="/repo/demo"),
                patch("cairn.dispatcher.tasks.bootstrap.run_healthcheck", side_effect=fake_run_healthcheck),
                patch("cairn.dispatcher.tasks.bootstrap.run_worker_process", side_effect=fake_run_worker_process),
            ):
                result = run_bootstrap_task(
                    config,
                    client,
                    runtime_executor,
                    project,
                    intent,
                    worker,
                    TaskCancellation(),
                )

        self.assertEqual(result, "success")
        self.assertEqual(workdirs, ["/repo/demo", "/repo/demo"])

    def test_run_explore_task_forwards_workdir_to_healthcheck_and_worker(self) -> None:
        from cairn.dispatcher.tasks.explore import run_explore_task
        from cairn.dispatcher.tasks.common import HealthcheckRun

        with tempfile.TemporaryDirectory() as tmpdir:
            config = make_config(workspace_root=tmpdir)
            worker = make_worker()
            project = make_project(workdir="/repo/demo")
            intent = make_intent()
            workdirs: list[str | None] = []

            def fake_run_healthcheck(*args, **kwargs):
                workdirs.append(kwargs.get("workdir"))
                return HealthcheckRun(ProcessResult(returncode=0, stdout="ok", stderr=""), duration_ms=1)

            def fake_run_worker_process(*args, **kwargs):
                workdirs.append(kwargs.get("workdir"))
                return ProcessResult(
                    returncode=0,
                    stdout=json.dumps({"description": "fact"}),
                    stderr="",
                )

            fake_driver = SimpleNamespace(
                build_healthcheck=lambda worker_config: ["healthcheck"],
                prepare_session=lambda: None,
                build_execute=lambda worker_config, prompt, session: SimpleNamespace(argv=["run"], session=session),
                extract_session=lambda session, stderr: session,
            )
            client = SimpleNamespace(
                conclude=lambda *args, **kwargs: SimpleNamespace(ok=True, status_code=200, text="", data={}),
                release=lambda *args, **kwargs: SimpleNamespace(ok=True, status_code=200, text=""),
            )
            runtime_executor = SimpleNamespace(ensure_running=lambda project_id: f"context-{project_id}")

            with (
                patch("cairn.dispatcher.tasks.explore.get_driver", return_value=fake_driver),
                patch("cairn.dispatcher.tasks.explore.resolve_project_workdir", return_value="/repo/demo"),
                patch("cairn.dispatcher.tasks.explore.run_healthcheck", side_effect=fake_run_healthcheck),
                patch("cairn.dispatcher.tasks.explore.run_worker_process", side_effect=fake_run_worker_process),
            ):
                result = run_explore_task(
                    config,
                    client,
                    runtime_executor,
                    project,
                    "graph: demo",
                    intent,
                    worker,
                    TaskCancellation(),
                )

        self.assertEqual(result, "success")
        self.assertEqual(workdirs, ["/repo/demo", "/repo/demo"])

    def test_run_reason_task_forwards_workdir_to_healthcheck_and_worker(self) -> None:
        from cairn.dispatcher.tasks.reason import run_reason_task
        from cairn.dispatcher.tasks.common import HealthcheckRun

        with tempfile.TemporaryDirectory() as tmpdir:
            config = make_config(workspace_root=tmpdir)
            worker = make_worker()
            project = make_project(workdir="/repo/demo")
            workdirs: list[str | None] = []

            def fake_run_healthcheck(*args, **kwargs):
                workdirs.append(kwargs.get("workdir"))
                return HealthcheckRun(ProcessResult(returncode=0, stdout="ok", stderr=""), duration_ms=1)

            def fake_run_worker_process(*args, **kwargs):
                workdirs.append(kwargs.get("workdir"))
                return ProcessResult(
                    returncode=0,
                    stdout=json.dumps({"intents": [{"from": ["origin"], "description": "next"}]}),
                    stderr="",
                )

            fake_driver = SimpleNamespace(
                build_healthcheck=lambda worker_config: ["healthcheck"],
                prepare_session=lambda: None,
                build_execute=lambda worker_config, prompt, session: SimpleNamespace(argv=["run"], session=session),
            )
            client = SimpleNamespace(
                create_intent=lambda *args, **kwargs: SimpleNamespace(ok=True, status_code=200, text=""),
                release_reason=lambda *args, **kwargs: SimpleNamespace(ok=True, status_code=200, text=""),
            )
            runtime_executor = SimpleNamespace(ensure_running=lambda project_id: f"context-{project_id}")

            with (
                patch("cairn.dispatcher.tasks.reason.get_driver", return_value=fake_driver),
                patch("cairn.dispatcher.tasks.reason.resolve_project_workdir", return_value="/repo/demo"),
                patch("cairn.dispatcher.tasks.reason.run_healthcheck", side_effect=fake_run_healthcheck),
                patch("cairn.dispatcher.tasks.reason.run_worker_process", side_effect=fake_run_worker_process),
            ):
                result = run_reason_task(
                    config,
                    client,
                    runtime_executor,
                    project,
                    "graph: demo",
                    worker,
                    TaskCancellation(),
                )

        self.assertEqual(result, "success")
        self.assertEqual(workdirs, ["/repo/demo", "/repo/demo"])

    def test_run_reason_task_fails_when_workdir_is_unavailable(self) -> None:
        from cairn.dispatcher.tasks.reason import run_reason_task

        with tempfile.TemporaryDirectory() as tmpdir:
            config = make_config(workspace_root=tmpdir)
            worker = make_worker()
            project = make_project(workdir="/repo/missing")
            client = SimpleNamespace(release_reason=lambda *args, **kwargs: SimpleNamespace(ok=True, status_code=200, text=""))
            runtime_executor = SimpleNamespace(ensure_running=lambda project_id: f"context-{project_id}")

            with (
                patch("cairn.dispatcher.tasks.reason.get_driver") as get_driver_mock,
                patch("cairn.dispatcher.tasks.reason.resolve_project_workdir", side_effect=ValueError("project workdir does not exist")),
            ):
                result = run_reason_task(
                    config,
                    client,
                    runtime_executor,
                    project,
                    "graph: demo",
                    worker,
                    TaskCancellation(),
                )

        self.assertEqual(result, "failed")
        get_driver_mock.assert_called_once_with(worker.type)
