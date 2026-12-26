from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from cairn.dispatcher.config import DispatchConfig, WorkerConfig


def make_config(**overrides):
    config = {
        "server": "http://127.0.0.1:8080",
        "execution_mode": "local",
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
        "container": None,
        "workspace_root": "./workspaces",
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
    config.update(overrides)
    return config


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


def make_project(*, status: str = "active", facts: list[dict[str, str]] | None = None, intents: list[dict[str, object]] | None = None, hints: list[dict[str, str]] | None = None):
    from cairn.server.models import ProjectDetail, ProjectMeta

    if facts is None:
        facts = [{"id": "origin", "description": "origin"}, {"id": "goal", "description": "goal"}]
    if intents is None:
        intents = []
    if hints is None:
        hints = []
    return ProjectDetail.model_validate(
        {
            "project": {
                "id": "demo/project",
                "title": "demo",
                "status": status,
                "created_at": "2025-01-01T00:00:00Z",
                "reason": None,
            },
            "facts": facts,
            "intents": intents,
            "hints": hints,
        }
    )


def make_intent() -> object:
    from cairn.server.models import Intent

    return Intent.model_validate(
        {
            "id": "intent-1",
            "from": ["origin"],
            "to": None,
            "description": "bootstrap",
            "creator": "dispatcher.bootstrap",
            "worker": None,
            "last_heartbeat_at": None,
            "created_at": "2025-01-01T00:00:00Z",
            "concluded_at": None,
        }
    )


@dataclass
class FakeProcess:
    result: object
    kill_calls: int = 0
    cancel_calls: list[str] = None
    started: bool = False

    def __post_init__(self) -> None:
        if self.cancel_calls is None:
            self.cancel_calls = []

    def start(self) -> None:
        self.started = True

    def communicate(self, timeout: float | None):
        del timeout
        return self.result

    def kill(self) -> None:
        self.kill_calls += 1

    def cancel(self, reason: str) -> None:
        self.cancel_calls.append(reason)


class Phase5RegressionTests(unittest.TestCase):
    def test_startup_healthcheck_cleans_up_context(self) -> None:
        from cairn.dispatcher.runtime.executor_protocol import ExecutorProtocol
        from cairn.dispatcher.runtime.process import ProcessResult
        from cairn.dispatcher.runtime.startup_healthcheck import run_startup_healthchecks

        class FakeExecutor(ExecutorProtocol):
            def __init__(self) -> None:
                self.created: list[str] = []
                self.removed: list[tuple[str, bool]] = []
                self.last_process: FakeProcess | None = None

            def context_name(self, project_id: str) -> str:
                return f"context-{project_id}"

            def ensure_running(self, project_id: str) -> str:
                return self.context_name(project_id)

            def build_exec_process(
                self,
                context_name: str,
                env: dict[str, str],
                command: list[str],
                timeout_seconds: int | None = None,
                kill_after_seconds: int = 5,
                *,
                workdir: str | None = None,
            ):
                del context_name, env, command, timeout_seconds, kill_after_seconds, workdir
                self.last_process = FakeProcess(ProcessResult(returncode=0, stdout="http_status=200\nok", stderr=""))
                return self.last_process

            def create_startup_context(self) -> str:
                name = "startup-context"
                self.created.append(name)
                return name

            def remove_context(self, name: str, *, force: bool = True) -> None:
                self.removed.append((name, force))

            def cleanup_completed(self, project_id: str) -> None:
                return None

            def cleanup_stopped(self, project_id: str) -> None:
                return None

            def cleanup_orphan(self, name: str) -> None:
                return None

            def managed_context_names(self) -> list[str]:
                return []

            def needs_completed_cleanup(self, project_id: str) -> bool:
                return False

            def needs_orphan_cleanup(self, name: str) -> bool:
                return False

            def needs_stopped_cleanup(self, project_id: str) -> bool:
                return False

            def close(self) -> None:
                return None

        config = DispatchConfig.model_validate(make_config())
        runtime_executor = FakeExecutor()

        results = run_startup_healthchecks(config, runtime_executor)

        self.assertTrue(results[0].ok)
        self.assertEqual(runtime_executor.created, ["startup-context"])
        self.assertEqual(runtime_executor.removed, [("startup-context", True)])

    def test_heartbeat_lease_kills_attached_process_on_terminal_failure(self) -> None:
        from cairn.dispatcher.protocol.client import ApiResult
        from cairn.dispatcher.runtime.heartbeat import HeartbeatLease

        process = FakeProcess(SimpleNamespace(returncode=0, stdout="", stderr=""))
        heartbeat_calls = iter([ApiResult(status_code=403, text="lost")])

        def heartbeat() -> ApiResult:
            return next(heartbeat_calls)

        lease = HeartbeatLease(heartbeat, "project=demo", "mock-observer-1", 0.01)
        lease.attach_process(process)
        lease.start()
        try:
            deadline = time.time() + 1
            while lease.failure is None and time.time() < deadline:
                time.sleep(0.01)
        finally:
            lease.stop()

        self.assertIsNotNone(lease.failure)
        self.assertEqual(lease.failure.status_code, 403)
        self.assertGreaterEqual(process.kill_calls, 1)

    def test_task_cancellation_cancels_attached_process(self) -> None:
        from cairn.dispatcher.runtime.cancellation import TaskCancellation

        cancellation = TaskCancellation()
        process = FakeProcess(SimpleNamespace(returncode=0, stdout="", stderr=""))

        cancellation.attach_process(process)
        changed = cancellation.cancel("project-stopped")

        self.assertTrue(changed)
        self.assertTrue(cancellation.is_cancelled)
        self.assertEqual(cancellation.reason, "project-stopped")
        self.assertEqual(process.cancel_calls, ["project-stopped"])

    def test_regex_session_driver_extracts_session_from_stderr(self) -> None:
        from cairn.dispatcher.workers.base import RegexSessionDriver

        class TestDriver(RegexSessionDriver):
            type_name = "test"

            def build_healthcheck(self, worker: WorkerConfig) -> list[str]:
                return ["healthcheck"]

            def build_execute(self, worker: WorkerConfig, prompt: str, session: str | None):
                return SimpleNamespace(argv=["execute"], session=session)

            def build_conclude(self, worker: WorkerConfig, prompt: str, session: str) -> list[str]:
                return ["conclude"]

        driver = TestDriver()

        self.assertEqual(
            driver.extract_session(None, "noise\nsession id: 123e4567-e89b-12d3-a456-426614174000\nmore noise"),
            "123e4567-e89b-12d3-a456-426614174000",
        )

    def test_explore_conclude_fallback_skipped_when_cancelled_or_heartbeat_lost(self) -> None:
        from cairn.dispatcher.runtime.cancellation import TaskCancellation
        from cairn.dispatcher.runtime.heartbeat import HeartbeatFailure
        from cairn.dispatcher.tasks.explore import _try_conclude_fallback

        config = DispatchConfig.model_validate(make_config())
        project = make_project()
        intent = make_intent()
        worker = make_worker()
        lease = SimpleNamespace(failure=None)
        cancellation = TaskCancellation()
        cancellation.cancel("project-stopped")
        runtime_executor = SimpleNamespace(ensure_running=lambda project_id: f"context-{project_id}")
        client = SimpleNamespace(
            get_project=lambda project_id: make_project(),
            release=lambda *args, **kwargs: SimpleNamespace(status_code=200, text="", ok=True),
        )

        with patch("cairn.dispatcher.tasks.explore.run_worker_process") as run_worker_process_mock:
            result = _try_conclude_fallback(
                config,
                client,
                runtime_executor,
                "context-demo",
                worker,
                SimpleNamespace(supports_conclude=lambda: True, build_conclude=lambda worker, prompt, session: ["cmd"]),
                "demo/project",
                intent,
                "{}",
                "session-1",
                lease,
                cancellation,
            )

        self.assertEqual(result, "cancelled")
        run_worker_process_mock.assert_not_called()

        lease = SimpleNamespace(failure=HeartbeatFailure(403, "lost"))
        cancellation = TaskCancellation()
        with patch("cairn.dispatcher.tasks.explore.run_worker_process") as run_worker_process_mock:
            result = _try_conclude_fallback(
                config,
                client,
                runtime_executor,
                "context-demo",
                worker,
                SimpleNamespace(supports_conclude=lambda: True, build_conclude=lambda worker, prompt, session: ["cmd"]),
                "demo/project",
                intent,
                "{}",
                "session-1",
                lease,
                cancellation,
            )

        self.assertEqual(result, "failed")
        run_worker_process_mock.assert_not_called()

    def test_bootstrap_conclude_fallback_skipped_when_cancelled_or_project_inactive(self) -> None:
        from cairn.dispatcher.runtime.cancellation import TaskCancellation
        from cairn.dispatcher.runtime.heartbeat import HeartbeatFailure
        from cairn.dispatcher.tasks.bootstrap import _try_conclude_fallback

        config = DispatchConfig.model_validate(make_config())
        project = make_project()
        intent = make_intent()
        worker = make_worker()
        driver = SimpleNamespace(supports_conclude=lambda: True, build_conclude=lambda worker, prompt, session: ["cmd"])
        runtime_executor = SimpleNamespace(ensure_running=lambda project_id: f"context-{project_id}")
        client = SimpleNamespace(
            get_project=lambda project_id: make_project(status="stopped"),
            release=lambda *args, **kwargs: SimpleNamespace(ok=True, status_code=200, text=""),
        )

        cancellation = TaskCancellation()
        cancellation.cancel("project-stopped")
        lease = SimpleNamespace(failure=None)
        with patch("cairn.dispatcher.tasks.bootstrap.run_worker_process") as run_worker_process_mock:
            result = _try_conclude_fallback(
                config,
                client,
                runtime_executor,
                "context-demo",
                worker,
                driver,
                project,
                intent,
                "session-1",
                lease,
                cancellation,
            )

        self.assertEqual(result, "cancelled")
        run_worker_process_mock.assert_not_called()

        cancellation = TaskCancellation()
        lease = SimpleNamespace(failure=HeartbeatFailure(409, "lost"))
        with patch("cairn.dispatcher.tasks.bootstrap.run_worker_process") as run_worker_process_mock:
            result = _try_conclude_fallback(
                config,
                client,
                runtime_executor,
                "context-demo",
                worker,
                driver,
                project,
                intent,
                "session-1",
                lease,
                cancellation,
            )

        self.assertEqual(result, "failed")
        run_worker_process_mock.assert_not_called()

    def test_bootstrap_complete_uses_returned_fact_id_to_complete_project(self) -> None:
        from cairn.dispatcher.tasks.bootstrap import _write_bootstrap_complete_result

        complete_calls: list[tuple[str, list[str], str, str]] = []

        class FakeClient:
            def conclude(self, project_id: str, intent_id: str, worker_name: str, description: str):
                return SimpleNamespace(
                    ok=True,
                    status_code=200,
                    text="",
                    data={"fact": {"id": "fact-123", "description": "fact"}, "intent": {"id": "intent-1"}},
                )

            def complete(self, project_id: str, from_ids: list[str], description: str, worker_name: str):
                complete_calls.append((project_id, from_ids, description, worker_name))
                return SimpleNamespace(ok=True, status_code=200, text="")

            def release(self, *args, **kwargs):
                return SimpleNamespace(ok=True, status_code=200, text="")

        result = _write_bootstrap_complete_result(
            FakeClient(),
            "demo/project",
            "intent-1",
            "mock-observer-1",
            "fact description",
            "complete description",
            source="bootstrap",
            phase_ms=12,
            total_ms=34,
        )

        self.assertEqual(result, "success")
        self.assertEqual(complete_calls, [("demo/project", ["fact-123"], "complete description", "mock-observer-1")])

    def test_bootstrap_complete_degrades_gracefully_when_fact_id_missing(self) -> None:
        from cairn.dispatcher.tasks.bootstrap import _write_bootstrap_complete_result

        class FakeClient:
            def __init__(self) -> None:
                self.complete_calls = 0

            def conclude(self, project_id: str, intent_id: str, worker_name: str, description: str):
                return SimpleNamespace(ok=True, status_code=200, text="", data={"fact": {"description": "fact"}})

            def complete(self, project_id: str, from_ids: list[str], description: str, worker_name: str):
                self.complete_calls += 1
                return SimpleNamespace(ok=True, status_code=200, text="")

            def release(self, *args, **kwargs):
                return SimpleNamespace(ok=True, status_code=200, text="")

        client = FakeClient()
        result = _write_bootstrap_complete_result(
            client,
            "demo/project",
            "intent-1",
            "mock-observer-1",
            "fact description",
            "complete description",
            source="bootstrap",
            phase_ms=12,
        )

        self.assertEqual(result, "success")
        self.assertEqual(client.complete_calls, 0)

    def test_scheduler_preserves_bootstrap_then_explore_then_reason_order(self) -> None:
        from cairn.dispatcher.scheduler.loop import DispatcherLoop
        from cairn.server.models import ProjectSummary

        config = DispatchConfig.model_validate(make_config())

        class FakeClient:
            def __init__(self) -> None:
                self.projects = {
                    "bootstrap/project": make_project(
                        intents=[
                            {
                                "id": "bootstrap-intent",
                                "from": ["origin"],
                                "to": None,
                                "description": "bootstrap",
                                "creator": "dispatcher.bootstrap",
                                "worker": None,
                                "last_heartbeat_at": None,
                                "created_at": "2025-01-01T00:00:00Z",
                                "concluded_at": None,
                            }
                        ],
                    ),
                    "explore/project": make_project(
                        facts=[
                            {"id": "origin", "description": "origin"},
                            {"id": "goal", "description": "goal"},
                            {"id": "fact-3", "description": "extra"},
                        ],
                        intents=[
                            {
                                "id": "intent-1",
                                "from": ["origin"],
                                "to": None,
                                "description": "explore",
                                "creator": "creator",
                                "worker": None,
                                "last_heartbeat_at": None,
                                "created_at": "2025-01-01T00:00:00Z",
                                "concluded_at": None,
                            }
                        ],
                    ),
                    "reason/project": make_project(
                        facts=[
                            {"id": "origin", "description": "origin"},
                            {"id": "goal", "description": "goal"},
                            {"id": "fact-3", "description": "extra"},
                        ],
                        intents=[],
                    ),
                }

            def get_project(self, project_id: str):
                return self.projects[project_id]

            def export_project(self, project_id: str) -> str:
                return f"graph-{project_id}"

            def close(self) -> None:
                return None

        class FakeExecutor:
            def context_name(self, project_id: str) -> str:
                return f"context-{project_id}"

            def ensure_running(self, project_id: str) -> str:
                return self.context_name(project_id)

            def build_exec_process(self, *args, **kwargs):
                raise NotImplementedError

            def create_startup_context(self) -> str:
                return "startup"

            def remove_context(self, name: str, *, force: bool = True) -> None:
                return None

            def cleanup_completed(self, project_id: str) -> None:
                return None

            def cleanup_stopped(self, project_id: str) -> None:
                return None

            def cleanup_orphan(self, name: str) -> None:
                return None

            def managed_context_names(self) -> list[str]:
                return []

            def needs_completed_cleanup(self, project_id: str) -> bool:
                return False

            def needs_orphan_cleanup(self, name: str) -> bool:
                return False

            def needs_stopped_cleanup(self, project_id: str) -> bool:
                return False

            def close(self) -> None:
                return None

        runtime_executor = FakeExecutor()
        summaries = [
            ProjectSummary.model_validate(
                {
                    "id": "bootstrap/project",
                    "title": "bootstrap",
                    "status": "active",
                    "created_at": "2025-01-01T00:00:00Z",
                    "reason": None,
                    "fact_count": 2,
                    "intent_count": 1,
                    "working_intent_count": 0,
                    "unclaimed_intent_count": 0,
                    "hint_count": 0,
                }
            ),
            ProjectSummary.model_validate(
                {
                    "id": "explore/project",
                    "title": "explore",
                    "status": "active",
                    "created_at": "2025-01-01T00:00:00Z",
                    "reason": None,
                    "fact_count": 3,
                    "intent_count": 1,
                    "working_intent_count": 0,
                    "unclaimed_intent_count": 1,
                    "hint_count": 0,
                }
            ),
            ProjectSummary.model_validate(
                {
                    "id": "reason/project",
                    "title": "reason",
                    "status": "active",
                    "created_at": "2025-01-01T00:00:00Z",
                    "reason": None,
                    "fact_count": 3,
                    "intent_count": 0,
                    "working_intent_count": 0,
                    "unclaimed_intent_count": 0,
                    "hint_count": 0,
                }
            ),
        ]

        with (
            patch("cairn.dispatcher.scheduler.loop.DispatchConfig.load", return_value=config),
            patch("cairn.dispatcher.scheduler.loop.CairnClient", return_value=FakeClient()),
            patch("cairn.dispatcher.scheduler.loop.create_executor", return_value=runtime_executor),
        ):
            loop = DispatcherLoop(Path("dispatch.yaml"))
            try:
                calls: list[str] = []
                loop._get_bootstrap_intent = lambda project: project.intents[0]  # type: ignore[method-assign]
                loop._project_has_running_bootstrap = lambda project_id: False  # type: ignore[method-assign]
                loop._dispatch_initial_project = lambda project: calls.append("bootstrap") or True  # type: ignore[method-assign]
                loop._dispatch_explore = lambda project, export_yaml, intent: calls.append("explore") or True  # type: ignore[method-assign]
                loop._dispatch_reason = lambda project, export_yaml, trigger: calls.append("reason") or True  # type: ignore[method-assign]
                loop._reason_trigger = lambda project: "changed"  # type: ignore[method-assign]

                self.assertTrue(loop._try_dispatch_project(summaries[0]))
                self.assertTrue(loop._try_dispatch_project(summaries[1]))
                self.assertTrue(loop._try_dispatch_project(summaries[2]))
            finally:
                loop.close()

        self.assertEqual(calls, ["bootstrap", "explore", "reason"])

    def test_scheduler_cancels_running_tasks_when_project_becomes_stopped(self) -> None:
        from cairn.dispatcher.scheduler.loop import DispatcherLoop
        from cairn.dispatcher.models import RunningTask
        from cairn.dispatcher.runtime.cancellation import TaskCancellation

        config = DispatchConfig.model_validate(make_config())

        class FakeClient:
            def close(self) -> None:
                return None

        class FakeExecutor:
            def context_name(self, project_id: str) -> str:
                return f"context-{project_id}"

            def ensure_running(self, project_id: str) -> str:
                return self.context_name(project_id)

            def build_exec_process(self, *args, **kwargs):
                raise NotImplementedError

            def create_startup_context(self) -> str:
                return "startup"

            def remove_context(self, name: str, *, force: bool = True) -> None:
                return None

            def cleanup_completed(self, project_id: str) -> None:
                return None

            def cleanup_stopped(self, project_id: str) -> None:
                return None

            def cleanup_orphan(self, name: str) -> None:
                return None

            def managed_context_names(self) -> list[str]:
                return []

            def needs_completed_cleanup(self, project_id: str) -> bool:
                return False

            def needs_orphan_cleanup(self, name: str) -> bool:
                return False

            def needs_stopped_cleanup(self, project_id: str) -> bool:
                return False

            def close(self) -> None:
                return None

        runtime_executor = FakeExecutor()
        cancellation = TaskCancellation()

        with (
            patch("cairn.dispatcher.scheduler.loop.DispatchConfig.load", return_value=config),
            patch("cairn.dispatcher.scheduler.loop.CairnClient", return_value=FakeClient()),
            patch("cairn.dispatcher.scheduler.loop.create_executor", return_value=runtime_executor),
        ):
            loop = DispatcherLoop(Path("dispatch.yaml"))
            try:
                class DummyFuture:
                    def done(self) -> bool:
                        return False

                loop.futures = {
                    DummyFuture(): RunningTask(
                        project_id="demo/project",
                        task_type="reason",
                        worker_name="mock-observer-1",
                        cancellation=cancellation,
                    )
                }
                loop._cancel_inactive_tasks([SimpleNamespace(id="demo/project", status="stopped")])
            finally:
                loop.close()

        self.assertTrue(cancellation.is_cancelled)
        self.assertEqual(cancellation.reason, "stopped")


if __name__ == "__main__":
    unittest.main()
