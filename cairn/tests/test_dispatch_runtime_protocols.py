from __future__ import annotations

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cairn.dispatcher.config import DispatchConfig, WorkerConfig


def make_config(**overrides):
    config = {
        "server": "http://127.0.0.1:8080",
        "execution_mode": "container",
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
        "container": {
            "image": "ghcr.io/oritera/cairn-worker-container:latest",
            "network_mode": "host",
            "completed_action": "stop",
            "cap_add": [],
        },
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


class RuntimeProtocolTests(unittest.TestCase):
    def test_create_executor_returns_executor_protocol_for_container_mode(self) -> None:
        from cairn.dispatcher.runtime.executor_factory import create_executor
        from cairn.dispatcher.runtime.executor_protocol import ExecutorProtocol

        class FakeContainerManager(ExecutorProtocol):
            def __init__(self, config) -> None:
                self.config = config

            def context_name(self, project_id: str) -> str:
                return project_id

            def ensure_running(self, project_id: str) -> str:
                return project_id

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

        config = DispatchConfig.model_validate(make_config())

        with patch("cairn.dispatcher.runtime.executor_factory.ContainerManager", FakeContainerManager):
            executor = create_executor(config)

        self.assertIsInstance(executor, ExecutorProtocol)
        self.assertIs(executor.config, config.container)

    def test_create_executor_returns_local_executor_for_local_mode(self) -> None:
        from cairn.dispatcher.runtime.executor_factory import create_executor
        from cairn.dispatcher.runtime.executor_protocol import ExecutorProtocol
        from cairn.dispatcher.runtime.local_executor import LocalExecutor

        with tempfile.TemporaryDirectory() as tmpdir:
            config = DispatchConfig.model_validate(
                make_config(
                    execution_mode="local",
                    workspace_root=tmpdir,
                    container=None,
                )
            )
            executor = create_executor(config)
            try:
                self.assertIsInstance(executor, ExecutorProtocol)
                self.assertIsInstance(executor, LocalExecutor)
            finally:
                executor.close()

    def test_dispatcher_loop_uses_runtime_executor_factory(self) -> None:
        from cairn.dispatcher.scheduler.loop import DispatcherLoop
        from cairn.dispatcher.runtime.executor_protocol import ExecutorProtocol

        class FakeExecutor(ExecutorProtocol):
            def __init__(self) -> None:
                self.closed = False

            def context_name(self, project_id: str) -> str:
                return project_id

            def ensure_running(self, project_id: str) -> str:
                return project_id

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
                self.closed = True

        class FakeClient:
            def close(self) -> None:
                return None

        config = DispatchConfig.model_validate(make_config())
        runtime_executor = FakeExecutor()

        with (
            patch("cairn.dispatcher.scheduler.loop.DispatchConfig.load", return_value=config),
            patch("cairn.dispatcher.scheduler.loop.CairnClient", return_value=FakeClient()),
            patch("cairn.dispatcher.scheduler.loop.create_executor", return_value=runtime_executor) as create_executor_mock,
        ):
            loop = DispatcherLoop(Path("dispatch.yaml"))
            try:
                self.assertIs(loop.runtime_executor, runtime_executor)
                self.assertTrue(hasattr(loop, "task_executor"))
                create_executor_mock.assert_called_once_with(config)
            finally:
                loop.close()

        self.assertTrue(runtime_executor.closed)

    def test_run_worker_process_forwards_workdir_to_runtime_executor(self) -> None:
        from cairn.dispatcher.runtime.process import ProcessProtocol, ProcessResult
        from cairn.dispatcher.tasks.common import run_worker_process

        class FakeProcess(ProcessProtocol):
            def __init__(self) -> None:
                self.started = False

            def start(self) -> None:
                self.started = True

            def communicate(self, timeout: float | None) -> ProcessResult:
                return ProcessResult(returncode=0, stdout="ok", stderr="")

            def kill(self) -> None:
                return None

            def cancel(self, reason: str) -> None:
                return None

        class FakeExecutor:
            def __init__(self) -> None:
                self.calls: list[dict[str, object]] = []
                self.process = FakeProcess()

            def build_exec_process(
                self,
                context_name: str,
                env: dict[str, str],
                command: list[str],
                timeout_seconds: int | None = None,
                kill_after_seconds: int = 5,
                *,
                workdir: str | None = None,
            ) -> ProcessProtocol:
                self.calls.append(
                    {
                        "context_name": context_name,
                        "env": env,
                        "command": command,
                        "timeout_seconds": timeout_seconds,
                        "kill_after_seconds": kill_after_seconds,
                        "workdir": workdir,
                    }
                )
                return self.process

        worker = WorkerConfig.model_validate(
            {
                "name": "mock-observer-1",
                "type": "mock",
                "task_types": ["reason"],
                "max_running": 1,
                "priority": 0,
                "env": {"TOKEN": "demo"},
            }
        )
        runtime_executor = FakeExecutor()

        result = run_worker_process(
            runtime_executor,
            "ctx-demo",
            worker,
            ["python", "-V"],
            phase="unit_test",
            timeout_seconds=3,
            workdir="/tmp/cairn/project",
        )

        self.assertEqual(result.stdout, "ok")
        self.assertTrue(runtime_executor.process.started)
        self.assertEqual(runtime_executor.calls[0]["workdir"], "/tmp/cairn/project")

    def test_run_worker_process_logs_worker_context(self) -> None:
        from cairn.dispatcher.runtime.process import ProcessProtocol, ProcessResult
        from cairn.dispatcher.tasks.common import run_worker_process

        class FakeProcess(ProcessProtocol):
            def start(self) -> None:
                return None

            def communicate(self, timeout: float | None) -> ProcessResult:
                return ProcessResult(returncode=0, stdout="ok", stderr="")

            def kill(self) -> None:
                return None

            def cancel(self, reason: str) -> None:
                return None

        class FakeExecutor:
            def build_exec_process(
                self,
                context_name: str,
                env: dict[str, str],
                command: list[str],
                timeout_seconds: int | None = None,
                kill_after_seconds: int = 5,
                *,
                workdir: str | None = None,
            ) -> ProcessProtocol:
                del context_name, env, command, timeout_seconds, kill_after_seconds, workdir
                return FakeProcess()

        worker = WorkerConfig.model_validate(
            {
                "name": "mock-observer-1",
                "type": "mock",
                "task_types": ["reason"],
                "max_running": 1,
                "priority": 0,
                "env": {"TOKEN": "demo"},
            }
        )

        with self.assertLogs("cairn.dispatcher.tasks.common", level="INFO") as logs:
            result = run_worker_process(
                FakeExecutor(),
                "ctx-demo",
                worker,
                ["python", "-V"],
                phase="unit_test",
                timeout_seconds=3,
            )

        self.assertEqual(result.stdout, "ok")
        self.assertTrue(
            any(
                "starting worker process context=ctx-demo worker=mock-observer-1 phase=unit_test timeout=3s" in line
                for line in logs.output
            )
        )

    def test_dispatcher_loop_uses_context_cleanup_method_names(self) -> None:
        from cairn.dispatcher.scheduler.loop import DispatcherLoop

        self.assertTrue(hasattr(DispatcherLoop, "_cleanup_completed_contexts"))
        self.assertTrue(hasattr(DispatcherLoop, "_cleanup_stopped_contexts"))
        self.assertTrue(hasattr(DispatcherLoop, "_queue_context_cleanups"))
        self.assertFalse(hasattr(DispatcherLoop, "_cleanup_completed_containers"))

    def test_dispatcher_loop_skips_local_completed_cleanup(self) -> None:
        from cairn.dispatcher.scheduler.loop import DispatcherLoop
        from cairn.server.models import ProjectSummary

        class FakeClient:
            def close(self) -> None:
                return None

        with tempfile.TemporaryDirectory() as tmpdir:
            config = DispatchConfig.model_validate(
                make_config(
                    execution_mode="local",
                    workspace_root=tmpdir,
                    container=None,
                )
            )

            with (
                patch("cairn.dispatcher.scheduler.loop.DispatchConfig.load", return_value=config),
                patch("cairn.dispatcher.scheduler.loop.CairnClient", return_value=FakeClient()),
            ):
                loop = DispatcherLoop(Path("dispatch.yaml"))
                try:
                    loop.runtime_executor.ensure_running("demo/project")
                    submitted: list[str] = []

                    def fake_submit(fn, project_id: str):
                        del fn
                        submitted.append(project_id)
                        return object()

                    loop.cleanup_executor.submit = fake_submit  # type: ignore[method-assign]
                    completed = ProjectSummary.model_validate(
                        {
                            "id": "demo/project",
                            "title": "demo",
                            "status": "completed",
                            "created_at": "2025-01-01T00:00:00Z",
                            "reason": None,
                            "fact_count": 2,
                            "intent_count": 1,
                            "working_intent_count": 0,
                            "unclaimed_intent_count": 0,
                            "hint_count": 0,
                        }
                    )

                    loop._cleanup_completed_contexts([completed])

                    self.assertEqual(submitted, [])
                    self.assertEqual(loop._cleanup_pending, set())
                finally:
                    loop.close()

    def test_dispatcher_loop_logs_context_cleanup_failures(self) -> None:
        from concurrent.futures import Future

        from cairn.dispatcher.scheduler.loop import DispatcherLoop
        from cairn.dispatcher.runtime.executor_protocol import ExecutorProtocol

        class FakeExecutor(ExecutorProtocol):
            def __init__(self) -> None:
                self.closed = False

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
                self.closed = True

        class FakeClient:
            def close(self) -> None:
                return None

        config = DispatchConfig.model_validate(make_config())
        runtime_executor = FakeExecutor()

        with (
            patch("cairn.dispatcher.scheduler.loop.DispatchConfig.load", return_value=config),
            patch("cairn.dispatcher.scheduler.loop.CairnClient", return_value=FakeClient()),
            patch("cairn.dispatcher.scheduler.loop.create_executor", return_value=runtime_executor),
        ):
            loop = DispatcherLoop(Path("dispatch.yaml"))
            try:
                future: Future[None] = Future()
                future.set_exception(RuntimeError("boom"))
                loop.cleanup_futures[future] = "context-demo"
                with self.assertLogs("cairn.dispatcher.scheduler.loop", level="ERROR") as logs:
                    loop._reap_cleanup_futures()
            finally:
                loop.close()

        self.assertTrue(any("context cleanup failed context=context-demo" in line for line in logs.output))


if __name__ == "__main__":
    unittest.main()
