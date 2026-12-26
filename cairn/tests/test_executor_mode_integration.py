from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest

from cairn.dispatcher.config import DispatchConfig
from cairn.dispatcher.runtime.executor_factory import create_executor


def make_container_config() -> dict:
    return {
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


class FakeContainerManager:
    def __init__(self, config) -> None:
        self.config = config
        self.contexts: set[str] = set()
        self.cleanup_history: list[tuple[str, str]] = []

    def context_name(self, project_id: str) -> str:
        return f"cairn-dispatch-{project_id.replace('/', '-')}"

    def ensure_running(self, project_id: str) -> str:
        name = self.context_name(project_id)
        self.contexts.add(name)
        return name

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
        del timeout_seconds, kill_after_seconds, workdir
        return _FakeProcess(command, env, cwd=context_name)

    def create_startup_context(self) -> str:
        name = "cairn-startup-fake"
        self.contexts.add(name)
        return name

    def remove_context(self, name: str, *, force: bool = True) -> None:
        del force
        self.contexts.discard(name)

    def cleanup_completed(self, project_id: str) -> None:
        self.cleanup_history.append(("completed", project_id))
        self.contexts.discard(self.context_name(project_id))

    def cleanup_stopped(self, project_id: str) -> None:
        self.cleanup_history.append(("stopped", project_id))
        self.contexts.discard(self.context_name(project_id))

    def cleanup_orphan(self, name: str) -> None:
        self.cleanup_history.append(("orphan", name))
        self.contexts.discard(name)

    def managed_context_names(self) -> list[str]:
        return sorted(self.contexts)

    def needs_completed_cleanup(self, project_id: str) -> bool:
        return self.context_name(project_id) in self.contexts

    def needs_orphan_cleanup(self, name: str) -> bool:
        return name in self.contexts

    def needs_stopped_cleanup(self, project_id: str) -> bool:
        return self.context_name(project_id) in self.contexts

    def close(self) -> None:
        return None


class _FakeProcess:
    def __init__(self, command: list[str], env: dict[str, str], *, cwd: str) -> None:
        self.command = list(command)
        self.env = dict(env)
        self.cwd = cwd
        self.started = False

    def start(self) -> None:
        self.started = True

    def communicate(self, timeout: float | None):
        del timeout
        from cairn.dispatcher.runtime.process import ProcessResult

        if self.command[:2] == ["python", "-c"]:
            namespace = {"__name__": "__main__"}
            code = self.command[2]
            exec(code, namespace)
        stdout = self.env.get("RESULT_STDOUT", "ok")
        return ProcessResult(returncode=0, stdout=stdout, stderr="")

    def kill(self) -> None:
        return None

    def cancel(self, reason: str) -> None:
        del reason
        return None


class ExecutorModeIntegrationTests(unittest.TestCase):
    def test_create_executor_container_returns_container_manager(self) -> None:
        from unittest.mock import patch

        config = DispatchConfig.model_validate(make_container_config())

        with patch("cairn.dispatcher.runtime.executor_factory.ContainerManager", FakeContainerManager):
            executor = create_executor(config)

        self.assertIsInstance(executor, FakeContainerManager)

    def test_create_executor_local_returns_local_executor(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            config = DispatchConfig.model_validate(
                {
                    **make_container_config(),
                    "execution_mode": "local",
                    "workspace_root": tmpdir,
                    "container": None,
                }
            )
            executor = create_executor(config)
            try:
                self.assertEqual(executor.__class__.__name__, "LocalExecutor")
            finally:
                executor.close()

    def test_create_executor_local_requires_workspace_root(self) -> None:
        with self.assertRaises(ValueError):
            DispatchConfig.model_validate(
                {
                    **make_container_config(),
                    "execution_mode": "local",
                    "container": None,
                }
            )

    def test_create_executor_container_requires_container_config(self) -> None:
        with self.assertRaises(ValueError):
            DispatchConfig.model_validate(
                {
                    **make_container_config(),
                    "container": None,
                }
            )

    def test_container_mode_context_lifecycle(self) -> None:
        executor = FakeContainerManager(config=None)

        context_name = executor.ensure_running("demo/project")

        self.assertEqual(context_name, "cairn-dispatch-demo-project")
        self.assertEqual(executor.managed_context_names(), [context_name])
        self.assertTrue(executor.needs_completed_cleanup("demo/project"))
        executor.cleanup_completed("demo/project")
        self.assertFalse(executor.managed_context_names())

    def test_local_mode_context_lifecycle(self) -> None:
        from cairn.dispatcher.runtime.local_executor import LocalExecutor

        with tempfile.TemporaryDirectory() as tmpdir:
            executor = LocalExecutor(tmpdir)
            context_name = executor.ensure_running("demo/project")
            context_path = Path(tmpdir) / context_name

            self.assertTrue(context_path.is_dir())
            self.assertFalse(executor.needs_completed_cleanup("demo/project"))
            self.assertTrue(executor.needs_stopped_cleanup("demo/project"))
            executor.cleanup_completed("demo/project")
            self.assertFalse(context_path.exists())

    def test_both_modes_support_healthcheck(self) -> None:
        from unittest.mock import patch

        from cairn.dispatcher.runtime.local_executor import LocalExecutor
        from cairn.dispatcher.tasks.common import run_healthcheck

        worker = DispatchConfig.model_validate(make_container_config()).workers[0]
        command = [
            sys.executable,
            "-c",
            "print('health-ok')",
        ]

        fake_config = DispatchConfig.model_validate(make_container_config())
        with patch("cairn.dispatcher.runtime.executor_factory.ContainerManager", FakeContainerManager):
            container_executor = create_executor(fake_config)

        container_run = run_healthcheck(
            container_executor,
            container_executor.ensure_running("demo/project"),
            worker,
            command,
            timeout_seconds=2,
        )
        self.assertEqual(container_run.result.returncode, 0)

        with tempfile.TemporaryDirectory() as tmpdir:
            local_executor = LocalExecutor(tmpdir)
            local_run = run_healthcheck(
                local_executor,
                local_executor.ensure_running("demo/project"),
                worker,
                command,
                timeout_seconds=2,
            )
            self.assertEqual(local_run.result.returncode, 0)
            self.assertIn("health-ok", local_run.result.stdout)

    def test_both_modes_support_process_execution(self) -> None:
        from unittest.mock import patch

        from cairn.dispatcher.runtime.local_executor import LocalExecutor
        from cairn.dispatcher.tasks.common import run_worker_process

        worker = DispatchConfig.model_validate(make_container_config()).workers[0]
        command = [
            sys.executable,
            "-c",
            "print('process-ok')",
        ]

        fake_config = DispatchConfig.model_validate(make_container_config())
        with patch("cairn.dispatcher.runtime.executor_factory.ContainerManager", FakeContainerManager):
            container_executor = create_executor(fake_config)

        container_result = run_worker_process(
            container_executor,
            container_executor.ensure_running("demo/project"),
            worker,
            command,
            phase="integration_test",
            timeout_seconds=2,
        )
        self.assertEqual(container_result.returncode, 0)

        with tempfile.TemporaryDirectory() as tmpdir:
            local_executor = LocalExecutor(tmpdir)
            local_result = run_worker_process(
                local_executor,
                local_executor.ensure_running("demo/project"),
                worker,
                command,
                phase="integration_test",
                timeout_seconds=2,
            )
            self.assertEqual(local_result.returncode, 0)
            self.assertIn("process-ok", local_result.stdout)

    def test_dispatch_local_yaml_loads(self) -> None:
        config = DispatchConfig.load(Path(__file__).resolve().parents[2].joinpath("dispatch-local.yaml"))

        self.assertEqual(config.execution_mode, "local")
        self.assertIn(config.runtime.prompt_group, ("default", "ctf-web"))
        self.assertIsNone(config.container)
        self.assertIsNotNone(config.workspace_root)
        self.assertTrue(config.workspace_root.startswith("/home/"))
        self.assertTrue(config.workspace_root.endswith("/.local/share/cairn/workspaces"))

    def test_dispatch_mock_local_yaml_loads(self) -> None:
        config = DispatchConfig.load(Path(__file__).resolve().parents[2].joinpath("dispatch-mock-local.yaml"))

        self.assertEqual(config.execution_mode, "local")
        self.assertEqual(config.runtime.prompt_group, "mock")
        self.assertIsNone(config.container)
        self.assertEqual(config.workspace_root, "./workspaces")


if __name__ == "__main__":
    unittest.main()
