from __future__ import annotations

from pathlib import Path
import tempfile
import unittest


class LocalExecutorTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tempdir = tempfile.TemporaryDirectory()
        self.workspace_root = Path(self._tempdir.name) / "workspace"
        self.workspace_root.mkdir()

    def tearDown(self) -> None:
        self._tempdir.cleanup()

    def test_ensure_running_creates_context_directory(self) -> None:
        from cairn.dispatcher.runtime.local_executor import LocalExecutor

        executor = LocalExecutor(self.workspace_root)

        context_name = executor.ensure_running("demo/project")

        self.assertEqual(context_name, "cairn-local-demo-project")
        self.assertTrue((self.workspace_root / context_name).is_dir())

    def test_build_exec_process_uses_context_directory_by_default(self) -> None:
        from cairn.dispatcher.runtime.local_executor import LocalExecutor
        from cairn.dispatcher.runtime.local_process import LocalProcess

        executor = LocalExecutor(self.workspace_root)
        context_name = executor.ensure_running("demo/project")

        process = executor.build_exec_process(context_name, {"TOKEN": "demo"}, ["cmd"])

        self.assertIsInstance(process, LocalProcess)
        self.assertEqual(Path(process.workdir), self.workspace_root / context_name)
        self.assertEqual(process.env, {"TOKEN": "demo"})
        self.assertEqual(process.command, ["cmd"])

    def test_build_exec_process_prefers_explicit_workdir(self) -> None:
        from cairn.dispatcher.runtime.local_executor import LocalExecutor

        explicit = self.workspace_root / "explicit"
        explicit.mkdir()
        executor = LocalExecutor(self.workspace_root)
        context_name = executor.ensure_running("demo/project")

        process = executor.build_exec_process(
            context_name,
            {},
            ["cmd"],
            workdir=str(explicit),
        )

        self.assertEqual(Path(process.workdir), explicit)

    def test_create_startup_context_creates_directory(self) -> None:
        from cairn.dispatcher.runtime.local_executor import LocalExecutor

        executor = LocalExecutor(self.workspace_root)

        context_name = executor.create_startup_context()

        self.assertTrue(context_name.startswith("cairn-startup-"))
        self.assertTrue((self.workspace_root / context_name).is_dir())

    def test_cleanup_completed_removes_context_directory(self) -> None:
        from cairn.dispatcher.runtime.local_executor import LocalExecutor

        executor = LocalExecutor(self.workspace_root)
        context_name = executor.ensure_running("demo/project")
        context_path = self.workspace_root / context_name
        (context_path / "artifact.txt").write_text("data", encoding="utf-8")

        executor.cleanup_completed("demo/project")

        self.assertFalse(context_path.exists())

    def test_needs_completed_cleanup_returns_false_for_existing_context(self) -> None:
        from cairn.dispatcher.runtime.local_executor import LocalExecutor

        executor = LocalExecutor(self.workspace_root)
        context_name = executor.ensure_running("demo/project")
        context_path = self.workspace_root / context_name
        (context_path / "artifact.txt").write_text("data", encoding="utf-8")

        self.assertFalse(executor.needs_completed_cleanup("demo/project"))
        self.assertTrue(executor.needs_stopped_cleanup("demo/project"))

    def test_cleanup_orphan_removes_context_directory(self) -> None:
        from cairn.dispatcher.runtime.local_executor import LocalExecutor

        executor = LocalExecutor(self.workspace_root)
        context_name = executor.create_startup_context()
        context_path = self.workspace_root / context_name

        executor.cleanup_orphan(context_name)

        self.assertFalse(context_path.exists())

    def test_managed_context_names_only_returns_managed_directories(self) -> None:
        from cairn.dispatcher.runtime.local_executor import LocalExecutor

        (self.workspace_root / "cairn-local-alpha").mkdir()
        (self.workspace_root / "cairn-startup-beta").mkdir()
        (self.workspace_root / "not-managed").mkdir()
        executor = LocalExecutor(self.workspace_root)

        managed = executor.managed_context_names()

        self.assertEqual(managed, ["cairn-local-alpha", "cairn-startup-beta"])

    def test_remove_context_rejects_paths_outside_workspace_root(self) -> None:
        from cairn.dispatcher.runtime.local_executor import LocalExecutor

        outside = Path(self._tempdir.name) / "outside"
        outside.mkdir()
        executor = LocalExecutor(self.workspace_root)

        with self.assertRaises(ValueError):
            executor.remove_context("../outside")

        self.assertTrue(outside.exists())


if __name__ == "__main__":
    unittest.main()
