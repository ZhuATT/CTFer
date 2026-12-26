from __future__ import annotations

from pathlib import Path
import shutil
import threading
import uuid

from cairn.dispatcher.runtime.executor_protocol import ExecutorProtocol
from cairn.dispatcher.runtime.local_process import LocalProcess
from cairn.dispatcher.runtime.process import ProcessProtocol


class LocalExecutor(ExecutorProtocol):
    _PREFIX = "cairn-local-"
    _STARTUP_PREFIX = "cairn-startup-"

    def __init__(self, workspace_root: str | Path) -> None:
        self._workspace_root = Path(workspace_root)
        self._workspace_root.mkdir(parents=True, exist_ok=True)
        self._workspace_root_resolved = self._workspace_root.resolve()
        self._ensure_running_locks: dict[str, threading.Lock] = {}
        self._ensure_running_locks_guard = threading.Lock()

    def context_name(self, project_id: str) -> str:
        sanitized = project_id.replace("/", "-").replace("\\", "-")
        return f"{self._PREFIX}{sanitized}"

    def ensure_running(self, project_id: str) -> str:
        name = self.context_name(project_id)
        with self._ensure_running_lock(name):
            self._context_path(name).mkdir(parents=True, exist_ok=True)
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
        stdin_input: str | None = None,
    ) -> ProcessProtocol:
        if workdir is None:
            target_workdir = self._context_path(context_name)
            target_workdir.mkdir(parents=True, exist_ok=True)
        else:
            target_workdir = Path(workdir)
        return LocalProcess(
            command,
            env,
            target_workdir,
            timeout_seconds=timeout_seconds,
            kill_after_seconds=kill_after_seconds,
            stdin_input=stdin_input,
        )

    def create_startup_context(self) -> str:
        name = f"{self._STARTUP_PREFIX}{uuid.uuid4().hex[:12]}"
        self._context_path(name).mkdir(parents=True, exist_ok=True)
        return name

    def remove_context(self, name: str, *, force: bool = True) -> None:
        del force
        target = self._validated_context_path(name)
        if not target.exists() and not target.is_symlink():
            return
        if target.is_symlink() or target.is_file():
            target.unlink(missing_ok=True)
            return
        shutil.rmtree(target)

    def cleanup_completed(self, project_id: str) -> None:
        self.remove_context(self.context_name(project_id), force=True)

    def cleanup_stopped(self, project_id: str) -> None:
        self.remove_context(self.context_name(project_id), force=True)

    def cleanup_orphan(self, name: str) -> None:
        self.remove_context(name, force=True)

    def managed_context_names(self) -> list[str]:
        if not self._workspace_root.exists():
            return []
        return sorted(
            path.name
            for path in self._workspace_root.iterdir()
            if path.is_dir() and self._is_managed_name(path.name)
        )

    def needs_completed_cleanup(self, project_id: str) -> bool:
        del project_id
        return False

    def needs_orphan_cleanup(self, name: str) -> bool:
        return self._context_path(name).exists()

    def needs_stopped_cleanup(self, project_id: str) -> bool:
        return self._context_path(self.context_name(project_id)).exists()

    def close(self) -> None:
        return None

    def _ensure_running_lock(self, name: str) -> threading.Lock:
        with self._ensure_running_locks_guard:
            lock = self._ensure_running_locks.get(name)
            if lock is None:
                lock = threading.Lock()
                self._ensure_running_locks[name] = lock
            return lock

    def _context_path(self, name: str) -> Path:
        return self._workspace_root / name

    def _validated_context_path(self, name: str) -> Path:
        relative_name = Path(name)
        if not name or name in {".", ".."} or relative_name.name != name:
            raise ValueError(f"invalid context name: {name}")
        target = self._context_path(name)
        resolved = target.resolve()
        try:
            resolved.relative_to(self._workspace_root_resolved)
        except ValueError as exc:
            raise ValueError(f"context path escapes workspace_root: {name}") from exc
        return target

    def _is_managed_name(self, name: str) -> bool:
        return name.startswith(self._PREFIX) or name.startswith(self._STARTUP_PREFIX)
