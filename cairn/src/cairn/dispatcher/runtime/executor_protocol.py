from __future__ import annotations

from abc import ABC, abstractmethod

from cairn.dispatcher.runtime.process import ProcessProtocol


class ExecutorProtocol(ABC):
    @abstractmethod
    def context_name(self, project_id: str) -> str:
        pass

    @abstractmethod
    def ensure_running(self, project_id: str) -> str:
        pass

    @abstractmethod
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
        pass

    @abstractmethod
    def create_startup_context(self) -> str:
        pass

    @abstractmethod
    def remove_context(self, name: str, *, force: bool = True) -> None:
        pass

    @abstractmethod
    def cleanup_completed(self, project_id: str) -> None:
        pass

    @abstractmethod
    def cleanup_stopped(self, project_id: str) -> None:
        pass

    @abstractmethod
    def cleanup_orphan(self, name: str) -> None:
        pass

    @abstractmethod
    def managed_context_names(self) -> list[str]:
        pass

    @abstractmethod
    def needs_completed_cleanup(self, project_id: str) -> bool:
        pass

    @abstractmethod
    def needs_orphan_cleanup(self, name: str) -> bool:
        pass

    @abstractmethod
    def needs_stopped_cleanup(self, project_id: str) -> bool:
        pass

    @abstractmethod
    def close(self) -> None:
        pass
