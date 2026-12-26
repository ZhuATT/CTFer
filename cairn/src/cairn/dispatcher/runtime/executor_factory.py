from __future__ import annotations

from cairn.dispatcher.config import DispatchConfig
from cairn.dispatcher.runtime.containers import ContainerManager
from cairn.dispatcher.runtime.executor_protocol import ExecutorProtocol
from cairn.dispatcher.runtime.local_executor import LocalExecutor


def create_executor(config: DispatchConfig) -> ExecutorProtocol:
    if config.execution_mode == "container":
        if config.container is None:
            raise RuntimeError("container config required for container mode")
        return ContainerManager(config.container)
    if config.execution_mode == "local":
        if config.workspace_root is None:
            raise RuntimeError("workspace_root required for local mode")
        return LocalExecutor(config.workspace_root)
    raise ValueError(f"unknown execution mode: {config.execution_mode}")
