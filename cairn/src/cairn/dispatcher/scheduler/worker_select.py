from __future__ import annotations

import random

from cairn.dispatcher.config import WorkerConfig


def choose_worker(
    candidates: list[WorkerConfig],
    running_counts: dict[str, int],
    provider_running_counts: dict[str, int] | None = None,
) -> list[WorkerConfig]:
    provider_counts = provider_running_counts or {}
    grouped = sorted(
        candidates,
        key=lambda worker: (
            worker.priority,
            provider_counts.get(worker.resolved_provider_group(), 0),
            running_counts.get(worker.name, 0),
            random.random(),
        ),
    )
    return grouped
