from __future__ import annotations

from concurrent.futures import Future
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

from cairn.dispatcher.config import validate_prompt_resources
from cairn.dispatcher.models import RunningTask
from cairn.dispatcher.runtime.cancellation import TaskCancellation
from cairn.dispatcher.scheduler.loop import DispatcherLoop


def test_a17_consecutive_fail_cooldown_local_project_only(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("CAIRN_CONSECUTIVE_FAIL_COOLDOWN_THRESHOLD", "2")
    monkeypatch.setenv("CAIRN_CONSECUTIVE_FAIL_COOLDOWN_SECONDS", "120")

    cfg_path = tmp_path / "dispatch.yaml"
    cfg_path.write_text("""server: "http://127.0.0.1:8080"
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
  - name: "worker_a"
    type: "mock"
    task_types: [reason]
    max_running: 2
    priority: 0
  - name: "worker_b"
    type: "mock"
    task_types: [reason]
    max_running: 2
    priority: 1
""", encoding="utf-8")

    client = MagicMock()
    loop = DispatcherLoop(cfg_path)
    loop.client = client
    try:
        for _ in range(2):
            fut: Future[str] = Future()
            fut.set_result("failed")
            loop.futures[fut] = RunningTask(
                project_id="proj_1",
                task_type="reason",
                worker_name="worker_a",
                cancellation=TaskCancellation(),
            )
            loop._reap_futures()

        # Must not pollute global worker_status red badge
        client.report_worker_status.assert_not_called()

        # In proj_1 reason, worker_a is cooled down -> choose_worker picks priority 1 backup worker_b
        sel_p1 = loop._select_worker("proj_1", "reason")
        assert sel_p1.worker is not None
        assert sel_p1.worker.name == "worker_b"

        # In proj_2 reason, worker_a is still healthy and preferred (priority 0)
        sel_p2 = loop._select_worker("proj_2", "reason")
        assert sel_p2.worker is not None
        assert sel_p2.worker.name == "worker_a"
    finally:
        loop.close()


def test_a17_ctf_web_reason_prompt_has_rule_9() -> None:
    validate_prompt_resources("ctf-web")
    reason_md = Path("/home/user/a/Cairn/cairn/src/cairn/dispatcher/prompts/ctf-web/reason.md").read_text(encoding="utf-8")
    assert "{max_intents}` 纪律" in reason_md


def test_config_error_opens_circuit_and_hot_reload_clears_it(tmp_path: Path, monkeypatch) -> None:
    cfg_path = tmp_path / "dispatch.yaml"
    cfg_path.write_text(
        """
server: "http://127.0.0.1:8000"
execution_mode: "local"
workspace_root: "/tmp"
runtime:
  interval: 1
  max_workers: 2
  max_running_projects: 1
  max_project_workers: 1
  healthcheck_timeout: 10
  prompt_group: "ctf-web"
tasks:
  bootstrap: { timeout: 60, conclude_timeout: 10 }
  reason: { timeout: 60, max_intents: 2 }
  explore: { timeout: 60, conclude_timeout: 10 }
workers:
  - name: "worker_a"
    type: "pi"
    task_types: ["explore"]
    max_running: 1
    priority: 0
    env:
      PI_MODEL: "bad-model"
  - name: "worker_b"
    type: "pi"
    task_types: ["explore"]
    max_running: 1
    priority: 1
    env:
      PI_MODEL: "good-model"
""",
        encoding="utf-8",
    )
    client = MagicMock()
    client.get_project.return_value = SimpleNamespace(project=SimpleNamespace(status="active"))
    loop = DispatcherLoop(cfg_path)
    loop.client = client
    try:
        fut: Future[str] = Future()
        fut.set_result("unhealthy")
        loop.futures[fut] = RunningTask(
            project_id="proj_1",
            task_type="explore",
            worker_name="worker_a",
            cancellation=TaskCancellation(),
            intent_id="i001",
            diagnostics={"error_kind": "config_error", "error_summary": "PROVIDER_CONFIG_ERROR: model unavailable"},
        )
        loop._reap_futures()
        assert "worker_a" in loop._worker_circuit_open
        assert "worker_a" not in loop.worker_unhealthy_until
        sel = loop._select_worker("proj_1", "explore")
        assert sel.worker is not None
        assert sel.worker.name == "worker_b"
        assert any("worker_a(circuit-open)" in x for x in sel.blocked_unhealthy)

        # Hot reload fixing worker_a model clears circuit_open
        monkeypatch.setattr("cairn.dispatcher.scheduler.loop.run_startup_healthchecks", lambda *a, **kw: [])
        cfg_path.write_text(cfg_path.read_text(encoding="utf-8").replace("bad-model", "fixed-model"), encoding="utf-8")
        assert loop._maybe_reload_config() is True
        assert "worker_a" not in loop._worker_circuit_open
        sel2 = loop._select_worker("proj_1", "explore")
        assert sel2.worker is not None and sel2.worker.name == "worker_a"
    finally:
        loop.close()


def test_exponential_backoff_soft_circuit_and_concurrent_cancel_preserves_cooldown(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("CAIRN_WORKER_UNHEALTHY_MAX_STREAK", "3")
    monkeypatch.setenv("CAIRN_CIRCUIT_HALF_OPEN_SECONDS", "1800")
    cfg_path = tmp_path / "dispatch.yaml"
    cfg_path.write_text(
        """
server: "http://127.0.0.1:8000"
execution_mode: "local"
workspace_root: "/tmp"
runtime:
  interval: 1
  max_workers: 2
  max_running_projects: 1
  max_project_workers: 2
  healthcheck_timeout: 10
  prompt_group: "ctf-web"
tasks:
  bootstrap: { timeout: 60, conclude_timeout: 10 }
  reason: { timeout: 60, max_intents: 2 }
  explore: { timeout: 60, conclude_timeout: 10 }
workers:
  - name: "worker_a"
    type: "pi"
    task_types: ["explore"]
    max_running: 2
    priority: 0
""",
        encoding="utf-8",
    )
    client = MagicMock()
    client.get_project.return_value = SimpleNamespace(project=SimpleNamespace(status="active"))
    loop = DispatcherLoop(cfg_path)
    loop.client = client
    try:
        # 1st provider_blocked -> >= 60s
        f1: Future[str] = Future()
        f1.set_result("unhealthy")
        loop.futures[f1] = RunningTask("proj_1", "explore", "worker_a", TaskCancellation(), intent_id="i001", diagnostics={"error_kind": "provider_blocked", "error_summary": "PROVIDER_BLOCKED: no_account"})
        loop._reap_futures()
        cd1 = loop.worker_unhealthy_until["worker_a"] - time.time()
        assert 50 <= cd1 <= 65

        # Concurrent cancelled task must NOT clear worker_unhealthy_until
        f_cancel: Future[str] = Future()
        f_cancel.set_result("cancelled")
        loop.futures[f_cancel] = RunningTask("proj_1", "explore", "worker_a", TaskCancellation(), intent_id="i002")
        loop._reap_futures()
        assert "worker_a" in loop.worker_unhealthy_until

        # 2nd provider_blocked -> 300s (9.0.4 ladder: 60s -> 300s -> 1800s)
        f2: Future[str] = Future()
        f2.set_result("unhealthy")
        loop.futures[f2] = RunningTask("proj_1", "explore", "worker_a", TaskCancellation(), intent_id="i001", diagnostics={"error_kind": "provider_blocked", "error_summary": "PROVIDER_BLOCKED: no_account"})
        loop._reap_futures()
        cd2 = loop.worker_unhealthy_until["worker_a"] - time.time()
        assert 290 <= cd2 <= 305

        # 3rd provider_blocked -> hits max_streak=3 -> soft circuit half-open (1800s) + auto pause project
        f3: Future[str] = Future()
        f3.set_result("unhealthy")
        loop.futures[f3] = RunningTask("proj_1", "explore", "worker_a", TaskCancellation(), intent_id="i001", diagnostics={"error_kind": "provider_blocked", "error_summary": "PROVIDER_BLOCKED: no_account"})
        loop._reap_futures()
        cd3 = loop.worker_unhealthy_until["worker_a"] - time.time()
        assert 1790 <= cd3 <= 1805
        client.stop_project.assert_called_once()
        assert "workers_exhausted" in client.stop_project.call_args.kwargs["pause_reason"]
    finally:
        loop.close()


def test_auto_pause_skips_when_other_task_running_on_project(tmp_path: Path) -> None:
    cfg_path = tmp_path / "dispatch.yaml"
    cfg_path.write_text(
        """
server: "http://127.0.0.1:8000"
execution_mode: "local"
workspace_root: "/tmp"
runtime:
  interval: 1
  max_workers: 2
  max_running_projects: 1
  max_project_workers: 2
  healthcheck_timeout: 10
  prompt_group: "ctf-web"
tasks:
  bootstrap: { timeout: 60, conclude_timeout: 10 }
  reason: { timeout: 60, max_intents: 2 }
  explore: { timeout: 60, conclude_timeout: 10 }
workers:
  - name: "worker_a"
    type: "pi"
    task_types: ["explore"]
    max_running: 1
    priority: 0
""",
        encoding="utf-8",
    )
    client = MagicMock()
    client.get_project.return_value = SimpleNamespace(project=SimpleNamespace(status="active"))
    loop = DispatcherLoop(cfg_path)
    loop.client = client
    try:
        # Another task still running on proj_1
        running_fut: Future[str] = Future()
        loop.futures[running_fut] = RunningTask("proj_1", "explore", "worker_other", TaskCancellation(), intent_id="i002")

        bad_fut: Future[str] = Future()
        bad_fut.set_result("unhealthy")
        loop.futures[bad_fut] = RunningTask("proj_1", "explore", "worker_a", TaskCancellation(), intent_id="i001", diagnostics={"error_kind": "config_error", "error_summary": "PROVIDER_CONFIG_ERROR"})
        loop._reap_futures()
        client.stop_project.assert_not_called()
    finally:
        loop.close()
