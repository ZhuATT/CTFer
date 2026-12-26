from __future__ import annotations

from concurrent.futures import Future
from pathlib import Path
from types import SimpleNamespace
import time

from fastapi.testclient import TestClient

from cairn.dispatcher.models import RunningTask
from cairn.dispatcher.runtime.cancellation import TaskCancellation
from cairn.dispatcher.runtime.startup_healthcheck import StartupHealthcheckResult
from cairn.dispatcher.scheduler.loop import DispatcherLoop
from cairn.server import db
from cairn.server.app import app


def _write_cfg(
    path: Path,
    workspace_root: Path,
    *,
    server: str = "http://127.0.0.1:8080",
    max_workers: int = 2,
    max_running_projects: int = 1,
    max_project_workers: int = 1,
    reason_max_intents: int = 2,
    flag_guard: str = "normal",
    workers_yaml: str | None = None,
) -> None:
    if workers_yaml is None:
        workers_yaml = """
  - name: "pi-a"
    type: "pi"
    task_types: [explore]
    max_running: 1
    priority: 0
    env:
      PI_PROVIDER: "prov-a"
      PI_MODEL: "model-a1"
      PI_THINKING: "medium"
  - name: "pi-b"
    type: "pi"
    task_types: [reason]
    max_running: 1
    priority: 1
    env:
      PI_PROVIDER: "prov-b"
      PI_MODEL: "model-b1"
      PI_THINKING: "high"
"""
    path.write_text(
        f"""
server: "{server}"
execution_mode: "local"
workspace_root: "{workspace_root}"
runtime:
  interval: 2
  max_workers: {max_workers}
  max_running_projects: {max_running_projects}
  max_project_workers: {max_project_workers}
  healthcheck_timeout: 5
  prompt_group: "default"
tasks:
  bootstrap: {{ timeout: 30, conclude_timeout: 10 }}
  reason: {{ timeout: 30, max_intents: {reason_max_intents} }}
  explore: {{ timeout: 30, conclude_timeout: 10 }}
common_env:
  CAIRN_FLAG_GUARD: "{flag_guard}"
workers:{workers_yaml}
""",
        encoding="utf-8",
    )


def test_hot_reload_noop_when_unchanged_and_updates_runtime_without_probe(tmp_path: Path, monkeypatch) -> None:
    cfg = tmp_path / "dispatch-local.yaml"
    _write_cfg(cfg, tmp_path, max_workers=2, max_running_projects=1, reason_max_intents=2, flag_guard="normal")

    loop = DispatcherLoop(cfg)
    try:
        assert loop._task_executor_capacity >= 8
        probed: list[list[str]] = []
        monkeypatch.setattr(
            "cairn.dispatcher.scheduler.loop.run_startup_healthchecks",
            lambda c, rt, show_commands=False: probed.append([w.name for w in c.workers]) or [],
        )

        # Same content -> no reload
        assert loop._maybe_reload_config() is False
        assert probed == []

        # Edit runtime/tasks/common_env only -> reloads without running worker probe
        _write_cfg(cfg, tmp_path, max_workers=6, max_running_projects=3, max_project_workers=2, reason_max_intents=4, flag_guard="strict")
        assert loop._maybe_reload_config() is True
        assert loop.config.runtime.max_workers == 6
        assert loop.config.runtime.max_running_projects == 3
        assert loop.config.tasks.reason.max_intents == 4
        assert loop.config.workers[0].env["CAIRN_FLAG_GUARD"] == "strict"
        assert probed == []
    finally:
        loop.close()


def test_hot_reload_clears_cooldown_and_probes_only_changed_worker(tmp_path: Path, monkeypatch) -> None:
    cfg = tmp_path / "dispatch-local.yaml"
    _write_cfg(cfg, tmp_path)

    loop = DispatcherLoop(cfg)
    try:
        reported: list[tuple[str, str, dict]] = []
        loop.client = SimpleNamespace(
            close=lambda: None,
            report_worker_status=lambda worker, status, **kw: reported.append((worker, status, kw)),
            delete_worker_status=lambda worker: None,
        )
        # Put both pi-a and pi-b into cooldown before editing only pi-a
        loop.worker_unhealthy_until["pi-a"] = time.time() + 120
        loop.worker_rejected_until[("p1", "explore", "pi-a")] = time.time() + 120
        loop.worker_unhealthy_until["pi-b"] = time.time() + 120

        probed_workers: list[list[str]] = []

        def fake_probe(c, rt, show_commands=False):
            names = [w.name for w in c.workers]
            probed_workers.append(names)
            return [
                StartupHealthcheckResult(
                    worker_name=w.name,
                    ok=w.env.get("PI_API_KEY") != "bad-key",
                    returncode=0 if w.env.get("PI_API_KEY") != "bad-key" else 1,
                    duration_ms=25,
                    http_status=None if w.env.get("PI_API_KEY") != "bad-key" else "401",
                    response_preview="ok" if w.env.get("PI_API_KEY") != "bad-key" else "",
                    stderr_preview="" if w.env.get("PI_API_KEY") != "bad-key" else "401 Unauthorized",
                    command="pi ...",
                )
                for w in c.workers
            ]

        monkeypatch.setattr("cairn.dispatcher.scheduler.loop.run_startup_healthchecks", fake_probe)

        # Change pi-a model to a working one -> only pi-a probed, pi-a cooldown cleared, pi-b untouched
        _write_cfg(
            cfg,
            tmp_path,
            workers_yaml="""
  - name: "pi-a"
    type: "pi"
    task_types: [explore]
    max_running: 1
    priority: 0
    env:
      PI_PROVIDER: "prov-a"
      PI_MODEL: "model-a2"
      PI_API_KEY: "good-key"
      PI_THINKING: "medium"
  - name: "pi-b"
    type: "pi"
    task_types: [reason]
    max_running: 1
    priority: 1
    env:
      PI_PROVIDER: "prov-b"
      PI_MODEL: "model-b1"
      PI_THINKING: "high"
""",
        )
        assert loop._maybe_reload_config() is True
        assert probed_workers == [["pi-a"]]
        assert "pi-a" not in loop.worker_unhealthy_until
        assert ("p1", "explore", "pi-a") not in loop.worker_rejected_until
        assert "pi-b" in loop.worker_unhealthy_until
        assert reported[-1][0] == "pi-a"
        assert reported[-1][1] == "healthy"
        assert reported[-1][2]["phase"] == "reload_healthcheck"

        # Change pi-a key to bad-key -> fails probe, marks unhealthy WITHOUT crashing dispatcher
        _write_cfg(
            cfg,
            tmp_path,
            workers_yaml="""
  - name: "pi-a"
    type: "pi"
    task_types: [explore]
    max_running: 1
    priority: 0
    env:
      PI_PROVIDER: "prov-a"
      PI_MODEL: "model-a2"
      PI_API_KEY: "bad-key"
      PI_THINKING: "medium"
  - name: "pi-b"
    type: "pi"
    task_types: [reason]
    max_running: 1
    priority: 1
    env:
      PI_PROVIDER: "prov-b"
      PI_MODEL: "model-b1"
      PI_THINKING: "high"
""",
        )
        assert loop._maybe_reload_config() is True
        assert probed_workers == [["pi-a"], ["pi-a"]]
        assert "pi-a" in loop._worker_circuit_open
        assert "pi-a" not in loop.worker_unhealthy_until
        assert reported[-1][0] == "pi-a"
        assert reported[-1][1] == "unhealthy"
        assert "PROVIDER_CONFIG_ERROR" in reported[-1][2]["error_summary"]
    finally:
        loop.close()


def test_hot_reload_failsafe_on_invalid_yaml_and_recovers(tmp_path: Path, caplog) -> None:
    cfg = tmp_path / "dispatch-local.yaml"
    _write_cfg(cfg, tmp_path, max_workers=2)
    loop = DispatcherLoop(cfg)
    try:
        # Simulate user saving broken YAML mid-edit
        cfg.write_text("server: [broken\n  bad: : yaml", encoding="utf-8")
        with caplog.at_level("WARNING"):
            assert loop._maybe_reload_config() is False
            warn_count_after_first = sum("config hot-reload failed" in rec.message for rec in caplog.records)
            assert warn_count_after_first == 1
            # Second tick with identical broken file must NOT spam warnings
            assert loop._maybe_reload_config() is False
            warn_count_after_second = sum("config hot-reload failed" in rec.message for rec in caplog.records)
            assert warn_count_after_second == 1
        assert loop.config.runtime.max_workers == 2

        # Fix YAML -> recovers automatically
        _write_cfg(cfg, tmp_path, max_workers=5)
        assert loop._maybe_reload_config() is True
        assert loop.config.runtime.max_workers == 5
    finally:
        loop.close()


def test_hot_reload_ignores_restart_only_fields_with_warning(tmp_path: Path, caplog) -> None:
    cfg = tmp_path / "dispatch-local.yaml"
    _write_cfg(cfg, tmp_path, server="http://127.0.0.1:8080", max_workers=2)
    loop = DispatcherLoop(cfg)
    try:
        other_ws = tmp_path / "other_ws"
        _write_cfg(cfg, other_ws, server="http://127.0.0.1:9999", max_workers=4)
        with caplog.at_level("WARNING"):
            assert loop._maybe_reload_config() is True
        # Restart-only fields stay pinned to startup values, while reloadable field updates
        assert loop.config.server == "http://127.0.0.1:8080"
        assert loop.config.workspace_root == str(tmp_path)
        assert loop.config.runtime.max_workers == 4
        warnings = "\n".join(rec.message for rec in caplog.records)
        assert "restart-only field server" in warnings
        assert "restart-only field workspace_root" in warnings
    finally:
        loop.close()


def test_hot_reload_prunes_removed_worker_status_and_server_delete_endpoint(tmp_path: Path, monkeypatch) -> None:
    # 1. Verify server DELETE /workers/{worker}/status endpoint
    monkeypatch.setattr(db, "_db_path", None)
    monkeypatch.setattr(db, "DEFAULT_DB", tmp_path / "test.db")
    db.configure(tmp_path / "test.db")
    with TestClient(app) as client:
        client.put("/workers/pi-old/status", json={"status": "healthy", "phase": "startup_healthcheck"})
        assert [item["worker"] for item in client.get("/workers/status").json()["items"]] == ["pi-old"]
        resp = client.delete("/workers/pi-old/status")
        assert resp.status_code == 204
        assert client.get("/workers/status").json()["items"] == []

    # 2. Verify dispatcher calls delete_worker_status when a worker is renamed/removed
    cfg = tmp_path / "dispatch-local.yaml"
    _write_cfg(cfg, tmp_path)
    loop = DispatcherLoop(cfg)
    try:
        deleted: list[str] = []
        loop.client = SimpleNamespace(
            close=lambda: None,
            report_worker_status=lambda worker, status, **kw: None,
            delete_worker_status=lambda worker: deleted.append(worker),
        )
        loop.worker_unhealthy_until["pi-b"] = time.time() + 60
        monkeypatch.setattr(
            "cairn.dispatcher.scheduler.loop.run_startup_healthchecks",
            lambda c, rt, show_commands=False: [
                StartupHealthcheckResult(
                    worker_name=w.name,
                    ok=True,
                    returncode=0,
                    duration_ms=10,
                    http_status=None,
                    response_preview="ok",
                    stderr_preview="",
                    command="pi ...",
                )
                for w in c.workers
            ],
        )
        _write_cfg(
            cfg,
            tmp_path,
            workers_yaml="""
  - name: "pi-a"
    type: "pi"
    task_types: [explore]
    max_running: 1
    priority: 0
    env:
      PI_PROVIDER: "prov-a"
      PI_MODEL: "model-a1"
      PI_THINKING: "medium"
  - name: "pi-b-renamed"
    type: "pi"
    task_types: [reason]
    max_running: 1
    priority: 1
    env:
      PI_PROVIDER: "prov-b"
      PI_MODEL: "model-b1"
      PI_THINKING: "high"
""",
        )
        assert loop._maybe_reload_config() is True
        assert deleted == ["pi-b"]
        assert "pi-b" not in loop.worker_unhealthy_until
    finally:
        loop.close()


def test_stale_prerecorded_task_does_not_repoison_reloaded_worker(tmp_path: Path, monkeypatch) -> None:
    cfg = tmp_path / "dispatch-local.yaml"
    _write_cfg(cfg, tmp_path)
    loop = DispatcherLoop(cfg)
    try:
        reported: list[tuple[str, str]] = []
        loop.client = SimpleNamespace(
            close=lambda: None,
            report_worker_status=lambda worker, status, **kw: reported.append((worker, status)),
            delete_worker_status=lambda worker: None,
        )

        # Simulate an in-flight task started BEFORE reload (gen 0)
        old_future: Future[str] = Future()
        loop.futures[old_future] = RunningTask(
            project_id="p1",
            task_type="explore",
            worker_name="pi-a",
            cancellation=TaskCancellation(),
            intent_id="i1",
        )
        loop._future_worker_gen[old_future] = 0

        monkeypatch.setattr(
            "cairn.dispatcher.scheduler.loop.run_startup_healthchecks",
            lambda c, rt, show_commands=False: [
                StartupHealthcheckResult(
                    worker_name=w.name,
                    ok=True,
                    returncode=0,
                    duration_ms=10,
                    http_status=None,
                    response_preview="ok",
                    stderr_preview="",
                    command="pi ...",
                )
                for w in c.workers
            ],
        )

        # Hot-reload pi-a to a new healthy model while old_future is still running
        _write_cfg(
            cfg,
            tmp_path,
            workers_yaml="""
  - name: "pi-a"
    type: "pi"
    task_types: [explore]
    max_running: 1
    priority: 0
    env:
      PI_PROVIDER: "prov-a"
      PI_MODEL: "model-a-fixed"
      PI_THINKING: "medium"
  - name: "pi-b"
    type: "pi"
    task_types: [reason]
    max_running: 1
    priority: 1
    env:
      PI_PROVIDER: "prov-b"
      PI_MODEL: "model-b1"
      PI_THINKING: "high"
""",
        )
        assert loop._maybe_reload_config() is True
        assert reported == [("pi-a", "healthy")]

        # Now the old pre-reload task completes with "unhealthy"
        old_future.set_result("unhealthy")
        loop._reap_futures()

        # Must NOT put the newly reloaded healthy pi-a back into cooldown or overwrite status!
        assert "pi-a" not in loop.worker_unhealthy_until
        assert reported == [("pi-a", "healthy")]
    finally:
        loop.close()
