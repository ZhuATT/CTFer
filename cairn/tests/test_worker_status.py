from __future__ import annotations

from concurrent.futures import Future
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient

from cairn.dispatcher.config import DispatchConfig
from cairn.dispatcher.models import RunningTask
from cairn.dispatcher.runtime.cancellation import TaskCancellation
from cairn.dispatcher.runtime.process import ProcessResult
from cairn.dispatcher.runtime.startup_healthcheck import StartupHealthcheckResult
from cairn.dispatcher.scheduler.loop import DispatcherLoop
from cairn.dispatcher.tasks.common import post_execution_record
from cairn.server import db
from cairn.server.app import app


def test_worker_status_endpoints_upsert_and_clear(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(db, "_db_path", None)
    monkeypatch.setattr(db, "DEFAULT_DB", tmp_path / "test.db")
    db.configure(tmp_path / "test.db")
    with TestClient(app) as client:
        r0 = client.get("/workers/status")
        assert r0.status_code == 200
        assert r0.json() == {"items": []}

        r1 = client.put(
            "/workers/pi-exec-fast/status",
            json={
                "status": "unhealthy",
                "phase": "explore_execute",
                "error_summary": "PROVIDER_5XX: 上游服务端/网关报错(502/503/过载)",
                "cooldown_until": "2099-01-01T00:01:00Z",
            },
        )
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["worker"] == "pi-exec-fast"
        assert d1["status"] == "unhealthy"
        assert "PROVIDER_5XX" in d1["error_summary"]
        assert d1["cooldown_until"] == "2099-01-01T00:01:00Z"

        # Update without error_summary preserves existing error_summary
        r2 = client.put(
            "/workers/pi-exec-fast/status",
            json={
                "status": "unhealthy",
                "phase": "explore",
                "cooldown_until": "2026-01-01T00:02:00Z",
            },
        )
        assert r2.status_code == 200
        assert "PROVIDER_5XX" in r2.json()["error_summary"]

        # Recovering to healthy clears error_summary and cooldown_until
        r3 = client.put(
            "/workers/pi-exec-fast/status",
            json={
                "status": "healthy",
                "phase": "explore",
                "cooldown_until": None,
            },
        )
        assert r3.status_code == 200
        assert r3.json()["status"] == "healthy"
        assert r3.json()["error_summary"] == ""
        assert r3.json()["cooldown_until"] is None

        r_list = client.get("/workers/status")
        assert r_list.status_code == 200
        assert len(r_list.json()["items"]) == 1


def test_dispatcher_reports_startup_and_task_worker_status(tmp_path: Path, monkeypatch) -> None:
    cfg_path = tmp_path / "dispatch.yaml"
    cfg_path.write_text(
        f"""
server: "http://127.0.0.1:8080"
execution_mode: "local"
workspace_root: "{tmp_path}"
runtime:
  interval: 2
  max_workers: 2
  max_running_projects: 1
  max_project_workers: 1
  healthcheck_timeout: 5
  prompt_group: "default"
tasks:
  bootstrap: {{ timeout: 30, conclude_timeout: 10 }}
  reason: {{ timeout: 30, max_intents: 2 }}
  explore: {{ timeout: 30, conclude_timeout: 10 }}
workers:
  - name: "pi-a"
    type: "pi"
    task_types: [explore]
    max_running: 1
    priority: 0
    env: {{}}
  - name: "pi-b"
    type: "pi"
    task_types: [reason]
    max_running: 1
    priority: 1
    env: {{}}
""",
        encoding="utf-8",
    )

    loop = DispatcherLoop(cfg_path)
    reported: list[tuple] = []
    loop.client = SimpleNamespace(
        report_worker_status=lambda worker, status, **kw: reported.append((worker, status, kw)),
    )

    monkeypatch.setattr(
        "cairn.dispatcher.scheduler.loop.run_startup_healthchecks",
        lambda cfg, rt, show_commands=False: [
            StartupHealthcheckResult(
                worker_name="pi-a",
                ok=True,
                returncode=0,
                duration_ms=10,
                http_status=None,
                response_preview="pi 1.8.0",
                stderr_preview="",
                command="pi --version",
            ),
            StartupHealthcheckResult(
                worker_name="pi-b",
                ok=False,
                returncode=1,
                duration_ms=10,
                http_status="502",
                response_preview="",
                stderr_preview="502 Bad Gateway",
                command="pi ...",
            ),
        ],
    )

    loop._run_startup_healthchecks(show_commands=False)
    assert ("pi-a", "healthy") == (reported[0][0], reported[0][1])
    assert ("pi-b", "unhealthy") == (reported[1][0], reported[1][1])
    assert "PROVIDER_5XX" in reported[1][2]["error_summary"]
    assert reported[1][2]["cooldown_until"] is not None
    assert "pi-b" in loop.worker_unhealthy_until
    sel = loop._select_worker("p1", "reason")
    assert sel.worker is None
    assert any(item.startswith("pi-b(") for item in sel.blocked_unhealthy)

    # Also test _reap_futures reporting rejected & healthy
    reported.clear()
    f_rej: Future = Future()
    f_rej.set_result("rejected")
    loop.futures[f_rej] = RunningTask(
        project_id="p1",
        task_type="explore",
        worker_name="pi-a",
        intent_id="i1",
        cancellation=TaskCancellation(),
    )
    f_ok: Future = Future()
    f_ok.set_result("success")
    loop.futures[f_ok] = RunningTask(
        project_id="p1",
        task_type="explore",
        worker_name="pi-b",
        intent_id="i2",
        cancellation=TaskCancellation(),
    )
    loop._reap_futures()
    by_worker = {w: (s, kw) for w, s, kw in reported}
    assert by_worker["pi-a"][0] == "rejected"
    assert by_worker["pi-a"][1]["cooldown_until"] is not None
    assert by_worker["pi-b"][0] == "healthy"
    assert by_worker["pi-b"][1]["error_summary"] == ""

    # And post_execution_record reports error_summary on 429
    reported.clear()
    fake_client = SimpleNamespace(
        create_execution_record=lambda pid, payload: SimpleNamespace(ok=True, status_code=201, text=""),
        report_worker_status=lambda worker, status, **kw: reported.append((worker, status, kw)),
    )
    post_execution_record(
        client=fake_client,
        project_id="p1",
        intent_id="i1",
        worker="pi-a",
        phase="explore_execute",
        status="unhealthy",
        started_at="2026-01-01T00:00:00Z",
        finished_at="2026-01-01T00:00:01Z",
        duration_ms=50,
        result=ProcessResult(returncode=1, stdout="", stderr="429 Too Many Requests"),
        session_id="s1",
    )
    assert len(reported) == 1
    assert reported[0][0] == "pi-a"
    assert reported[0][1] == "unhealthy"
    assert "PROVIDER_BLOCKED" in reported[0][2]["error_summary"]


def test_index_html_contains_worker_status_bar_and_polling() -> None:
    html = (
        Path(__file__).resolve().parents[2]
        / "cairn"
        / "src"
        / "cairn"
        / "server"
        / "static"
        / "index.html"
    ).read_text(encoding="utf-8")

    assert "/workers/status" in html
    assert "loadWorkerStatus" in html
    assert "workerStatuses" in html
    assert "workerConsoleOpen" in html
    assert "workerStatusTooltip" in html
    assert "ws.meta?.model" in html
    assert "ws.meta?.config_file" in html


def test_worker_status_meta_whitelist_and_partial_update(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(db, "_db_path", None)
    monkeypatch.setattr(db, "DEFAULT_DB", tmp_path / "test.db")
    db.configure(tmp_path / "test.db")
    with TestClient(app) as client:
        r1 = client.put(
            "/workers/pi-exec-fast/status",
            json={
                "status": "healthy",
                "phase": "startup_healthcheck",
                "meta": {
                    "config_file": "dispatch-local.yaml",
                    "provider": "workbuddy",
                    "model": "hy4flash-free",
                    "thinking": "medium",
                    "task_types": ["bootstrap", "explore"],
                    "priority": 0,
                    "max_running": 3,
                    "PI_API_KEY": "secret-should-be-dropped",
                },
            },
        )
        assert r1.status_code == 200
        meta = r1.json()["meta"]
        assert meta == {
            "config_file": "dispatch-local.yaml",
            "provider": "workbuddy",
            "model": "hy4flash-free",
            "thinking": "medium",
            "task_types": ["bootstrap", "explore"],
            "priority": 0,
            "max_running": 3,
        }
        assert "PI_API_KEY" not in meta

        # Task error report without meta preserves existing meta
        r2 = client.put(
            "/workers/pi-exec-fast/status",
            json={
                "status": "unhealthy",
                "phase": "explore_execute",
                "error_summary": "PROVIDER_5XX",
                "cooldown_until": "2099-01-01T00:05:00Z",
            },
        )
        assert r2.status_code == 200
        assert r2.json()["status"] == "unhealthy"
        assert r2.json()["meta"]["model"] == "hy4flash-free"

        # Meta-only update (e.g., priority/max_running changed) preserves status & error_summary
        r3 = client.put(
            "/workers/pi-exec-fast/status",
            json={
                "meta": {
                    "config_file": "dispatch-local.yaml",
                    "provider": "workbuddy",
                    "model": "hy4flash-free",
                    "thinking": "medium",
                    "task_types": ["bootstrap", "explore"],
                    "priority": 1,
                    "max_running": 4,
                },
            },
        )
        assert r3.status_code == 200
        assert r3.json()["status"] == "unhealthy"
        assert r3.json()["error_summary"] == "PROVIDER_5XX"
        assert r3.json()["meta"]["priority"] == 1
        assert r3.json()["meta"]["max_running"] == 4


def test_a13_expired_cooldown_auto_recovers_to_healthy_on_get(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(db, "_db_path", None)
    monkeypatch.setattr(db, "DEFAULT_DB", tmp_path / "test.db")
    db.configure(tmp_path / "test.db")
    with TestClient(app) as client:
        for w, st in (("pi-unhealthy", "unhealthy"), ("pi-rejected", "rejected")):
            r = client.put(
                f"/workers/{w}/status",
                json={
                    "status": st,
                    "phase": "reason_execute",
                    "error_summary": "old error",
                    "cooldown_until": "2020-01-01T00:00:00Z",
                },
            )
            assert r.status_code == 200
        g = client.get("/workers/status")
        assert g.status_code == 200
        items = {item["worker"]: item for item in g.json()["items"]}
        assert items["pi-rejected"]["status"] == "healthy"
        assert items["pi-rejected"]["cooldown_until"] is None
        assert items["pi-rejected"]["error_summary"] == ""
        assert items["pi-unhealthy"]["status"] == "unhealthy"
        assert items["pi-unhealthy"]["cooldown_until"] is None
        assert items["pi-unhealthy"]["error_summary"] == "old error"
        ok = client.put("/workers/pi-unhealthy/status", json={"status": "healthy", "phase": "reason_execute"})
        assert ok.status_code == 200
        g2 = client.get("/workers/status")
        items2 = {item["worker"]: item for item in g2.json()["items"]}
        assert items2["pi-unhealthy"]["status"] == "healthy"
        assert items2["pi-unhealthy"]["error_summary"] == ""


def test_a14_frontend_ui_fixes_and_infra_blocked_present() -> None:
    from pathlib import Path as _P
    html = (_P(__file__).resolve().parents[1] / "src" / "cairn" / "server" / "static" / "index.html").read_text(encoding="utf-8")
    for marker in (
        "closeActiveModal()",
        "formatDurationMs(record.duration_ms)",
        "infra_blocked",
        "pause_reason",
        "updateBlockedIndicators",
        "toggleDesktopNotifications",
        "highlightYamlScalar",
        "#0369a1",
        "body.theme-dark .bg-orange-50",
        "body.theme-dark .bg-emerald-50",
        "sidePanelWidth: 380",
        "t('originPlaceholder')",
        "t('goalDefaultPlaceholder')",
        "this.showYamlModal",
        "this.closeDeleteModal()",
        r"body.theme-dark .bg-slate-50\/40",
        r"body.theme-dark .bg-violet-50\/70",
        "t('replay')",
    ):
        assert marker in html, f"missing UI marker: {marker}"


def test_a15_failed_does_not_report_worker_status_and_harmless_warning_falls_back_to_exit() -> None:
    from types import SimpleNamespace
    from unittest.mock import MagicMock
    from cairn.dispatcher.runtime.process import ProcessResult
    from cairn.dispatcher.tasks.common import post_execution_record

    client = MagicMock()
    client.create_execution_record.return_value = SimpleNamespace(ok=True, status_code=201)

    # 1. status="failed" must NOT report to worker_status
    post_execution_record(
        client=client,
        project_id="proj_001",
        intent_id="i001",
        worker="pi-main",
        phase="explore_execute",
        status="failed",
        started_at="2026-01-01T00:00:00Z",
        finished_at="2026-01-01T00:00:01Z",
        duration_ms=1000,
        result=ProcessResult(returncode=-9, stdout="", stderr="killed"),
        session_id=None,
    )
    client.create_execution_record.assert_called_once()
    client.report_worker_status.assert_not_called()

    # 2. status="unhealthy" with only harmless session warning -> error_summary is "exit=-9"
    client.reset_mock()
    client.create_execution_record.return_value = SimpleNamespace(ok=True, status_code=201)
    post_execution_record(
        client=client,
        project_id="proj_001",
        intent_id=None,
        worker="pi-main",
        phase="reason_execute",
        status="unhealthy",
        started_at="2026-01-01T00:00:00Z",
        finished_at="2026-01-01T00:00:01Z",
        duration_ms=1000,
        result=ProcessResult(
            returncode=-9,
            stdout="",
            stderr="Warning: No project session found with id \'abc-123\'\n",
        ),
        session_id="abc-123",
    )
    client.report_worker_status.assert_called_once()
    kw = client.report_worker_status.call_args.kwargs
    assert kw["error_summary"] == "exit=-9"
    assert "Warning: No project session found" not in kw["error_summary"]


def test_a15_legacy_failed_worker_status_auto_heals_after_60s(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(db, "_db_path", None)
    monkeypatch.setattr(db, "DEFAULT_DB", tmp_path / "test.db")
    db.configure(tmp_path / "test.db")
    with TestClient(app) as client:
        with db.get_conn() as conn:
            conn.execute(
                """
                INSERT INTO worker_status (worker, status, phase, error_summary, last_seen_at, cooldown_until, meta_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                ("pi-legacy", "failed", "reason_execute", "stale rc=-9", "2020-01-01T00:00:00Z", None, "{}"),
            )
        g = client.get("/workers/status")
        assert g.status_code == 200
        items = {item["worker"]: item for item in g.json()["items"]}
        assert items["pi-legacy"]["status"] == "healthy"
        assert items["pi-legacy"]["error_summary"] == ""
        assert items["pi-legacy"]["cooldown_until"] is None


def test_reload_healthcheck_unhealthy_not_auto_cleared_by_cooldown_expiry(tmp_path: Path, monkeypatch) -> None:
    from cairn.server import db
    from cairn.server.app import app
    from fastapi.testclient import TestClient
    from datetime import datetime, timedelta, timezone

    monkeypatch.setattr(db, "_db_path", None)
    db.configure(tmp_path / "ws_hc.db")
    client = TestClient(app)

    expired = (datetime.now(timezone.utc) - timedelta(seconds=120)).isoformat()
    r = client.put(
        "/workers/pi-reason-strong/status",
        json={
            "status": "unhealthy",
            "phase": "reload_healthcheck",
            "error_summary": '400: {"code":"unsupported_model"}',
            "cooldown_until": expired,
        },
    )
    assert r.status_code == 200

    res = client.get("/workers/status")
    assert res.status_code == 200
    items = {item["worker"]: item for item in res.json()["items"]}
    item = items["pi-reason-strong"]
    assert item["status"] == "unhealthy"
    assert "unsupported_model" in item["error_summary"]
