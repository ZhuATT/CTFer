from __future__ import annotations

import json
import pytest
import os
import threading
import time
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient

from cairn.dispatcher.config import DispatchConfig, RuntimeConfig, TasksConfig, WorkerConfig
from cairn.server.models import (
    Fact as FactSummary,
    Intent as IntentSummary,
    ProjectDetail,
    ProjectMeta,
)
from cairn.dispatcher.runtime.cancellation import TaskCancellation
from cairn.dispatcher.runtime.process import ProcessResult
from cairn.dispatcher.runtime.heartbeat import HeartbeatLease
from cairn.dispatcher.runtime.startup_healthcheck import run_startup_healthchecks
from cairn.dispatcher.tasks.common import build_workspace_index_appendix, compact_graph_yaml_for_worker
from cairn.dispatcher.flag_guard import classify_unhealthy_kind
from cairn.dispatcher.tasks.explore import run_explore_task
from cairn.dispatcher.tasks.reason import run_reason_task
from cairn.server import db
from cairn.server.app import app
from cairn.server.trace import resolve_project_workdir


def _setup_client(tmp_path: Path, monkeypatch) -> TestClient:
    db_path = tmp_path / "cairn.db"
    ws_root = tmp_path / "workspaces"
    ws_root.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("CAIRN_WORKSPACE_ROOT", str(ws_root))
    monkeypatch.setattr(db, "_db_path", None)
    db.configure(db_path)
    return TestClient(app)


# V3-8a: 模型配置大小写不匹配启动即报 [PROVIDER_CONFIG_ERROR]
def test_v3_8a_startup_healthcheck_catches_model_case_mismatch(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    agent_dir = tmp_path / ".pi" / "agent"
    agent_dir.mkdir(parents=True, exist_ok=True)
    (agent_dir / "models.json").write_text(
        json.dumps(
            {
                "providers": {
                    "zcode": {
                        "baseUrl": "http://127.0.0.1:6780/v1",
                        "api": "openai-completions",
                        "models": [{"id": "glm-5.4", "reasoning": True}],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    worker = WorkerConfig(
        name="pi-exec-strong",
        type="pi",
        task_types=["explore"],
        max_running=1,
        priority=0,
        env={
            "PI_PROVIDER": "zcode",
            "PI_MODEL": "GLM-5.4",
            "PI_THINKING": "medium",
        },
    )
    cfg = DispatchConfig(
        server="http://127.0.0.1:8080",
        execution_mode="local",
        workspace_root=str(tmp_path),
        workers=[worker],
        runtime=RuntimeConfig(max_workers=1, max_running_projects=1, max_project_workers=1, interval=1, healthcheck_timeout=5, prompt_group="ctf-web"),
        tasks=TasksConfig.model_validate({"bootstrap": {"timeout": 10, "conclude_timeout": 10}, "reason": {"timeout": 10, "max_intents": 2}, "explore": {"timeout": 10, "conclude_timeout": 10}}),
    )

    class _DummyExec:
        def create_startup_context(self) -> str:
            return "ctx"

        def remove_context(self, context_name: str, force: bool = False) -> None:
            pass

    results = run_startup_healthchecks(cfg, _DummyExec())  # type: ignore[arg-type]
    assert len(results) == 1
    assert results[0].ok is False
    assert results[0].stderr_preview.startswith("[PROVIDER_CONFIG_ERROR]")
    assert classify_unhealthy_kind(results[0].stderr_preview) == "config_error"


# V3-8b: reason_execute 自结题被 cancellation("completed") 中断时应记 success
def test_v3_8b_reason_self_complete_marks_success_not_cancelled(tmp_path: Path, monkeypatch) -> None:
    project_meta = ProjectMeta(
        id="proj_017",
        title="SecretPhotoGallery",
        origin="http://127.0.0.1",
        goal="find flag",
        status="active",
        created_at="2026-01-01T00:00:00Z",
        updated_at="2026-01-01T00:00:00Z",
    )
    initial_project = ProjectDetail(
        project=project_meta,
        facts=[
            FactSummary(id="origin", description="target"),
            FactSummary(id="f001", description="flag{ok_1234}"),
        ],
        intents=[],
        hints=[],
    )
    completed_project = ProjectDetail(
        project=project_meta.model_copy(update={"status": "completed"}),
        facts=initial_project.facts,
        intents=[
            IntentSummary(
                id="i009",
                from_=["f001"],
                to="goal",
                description="solved",
                creator="pi-reasoner",
                worker="pi-reasoner",
                created_at="2026-01-01T00:01:00Z",
                concluded_at="2026-01-01T00:01:00Z",
            )
        ],
        hints=[],
    )

    posted_records: list[dict] = []

    class _MockClient:
        def export_project_yaml(self, project_id: str) -> str:
            return "project:\n  id: proj_017\nfacts:\n  - id: f001\n"

        def get_project(self, project_id: str) -> ProjectDetail:
            return completed_project

        def post_execution_record(self, **kwargs):
            posted_records.append(kwargs)

        def release_reason(self, project_id: str, worker_name: str):
            return SimpleNamespace(ok=True, status_code=200, text="ok")

    class _MockRuntimeExec:
        def ensure_running(self, project_id: str, workdir=None) -> str:
            return f"ctx-{project_id}"

        def create_context(self, name: str, workdir=None) -> str:
            return name

        def remove_context(self, name: str, force: bool = False) -> None:
            pass

        def exec_command(self, context_name: str, argv: list[str], **kwargs) -> ProcessResult:
            return ProcessResult(returncode=0, stdout="", stderr="")

    class _MockDriver:
        def build_healthcheck(self, worker: WorkerConfig) -> list[str]:
            return ["echo", "ok"]

        def prepare_session(self) -> str:
            return "sess_v38b"

        def build_execute(self, worker: WorkerConfig, prompt: str, session: str):
            return SimpleNamespace(argv=["pi"], session=session, stdin=prompt)

        def extract_session(self, session: str, stderr: str) -> str:
            return session

    cancellation = TaskCancellation()

    def _fake_run_worker(*args, **kwargs):
        cancellation.cancel("completed")
        return ProcessResult(returncode=-15, stdout="", stderr="")

    monkeypatch.setattr(
        "cairn.dispatcher.tasks.reason.get_driver",
        lambda t: _MockDriver(),
    )
    monkeypatch.setattr(
        "cairn.dispatcher.tasks.reason.run_healthcheck",
        lambda *args, **kwargs: SimpleNamespace(result=ProcessResult(returncode=0, stdout="", stderr=""), duration_ms=1),
    )
    monkeypatch.setattr(
        "cairn.dispatcher.tasks.reason.run_worker_process",
        _fake_run_worker,
    )
    monkeypatch.setattr(
        "cairn.dispatcher.tasks.reason.post_execution_record",
        lambda **kwargs: posted_records.append(kwargs),
    )
    monkeypatch.setattr(
        "cairn.dispatcher.tasks.reason.HeartbeatLease",
        SimpleNamespace(
            for_reason=lambda *a, **kw: SimpleNamespace(
                start=lambda: None,
                stop=lambda: None,
                failure=None,
            )
        ),
    )

    worker = WorkerConfig(name="pi-reasoner", type="pi", task_types=["reason"], max_running=1, priority=0)
    cfg = DispatchConfig(
        server="http://127.0.0.1:8080",
        execution_mode="local",
        workspace_root=str(tmp_path),
        workers=[worker],
        runtime=RuntimeConfig(max_workers=1, max_running_projects=1, max_project_workers=1, interval=1, healthcheck_timeout=5, prompt_group="ctf-web", workdir=str(tmp_path)),
        tasks=TasksConfig.model_validate({"bootstrap": {"timeout": 10, "conclude_timeout": 10}, "reason": {"timeout": 10, "max_intents": 2}, "explore": {"timeout": 10, "conclude_timeout": 10}}),
    )
    outcome = run_reason_task(
        config=cfg,
        client=_MockClient(),  # type: ignore[arg-type]
        runtime_executor=_MockRuntimeExec(),  # type: ignore[arg-type]
        worker=worker,
        project=initial_project,
        export_yaml="project:\n  id: proj_017\nfacts:\n  - id: f001\n",
        cancellation=cancellation,
    )
    assert outcome == "success"
    assert posted_records and posted_records[-1]["status"] == "success"

    # Negative control: concurrent redundant explore cancelled with "completed" stays "cancelled"
    explore_cancel = TaskCancellation()
    explore_posted: list[dict] = []

    def _fake_explore_run(*args, **kwargs):
        explore_cancel.cancel("completed")
        return ProcessResult(returncode=-15, stdout="", stderr="")

    monkeypatch.setattr("cairn.dispatcher.tasks.explore.get_driver", lambda t: _MockDriver())
    monkeypatch.setattr(
        "cairn.dispatcher.tasks.explore.run_healthcheck",
        lambda *args, **kwargs: SimpleNamespace(result=ProcessResult(returncode=0, stdout="", stderr=""), duration_ms=1),
    )
    monkeypatch.setattr("cairn.dispatcher.tasks.explore._run_process", _fake_explore_run)
    monkeypatch.setattr(
        "cairn.dispatcher.tasks.explore.HeartbeatLease",
        SimpleNamespace(
            for_intent=lambda *a, **kw: SimpleNamespace(start=lambda: None, stop=lambda: None, failure=None)
        ),
    )
    monkeypatch.setattr(
        "cairn.dispatcher.tasks.explore.post_execution_record",
        lambda **kwargs: explore_posted.append(kwargs),
    )

    class _MockExploreClient(_MockClient):
        def release(self, project_id: str, intent_id: str, worker_name: str):
            return SimpleNamespace(ok=True, status_code=200, text="ok")

    intent = IntentSummary(
        id="i006",
        from_=["origin"],
        to=None,
        description="redundant branch",
        creator="pi-reasoner",
        worker="pi-exec",
        created_at="2026-01-01T00:00:00Z",
    )
    explore_worker = WorkerConfig(name="pi-exec", type="pi", task_types=["explore"], max_running=1, priority=0)
    explore_outcome = run_explore_task(
        config=cfg,
        client=_MockExploreClient(),  # type: ignore[arg-type]
        runtime_executor=_MockRuntimeExec(),  # type: ignore[arg-type]
        project=initial_project,
        export_yaml="project:\n  id: proj_017\nfacts:\n  - id: f001\n",
        intent=intent,
        worker=explore_worker,
        cancellation=explore_cancel,
    )
    assert explore_outcome == "cancelled"
    assert explore_posted and explore_posted[-1]["status"] == "cancelled"


# V3-8c: 服务端 /complete 统一执行 flag_guard
def test_v3_8c_server_complete_flag_guard(tmp_path: Path, monkeypatch) -> None:
    client = _setup_client(tmp_path, monkeypatch)

    r = client.post("/projects", json={"title": "c8c", "origin": "http://127.0.0.1", "goal": "flag"})
    assert r.status_code == 201
    pid = r.json()["project"]["id"]
    workdir = resolve_project_workdir(pid, r.json()["project"]["workdir"])
    out_dir = workdir / ".cairn-outputs"
    out_dir.mkdir(parents=True, exist_ok=True)
    real_flag = "CTF2{real_verified_flag_8899}"
    (out_dir / "observed-flags.jsonl").write_text(
        json.dumps({"ts": 123456, "tool": "bash", "flag": real_flag}) + "\n",
        encoding="utf-8",
    )

    # 1. 诱饵 Flag -> 422
    r1 = client.post(
        f"/projects/{pid}/complete",
        json={"from": ["origin"], "description": "found flag{fake_decoy_2026}", "worker": "reason"},
    )
    assert r1.status_code == 422
    assert "[FLAG_GUARD_REJECTED]" in r1.json()["detail"]
    assert client.get(f"/projects/{pid}").json()["project"]["status"] == "active"

    # 2. 未溯源 Flag -> 422
    r2 = client.post(
        f"/projects/{pid}/complete",
        json={"from": ["origin"], "description": "found CTF2{deadbeef12345678}", "worker": "reason"},
    )
    assert r2.status_code == 422
    assert "[FLAG_GUARD_REJECTED]" in r2.json()["detail"]
    assert client.get(f"/projects/{pid}").json()["project"]["status"] == "active"

    # 3. 已写入 observed-flags.jsonl 的真 Flag -> 200
    r3 = client.post(
        f"/projects/{pid}/complete",
        json={"from": ["origin"], "description": f"solved: {real_flag}", "worker": "reason"},
    )
    assert r3.status_code == 200
    assert client.get(f"/projects/{pid}").json()["project"]["status"] == "completed"

    # 4. 无 {...} 形态（如纯 32 位 MD5）-> 200 放行不误杀
    r_md5_proj = client.post("/projects", json={"title": "web4", "origin": "http://127.0.0.1", "goal": "md5"})
    pid2 = r_md5_proj.json()["project"]["id"]
    r4 = client.post(
        f"/projects/{pid2}/complete",
        json={"from": ["origin"], "description": "solved md5: d41d8cd98f00b204e9800998ecf8427e", "worker": "reason"},
    )
    assert r4.status_code == 200


# V3-8d: 心跳 409 优雅窗口 15s + 分层索引 + _ARTIFACT_FILE_RE 修复
def test_v3_8d_heartbeat_grace_and_workspace_index_and_artifact_re(tmp_path: Path) -> None:
    # 1. 心跳 409 后进程在 15s 窗口内自然退出，不被 kill
    killed = {"flag": False}

    class _SlowExitProc:
        def __init__(self) -> None:
            self._done = threading.Event()

        def kill(self) -> None:
            killed["flag"] = True

        def poll(self):
            return 0 if self._done.is_set() else None

    proc = _SlowExitProc()
    lease = HeartbeatLease(
        heartbeat=lambda: SimpleNamespace(ok=False, terminal=True, status_code=409, text="conflict"),
        interval=1,
        scope="intent:i001",
        worker_name="w1",
    )
    lease.attach_process(proc)
    lease._last_success_at = time.monotonic()

    t = threading.Thread(target=lambda: lease._fail(409, "conflict"), daemon=True)
    t.start()
    time.sleep(0.2)
    proc._done.set()
    lease._stop.set()
    t.join(timeout=2.0)
    assert killed["flag"] is False

    # 2. 分层 Workspace Index：20 个 filt*.html 不得挤掉根目录 gallery.html
    (tmp_path / "gallery.html").write_text("<html></html>", encoding="utf-8")
    work_dir = tmp_path / ".work" / "i002"
    work_dir.mkdir(parents=True, exist_ok=True)
    for idx in range(3, 23):
        p = work_dir / f"filt{idx}.html"
        p.write_text("x", encoding="utf-8")
        os.utime(p, (1000 + idx, 1000 + idx))
    # make gallery.html older than filt*.html to prove Tier 1 protects root files
    os.utime(tmp_path / "gallery.html", (500, 500))

    appendix = build_workspace_index_appendix(tmp_path, latest_intent_id="i002", max_chars=1000)
    assert "gallery.html" in appendix
    filt_lines = [line for line in appendix.splitlines() if "filt" in line]
    assert len(filt_lines) <= 3

    # 3. _ARTIFACT_FILE_RE 能完整匹配中文括号前与行尾文件，且必须触发 >360 字符折叠
    padding = "A" * 380
    yaml_text = f"""
project:
  id: proj_017
facts:
  - id: f001
    description: "【结论】已打通（见 exp.py）{padding} 并测试 pwn.elf"
  - id: f002
    description: "b"
  - id: f003
    description: "c"
  - id: f004
    description: "d"
  - id: f005
    description: "e"
"""
    compacted = compact_graph_yaml_for_worker(yaml_text)
    assert "[folded" in compacted
    assert "artifacts: exp.py, pwn.elf" in compacted


# V3-8e: /live-traces 透出 observed_flags + UI 顶栏与卡壳提示标记
def test_v3_8e_live_traces_observed_flags_and_ui_markers(tmp_path: Path, monkeypatch) -> None:
    client = _setup_client(tmp_path, monkeypatch)
    r = client.post("/projects", json={"title": "c8e", "origin": "http://127.0.0.1", "goal": "flag"})
    assert r.status_code == 201
    pid = r.json()["project"]["id"]
    workdir = resolve_project_workdir(pid, r.json()["project"]["workdir"])
    out_dir = workdir / ".cairn-outputs"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "observed-flags.jsonl").write_text(
        "\n".join(
            [
                json.dumps({"ts": 100, "tool": "bash", "flag": "flag{dup_111}"}),
                json.dumps({"ts": 200, "tool": "bash", "flag": "flag{dup_111}"}),
                json.dumps({"ts": 300, "tool": "read", "flag": "flag{second_222}"}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    resp = client.get(f"/projects/{pid}/live-traces")
    assert resp.status_code == 200
    data = resp.json()
    assert [item["flag"] for item in data["observed_flags"]] == ["flag{dup_111}", "flag{second_222}"]

    # Verify LiveTraceItem preserves error_count & last_error for C8-8 rule 3
    sess_dir = workdir / ".cairn-pi-sessions"
    sess_dir.mkdir(parents=True, exist_ok=True)
    sid = "sess_err_test_1"
    (sess_dir / f"{sid}.jsonl").write_text(
        "\n".join(
            [
                json.dumps({"type": "session", "timestamp": "2026-01-01T00:00:00Z"}),
                json.dumps({"message": {"role": "user", "content": "## Current Intent\n```\ni001\n```"}}),
                json.dumps({"message": {"role": "assistant", "stopReason": "error", "errorMessage": "429 rate limit", "content": []}}),
                json.dumps({"message": {"role": "assistant", "stopReason": "error", "errorMessage": "502 bad gateway", "content": []}}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO intents (id, project_id, to_fact_id, description, creator, worker, last_heartbeat_at, created_at) VALUES (?, ?, NULL, ?, ?, ?, ?, ?)",
            ("i001", pid, "test", "pi-reasoner", "pi-exec", "2026-01-01T00:00:05Z", "2026-01-01T00:00:00Z"),
        )
    resp2 = client.get(f"/projects/{pid}/live-traces")
    assert resp2.status_code == 200
    items2 = resp2.json()["items"]
    assert len(items2) == 1
    assert items2[0]["error_count"] == 2
    assert items2[0]["last_error"] == "502 bad gateway"

    html = Path("/home/user/a/Cairn/cairn/src/cairn/server/static/index.html").read_text(encoding="utf-8")
    for marker in (
        "⚡ 实时捕获候选 Flag",
        "copyObservedFlag(",
        "getLiveTraceStuckReason(",
        "LOOP_GUARD",
        "疑似卡壳",
        ':title="lt.last_error || \x27\x27"',
    ):
        assert marker in html
    assert ":title=\"lt.last_error || \"" not in html


# V3-8f: 多模型弹药库与 Provider 防撞 + 串行探活 + UI/YAML Delta 同步 + 手动重探
def test_v3_8f_provider_group_ammo_depot_and_controls(tmp_path: Path, monkeypatch) -> None:
    from cairn.dispatcher.models import RunningTask
    from cairn.dispatcher.scheduler.loop import DispatcherLoop
    from cairn.dispatcher.scheduler.worker_select import choose_worker

    client = _setup_client(tmp_path, monkeypatch)

    # 1. Server API: PATCH /workers/{worker}/enabled, POST /workers/{worker}/reprobe & Delta sync
    r1 = client.put(
        "/workers/w1/status",
        json={
            "status": "healthy",
            "phase": "startup_healthcheck",
            "meta": {"provider": "zcode", "provider_group": "zcode", "model": "GLM-5.3-Flash", "config_enabled": True},
        },
    )
    assert r1.status_code == 200
    assert r1.json()["meta"]["enabled"] is True

    # User disables w1 in UI
    r2 = client.patch("/workers/w1/enabled", json={"enabled": False})
    assert r2.status_code == 200
    assert r2.json()["meta"]["enabled"] is False

    # Dispatcher reports status again with same config_enabled=True -> UI disabled state must be preserved
    r3 = client.put(
        "/workers/w1/status",
        json={
            "status": "healthy",
            "phase": "explore",
            "meta": {"provider": "zcode", "provider_group": "zcode", "model": "GLM-5.3-Flash", "config_enabled": True},
        },
    )
    assert r3.status_code == 200
    assert r3.json()["meta"]["enabled"] is False

    # YAML explicitly changes config_enabled to False then back to True -> Delta overrides enabled
    r4 = client.put(
        "/workers/w1/status",
        json={
            "status": "healthy",
            "phase": "reload_healthcheck",
            "meta": {"provider": "zcode", "provider_group": "zcode", "model": "GLM-5.3-Flash", "config_enabled": False},
        },
    )
    assert r4.status_code == 200
    assert r4.json()["meta"]["enabled"] is False

    # Trigger manual reprobe
    r5 = client.post("/workers/w1/reprobe")
    assert r5.status_code == 200
    assert r5.json()["meta"]["probe_requested_at"]

    # 2. Config + DispatcherLoop: provider_group limit, disabled filter, provider_blocked cooldown, choose_worker spread
    cfg_path = tmp_path / "dispatch.yaml"
    cfg_path.write_text(
        json.dumps(
            {
                "server": "http://127.0.0.1:8080",
                "execution_mode": "local",
                "workspace_root": str(tmp_path),
                "runtime": {
                    "max_workers": 4,
                    "max_running_projects": 2,
                    "max_project_workers": 2,
                    "interval": 1,
                    "healthcheck_timeout": 5,
                    "prompt_group": "ctf-web",
                    "default_provider_max_running": 1,
                },
                "tasks": {
                    "bootstrap": {"timeout": 10, "conclude_timeout": 10},
                    "reason": {"timeout": 10, "max_intents": 2},
                    "explore": {"timeout": 10, "conclude_timeout": 10},
                },
                "workers": [
                    {
                        "name": "w1",
                        "type": "mock",
                        "task_types": ["explore"],
                        "max_running": 2,
                        "priority": 0,
                        "enabled": True,
                        "provider_group": "zcode",
                    },
                    {
                        "name": "w2",
                        "type": "mock",
                        "task_types": ["explore"],
                        "max_running": 2,
                        "priority": 0,
                        "enabled": False,
                        "provider_group": "zcode",
                    },
                    {
                        "name": "w3",
                        "type": "mock",
                        "task_types": ["explore"],
                        "max_running": 2,
                        "priority": 0,
                        "enabled": True,
                        "provider_group": "glm",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    loop = DispatcherLoop(cfg_path)
    try:
        # w2 is disabled -> never chosen
        sel0 = loop._select_worker("proj_1", "explore")
        assert sel0.worker is not None and sel0.worker.name in ("w1", "w3")
        assert "w2" in sel0.blocked_disabled

        # Simulate w1 running -> zcode provider_running=1 reaches default_provider_max_running=1 -> must route to w3
        fut = loop.task_executor.submit(lambda: "success")
        loop.futures[fut] = RunningTask("proj_1", "explore", "w1", TaskCancellation(), intent_id="i001")
        sel1 = loop._select_worker("proj_1", "explore")
        assert sel1.worker is not None and sel1.worker.name == "w3"
        fut.result()
        loop.futures.clear()

        # Simulate provider_blocked on zcode -> zcode cooled down, routes to w3
        loop._provider_unhealthy_until["zcode"] = time.time() + 30.0
        sel2 = loop._select_worker("proj_1", "explore")
        assert sel2.worker is not None and sel2.worker.name == "w3"

        # choose_worker spreads across providers when provider_running_counts differs
        ordered = choose_worker(
            [loop.config.workers[0], loop.config.workers[2]],
            {"w1": 0, "w3": 0},
            {"zcode": 1, "glm": 0},
        )
        assert ordered[0].name == "w3"
    finally:
        loop.close()


# V3-8g: 顶栏防出格 + GET /projects 透出 observed_flag + 统一浏览器提醒中心
def test_v3_8g_topbar_and_global_alerts(tmp_path: Path, monkeypatch) -> None:
    client = _setup_client(tmp_path, monkeypatch)
    workdir = tmp_path / "chal_g"
    (workdir / ".cairn-outputs").mkdir(parents=True, exist_ok=True)
    res = client.post(
        "/projects",
        json={"title": "AlertChal", "origin": "o", "goal": "g", "workdir": str(workdir)},
    )
    assert res.status_code == 201
    pid = res.json()["project"]["id"]

    # Write observed flag
    (workdir / ".cairn-outputs" / "observed-flags.jsonl").write_text(
        json.dumps({"flag": "flag{global_alert_777}", "ts": 123, "tool": "bash"}) + "\n",
        encoding="utf-8",
    )
    listed = client.get("/projects").json()
    target = next(p for p in listed if p["id"] == pid)
    assert target["observed_flag_count"] == 1
    assert target["latest_observed_flag"] == "flag{global_alert_777}"

    html = Path("/home/user/a/Cairn/cairn/src/cairn/server/static/index.html").read_text(encoding="utf-8")
    for marker in (
        "shrink-0 whitespace-nowrap",
        "notificationsEnabled",
        "sendAlert(",
        "processProjectListAlerts(",
        "processDetailIntentAlerts(",
        "groupedWorkerStatuses(",
        "toggleWorkerEnabled(",
        "reprobeWorker(",
        "Workers ·",
    ):
        assert marker in html


# V3-8j: CairnClient 控制面禁用环境代理 (session.trust_env = False)
def test_v3_8j_cairn_client_trust_env_false(monkeypatch) -> None:
    import http.server
    import threading
    from cairn.dispatcher.protocol.client import CairnClient

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b"[]")

        def log_message(self, format, *args):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
        monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")
        monkeypatch.setenv("http_proxy", "http://127.0.0.1:1")
        monkeypatch.setenv("https_proxy", "http://127.0.0.1:1")
        monkeypatch.delenv("NO_PROXY", raising=False)
        monkeypatch.delenv("no_proxy", raising=False)

        c = CairnClient(f"http://127.0.0.1:{port}", timeout=3.0)
        try:
            sess = c._session()
            assert sess.trust_env is False
            assert c.list_projects() == []
        finally:
            c.close()
    finally:
        srv.shutdown()
        srv.server_close()

    run_ctf = Path("/home/user/a/Cairn/scripts/run-ctf.sh").read_text(encoding="utf-8")
    assert "NO_PROXY=" in run_ctf and "127.0.0.1,localhost" in run_ctf


# V3-8k: infra_blocked 全链路闭环（block-infra API + bootstrap + reason 竞态）
def test_v3_8k_infra_blocked_full_loop(tmp_path: Path, monkeypatch) -> None:
    from cairn.dispatcher.tasks.bootstrap import run_bootstrap_task
    from cairn.dispatcher.runtime.heartbeat import HeartbeatFailure

    client = _setup_client(tmp_path, monkeypatch)
    workdir = tmp_path / "chal_k"
    workdir.mkdir(parents=True, exist_ok=True)
    res = client.post(
        "/projects",
        json={"title": "InfraChal", "origin": "http://127.0.0.1:59999", "goal": "find flag", "workdir": str(workdir)},
    )
    assert res.status_code == 201
    pid = res.json()["project"]["id"]

    # 1) Add human hint -> block-infra must reject with 422
    hres = client.post(f"/projects/{pid}/hints", json={"content": "check port 8080", "creator": "human"})
    assert hres.status_code == 201
    bres_reject = client.post(f"/projects/{pid}/block-infra", json={"reason": "target 502", "worker": "reason"})
    assert bres_reject.status_code == 422
    assert "INFRA_BLOCKED_REJECTED_PENDING_HINT" in bres_reject.text

    # 2) Consume hint by creating/concluding an intent -> block-infra succeeds with 200
    ires = client.post(
        f"/projects/{pid}/intents",
        json={"from": ["origin"], "description": "verify port 8080", "creator": "reason"},
    )
    assert ires.status_code == 201
    i001_id = ires.json()["id"]
    assert client.post(f"/projects/{pid}/intents/{i001_id}/heartbeat", json={"worker": "w1"}).status_code == 200
    assert client.post(
        f"/projects/{pid}/intents/{i001_id}/conclude",
        json={"worker": "w1", "description": "port 8080 also 502"},
    ).status_code == 200

    bres_ok = client.post(f"/projects/{pid}/block-infra", json={"reason": "target 502", "worker": "reason"})
    assert bres_ok.status_code == 200
    meta = bres_ok.json()
    assert meta["status"] == "stopped"
    assert meta["pause_reason"].startswith("infra_blocked:")

    # Resume back to active
    rres = client.put(f"/projects/{pid}/status", json={"status": "active"})
    assert rres.status_code == 200 and rres.json()["status"] == "active"

    # 3) Bootstrap infra_blocked (no pending human hint -> ("infra_blocked", ...))
    project_meta = ProjectMeta(
        id="proj_k_boot",
        title="BootInfra",
        origin="http://127.0.0.1:59999",
        goal="find flag",
        status="active",
        created_at="2026-01-01T00:00:00Z",
        updated_at="2026-01-01T00:00:00Z",
    )
    boot_proj = ProjectDetail(
        project=project_meta,
        facts=[FactSummary(id="origin", description="target")],
        intents=[],
        hints=[],
    )
    boot_intent = IntentSummary(
        id="i001",
        from_=["origin"],
        to=None,
        description="bootstrap",
        creator="system",
        worker="w_boot",
        created_at="2026-01-01T00:00:00Z",
    )
    posted_boot: list[dict] = []
    released_boot: list[tuple] = []

    class _BootClient:
        def export_project_yaml(self, project_id: str) -> str:
            return "project:\n  id: proj_k_boot\n"

        def post_execution_record(self, **kwargs):
            posted_boot.append(kwargs)

        def release(self, project_id: str, intent_id: str, worker_name: str):
            released_boot.append((project_id, intent_id, worker_name))
            return SimpleNamespace(ok=True, status_code=200, text="ok")

    class _MockRuntimeExec:
        def ensure_running(self, project_id: str, workdir=None) -> str:
            return f"ctx-{project_id}"

        def create_context(self, name: str, workdir=None) -> str:
            return name

        def remove_context(self, name: str, force: bool = False) -> None:
            pass

    class _MockDriver:
        def build_healthcheck(self, worker: WorkerConfig) -> list[str]:
            return ["echo", "ok"]

        def prepare_session(self) -> str:
            return "sess_boot"

        def build_execute(self, worker: WorkerConfig, prompt: str, session: str):
            return SimpleNamespace(argv=["pi"], session=session, stdin=prompt)

        def extract_session(self, session: str, stderr: str) -> str:
            return session

    monkeypatch.setattr("cairn.dispatcher.tasks.bootstrap.get_driver", lambda t: _MockDriver())
    monkeypatch.setattr(
        "cairn.dispatcher.tasks.bootstrap.run_healthcheck",
        lambda *a, **kw: SimpleNamespace(result=ProcessResult(returncode=0, stdout="", stderr=""), duration_ms=1),
    )
    monkeypatch.setattr(
        "cairn.dispatcher.tasks.bootstrap.run_worker_process",
        lambda *a, **kw: ProcessResult(
            returncode=0,
            stdout=json.dumps({"accepted": False, "reason": "infra_blocked: target unreachable"}),
            stderr="",
        ),
    )
    monkeypatch.setattr(
        "cairn.dispatcher.tasks.bootstrap.HeartbeatLease",
        SimpleNamespace(for_intent=lambda *a, **kw: SimpleNamespace(start=lambda: None, stop=lambda: None, failure=None)),
    )
    monkeypatch.setattr(
        "cairn.dispatcher.tasks.bootstrap.post_execution_record",
        lambda **kwargs: posted_boot.append(kwargs),
    )

    boot_worker = WorkerConfig(name="w_boot", type="pi", task_types=["bootstrap"], max_running=1, priority=0)
    cfg = DispatchConfig(
        server="http://127.0.0.1:8080",
        execution_mode="local",
        workspace_root=str(tmp_path),
        workers=[boot_worker],
        runtime=RuntimeConfig(max_workers=1, max_running_projects=1, max_project_workers=1, interval=1, healthcheck_timeout=5, prompt_group="ctf-web", workdir=str(tmp_path)),
        tasks=TasksConfig.model_validate({"bootstrap": {"timeout": 10, "conclude_timeout": 10}, "reason": {"timeout": 10, "max_intents": 2}, "explore": {"timeout": 10, "conclude_timeout": 10}}),
    )
    out = run_bootstrap_task(
        config=cfg,
        client=_BootClient(),  # type: ignore[arg-type]
        runtime_executor=_MockRuntimeExec(),  # type: ignore[arg-type]
        project=boot_proj,
        intent=boot_intent,
        worker=boot_worker,
        cancellation=TaskCancellation(),
    )
    assert out == ("infra_blocked", "infra_blocked: target unreachable")
    assert posted_boot and posted_boot[-1]["status"] == "infra_blocked"
    assert released_boot == [("proj_k_boot", "i001", "w_boot")]

    # 4) Reason task stopped via block_infra tool + heartbeat 403 -> ("infra_blocked", ...)
    stopped_infra_proj = ProjectDetail(
        project=project_meta.model_copy(update={"status": "stopped", "pause_reason": "infra_blocked: confirmed 502"}),
        facts=boot_proj.facts,
        intents=[],
        hints=[],
    )
    posted_reason: list[dict] = []

    class _ReasonClient:
        def export_project_yaml(self, project_id: str) -> str:
            return "project:\n  id: proj_k_boot\n"

        def get_project(self, project_id: str) -> ProjectDetail:
            return stopped_infra_proj

        def release_reason(self, project_id: str, worker_name: str):
            return SimpleNamespace(ok=True, status_code=200, text="ok")

    monkeypatch.setattr("cairn.dispatcher.tasks.reason.get_driver", lambda t: _MockDriver())
    monkeypatch.setattr(
        "cairn.dispatcher.tasks.reason.run_healthcheck",
        lambda *a, **kw: SimpleNamespace(result=ProcessResult(returncode=0, stdout="", stderr=""), duration_ms=1),
    )
    monkeypatch.setattr(
        "cairn.dispatcher.tasks.reason.run_worker_process",
        lambda *a, **kw: ProcessResult(returncode=0, stdout="", stderr=""),
    )
    monkeypatch.setattr(
        "cairn.dispatcher.tasks.reason.post_execution_record",
        lambda **kwargs: posted_reason.append(kwargs),
    )
    monkeypatch.setattr(
        "cairn.dispatcher.tasks.reason.HeartbeatLease",
        SimpleNamespace(
            for_reason=lambda *a, **kw: SimpleNamespace(
                start=lambda: None,
                stop=lambda: None,
                failure=HeartbeatFailure(403, "Project is stopped"),
            )
        ),
    )

    r_worker = WorkerConfig(name="pi-reasoner", type="pi", task_types=["reason"], max_running=1, priority=0)
    r_out = run_reason_task(
        config=cfg,
        client=_ReasonClient(),  # type: ignore[arg-type]
        runtime_executor=_MockRuntimeExec(),  # type: ignore[arg-type]
        worker=r_worker,
        project=boot_proj,
        export_yaml="project:\n  id: proj_k_boot\n",
        cancellation=TaskCancellation(),
    )
    assert r_out == ("infra_blocked", "infra_blocked: confirmed 502")
    assert posted_reason and posted_reason[-1]["status"] == "infra_blocked"


# V3-8m: 人工停机/完结触发心跳 403 归类为 cancelled（不惩罚冷却无辜 Worker）
def test_v3_8m_heartbeat_403_stopped_returns_cancelled(tmp_path: Path, monkeypatch) -> None:
    from cairn.dispatcher.runtime.heartbeat import HeartbeatFailure

    project_meta = ProjectMeta(
        id="proj_m",
        title="ManualStop",
        origin="http://127.0.0.1",
        goal="find flag",
        status="active",
        created_at="2026-01-01T00:00:00Z",
        updated_at="2026-01-01T00:00:00Z",
    )
    initial_project = ProjectDetail(
        project=project_meta,
        facts=[FactSummary(id="origin", description="target")],
        intents=[],
        hints=[],
    )
    stopped_project = ProjectDetail(
        project=project_meta.model_copy(update={"status": "stopped", "pause_reason": None}),
        facts=initial_project.facts,
        intents=[],
        hints=[],
    )

    explore_posted: list[dict] = []

    class _MockClient:
        def get_project(self, project_id: str) -> ProjectDetail:
            return stopped_project

        def release(self, project_id: str, intent_id: str, worker_name: str):
            return SimpleNamespace(ok=True, status_code=200, text="ok")

    class _MockRuntimeExec:
        def ensure_running(self, project_id: str, workdir=None) -> str:
            return f"ctx-{project_id}"

        def create_context(self, name: str, workdir=None) -> str:
            return name

        def remove_context(self, name: str, force: bool = False) -> None:
            pass

    class _MockDriver:
        def build_healthcheck(self, worker: WorkerConfig) -> list[str]:
            return ["echo", "ok"]

        def prepare_session(self) -> str:
            return "sess_m"

        def build_execute(self, worker: WorkerConfig, prompt: str, session: str):
            return SimpleNamespace(argv=["pi"], session=session, stdin=prompt)

        def extract_session(self, session: str, stderr: str) -> str:
            return session

    monkeypatch.setattr("cairn.dispatcher.tasks.explore.get_driver", lambda t: _MockDriver())
    monkeypatch.setattr(
        "cairn.dispatcher.tasks.explore.run_healthcheck",
        lambda *a, **kw: SimpleNamespace(result=ProcessResult(returncode=0, stdout="", stderr=""), duration_ms=1),
    )
    monkeypatch.setattr(
        "cairn.dispatcher.tasks.explore._run_process",
        lambda *a, **kw: ProcessResult(returncode=-9, stdout="", stderr=""),
    )
    monkeypatch.setattr(
        "cairn.dispatcher.tasks.explore.HeartbeatLease",
        SimpleNamespace(
            for_intent=lambda *a, **kw: SimpleNamespace(
                start=lambda: None,
                stop=lambda: None,
                failure=HeartbeatFailure(403, "Project is stopped"),
            )
        ),
    )
    monkeypatch.setattr(
        "cairn.dispatcher.tasks.explore.post_execution_record",
        lambda **kwargs: explore_posted.append(kwargs),
    )

    explore_worker = WorkerConfig(name="pi-exec-strong", type="pi", task_types=["explore"], max_running=1, priority=0)
    cfg = DispatchConfig(
        server="http://127.0.0.1:8080",
        execution_mode="local",
        workspace_root=str(tmp_path),
        workers=[explore_worker],
        runtime=RuntimeConfig(max_workers=1, max_running_projects=1, max_project_workers=1, interval=1, healthcheck_timeout=5, prompt_group="ctf-web", workdir=str(tmp_path)),
        tasks=TasksConfig.model_validate({"bootstrap": {"timeout": 10, "conclude_timeout": 10}, "reason": {"timeout": 10, "max_intents": 2}, "explore": {"timeout": 10, "conclude_timeout": 10}}),
    )
    intent = IntentSummary(
        id="i002",
        from_=["origin"],
        to=None,
        description="test",
        creator="pi-reasoner",
        worker="pi-exec-strong",
        created_at="2026-01-01T00:00:00Z",
    )
    outcome = run_explore_task(
        config=cfg,
        client=_MockClient(),  # type: ignore[arg-type]
        runtime_executor=_MockRuntimeExec(),  # type: ignore[arg-type]
        project=initial_project,
        export_yaml="project:\n  id: proj_m\n",
        intent=intent,
        worker=explore_worker,
        cancellation=TaskCancellation(),
    )
    assert outcome == "cancelled"
    assert explore_posted and explore_posted[-1]["status"] == "cancelled"


# V3-8o: 中途失联 Fail-Fast 与 reason 二选一收敛规则校验
def test_v3_8o_prompt_fail_fast_and_convergence() -> None:
    base = Path("/home/user/a/Cairn/cairn/src/cairn/dispatcher/prompts/ctf-web")
    boot = (base / "bootstrap.md").read_text(encoding="utf-8")
    expl = (base / "explore.md").read_text(encoding="utf-8")
    reas = (base / "reason.md").read_text(encoding="utf-8")

    for name, content in (("bootstrap", boot), ("explore", expl)):
        assert "运行中途失联" in content, f"{name} missing mid-run disconnect rule"
        assert "严禁循环 `sleep` 或长轮询" in content, f"{name} missing no-long-poll rule"
        assert "稳定拿到真 Flag" in content, f"{name} missing existing-flag shortcut"

    assert "严禁在 `create_intent` 中指示 Worker 长时间轮询等待目标恢复" in reas
    assert "complete_project" in reas and "block_infra" in reas
    assert "严格二选一" in reas

    # No platform name or HTTP status code hardcoding in prompts
    for name, content in (("bootstrap", boot), ("explore", expl), ("reason", reas)):
        for forbidden in ("502", "503", "504", "ctfd", "gzctf", "nssctf"):
            assert forbidden not in content.lower(), f"{name} contains hardcoded {forbidden}"


# Tab title alerts + completed 项目不漏 Flag 摘要
def test_tab_title_and_completed_flag_summary(tmp_path: Path, monkeypatch) -> None:
    client = _setup_client(tmp_path, monkeypatch)
    workdir = tmp_path / "chal_p"
    (workdir / ".cairn-outputs").mkdir(parents=True, exist_ok=True)
    res = client.post(
        "/projects",
        json={"title": "TabAlertChal", "origin": "o", "goal": "g", "workdir": str(workdir)},
    )
    assert res.status_code == 201
    pid = res.json()["project"]["id"]

    (workdir / ".cairn-outputs" / "observed-flags.jsonl").write_text(
        json.dumps({"flag": "flag{done_tab_alert_999}", "ts": 456, "tool": "bash"}) + "\n",
        encoding="utf-8",
    )
    comp = client.post(
        f"/projects/{pid}/complete",
        json={"from": ["origin"], "description": "solved flag{done_tab_alert_999}", "worker": "w1"},
    )
    assert comp.status_code == 200

    listed = client.get("/projects").json()
    target = next(item for item in listed if item["id"] == pid)
    assert target["status"] == "completed"
    assert target["observed_flag_count"] == 1
    assert target["latest_observed_flag"] == "flag{done_tab_alert_999}"

    html = Path("/home/user/a/Cairn/cairn/src/cairn/server/static/index.html").read_text(encoding="utf-8")
    for marker in (
        "updateDocumentTitle()",
        "clearUnreadTabAlerts()",
        "visibilitychange",
        "_unreadTabAlerts",
        "completed::",
    ):
        assert marker in html


# V3-8p: bwrap 默认遮蔽 /mnt (CAIRN_SANDBOX_MASK_MNT=1)，workdir 在 /mnt 下仅透出当前 workdir
def test_v3_8p_bwrap_mask_mnt(tmp_path: Path) -> None:
    import shutil
    import subprocess
    from cairn.dispatcher.runtime.local_process import _maybe_wrap_bwrap

    if shutil.which("bwrap") is None or not Path("/mnt").is_dir():
        pytest.skip("bwrap or /mnt unavailable")

    iso_root = tmp_path / "ctfwork"
    wd = iso_root / "chal_1"
    wd.mkdir(parents=True)

    # 1. 默认 CAIRN_SANDBOX_MASK_MNT=1 追加 --tmpfs /mnt，且不 bind /mnt 下其他目录
    wrapped = _maybe_wrap_bwrap(
        ["ls", "/mnt"],
        wd,
        {"CAIRN_SANDBOX_BWRAP": "1", "CAIRN_ISOLATE_ROOTS": str(iso_root)},
    )
    assert wrapped[0] == "bwrap"
    assert "--tmpfs" in wrapped
    mnt_idx = [i for i, tok in enumerate(wrapped) if tok == "--tmpfs" and i + 1 < len(wrapped) and wrapped[i + 1] == "/mnt"]
    assert len(mnt_idx) == 1, f"expected --tmpfs /mnt in {wrapped}"
    # 实机沙箱运行：/mnt 下仅允许 wsl（若宿主机存在 /mnt/wsl），严禁暴露 Windows 盘符
    proc = subprocess.run(wrapped, capture_output=True, text=True, timeout=15)
    assert proc.returncode == 0
    entries = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    expected_entries = ["wsl"] if Path("/mnt/wsl").is_dir() else []
    assert entries == expected_entries, f"expected {expected_entries} in sandbox /mnt, got: {entries!r}"

    # 2. CAIRN_SANDBOX_MASK_MNT=0 可显式关闭 /mnt 遮蔽
    unmasked = _maybe_wrap_bwrap(
        ["ls", "/mnt"],
        wd,
        {"CAIRN_SANDBOX_BWRAP": "1", "CAIRN_ISOLATE_ROOTS": str(iso_root), "CAIRN_SANDBOX_MASK_MNT": "0"},
    )
    mnt_idx_off = [i for i, tok in enumerate(unmasked) if tok == "--tmpfs" and i + 1 < len(unmasked) and unmasked[i + 1] == "/mnt"]
    assert len(mnt_idx_off) == 0

    # 3. 若 workdir 本身位于 /mnt 下，追加 --tmpfs /mnt 后仅 --bind 该 workdir
    mnt_entries = [e for e in Path("/mnt").iterdir() if e.is_dir() and e.name != "wsl"]
    if mnt_entries:
        mnt_wd = mnt_entries[0]
        wrapped_mnt = _maybe_wrap_bwrap(
            ["ls", "/mnt"],
            mnt_wd,
            {"CAIRN_SANDBOX_BWRAP": "1", "CAIRN_ISOLATE_ROOTS": str(iso_root)},
        )
        assert "--tmpfs" in wrapped_mnt and "/mnt" in wrapped_mnt
        bind_pairs = [
            (wrapped_mnt[i + 1], wrapped_mnt[i + 2])
            for i, tok in enumerate(wrapped_mnt)
            if tok == "--bind" and i + 2 < len(wrapped_mnt)
        ]
        assert (str(mnt_wd.resolve()), str(mnt_wd.resolve())) in bind_pairs


# V3-8q: bwrap 保留 /mnt/wsl 以保证沙箱内 /etc/resolv.conf 与 DNS 正常工作
def test_v3_8q_bwrap_preserves_mnt_wsl(tmp_path: Path) -> None:
    import shutil
    import subprocess
    from cairn.dispatcher.runtime.local_process import _maybe_wrap_bwrap

    if shutil.which("bwrap") is None or not Path("/mnt/wsl").is_dir():
        pytest.skip("bwrap or /mnt/wsl unavailable")

    iso_root = tmp_path / "ctfwork"
    wd = iso_root / "chal_dns"
    wd.mkdir(parents=True)

    wrapped = _maybe_wrap_bwrap(
        ["sh", "-c", "test -r /etc/resolv.conf && grep -q nameserver /etc/resolv.conf && ls -A /mnt"],
        wd,
        {"CAIRN_SANDBOX_BWRAP": "1", "CAIRN_ISOLATE_ROOTS": str(iso_root)},
    )
    ro_pairs = [
        (wrapped[i + 1], wrapped[i + 2])
        for i, tok in enumerate(wrapped)
        if tok == "--ro-bind" and i + 2 < len(wrapped)
    ]
    assert ("/mnt/wsl", "/mnt/wsl") in ro_pairs, f"expected --ro-bind /mnt/wsl in {wrapped}"

    proc = subprocess.run(wrapped, capture_output=True, text=True, timeout=15)
    assert proc.returncode == 0, f"sandbox dns/resolv.conf check failed: stderr={proc.stderr!r}"
    entries = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    assert entries == ["wsl"], f"expected only ['wsl'] in /mnt, got {entries!r}"


# V3-8t: bootstrap Handoff 卡片加载/落盘 + analyze-runs.py 统计 [LOOP_GUARD_BLOCK]
def test_v3_8t_bootstrap_handoff_and_analyze_runs(tmp_path: Path) -> None:
    import json
    import subprocess
    from unittest.mock import MagicMock, patch
    from cairn.dispatcher.config import DispatchConfig
    from cairn.dispatcher.runtime.cancellation import TaskCancellation
    from cairn.dispatcher.runtime.process import ProcessResult
    from cairn.dispatcher.tasks.bootstrap import run_bootstrap_task
    from cairn.dispatcher.tasks.common import load_handoff_card
    from cairn.server.models import Fact, Intent, ProjectDetail, ProjectMeta

    ws = tmp_path / "ws"
    ws.mkdir()
    sess_dir = ws / ".cairn-pi-sessions"
    sess_dir.mkdir()
    sess_id = "boot-sess-001"
    (sess_dir / f"2026-01-01_{sess_id}.jsonl").write_text(
        json.dumps({
            "type": "message",
            "message": {
                "role": "assistant",
                "content": [
                    {"type": "toolCall", "id": "c1", "name": "bash", "arguments": {"command": "curl -s http://target/"}},
                    {"type": "toolCall", "id": "c2", "name": "bash", "arguments": {"command": "curl -s http://target/login"}},
                    {"type": "toolCall", "id": "c2", "name": "bash", "arguments": {"command": "curl -s http://target/login"}},
                    {"type": "text", "text": "Discovered login form at /login"},
                ],
            },
        }) + "\n",
        encoding="utf-8",
    )

    cfg = DispatchConfig.model_validate({
        "server": "http://127.0.0.1:8080",
        "execution_mode": "local",
        "workspace_root": str(tmp_path),
        "runtime": {"interval": 1, "healthcheck_timeout": 5, "prompt_group": "default", "max_workers": 2, "max_running_projects": 2, "max_project_workers": 2},
        "tasks": {"bootstrap": {"timeout": 30, "conclude_timeout": 15}, "reason": {"timeout": 60, "max_intents": 2}, "explore": {"timeout": 30, "conclude_timeout": 15}},
        "workers": [{"name": "pi-fast", "type": "pi", "tier": "standard", "env": {"PI_THINKING": "medium"}, "task_types": ["bootstrap"], "max_running": 1, "priority": 0}],
    })
    proj = ProjectDetail(
        project=ProjectMeta(id="p_boot", title="t", status="active", created_at="2026-12-10T00:00:00Z", workdir=str(ws)),
        facts=[Fact(id="origin", description="http://target"), Fact(id="goal", description="flag")],
        intents=[Intent(id="i001", **{"from": ["origin"]}, to=None, description="bootstrap", creator="human", created_at="2026-12-10T00:00:00Z")],
        hints=[],
    )
    client = MagicMock()
    client.heartbeat.return_value = MagicMock(status_code=200, ok=True)
    runtime_exec = MagicMock()
    runtime_exec.ensure_running.return_value = str(ws)

    # 1. 第一轮 bootstrap 触发 OUTPUT_LIMIT (unhealthy) -> 必须落盘 handoff-i001.md
    with patch("cairn.dispatcher.tasks.bootstrap.run_healthcheck") as mock_hc, \
         patch("cairn.dispatcher.tasks.bootstrap.run_worker_process") as mock_run, \
         patch("cairn.dispatcher.tasks.bootstrap.get_driver") as mock_drv:
        drv = MagicMock()
        drv.prepare_session.return_value = sess_id
        drv.build_healthcheck.return_value = ["true"]
        drv.build_execute.return_value = MagicMock(argv=["true"], session=sess_id, stdin=None)
        drv.extract_session.return_value = sess_id
        mock_drv.return_value = drv
        mock_hc.return_value = MagicMock(result=ProcessResult(returncode=0, stdout="", stderr=""), duration_ms=10)
        mock_run.return_value = ProcessResult(returncode=1, stdout="", stderr="429 Too Many Requests: rate limit exceeded")

        outcome = run_bootstrap_task(cfg, client, runtime_exec, proj, proj.intents[0], cfg.workers[0], TaskCancellation())
        assert outcome == "unhealthy"
        card = load_handoff_card(ws, "i001")
        assert sess_id in card and "last_complete_line" in card
        assert "curl -s http://target/" not in card

    # 2. 第二轮只注入恢复定位元数据，绝不注入历史命令摘要
    captured_prompts: list[str] = []
    with patch("cairn.dispatcher.tasks.bootstrap.run_healthcheck") as mock_hc, \
         patch("cairn.dispatcher.tasks.bootstrap.run_worker_process") as mock_run, \
         patch("cairn.dispatcher.tasks.bootstrap.get_driver") as mock_drv:
        drv = MagicMock()
        drv.prepare_session.return_value = "boot-sess-002"
        drv.build_healthcheck.return_value = ["true"]
        def _capture_exec(_w, prompt_text, sess):
            captured_prompts.append(prompt_text)
            return MagicMock(argv=["true"], session=sess, stdin=None)
        drv.build_execute.side_effect = _capture_exec
        drv.extract_session.return_value = "boot-sess-002"
        mock_drv.return_value = drv
        mock_hc.return_value = MagicMock(result=ProcessResult(returncode=0, stdout="", stderr=""), duration_ms=10)
        mock_run.return_value = ProcessResult(returncode=0, stdout='{"handoff":"done"}', stderr="")

        run_bootstrap_task(cfg, client, runtime_exec, proj, proj.intents[0], cfg.workers[0], TaskCancellation())
        assert captured_prompts and "## Interrupted Attempt Recovery" in captured_prompts[0]
        assert sess_id in captured_prompts[0]
        assert "curl -s http://target/" not in captured_prompts[0]

    # 3. analyze-runs.py 准确统计 [LOOP_GUARD_BLOCK]
    ar_root = tmp_path / "ar_root"
    ar_ws = ar_root / "proj_lg"
    (ar_ws / ".cairn-pi-sessions").mkdir(parents=True)
    (ar_ws / ".cairn-pi-sessions" / "s1.jsonl").write_text("", encoding="utf-8")
    (ar_ws / ".cairn-outputs").mkdir(parents=True)
    (ar_ws / ".cairn-outputs" / "telemetry.jsonl").write_text(
        json.dumps({"tag": "[LOOP_GUARD_BLOCK]", "cmd": "curl http://a"}) + "\n",
        encoding="utf-8",
    )
    script = Path(__file__).resolve().parents[2] / "scripts" / "analyze-runs.py"
    ar_proc = subprocess.run(["python3", str(script), str(ar_ws)], capture_output=True, text=True, timeout=15)
    assert ar_proc.returncode == 0
    assert "LOOP_GUARD=1" in ar_proc.stdout, f"expected LOOP_GUARD=1 in {ar_proc.stdout!r}"



def test_v3_8t_bootstrap_healthcheck_and_execute_cancel_handoff(tmp_path: Path) -> None:
    import json
    from unittest.mock import MagicMock, patch
    from cairn.dispatcher.config import DispatchConfig
    from cairn.dispatcher.runtime.cancellation import TaskCancellation
    from cairn.dispatcher.runtime.process import ProcessResult
    from cairn.dispatcher.tasks.bootstrap import run_bootstrap_task
    from cairn.dispatcher.tasks.common import load_handoff_card
    from cairn.server.models import Fact, Intent, ProjectDetail, ProjectMeta

    ws = tmp_path / "ws_cancel"
    ws.mkdir()
    sess_dir = ws / ".cairn-pi-sessions"
    sess_dir.mkdir()
    sess_id = "boot-cancel-001"
    (sess_dir / f"2026-01-01_{sess_id}.jsonl").write_text(
        json.dumps({
            "type": "message",
            "message": {
                "role": "assistant",
                "content": [
                    {"type": "toolCall", "id": "c1", "name": "bash", "arguments": {"command": "curl -s http://target/health"}},
                    {"type": "toolCall", "id": "c2", "name": "bash", "arguments": {"command": "curl -s http://target/api"}},
                ],
            },
        }) + "\n",
        encoding="utf-8",
    )

    cfg = DispatchConfig.model_validate({
        "server": "http://127.0.0.1:8080",
        "execution_mode": "local",
        "workspace_root": str(tmp_path),
        "runtime": {"interval": 1, "healthcheck_timeout": 5, "prompt_group": "default", "max_workers": 2, "max_running_projects": 2, "max_project_workers": 2},
        "tasks": {"bootstrap": {"timeout": 30, "conclude_timeout": 15}, "reason": {"timeout": 60, "max_intents": 2}, "explore": {"timeout": 30, "conclude_timeout": 15}},
        "workers": [{"name": "pi-fast", "type": "pi", "tier": "standard", "env": {"PI_THINKING": "medium"}, "task_types": ["bootstrap"], "max_running": 1, "priority": 0}],
    })
    proj = ProjectDetail(
        project=ProjectMeta(id="p_boot_cancel", title="t", status="active", created_at="2026-12-10T00:00:00Z", workdir=str(ws)),
        facts=[Fact(id="origin", description="http://target"), Fact(id="goal", description="flag")],
        intents=[Intent(id="i001", **{"from": ["origin"]}, to=None, description="bootstrap", creator="human", created_at="2026-12-10T00:00:00Z")],
        hints=[],
    )
    client = MagicMock()
    client.heartbeat.return_value = MagicMock(status_code=200, ok=True)
    runtime_exec = MagicMock()
    runtime_exec.ensure_running.return_value = str(ws)

    # 1. healthcheck 阶段被取消 -> 返回 "cancelled"，绝不抛出 UnboundLocalError
    with patch("cairn.dispatcher.tasks.bootstrap.run_healthcheck") as mock_hc, \
         patch("cairn.dispatcher.tasks.bootstrap.get_driver") as mock_drv:
        drv = MagicMock()
        drv.build_healthcheck.return_value = ["true"]
        mock_drv.return_value = drv
        cancel_hc = TaskCancellation()
        cancel_hc.cancel("stopped")
        mock_hc.return_value = MagicMock(result=ProcessResult(returncode=1, stdout="", stderr="", cancelled=True), duration_ms=10)

        outcome_hc = run_bootstrap_task(cfg, client, runtime_exec, proj, proj.intents[0], cfg.workers[0], cancel_hc)
        assert outcome_hc == "cancelled"
        assert load_handoff_card(ws, "i001") == ""

    # 2. execute 阶段被取消 -> 返回 "cancelled" 并落盘 handoff-i001.md
    with patch("cairn.dispatcher.tasks.bootstrap.run_healthcheck") as mock_hc, \
         patch("cairn.dispatcher.tasks.bootstrap.run_worker_process") as mock_run, \
         patch("cairn.dispatcher.tasks.bootstrap.get_driver") as mock_drv:
        drv = MagicMock()
        drv.prepare_session.return_value = sess_id
        drv.build_healthcheck.return_value = ["true"]
        drv.build_execute.return_value = MagicMock(argv=["true"], session=sess_id, stdin=None)
        drv.extract_session.return_value = sess_id
        mock_drv.return_value = drv
        mock_hc.return_value = MagicMock(result=ProcessResult(returncode=0, stdout="", stderr=""), duration_ms=10)
        cancel_exec = TaskCancellation()
        def _run_and_cancel(*_args, **_kwargs):
            cancel_exec.cancel("stopped")
            return ProcessResult(returncode=1, stdout="", stderr="", cancelled=True)
        mock_run.side_effect = _run_and_cancel

        outcome_exec = run_bootstrap_task(cfg, client, runtime_exec, proj, proj.intents[0], cfg.workers[0], cancel_exec)
        assert outcome_exec == "cancelled"
        assert sess_id in load_handoff_card(ws, "i001")
        assert "curl -s http://target/health" not in load_handoff_card(ws, "i001")


# V3-8u: last-trace.md 自动落盘、<=2KB 裁剪、healthcheck session=None 安全退出、reason Workspace Index 指针
def test_v3_8u_last_trace_and_reason_handoff_index(tmp_path: Path) -> None:
    import json
    from unittest.mock import MagicMock, patch
    from cairn.dispatcher.config import DispatchConfig
    from cairn.dispatcher.runtime.cancellation import TaskCancellation
    from cairn.dispatcher.runtime.process import ProcessResult
    from cairn.dispatcher.tasks.bootstrap import run_bootstrap_task
    from cairn.dispatcher.tasks.common import build_workspace_index_appendix, write_last_trace_index
    from cairn.dispatcher.tasks.explore import run_explore_task
    from cairn.dispatcher.tasks.reason import run_reason_task
    from cairn.server.models import Fact, Intent, ProjectDetail, ProjectMeta

    ws = tmp_path / "ws_trace"
    ws.mkdir()
    sess_dir = ws / ".cairn-pi-sessions"
    sess_dir.mkdir()

    # 1. 构造长会话 (>65 步) 验证 write_last_trace_index <= 2048 bytes 且保留头部与尾部最新步骤
    long_sess = "long-sess-001"
    lines = []
    for idx in range(1, 68):
        lines.append(json.dumps({
            "type": "message",
            "timestamp": f"2026-12-10T00:{idx // 60:02d}:{idx % 60:02d}Z",
            "message": {
                "role": "assistant",
                "content": [
                    {"type": "toolCall", "id": f"tc_{idx}", "name": "bash", "arguments": {"command": f"curl -s http://target/step_{idx}/very_long_endpoint_path_to_test_truncation"}},
                ],
            },
        }))
        lines.append(json.dumps({
            "type": "message",
            "timestamp": f"2026-12-10T00:{idx // 60:02d}:{idx % 60:02d}.500Z",
            "message": {
                "role": "toolResult",
                "toolCallId": f"tc_{idx}",
                "toolName": "bash",
                "isError": (idx == 67),
                "content": [{"type": "text", "text": "ok"}],
            },
        }))
    (sess_dir / f"2026-01-01_{long_sess}.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")

    out_path = write_last_trace_index(ws, long_sess, intent_id="i005", phase="explore", outcome="timed_out")
    assert out_path is not None and out_path.is_file()
    raw_bytes = out_path.read_bytes()
    assert len(raw_bytes) <= 2048, f"last-trace.md exceeded 2048 bytes: {len(raw_bytes)}"
    trace_txt = raw_bytes.decode("utf-8")
    assert "# Last Trace (i005 / explore / timed_out" in trace_txt
    assert "earlier steps omitted" in trace_txt
    assert "step_67" in trace_txt

    # 2. healthcheck 阶段提前取消 (session=None) 不崩溃且不写空 trace；execute 正常完成写 last-trace.md
    cfg = DispatchConfig.model_validate({
        "server": "http://127.0.0.1:8080",
        "execution_mode": "local",
        "workspace_root": str(tmp_path),
        "runtime": {"interval": 1, "healthcheck_timeout": 5, "prompt_group": "default", "max_workers": 2, "max_running_projects": 2, "max_project_workers": 2},
        "tasks": {"bootstrap": {"timeout": 30, "conclude_timeout": 15}, "reason": {"timeout": 60, "max_intents": 2}, "explore": {"timeout": 30, "conclude_timeout": 15}},
        "workers": [{"name": "pi-fast", "type": "pi", "tier": "standard", "env": {"PI_THINKING": "medium"}, "task_types": ["bootstrap", "explore", "reason"], "max_running": 1, "priority": 0}],
    })
    proj = ProjectDetail(
        project=ProjectMeta(id="p_trace", title="t", status="active", created_at="2026-12-10T00:00:00Z", workdir=str(ws)),
        facts=[Fact(id="origin", description="http://target"), Fact(id="goal", description="flag")],
        intents=[
            Intent(id="i001", **{"from": ["origin"]}, to="f001", description="boot", creator="human", created_at="2026-12-10T00:00:00Z"),
            Intent(id="i005", **{"from": ["origin"]}, to=None, description="explore interrupted", creator="reason", created_at="2026-12-10T00:01:00Z"),
        ],
        hints=[],
    )
    client = MagicMock()
    client.heartbeat.return_value = MagicMock(status_code=200, ok=True)
    client.get_project.return_value = proj
    client.conclude.return_value = MagicMock(status_code=200, ok=True, json=lambda: {"fact": {"id": "f002"}})
    runtime_exec = MagicMock()
    runtime_exec.ensure_running.return_value = str(ws)

    # explore healthcheck cancel -> session=None, no exception
    with patch("cairn.dispatcher.tasks.explore.run_healthcheck") as mock_hc, \
         patch("cairn.dispatcher.tasks.explore.get_driver") as mock_drv:
        drv = MagicMock()
        drv.build_healthcheck.return_value = ["true"]
        mock_drv.return_value = drv
        c_hc = TaskCancellation()
        c_hc.cancel("stopped")
        mock_hc.return_value = MagicMock(result=ProcessResult(returncode=1, stdout="", stderr="", cancelled=True), duration_ms=5)
        assert run_explore_task(cfg, client, runtime_exec, proj, "facts: {}", proj.intents[1], cfg.workers[0], c_hc) == "cancelled"

    # explore execute normal completion -> overwrites last-trace.md with final_outcome=success
    (ws / ".cairn-outputs" / "handoff-i005.md").write_text("# Handoff for i005\nSECRET_HANDOFF_BODY_SHOULD_NOT_INLINE\n", encoding="utf-8")
    with patch("cairn.dispatcher.tasks.explore.run_healthcheck") as mock_hc, \
         patch("cairn.dispatcher.tasks.explore.run_worker_process") as mock_run, \
         patch("cairn.dispatcher.tasks.explore.get_driver") as mock_drv:
        drv = MagicMock()
        drv.prepare_session.return_value = long_sess
        drv.build_healthcheck.return_value = ["true"]
        drv.build_execute.return_value = MagicMock(argv=["true"], session=long_sess, stdin=None)
        drv.extract_session.return_value = long_sess
        mock_drv.return_value = drv
        mock_hc.return_value = MagicMock(result=ProcessResult(returncode=0, stdout="", stderr=""), duration_ms=5)
        mock_run.return_value = ProcessResult(returncode=0, stdout='{"accepted": true, "data": {"description": "ok"}}', stderr="")
        assert run_explore_task(cfg, client, runtime_exec, proj, "facts: {}", proj.intents[1], cfg.workers[0], TaskCancellation()) == "success"
        assert "explore / success" in (ws / ".cairn-outputs" / "last-trace.md").read_text(encoding="utf-8")

    # 3. reason Workspace Index 仅注入单行指针，不内联全文
    ws_idx = build_workspace_index_appendix(ws, latest_intent_id="i005", interrupted_handoff_id="i005")
    assert "handoff-i005" not in ws_idx  # successful Fact resolves the old interruption
    assert (ws / ".cairn-outputs/handoff-i005.md").read_text(encoding="utf-8").startswith("# Handoff")
    write_last_trace_index(ws, long_sess, intent_id="i005", phase="explore", outcome="timed_out")
    ws_idx = build_workspace_index_appendix(ws, latest_intent_id="i005", interrupted_handoff_id="i005")
    assert ".cairn-outputs/handoff-i005-" in ws_idx
    assert "[interrupted progress]" in ws_idx
    assert ".cairn-outputs/last-trace.md" in ws_idx
    assert "SECRET_HANDOFF_BODY_SHOULD_NOT_INLINE" not in ws_idx

    # 4. reason_task 自动识别未结 Fact 的 i005 handoff 并注入 prompt
    captured_reason_prompts: list[str] = []
    with patch("cairn.dispatcher.tasks.reason.run_healthcheck") as mock_hc, \
         patch("cairn.dispatcher.tasks.reason.run_worker_process") as mock_run, \
         patch("cairn.dispatcher.tasks.reason.get_driver") as mock_drv:
        drv = MagicMock()
        drv.prepare_session.return_value = "reason-sess-001"
        drv.build_healthcheck.return_value = ["true"]
        def _cap_reason(_w, prompt_text, sess):
            captured_reason_prompts.append(prompt_text)
            return MagicMock(argv=["true"], session=sess, stdin=None)
        drv.build_execute.side_effect = _cap_reason
        mock_drv.return_value = drv
        mock_hc.return_value = MagicMock(result=ProcessResult(returncode=0, stdout="", stderr=""), duration_ms=5)
        mock_run.return_value = ProcessResult(returncode=0, stdout='{"intents": []}', stderr="")
        run_reason_task(cfg, client, runtime_exec, proj, "facts: {}", cfg.workers[0], TaskCancellation())
        assert captured_reason_prompts
        assert ".cairn-outputs/handoff-i005-" in captured_reason_prompts[0]
        assert ".cairn-outputs/last-trace.md" in captured_reason_prompts[0]
        assert "SECRET_HANDOFF_BODY_SHOULD_NOT_INLINE" not in captured_reason_prompts[0]


def test_bootstrap_conclude_allows_handoff_key() -> None:
    import pytest
    from cairn.dispatcher.contracts import validate_bootstrap_conclude_payload

    assert validate_bootstrap_conclude_payload(
        {"accepted": True, "data": {"handoff": True, "fact": {"description": "verified"}}}
    ) == ("fact", "verified")
    assert validate_bootstrap_conclude_payload(
        {"handoff": True, "fact": {"description": "verified-unwrapped"}}
    ) == ("fact", "verified-unwrapped")
    with pytest.raises(ValueError, match="unexpected keys in conclude payload"):
        validate_bootstrap_conclude_payload(
            {"accepted": True, "data": {"foo": 1, "fact": {"description": "bad"}}}
        )


# V4-2: fixtures contain no target access; only the session reader is exercised.
def _v4_session(ws: Path, sid: str) -> Path:
    sd = ws / ".cairn-pi-sessions"
    sd.mkdir(parents=True, exist_ok=True)
    (ws / "artifact.txt").write_text("fixture", encoding="utf-8")
    rows = [
        {"type": "session", "id": sid},
        {"message": {"role": "assistant", "content": [{"type": "toolCall", "id": "call-a", "name": "bash", "arguments": {"command": "printf C8_COMMAND_SECRET"}}]}},
        {"message": {"role": "toolResult", "toolCallId": "call-a", "content": [{"type": "text", "text": "C8_OUTPUT_SECRET" + "完整" * 5000}] }},
        {"message": {"role": "assistant", "content": [{"type": "toolCall", "id": "call-b", "name": "write", "arguments": {"path": "artifact.txt", "content": "fixture"}}]}},
        {"message": {"role": "toolResult", "toolCallId": "call-b", "isError": False, "content": []}},
    ]
    path = sd / f"2026-01-01_{sid}.jsonl"
    path.write_text("\n".join(json.dumps(row, ensure_ascii=False) for row in rows) + '\n{"incomplete":', encoding="utf-8")
    return path


@pytest.mark.parametrize("outcome", ["cancelled", "failed", "timed_out", "unhealthy", "parse_failed", "output_limit"])
def test_v4_recovery_locates_full_records_without_inferred_summary(tmp_path: Path, outcome: str) -> None:
    from cairn.dispatcher.tasks.common import load_handoff_card, write_last_trace_index
    source = _v4_session(tmp_path, "session-a")
    assert write_last_trace_index(tmp_path, "session-a", intent_id="i001", phase="explore", outcome=outcome)
    card = load_handoff_card(tmp_path, "i001")
    assert "C8_COMMAND_SECRET" not in card and "C8_OUTPUT_SECRET" not in card
    data = json.loads(card.split("\n", 1)[1])
    assert data["session_id"] == "session-a" and data["outcome"] == outcome
    assert data["last_complete_line"] == 5 and data["artifacts"] == ["artifact.txt"]
    assert data["records"][0] == {"line": 2, "call_id": "call-a", "tool": "bash", "result_line": 3}
    lines = (tmp_path / data["session_path"]).read_text(encoding="utf-8").splitlines()
    assert "C8_COMMAND_SECRET" in lines[data["records"][0]["line"] - 1]
    assert "C8_OUTPUT_SECRET" in lines[data["records"][0]["result_line"] - 1]
    assert len(lines[2]) > 10000 and source.is_file()


@pytest.mark.parametrize("outcome", ["success", "complete", "rejected", "infra_blocked"])
def test_v4_normal_completion_has_no_recovery_card(tmp_path: Path, outcome: str) -> None:
    from cairn.dispatcher.tasks.common import load_handoff_card, write_last_trace_index
    _v4_session(tmp_path, "normal-session")
    assert write_last_trace_index(tmp_path, "normal-session", intent_id="i001", phase="bootstrap", outcome=outcome)
    assert load_handoff_card(tmp_path, "i001") == ""
    assert not list((tmp_path / ".cairn-outputs").glob("handoff-*.md"))


def test_v4_retries_legacy_and_success_preserve_history(tmp_path: Path) -> None:
    from cairn.dispatcher.tasks.common import load_handoff_card, write_last_trace_index, build_workspace_index_appendix
    out = tmp_path / ".cairn-outputs"
    out.mkdir()
    legacy = out / "handoff-i001.md"
    legacy.write_text("# Handoff for i001\nLEGACY_SECRET", encoding="utf-8")
    assert load_handoff_card(tmp_path, "i001") == ""
    assert "handoff-i001" not in build_workspace_index_appendix(tmp_path, interrupted_handoff_id="i001")
    _v4_session(tmp_path, "attempt-a")
    write_last_trace_index(tmp_path, "attempt-a", intent_id="i001", phase="bootstrap", outcome="failed")
    first = json.loads(load_handoff_card(tmp_path, "i001").split("\n", 1)[1])
    first_path = tmp_path / first["recovery_path"]
    first_bytes = first_path.read_bytes()
    _v4_session(tmp_path, "attempt-b")
    write_last_trace_index(tmp_path, "attempt-b", intent_id="i001", phase="bootstrap", outcome="cancelled")
    second = json.loads(load_handoff_card(tmp_path, "i001").split("\n", 1)[1])
    assert second["session_id"] == "attempt-b" and first["recovery_path"] != second["recovery_path"]
    assert first_path.read_bytes() == first_bytes
    assert "LEGACY_SECRET" in legacy.read_text(encoding="utf-8")
    # A committed conclusion resolves recovery even when its new session file is unavailable.
    write_last_trace_index(tmp_path, "successful-attempt", intent_id="i001", phase="bootstrap", outcome="success")
    assert load_handoff_card(tmp_path, "i001") == ""
    assert first_path.read_bytes() == first_bytes and legacy.read_text(encoding="utf-8").endswith("LEGACY_SECRET")


def test_v4_concurrent_intents_keep_session_specific_recovery(tmp_path: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from cairn.dispatcher.tasks.common import load_handoff_card, write_last_trace_index
    for sid in ["concurrent-one", "concurrent-two"]:
        _v4_session(tmp_path, sid)
    def write(item):
        intent, sid = item
        return write_last_trace_index(tmp_path, sid, intent_id=intent, phase="explore", outcome="failed")
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert all(pool.map(write, [("i001", "concurrent-one"), ("i002", "concurrent-two")]))
    for intent, sid in [("i001", "concurrent-one"), ("i002", "concurrent-two")]:
        data = json.loads(load_handoff_card(tmp_path, intent).split("\n", 1)[1])
        assert data["intent_id"] == intent and data["session_id"] == sid
    out = tmp_path / ".cairn-outputs"
    assert len(list(out.glob("trace-*.md"))) == 2
    assert (out / "last-trace.md").stat().st_size <= 2048
    assert not list(out.glob(".*.tmp"))


@pytest.mark.parametrize("missing", [None, "missing-session"])
def test_v4_missing_session_is_safe(tmp_path: Path, missing) -> None:
    from cairn.dispatcher.tasks.common import write_last_trace_index, load_handoff_card
    assert write_last_trace_index(tmp_path, missing, intent_id="i001", phase="explore", outcome="failed") is None
    assert load_handoff_card(tmp_path, "i001") == ""


def test_v4_recovery_write_failure_does_not_escape_or_leave_temps(tmp_path: Path, monkeypatch) -> None:
    from cairn.dispatcher.tasks import common
    _v4_session(tmp_path, "write-failure")
    def fail_replace(*args):
        raise OSError("controlled rename failure")
    monkeypatch.setattr(common.os, "replace", fail_replace)
    assert common.write_last_trace_index(tmp_path, "write-failure", intent_id="i001", phase="explore", outcome="failed") is None
    assert not list((tmp_path / ".cairn-outputs").glob(".*.tmp"))


def test_v4_recovery_rejects_cross_session_and_symlink(tmp_path: Path) -> None:
    from cairn.dispatcher.tasks.common import load_handoff_card, write_last_trace_index
    ws = tmp_path / "current"
    ws.mkdir()
    _v4_session(ws, "correct")
    write_last_trace_index(ws, "correct", intent_id="i001", phase="explore", outcome="failed")
    card = json.loads(load_handoff_card(ws, "i001").split("\n", 1)[1])
    path = ws / card["recovery_path"]
    card["session_id"] = "different"
    path.write_text("# Cairn Recovery Pointer v1\n" + json.dumps(card), encoding="utf-8")
    assert load_handoff_card(ws, "i001") == ""
    # A sibling project session must never become a pointer in this workspace.
    source = _v4_session(tmp_path / "sibling", "outside")
    (ws / ".cairn-pi-sessions" / "outside.jsonl").symlink_to(source)
    assert write_last_trace_index(ws, "outside", intent_id="i002", phase="explore", outcome="failed") is None
    assert load_handoff_card(ws, "i002") == ""


def test_v4_historical_handoff_fact_contract_preserves_description() -> None:
    from cairn.dispatcher.contracts import validate_bootstrap_conclude_payload
    description = ("空 key 校验\nHello ssti!\nHello 49!\n" + "受控证据描述" * 800)[:3839]
    assert len(description) == 3839
    payload = {"accepted": True, "data": {"handoff": True, "fact": {"description": description}}}
    assert validate_bootstrap_conclude_payload(payload) == ("fact", description)
