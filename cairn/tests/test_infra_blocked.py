from __future__ import annotations

from concurrent.futures import Future
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

from fastapi.testclient import TestClient

from cairn.dispatcher.config import DispatchConfig
from cairn.dispatcher.runtime.cancellation import TaskCancellation
from cairn.dispatcher.runtime.process import ProcessResult
from cairn.dispatcher.scheduler.loop import DispatcherLoop, RunningTask
from cairn.dispatcher.tasks import reason as reason_task
from cairn.server import db
from cairn.server.app import app
from cairn.server.models import Fact, Hint, ProjectDetail, ProjectMeta, ProjectSummary


def _make_config() -> DispatchConfig:
    return DispatchConfig.model_validate(
        {
            "server": "http://127.0.0.1:8080",
            "execution_mode": "local",
            "workspace_root": "/tmp/cairn-test-ws",
            "runtime": {"interval": 1, "healthcheck_timeout": 5, "prompt_group": "default", "max_workers": 2, "max_running_projects": 2, "max_project_workers": 2},
            "tasks": {
                "bootstrap": {"timeout": 30, "conclude_timeout": 15},
                "reason": {"timeout": 600, "max_intents": 2},
                "explore": {"timeout": 30, "conclude_timeout": 15},
            },
            "workers": [{"name": "pi-main", "type": "pi", "env": {}, "task_types": ["reason"], "max_running": 1, "priority": 0}],
        }
    )


def _make_project_detail(project_id: str = "proj_001", facts_n: int = 2, hints_n: int = 0) -> ProjectDetail:
    return ProjectDetail(
        project=ProjectMeta(id=project_id, title="t", status="active", created_at="2026-01-01T00:00:00Z"),
        facts=[Fact(id=f"f{i}", description="d") for i in range(facts_n)],
        intents=[],
        hints=[Hint(id=f"h{i}", content="c", creator="u", created_at="2026-01-01T00:00:00Z") for i in range(hints_n)],
    )


def test_a12_server_pause_reason_persistence_and_clear_on_resume(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(db, "_db_path", None)
    monkeypatch.setattr(db, "DEFAULT_DB", tmp_path / "test.db")
    db.configure(tmp_path / "test.db")
    with TestClient(app) as client:
        r = client.post("/projects", json={"title": "p1", "origin": "o", "goal": "g"})
        assert r.status_code == 201
        pid = r.json()["project"]["id"]

        s1 = client.put(f"/projects/{pid}/status", json={"status": "stopped", "pause_reason": "infra_blocked: target 404"})
        assert s1.status_code == 200
        assert s1.json()["pause_reason"] == "infra_blocked: target 404"

        lst = client.get("/projects").json()
        assert lst[0]["pause_reason"] == "infra_blocked: target 404"

        s2 = client.put(f"/projects/{pid}/status", json={"status": "active"})
        assert s2.status_code == 200
        assert s2.json()["pause_reason"] is None

        ex = client.post(
            f"/projects/{pid}/executions",
            json={
                "worker": "pi-main",
                "phase": "reason_execute",
                "status": "infra_blocked",
                "started_at": "2026-01-01T00:00:00Z",
                "finished_at": "2026-01-01T00:00:01Z",
                "duration_ms": 1000,
                "returncode": 0,
                "stdout": "{}",
                "stderr": "",
            },
        )
        assert ex.status_code == 201
        assert ex.json()["status"] == "infra_blocked"


def test_a12_reason_task_infra_blocked_skips_worker_status(monkeypatch) -> None:
    config = _make_config()
    project = _make_project_detail()
    client = MagicMock()
    client.create_execution_record.return_value = SimpleNamespace(ok=True, status_code=201)

    rt = MagicMock()
    rt.ensure_running.return_value = "ctx"
    monkeypatch.setattr(reason_task, "run_healthcheck", lambda *a, **kw: SimpleNamespace(
        result=ProcessResult(returncode=0, stdout="ok", stderr=""), duration_ms=10
    ))
    monkeypatch.setattr(reason_task, "run_worker_process", lambda *a, **kw: ProcessResult(
        returncode=0,
        stdout='{"accepted": false, "reason": "infra_blocked: target 404"}',
        stderr="",
    ))

    out = reason_task.run_reason_task(config, client, rt, project, "facts: []", config.workers[0], TaskCancellation())
    assert out == ("infra_blocked", "infra_blocked: target 404")
    client.report_worker_status.assert_not_called()
    rec_payload = client.create_execution_record.call_args[0][1]
    assert rec_payload["status"] == "infra_blocked"


def test_a12_loop_reap_race_guard_and_cleanup_skip(tmp_path: Path, monkeypatch) -> None:
    config = _make_config()
    monkeypatch.setattr(DispatchConfig, 'load', classmethod(lambda cls, path: config))
    cfg_file = tmp_path / 'd.yaml'
    cfg_file.write_text('server: http://127.0.0.1:8080', encoding='utf-8')
    client = MagicMock()
    rt = MagicMock()
    rt.context_name.side_effect = lambda pid: f"ctx-{pid}"
    rt.needs_stopped_cleanup.return_value = True

    loop = DispatcherLoop(cfg_file)
    loop.client = client
    loop.runtime_executor = rt

    # 1. Matching fact_count & hint_count -> auto-stop with pause_reason, no worker cooldown
    client.get_project.return_value = _make_project_detail("proj_001", facts_n=2, hints_n=0)
    f1: Future = Future()
    f1.set_result(("infra_blocked", "infra_blocked: target 404"))
    loop.futures[f1] = RunningTask("proj_001", "reason", "pi-main", TaskCancellation(), fact_count=2, hint_count=0)
    loop._reap_futures()
    client.stop_project.assert_called_once_with("proj_001", pause_reason="infra_blocked: target 404")
    assert "pi-main" not in loop.worker_unhealthy_until
    assert ("proj_001", "reason", "pi-main") not in loop.worker_rejected_until

    # 2. Race guard: new hint arrived during reason -> ignore stale infra_blocked
    client.stop_project.reset_mock()
    client.get_project.return_value = _make_project_detail("proj_002", facts_n=2, hints_n=1)
    f2: Future = Future()
    f2.set_result(("infra_blocked", "infra_blocked: target 404"))
    loop.futures[f2] = RunningTask("proj_002", "reason", "pi-main", TaskCancellation(), fact_count=2, hint_count=0)
    loop._reap_futures()
    client.stop_project.assert_not_called()

    # 3. _cleanup_stopped_contexts skips projects with pause_reason
    summaries = [
        ProjectSummary(
            id="proj_paused",
            title="p",
            status="stopped",
            created_at="2026-01-01T00:00:00Z",
            pause_reason="infra_blocked: target 404",
            fact_count=2,
            intent_count=0,
            working_intent_count=0,
            unclaimed_intent_count=0,
            hint_count=0,
        )
    ]
    loop._cleanup_stopped_contexts(summaries)
    rt.needs_stopped_cleanup.assert_not_called()

def test_a19_pending_human_hint_blocks_infra_blocked_and_appends_prompt(tmp_path: Path, monkeypatch) -> None:
    import json
    from cairn.dispatcher.tasks.common import build_runtime_hint_appendix, get_unconsumed_human_hints
    from cairn.server.models import Intent

    proj = ProjectDetail(
        project=ProjectMeta(id="proj_013", title="t", status="active", created_at="2026-12-07T14:00:00Z"),
        facts=[
            Fact(id="origin", description="http://old.host/"),
            Fact(id="goal", description="find flag"),
            Fact(id="f018", description="INFRA_BLOCKED: 502 Bad Gateway"),
        ],
        intents=[
            Intent(
                id="i018",
                **{"from": ["origin"]},
                to="f018",
                description="check old target",
                creator="pi-reason-strong",
                worker="pi-exec-fast",
                created_at="2026-12-07T15:02:00Z",
                concluded_at="2026-12-07T15:03:02Z",
            )
        ],
        hints=[
            Hint(
                id="h003",
                content="http://b9db6f1b.node.example/index，新的靶机地址，我刷新了",
                creator="Human",
                created_at="2026-12-07T15:04:52Z",
            )
        ],
    )

    pending = get_unconsumed_human_hints(proj)
    assert [h.id for h in pending] == ["h003"]
    appendix = build_runtime_hint_appendix(proj)
    assert "Pending Human Hints" in appendix
    assert "Active Target Override" in appendix
    assert "TARGET: http://b9db6f1b.node.example/index" in appendix

    cfg = _make_config()
    cfg.workspace_root = str(tmp_path)
    client = MagicMock()
    client.get_project.return_value = proj
    client.export_yaml.return_value = "project:\n  title: t\n"
    client.claim_reason.return_value = SimpleNamespace(ok=True, status_code=200, text="{}")
    client.create_execution_record.return_value = SimpleNamespace(ok=True, status_code=201, text="{}")

    rt = MagicMock()
    rt.ensure_running.return_value = "ctx"
    captured_prompts: list[str] = []

    monkeypatch.setattr(reason_task, "run_healthcheck", lambda *a, **kw: SimpleNamespace(
        result=ProcessResult(returncode=0, stdout="ok", stderr=""), duration_ms=10
    ))

    def fake_run_worker_process(rt_arg, context_name, worker_arg, argv, **kwargs):
        captured_prompts.append(kwargs.get("stdin_input") or argv[-1])
        return ProcessResult(
            returncode=0,
            stdout=json.dumps({"accepted": False, "reason": "infra_blocked: 502 on old host"}),
            stderr="",
        )

    monkeypatch.setattr(reason_task, "run_worker_process", fake_run_worker_process)
    outcome = reason_task.run_reason_task(cfg, client, rt, proj, "project:\n  title: t\n", cfg.workers[0], TaskCancellation())
    assert outcome == "failed"
    assert captured_prompts and "Pending Human Hints" in captured_prompts[0]
    assert "TARGET: http://b9db6f1b.node.example/index" in captured_prompts[0]
    client.stop_project.assert_not_called()
    calls = [c.args for c in client.create_execution_record.call_args_list]
    assert any(
        "INFRA_BLOCKED_REJECTED_PENDING_HINT" in (args[1].get("stderr") or "")
        and args[1].get("status") == "failed"
        for args in calls
    )


def test_a19_flag_guard_hint_does_not_block_infra_blocked_and_loop_allows_after_consumed(tmp_path: Path, monkeypatch) -> None:
    from cairn.dispatcher.tasks.common import get_unconsumed_human_hints
    from cairn.server.models import Intent

    proj_sys = ProjectDetail(
        project=ProjectMeta(id="proj_sys", title="t", status="active", created_at="2026-12-07T14:00:00Z"),
        facts=[Fact(id="origin", description="d"), Fact(id="f001", description="INFRA_BLOCKED")],
        intents=[
            Intent(
                id="i001",
                **{"from": ["origin"]},
                to="f001",
                description="d",
                creator="w",
                created_at="2026-12-07T15:00:00Z",
                concluded_at="2026-12-07T15:01:00Z",
            )
        ],
        hints=[
            Hint(id="h_sys", content="[FLAG_GUARD_REJECTED] fake flag", creator="flag_guard", created_at="2026-12-07T15:02:00Z")
        ],
    )
    assert get_unconsumed_human_hints(proj_sys) == []

    cfg = _make_config()
    monkeypatch.setattr(DispatchConfig, "load", classmethod(lambda cls, path: cfg))
    cfg_file = tmp_path / "d_a19.yaml"
    cfg_file.write_text("server: http://127.0.0.1:8080", encoding="utf-8")
    loop = DispatcherLoop(cfg_file)
    client = MagicMock()
    loop.client = client
    try:
        proj_pending = ProjectDetail(
            project=ProjectMeta(id="proj_p", title="t", status="active", created_at="2026-12-07T14:00:00Z"),
            facts=[Fact(id="origin", description="d"), Fact(id="f001", description="INFRA_BLOCKED")],
            intents=[
                Intent(
                    id="i001",
                    **{"from": ["origin"]},
                    to="f001",
                    description="d",
                    creator="w",
                    created_at="2026-12-07T15:00:00Z",
                    concluded_at="2026-12-07T15:01:00Z",
                )
            ],
            hints=[
                Hint(id="h001", content="http://new.host/", creator="Human", created_at="2026-12-07T15:02:00Z")
            ],
        )
        client.get_project.return_value = proj_pending
        f_pend: Future = Future()
        f_pend.set_result(("infra_blocked", "infra_blocked: stale"))
        loop.futures[f_pend] = RunningTask("proj_p", "reason", "pi-main", TaskCancellation(), fact_count=2, hint_count=1)
        loop._reap_futures()
        client.stop_project.assert_not_called()

        proj_consumed = ProjectDetail(
            project=ProjectMeta(id="proj_p", title="t", status="active", created_at="2026-12-07T14:00:00Z"),
            facts=[
                Fact(id="origin", description="d"),
                Fact(id="f001", description="INFRA_BLOCKED"),
                Fact(id="f002", description="INFRA_BLOCKED on new host"),
            ],
            intents=[
                Intent(
                    id="i001",
                    **{"from": ["origin"]},
                    to="f001",
                    description="d",
                    creator="w",
                    created_at="2026-12-07T15:00:00Z",
                    concluded_at="2026-12-07T15:01:00Z",
                ),
                Intent(
                    id="i002",
                    **{"from": ["f001"]},
                    to="f002",
                    description="check new host",
                    creator="w",
                    created_at="2026-12-07T15:03:00Z",
                    concluded_at="2026-12-07T15:12:00Z",
                ),
            ],
            hints=[
                Hint(id="h001", content="http://new.host/", creator="Human", created_at="2026-12-07T15:02:00Z")
            ],
        )
        client.get_project.return_value = proj_consumed
        f_ok: Future = Future()
        f_ok.set_result(("infra_blocked", "infra_blocked: new host also down"))
        loop.futures[f_ok] = RunningTask("proj_p", "reason", "pi-main", TaskCancellation(), fact_count=3, hint_count=1)
        loop._reap_futures()
        client.stop_project.assert_called_once_with("proj_p", pause_reason="infra_blocked: new host also down")
    finally:
        loop.close()


def test_a19_target_override_anti_false_positive_and_priority() -> None:
    from cairn.dispatcher.tasks.common import extract_active_target_override
    from cairn.server.models import Intent

    proj = ProjectDetail(
        project=ProjectMeta(id="proj_ref", title="t", status="active", created_at="2026-12-07T14:00:00Z"),
        facts=[Fact(id="origin", description="http://orig.host/"), Fact(id="f001", description="ok")],
        intents=[
            Intent(
                id="i001",
                **{"from": ["origin"]},
                to="f001",
                description="d",
                creator="w",
                created_at="2026-12-07T14:05:00Z",
                concluded_at="2026-12-07T15:00:00Z",
            )
        ],
        hints=[
            Hint(id="h_ref", content="See CVE writeup at https://github.com/example/advisory for details", creator="Human", created_at="2026-12-07T14:10:00Z"),
        ],
    )
    assert extract_active_target_override(proj) is None

    # 1. Explicit TARGET: in a single hint is extracted cleanly
    proj.hints.append(
        Hint(id="h_explicit", content="TARGET: http://old.example/", creator="Human", created_at="2026-12-07T14:20:00Z")
    )
    assert extract_active_target_override(proj) == "http://old.example/"

    # 2. Newer bare URL with Chinese punctuation/text overrides older explicit TARGET:
    proj.hints.append(
        Hint(id="h_bare", content="http://new.example/index，新的靶机地址", creator="Human", created_at="2026-12-07T15:05:00Z")
    )
    assert extract_active_target_override(proj) == "http://new.example/index"

    # 3. Exact DASCTF URL followed immediately by Chinese comma + text must strip Chinese suffix
    proj.hints.append(
        Hint(
            id="h_dasctf",
            content="http://b9db6f1b096a98c2d7d4e9ef.http-ctf2.dasctf.com/，新的靶机地址",
            creator="Human",
            created_at="2026-12-07T15:06:00Z",
        )
    )
    assert extract_active_target_override(proj) == "http://b9db6f1b096a98c2d7d4e9ef.http-ctf2.dasctf.com/"


def test_a19_export_yaml_includes_fact_created_at_and_prompts_valid(tmp_path: Path, monkeypatch) -> None:
    import yaml
    from cairn.dispatcher.config import validate_prompt_resources

    validate_prompt_resources("ctf-web")
    validate_prompt_resources("default")

    monkeypatch.setattr(db, "_db_path", None)
    db.configure(tmp_path / "export_a19.db")
    client = TestClient(app)

    r = client.post("/projects", json={"title": "t_exp", "origin": "http://127.0.0.1", "goal": "find flag"})
    assert r.status_code == 201
    pid = r.json()["project"]["id"]
    with db.get_conn() as conn:
        conn.execute("INSERT INTO facts (id, project_id, description) VALUES (?, ?, ?)", ("f001", pid, "fact 1"))
        conn.execute(
            "INSERT INTO intents (id, project_id, to_fact_id, description, creator, worker, created_at, concluded_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            ("i001", pid, "f001", "d", "w", "w", "2026-12-07T15:00:00+00:00", "2026-12-07T15:03:02+00:00"),
        )
    exp = client.get(f"/projects/{pid}/export")
    assert exp.status_code == 200
    data = yaml.safe_load(exp.text)
    facts_by_id = {f["id"]: f for f in data["facts"]}
    assert "created_at" not in facts_by_id["origin"]
    assert "created_at" not in facts_by_id["goal"]
    assert "created_at" in facts_by_id["f001"] and facts_by_id["f001"]["created_at"]
