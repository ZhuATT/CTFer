from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
import yaml

from cairn.dispatcher.config import DispatchConfig, WorkerConfig
from cairn.dispatcher.flag_guard import classify_provider_error, is_structural_noise_flag
from cairn.dispatcher.runtime.cancellation import TaskCancellation
from cairn.dispatcher.runtime.local_process import LocalProcess
from cairn.dispatcher.runtime.process import ProcessResult
from cairn.dispatcher.tasks import explore as explore_task
from cairn.dispatcher.tasks import reason as reason_task
from cairn.dispatcher.tasks.common import (
    compact_graph_yaml_for_worker,
    extract_handoff_card,
    load_handoff_card,
)
from cairn.dispatcher.workers.adapters.pi import PiDriver
from cairn.server import db
from cairn.server.models import Fact, Intent, ProjectDetail, ProjectMeta
from cairn.server.trace import collect_live_traces, parse_session_trace


def test_v3_0a_worker_path_isolation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_cairn_bin = tmp_path / "cairn" / ".venv" / "bin"
    fake_cairn_bin.mkdir(parents=True)
    cairn_py = fake_cairn_bin / "python3"
    cairn_py.write_text("#!/bin/sh\necho cairn\n", encoding="utf-8")
    cairn_py.chmod(0o755)

    fake_ctf_venv = tmp_path / "sapper-ctf" / ".venv"
    fake_ctf_bin = fake_ctf_venv / "bin"
    fake_ctf_bin.mkdir(parents=True)
    ctf_py = fake_ctf_bin / "python3"
    ctf_py.write_text("#!/bin/sh\necho ctf\n", encoding="utf-8")
    ctf_py.chmod(0o755)

    monkeypatch.setenv("PATH", f"{fake_cairn_bin}{os.pathsep}/usr/bin{os.pathsep}/bin")
    monkeypatch.setenv("CTF_VENV", str(fake_ctf_venv))

    proc = LocalProcess(
        ["/bin/sh", "-c", "command -v python3"],
        {},
        tmp_path,
    )
    proc.start()
    res = proc.communicate(timeout=5)
    assert res.returncode == 0
    assert res.stdout.strip() == str(ctf_py)


def test_v3_0b_clean_handoff_and_per_intent_isolation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    workdir = tmp_path / "ws"
    sess_dir = workdir / ".cairn-pi-sessions"
    sess_dir.mkdir(parents=True)
    sess_file = sess_dir / "2026-12-08_sess-old-1.jsonl"
    sess_lines = [
        json.dumps({"type": "session", "timestamp": "2026-12-08T10:00:00Z"}),
        json.dumps({"message": {"role": "user", "content": [{"type": "text", "text": "go"}]}}),
        json.dumps({
            "message": {
                "role": "assistant",
                "content": [
                    {"type": "toolCall", "id": "c1", "name": "bash", "arguments": {"command": "curl -s http://target/api"}},
                    {"type": "toolCall", "id": "c2", "name": "write", "arguments": {"path": "exp.py"}},
                ],
            }
        }),
        json.dumps({"message": {"role": "toolResult", "toolCallId": "c1", "content": [{"type": "text", "text": "HTTP 200 OK"}]}}),
        json.dumps({"message": {"role": "toolResult", "toolCallId": "c2", "content": [{"type": "text", "text": "written exp.py"}]}}),
    ]
    sess_file.write_text("\n".join(sess_lines) + "\n", encoding="utf-8")

    handoff_path = extract_handoff_card(workdir, "sess-old-1", "i007")
    assert handoff_path is not None
    card = load_handoff_card(workdir, "i007")
    assert len(card.encode("utf-8")) <= 3072
    assert "curl -s http://target/api" not in card
    pointer = json.loads(card.split("\n", 1)[1])
    assert pointer["session_id"] == "sess-old-1"
    assert pointer["records"][0]["line"] == 3
    assert pointer["records"][0]["result_line"] == 4
    assert "exp.py" not in pointer["artifacts"]  # trace-only write has no verified file

    # Test per-intent scratch and port isolation in explore
    captured_envs: list[dict[str, str]] = []
    cfg = DispatchConfig.model_validate({
        "server": "http://127.0.0.1:8080",
        "execution_mode": "local",
        "workspace_root": str(tmp_path),
        "runtime": {"interval": 1, "healthcheck_timeout": 5, "prompt_group": "default", "max_workers": 2, "max_running_projects": 2, "max_project_workers": 2},
        "tasks": {"bootstrap": {"timeout": 30, "conclude_timeout": 15}, "reason": {"timeout": 60, "max_intents": 2}, "explore": {"timeout": 30, "conclude_timeout": 15}},
        "workers": [{"name": "pi-main", "type": "pi", "env": {}, "task_types": ["explore"], "max_running": 2, "priority": 0}],
    })
    proj = ProjectDetail(
        project=ProjectMeta(id="p1", title="t", status="active", created_at="2026-12-08T00:00:00Z", workdir=str(workdir)),
        facts=[Fact(id="origin", description="http://127.0.0.1")],
        intents=[],
        hints=[],
    )
    client = MagicMock()
    client.conclude.return_value = SimpleNamespace(ok=True, status_code=200, text="", data={"fact_id": "f001"})
    rt = MagicMock()
    rt.ensure_running.return_value = "ctx"
    monkeypatch.setattr(explore_task, "run_healthcheck", lambda *a, **kw: SimpleNamespace(result=ProcessResult(returncode=0, stdout="ok", stderr=""), duration_ms=5))

    def fake_run_process(runtime_executor, context_name, worker, argv, **kwargs):
        captured_envs.append(dict(kwargs.get("extra_env") or {}))
        return ProcessResult(returncode=0, stdout=json.dumps({"description": "done"}), stderr="")

    monkeypatch.setattr(explore_task, "_run_process", fake_run_process)
    for iid in ("i001", "i002"):
        intent = Intent(id=iid, **{"from": ["origin"]}, to=None, description="test", creator="reason", worker="pi-main", created_at="2026-12-08T00:00:00Z")
        out = explore_task.run_explore_task(cfg, client, rt, proj, "facts:\n  origin: x\n", intent, cfg.workers[0], TaskCancellation())
        assert out == "success"

    assert len(captured_envs) == 2
    assert captured_envs[0]["CAIRN_INTENT_SCRATCH"] != captured_envs[1]["CAIRN_INTENT_SCRATCH"]
    assert captured_envs[0]["CAIRN_LOCAL_PORT_BASE"] != captured_envs[1]["CAIRN_LOCAL_PORT_BASE"]
    assert abs(int(captured_envs[0]["CAIRN_LOCAL_PORT_BASE"]) - int(captured_envs[1]["CAIRN_LOCAL_PORT_BASE"])) >= 20


def test_v3_0c_error_flag_filter_and_live_traces(tmp_path: Path) -> None:
    o1, t1 = classify_provider_error("", "Provider finish_reason: abort")
    assert o1 == "unhealthy" and (t1 or "").startswith("PROVIDER_5XX")
    o2, t2 = classify_provider_error("", "all hosts are at capacity")
    assert o2 == "unhealthy" and (t2 or "").startswith("PROVIDER_5XX")
    o3, t3 = classify_provider_error("", "error: model_concurrency exceeded")
    assert o3 == "unhealthy" and (t3 or "").startswith("PROVIDER_BLOCKED")
    assert is_structural_noise_flag('x00{"ok":false,"reason":"BAD_PIN"}') is True
    assert is_structural_noise_flag("type{0x02=utf8,0x03=u8}") is True

    db.configure(tmp_path / "test.db")
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO projects(id, title, status, created_at, workdir) VALUES (?, ?, ?, ?, ?)",
            ("p_trace", "t", "active", "2026-12-08T00:00:00Z", str(tmp_path)),
        )
        conn.execute(
            "INSERT INTO intents(id, project_id, description, creator, worker, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            ("i001", "p_trace", "desc", "reason", "pi-w1", "2026-12-08T09:00:00Z"),
        )
        sess_dir = tmp_path / ".cairn-pi-sessions"
        sess_dir.mkdir(parents=True)
        jf = sess_dir / "2026-12-08_live-s1.jsonl"
        lines = [
            json.dumps({"type": "session", "timestamp": "2026-12-08T10:15:00Z"}),
            json.dumps({"message": {"role": "user", "content": [{"type": "text", "text": "## Current Intent\n```\ni001\n```"}]}}),
            json.dumps({"message": {"role": "assistant", "stopReason": "error", "errorMessage": "429 rate_limit", "usage": {"input": 100, "output": 0}}}),
            json.dumps({"message": {"role": "assistant", "stopReason": "error", "errorMessage": "503 overloaded", "usage": {"input": 100, "output": 0}}}),
            json.dumps({"message": {"role": "assistant", "stopReason": "error", "errorMessage": "503 no_account", "usage": {"input": 100, "output": 0}}}),
            json.dumps({"message": {"role": "assistant", "stopReason": "toolUse", "usage": {"input": 200, "output": 50}, "content": [{"type": "toolCall", "id": "t1", "name": "bash", "arguments": {"command": "id"}}]}}),
            json.dumps({"message": {"role": "toolResult", "toolCallId": "t1", "content": [{"type": "text", "text": "uid=1000"}]}}),
        ]
        jf.write_text("\n".join(lines) + "\n", encoding="utf-8")

        live = collect_live_traces(conn, "p_trace")
        assert len(live) == 1
        assert live[0]["started_at"] == "2026-12-08T10:15:00Z"
        assert live[0]["usage"]["turns"] == 1
        assert live[0]["error_count"] == 3
        assert "503 no_account" in (live[0]["last_error"] or "")


def test_v3_0d_complete_sanitize_and_dual_fold(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. complete() sanitizes invalid hint IDs from `from`
    sanitized = reason_task._sanitize_from_facts(["h005", "f002"], {"origin", "f002"}, allow_origin_fallback=True)
    assert sanitized == ["f002"]

    # 2. compact_graph_yaml_for_worker folds cancelled intent + old facts
    monkeypatch.setenv("CAIRN_COMPACT_GRAPH_YAML", "1")
    monkeypatch.setenv("CAIRN_COMPACT_KEEP_RECENT_FACTS", "4")
    long_fact_body = "【铁证事实】发现后台路由 /admin/login\n\n【已证死路】目录爆破 404\n\nartifact: exploit.py " + ("X" * 400)
    facts = [{"id": "origin", "description": "http://127.0.0.1"}]
    for i in range(1, 11):
        facts.append({"id": f"f{i:03d}", "description": f"fact_{i} {long_fact_body}"})
    graph = {
        "project": {"title": "demo", "origin": "http://127.0.0.1", "goal": "flag"},
        "facts": facts,
        "intents": [
            {
                "id": "i001",
                "from": ["f003"],
                "to": None,
                "description": "active_intent",
                "creator": "reason",
                "worker": "exec",
                "created_at": "2026-12-08 10:00:00",
                "concluded_at": None,
            },
            {
                "id": "i002",
                "from": ["f001"],
                "to": None,
                "description": "CANCELLED_LONG_" + ("Z" * 300),
                "creator": "reason",
                "worker": None,
                "created_at": "2026-12-08 10:01:00",
                "concluded_at": None,
                "status": "cancelled",
                "cancelled_at": "2026-12-08 10:02:00",
            },
        ],
    }
    raw_yaml = yaml.dump(graph, allow_unicode=True, sort_keys=False)
    compacted = yaml.safe_load(compact_graph_yaml_for_worker(raw_yaml, full_graph_ref=".cairn-outputs/graph-full.yaml"))
    fmap = {f["id"]: f["description"] for f in compacted["facts"]}
    assert "[folded" in fmap["f001"]
    assert ".cairn-outputs/graph-full.yaml" in fmap["f001"]
    assert "[folded" not in fmap["f003"]  # active intent dependency protected
    for recent_id in ("f007", "f008", "f009", "f010"):
        assert "[folded" not in fmap[recent_id]
    assert "[cancelled" in compacted["intents"][1]["description"]


def test_v3_0e_model_reasoning_validation_max_tokens_and_fast_retry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    pi_dir = tmp_path / ".pi" / "agent"
    pi_dir.mkdir(parents=True)
    (pi_dir / "models.json").write_text(
        json.dumps({
            "providers": {
                "p1": {
                    "models": [
                        {"id": "no-reason-model", "contextWindow": 128000},
                        {"id": "reason-model", "contextWindow": 128000, "reasoning": True},
                    ]
                }
            }
        }),
        encoding="utf-8",
    )

    driver = PiDriver()
    bad_worker = WorkerConfig(
        name="pi-bad",
        type="pi",
        env={"PI_PROVIDER": "p1", "PI_MODEL": "no-reason-model", "PI_THINKING": "high"},
        task_types=("explore",),
        max_running=1,
        priority=0,
    )
    with pytest.raises(ValueError, match="reasoning=true"):
        driver._ensure_agent_dir_args(bad_worker)

    good_worker = WorkerConfig(
        name="pi-good",
        type="pi",
        env={"PI_PROVIDER": "p1", "PI_MODEL": "reason-model", "PI_THINKING": "high", "PI_MAX_TOKENS": "64000"},
        task_types=("explore",),
        max_running=1,
        priority=0,
    )
    args = driver._ensure_agent_dir_args(good_worker)
    agent_dir = Path(args[args.index("--agent-dir") + 1])
    models_out = json.loads((agent_dir / "models.json").read_text(encoding="utf-8"))
    m_entry = [m for m in models_out["providers"]["p1"]["models"] if m["id"] == "reason-model"][0]
    assert m_entry["maxTokens"] == 64000
    settings_out = json.loads((agent_dir / "settings.json").read_text(encoding="utf-8"))
    assert settings_out["retry"]["maxRetries"] == 2
    assert settings_out["retry"]["maxAgentDelayMs"] <= 8000


def test_v3_0f_dirty_json_repair_and_tool_short_circuit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from cairn.dispatcher.output_parser import extract_json_object

    # 1. Dirty JSON with unescaped quotes and literal newlines inside description
    dirty_stdout = """```json
{
  "description": "Found "admin" endpoint
returned {"ok":true} and flag{dirty_json_ok}"
}
```"""
    parsed = extract_json_object(dirty_stdout)
    assert "admin" in parsed["description"]
    assert "flag{dirty_json_ok}" in parsed["description"]

    # 2. Explore short-circuits if intent already concluded via cairn-graph tool
    cfg = DispatchConfig.model_validate({
        "server": "http://127.0.0.1:8080",
        "execution_mode": "local",
        "workspace_root": str(tmp_path),
        "runtime": {"interval": 1, "healthcheck_timeout": 5, "prompt_group": "default", "max_workers": 2, "max_running_projects": 2, "max_project_workers": 2},
        "tasks": {"bootstrap": {"timeout": 30, "conclude_timeout": 15}, "reason": {"timeout": 60, "max_intents": 2}, "explore": {"timeout": 30, "conclude_timeout": 15}},
        "workers": [{"name": "pi-main", "type": "pi", "env": {}, "task_types": ["explore", "reason"], "max_running": 2, "priority": 0}],
    })
    proj = ProjectDetail(
        project=ProjectMeta(id="p_tool", title="t", status="active", created_at="2026-12-08T00:00:00Z", workdir=str(tmp_path)),
        facts=[Fact(id="origin", description="http://127.0.0.1")],
        intents=[],
        hints=[],
    )
    concluded_intent = Intent(id="i001", **{"from": ["origin"]}, to="f001", description="x", creator="reason", worker="pi-main", created_at="2026-12-08T00:00:00Z", concluded_at="2026-12-08T00:01:00Z")
    refreshed_proj = ProjectDetail(
        project=proj.project,
        facts=proj.facts,
        intents=[concluded_intent],
        hints=[],
    )
    client = MagicMock()
    client.get_project.return_value = refreshed_proj
    rt = MagicMock()
    rt.ensure_running.return_value = "ctx"
    monkeypatch.setattr(explore_task, "run_healthcheck", lambda *a, **kw: SimpleNamespace(result=ProcessResult(returncode=0, stdout="ok", stderr=""), duration_ms=5))
    monkeypatch.setattr(explore_task, "_run_process", lambda *a, **kw: ProcessResult(returncode=0, stdout="Concluded via tool.", stderr=""))

    intent = Intent(id="i001", **{"from": ["origin"]}, to=None, description="x", creator="reason", worker="pi-main", created_at="2026-12-08T00:00:00Z")
    out = explore_task.run_explore_task(cfg, client, rt, proj, "facts:\n  origin: x\n", intent, cfg.workers[0], TaskCancellation())
    assert out == "success"
    client.conclude.assert_not_called()


def test_v3_1_runtime_env_manifest_injection(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from cairn.dispatcher.tasks import bootstrap as bootstrap_task
    from cairn.dispatcher.tasks.common import build_runtime_env_appendix

    # 1. When CAIRN_ENV_MANIFEST_FILE is unset, returns empty string
    monkeypatch.delenv("CAIRN_ENV_MANIFEST_FILE", raising=False)
    assert build_runtime_env_appendix() == ""

    # 2. When set, bootstrap/explore/reason inject it, while *_conclude do NOT
    manifest = tmp_path / "manifest.txt"
    manifest.write_text("[WSL2 CTF Runtime Manifest]\ncli: js-intel,ctf-kb\n", encoding="utf-8")
    monkeypatch.setenv("CAIRN_ENV_MANIFEST_FILE", str(manifest))

    cfg = DispatchConfig.model_validate({
        "server": "http://127.0.0.1:8080",
        "execution_mode": "local",
        "workspace_root": str(tmp_path),
        "runtime": {"interval": 1, "healthcheck_timeout": 5, "prompt_group": "default", "max_workers": 2, "max_running_projects": 2, "max_project_workers": 2},
        "tasks": {"bootstrap": {"timeout": 30, "conclude_timeout": 15}, "reason": {"timeout": 60, "max_intents": 2}, "explore": {"timeout": 30, "conclude_timeout": 15}},
        "workers": [{"name": "pi-main", "type": "pi", "env": {}, "task_types": ["bootstrap", "explore", "reason"], "max_running": 2, "priority": 0}],
    })
    proj = ProjectDetail(
        project=ProjectMeta(id="p_env", title="t", status="active", created_at="2026-12-08T00:00:00Z", workdir=str(tmp_path)),
        facts=[Fact(id="origin", description="http://127.0.0.1"), Fact(id="goal", description="flag")],
        intents=[],
        hints=[],
    )
    rt = MagicMock()
    rt.ensure_running.return_value = "ctx"
    client = MagicMock()
    client.conclude.return_value = SimpleNamespace(ok=True, status_code=200, text="", data={"fact_id": "f001"})
    client.create_intent.return_value = SimpleNamespace(ok=True, status_code=200, text="", data={"id": "i002"})
    client.release.return_value = SimpleNamespace(ok=True, status_code=200, text="")
    client.release_reason.return_value = SimpleNamespace(ok=True, status_code=200, text="")

    seen_prompts: dict[str, list[str]] = {"bootstrap": [], "explore": [], "reason": []}

    class FakeDriver:
        def build_healthcheck(self, w): return ["hc"]
        def prepare_session(self): return "sess-1"
        def extract_session(self, s, stderr): return s
        def build_execute(self, w, prompt, s):
            if "Origin, Goal, and Hints" in prompt:
                seen_prompts["bootstrap"].append(prompt)
            elif "Current Intent" in prompt:
                seen_prompts["explore"].append(prompt)
            else:
                seen_prompts["reason"].append(prompt)
            return SimpleNamespace(argv=["run"], session=s, stdin=prompt)
        def build_conclude_command(self, w, prompt, s):
            seen_prompts["conclude"] = seen_prompts.get("conclude", []) + [prompt]
            return SimpleNamespace(argv=["conclude"], session=s, stdin=prompt)

    monkeypatch.setattr(bootstrap_task, "get_driver", lambda _t: FakeDriver())
    monkeypatch.setattr(explore_task, "get_driver", lambda _t: FakeDriver())
    monkeypatch.setattr(reason_task, "get_driver", lambda _t: FakeDriver())
    monkeypatch.setattr(bootstrap_task, "run_healthcheck", lambda *a, **kw: SimpleNamespace(result=ProcessResult(returncode=0, stdout="ok", stderr=""), duration_ms=1))
    monkeypatch.setattr(explore_task, "run_healthcheck", lambda *a, **kw: SimpleNamespace(result=ProcessResult(returncode=0, stdout="ok", stderr=""), duration_ms=1))
    monkeypatch.setattr(reason_task, "run_healthcheck", lambda *a, **kw: SimpleNamespace(result=ProcessResult(returncode=0, stdout="ok", stderr=""), duration_ms=1))

    # bootstrap timeout -> triggers bootstrap_conclude
    monkeypatch.setattr(bootstrap_task, "run_worker_process", lambda *a, **kw: ProcessResult(returncode=0, stdout=json.dumps({"description": "ok"}), stderr=""))
    intent = Intent(id="i000", **{"from": ["origin"]}, to=None, description="boot", creator="human", worker="pi-main", created_at="2026-12-08T00:00:00Z")
    bootstrap_task.run_bootstrap_task(cfg, client, rt, proj, intent, cfg.workers[0], TaskCancellation())

    monkeypatch.setattr(explore_task, "_run_process", lambda *a, **kw: ProcessResult(returncode=0, stdout=json.dumps({"description": "ok"}), stderr=""))
    explore_task.run_explore_task(cfg, client, rt, proj, "facts:\n  origin: x\n", intent, cfg.workers[0], TaskCancellation())

    monkeypatch.setattr(reason_task, "run_worker_process", lambda *a, **kw: ProcessResult(returncode=0, stdout=json.dumps({"intents": [{"from": ["origin"], "description": "next"}]}), stderr=""))
    reason_task.run_reason_task(cfg, client, rt, proj, "facts:\n  origin: x\n", cfg.workers[0], TaskCancellation())

    assert "js-intel,ctf-kb" in seen_prompts["bootstrap"][0]
    assert "js-intel,ctf-kb" in seen_prompts["explore"][0]
    assert "js-intel,ctf-kb" in seen_prompts["reason"][0]




def _make_loop(tmp_path: Path, name: str, cfg_dict: dict, fake_client) -> object:
    from cairn.dispatcher.scheduler.loop import DispatcherLoop
    cfg_file = tmp_path / f"{name}.yaml"
    cfg_file.write_text(yaml.dump(cfg_dict, sort_keys=False), encoding="utf-8")
    loop = DispatcherLoop(cfg_file)
    loop.client = fake_client
    loop.runtime_executor = MagicMock()
    return loop


def test_v3_3_hard_budget_valve_and_api(tmp_path: Path) -> None:
    from fastapi.testclient import TestClient
    from cairn.server.app import app
    from cairn.server.models import ProjectSummary

    db.configure(tmp_path / "budget.db")
    api_client = TestClient(app)
    created = api_client.post("/projects", json={"title": "budget-proj", "origin": "http://127.0.0.1", "goal": "flag"}).json()
    pid = created["project"]["id"]

    res_b = api_client.put(f"/projects/{pid}/budget", json={"max_sessions": 3})
    assert res_b.status_code == 200
    assert res_b.json()["max_sessions"] == 3

    cfg_dict = {
        "server": "http://127.0.0.1:8080",
        "execution_mode": "local",
        "workspace_root": str(tmp_path),
        "runtime": {
            "interval": 1, "healthcheck_timeout": 5, "prompt_group": "default",
            "max_workers": 2, "max_running_projects": 2, "max_project_workers": 2,
            "default_max_sessions_per_project": 20,
        },
        "tasks": {"bootstrap": {"timeout": 30, "conclude_timeout": 15}, "reason": {"timeout": 60, "max_intents": 2}, "explore": {"timeout": 30, "conclude_timeout": 15}},
        "workers": [{"name": "pi-std", "type": "pi", "env": {}, "task_types": ["explore", "reason", "bootstrap"], "max_running": 2, "priority": 0}],
    }
    proj = ProjectDetail(
        project=ProjectMeta(id=pid, title="budget-proj", status="active", created_at="2026-12-08T00:00:00Z", workdir=str(tmp_path), max_sessions=3),
        facts=[Fact(id="origin", description="http://127.0.0.1"), Fact(id="goal", description="flag")],
        intents=[Intent(id="i001", **{"from": ["origin"]}, to=None, description="test", creator="reason", worker=None, created_at="2026-12-08T00:00:00Z")],
        hints=[],
    )
    fake_client = MagicMock()
    fake_client.get_project.return_value = proj
    fake_client.list_executions.return_value = (
        [{"phase": "bootstrap_execute", "status": "success"}]
        + [{"phase": "explore_execute", "status": "success"}] * 2
        + [{"phase": "explore_execute", "status": "unhealthy"}] * 5
    )
    loop = _make_loop(tmp_path, "budget_cfg", cfg_dict, fake_client)
    dispatched = loop._try_dispatch_project(ProjectSummary(id=pid, title="budget-proj", status="active", created_at="2026-12-08T00:00:00Z", fact_count=2, intent_count=1, working_intent_count=0, unclaimed_intent_count=1, hint_count=0))
    assert dispatched is False
    fake_client.stop_project.assert_called_once()
    assert "budget_reached:" in fake_client.stop_project.call_args.kwargs["pause_reason"]
    assert "(3/3)" in fake_client.stop_project.call_args.kwargs["pause_reason"]

    res_up = api_client.put(f"/projects/{pid}/budget", json={"max_sessions": 10})
    assert res_up.status_code == 200 and res_up.json()["max_sessions"] == 10


def test_v3_4_escalation_zero_cost_fallback_and_focus_mode(tmp_path: Path) -> None:
    from cairn.dispatcher.scheduler.loop import RunningTask
    from cairn.server.models import Hint, ProjectSummary

    cfg_two = {
        "server": "http://127.0.0.1:8080",
        "execution_mode": "local",
        "workspace_root": str(tmp_path),
        "runtime": {"interval": 1, "healthcheck_timeout": 5, "prompt_group": "default", "max_workers": 4, "max_running_projects": 2, "max_project_workers": 4, "auto_escalate_after_explores": 2},
        "tasks": {"bootstrap": {"timeout": 30, "conclude_timeout": 15}, "reason": {"timeout": 60, "max_intents": 2}, "explore": {"timeout": 30, "conclude_timeout": 15}},
        "workers": [
            {"name": "pi-std", "type": "pi", "tier": "standard", "env": {"PI_THINKING": "medium"}, "task_types": ["explore"], "max_running": 2, "priority": 0},
            {"name": "pi-strong", "type": "pi", "tier": "strong", "env": {"PI_THINKING": "high"}, "task_types": ["explore"], "max_running": 1, "priority": 5},
        ],
    }
    proj = ProjectDetail(
        project=ProjectMeta(id="p_esc", title="t", status="active", created_at="2026-12-08T00:00:00Z", workdir=str(tmp_path)),
        facts=[Fact(id="origin", description="http://127.0.0.1"), Fact(id="goal", description="flag")],
        intents=[],
        hints=[],
    )
    fake_client = MagicMock()
    fake_client.list_executions.return_value = []
    fake_client.heartbeat.return_value = SimpleNamespace(ok=True, status_code=200)
    loop_two = _make_loop(tmp_path, "two_cfg", cfg_two, fake_client)
    loop_two.task_executor = MagicMock()
    loop_two.task_executor.submit.return_value = MagicMock()

    normal_intent = Intent(id="i001", **{"from": ["origin"]}, to=None, description="probe", creator="reason", worker=None, created_at="2026-12-08T00:00:00Z")
    assert loop_two._dispatch_explore(proj, "facts: {}", normal_intent) is True
    assert loop_two.task_executor.submit.call_args.args[7].name == "pi-std"

    strong_intent = Intent(id="i002", **{"from": ["origin"]}, to=None, description="[STRONG] decrypt", creator="reason", worker=None, created_at="2026-12-08T00:00:00Z")
    assert loop_two._dispatch_explore(proj, "facts: {}", strong_intent) is True
    assert loop_two.task_executor.submit.call_args.args[7].name == "pi-strong"

    cfg_one = {
        "server": "http://127.0.0.1:8080",
        "execution_mode": "local",
        "workspace_root": str(tmp_path),
        "runtime": {"interval": 1, "healthcheck_timeout": 5, "prompt_group": "default", "max_workers": 2, "max_running_projects": 2, "max_project_workers": 2},
        "tasks": {"bootstrap": {"timeout": 30, "conclude_timeout": 15}, "reason": {"timeout": 60, "max_intents": 2}, "explore": {"timeout": 30, "conclude_timeout": 15}},
        "workers": [
            {"name": "pi-std", "type": "pi", "tier": "standard", "env": {"PI_THINKING": "medium"}, "task_types": ["explore"], "max_running": 2, "priority": 0},
        ],
    }
    fake_client.list_executions.return_value = [{"phase": "explore_execute", "status": "timed_out"}]
    loop_one = _make_loop(tmp_path, "one_cfg", cfg_one, fake_client)
    loop_one.task_executor = MagicMock()
    loop_one.task_executor.submit.return_value = MagicMock()
    assert loop_one._dispatch_explore(proj, "facts: {}", normal_intent) is True
    dispatched_worker = loop_one.task_executor.submit.call_args.args[7]
    assert dispatched_worker.name == "pi-std"
    assert dispatched_worker.env["PI_THINKING"] == "medium"

    proj_focus = ProjectDetail(
        project=ProjectMeta(id="p_focus", title="t", status="active", created_at="2026-12-08T00:00:00Z", workdir=str(tmp_path), focus_mode=True),
        facts=[Fact(id="origin", description="http://127.0.0.1"), Fact(id="goal", description="flag")],
        intents=[
            Intent(id="i001", **{"from": ["origin"]}, to=None, description="running", creator="reason", worker="pi-std", created_at="2026-12-08T00:00:00Z"),
            Intent(id="i002", **{"from": ["origin"]}, to=None, description="waiting1", creator="reason", worker=None, created_at="2026-12-08T00:00:01Z"),
            Intent(id="i003", **{"from": ["origin"]}, to=None, description="waiting2", creator="reason", worker=None, created_at="2026-12-08T00:00:02Z"),
        ],
        hints=[Hint(id="h001", content="focus sqli", creator="Human", created_at="2026-12-08T00:00:03Z")],
    )
    fake_client.get_project.return_value = proj_focus
    fake_client.list_executions.return_value = []
    loop_focus = _make_loop(tmp_path, "focus_cfg", cfg_one, fake_client)
    fut = MagicMock()
    loop_focus.futures[fut] = RunningTask("p_focus", "explore", "pi-std", TaskCancellation(), intent_id="i001")
    assert loop_focus._try_dispatch_project(ProjectSummary(id="p_focus", title="t", status="active", created_at="2026-12-08T00:00:00Z", fact_count=2, intent_count=3, working_intent_count=1, unclaimed_intent_count=2, hint_count=1)) is False


def test_v3_5_prompt_slimming_and_short_round_config() -> None:
    prompts_dir = Path("/home/user/a/Cairn/cairn/src/cairn/dispatcher/prompts/ctf-web")
    for name in ("bootstrap.md", "explore.md", "reason.md"):
        content = (prompts_dir / name).read_text(encoding="utf-8")
        assert len(content) <= 2800, f"{name} too long: {len(content)}"
        assert "合法授权" in content
    exp_md = (prompts_dir / "explore.md").read_text(encoding="utf-8")
    assert "蜜罐" in exp_md
    assert "BUDGET_ALERT" in exp_md
    boot_md = (prompts_dir / "bootstrap.md").read_text(encoding="utf-8")
    assert "蜜罐" in boot_md

    example_cfg = DispatchConfig.load(Path("/home/user/a/Cairn/dispatch-local.example.yaml"))
    assert example_cfg.tasks.explore.timeout == 900
    assert example_cfg.runtime.default_max_sessions_per_project == 40


def test_v3_6_pi_tools_whitelists_cairn_graph_and_prompt_contracts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from cairn.dispatcher.contracts import validate_bootstrap_execute_payload, validate_reason_payload
    from cairn.dispatcher.output_parser import extract_json_object
    import re as _re

    monkeypatch.setenv("HOME", str(tmp_path))
    driver = PiDriver()

    w_reason = WorkerConfig(
        name="pi-reason-strong",
        type="pi",
        env={
            "PI_MODEL": "glm-5",
            "PI_EXTENSION": "/home/user/a/Cairn/pi-ext/ctf-guard.ts,/home/user/a/Cairn/pi-ext/cairn-graph.ts",
            "PI_TOOLS": "read,grep,find,ls",
        },
        task_types=["reason"],
        max_running=1,
        priority=0,
    )
    cmd_r = driver.build_execute(w_reason, "plan", "sess-r")
    tools_r = cmd_r.argv[cmd_r.argv.index("--tools") + 1].split(",")
    assert {"read", "grep", "find", "ls", "create_intent", "cancel_intent", "complete_project"}.issubset(set(tools_r))

    w_explore = WorkerConfig(
        name="pi-exec-fast",
        type="pi",
        env={
            "PI_MODEL": "glm-5",
            "PI_EXTENSION": "/home/user/a/Cairn/pi-ext/cairn-graph.ts",
        },
        task_types=["bootstrap", "explore"],
        max_running=1,
        priority=0,
    )
    cmd_e = driver.build_execute(w_explore, "run", "sess-e")
    tools_e = cmd_e.argv[cmd_e.argv.index("--tools") + 1].split(",")
    assert "conclude_intent" in tools_e

    # Verify bootstrap.md & reason.md JSON examples pass contracts.py validation
    prompts_dir = Path("/home/user/a/Cairn/cairn/src/cairn/dispatcher/prompts/ctf-web")
    boot_txt = (prompts_dir / "bootstrap.md").read_text(encoding="utf-8")
    boot_blocks = _re.findall(r"```json\s*\n(.*?)\n\s*```", boot_txt, _re.DOTALL)
    assert len(boot_blocks) >= 2
    assert validate_bootstrap_execute_payload(json.loads(boot_blocks[0]))[0] == "complete"
    assert validate_bootstrap_execute_payload(json.loads(boot_blocks[1]))[0] == "rejected"
    assert len(boot_blocks) >= 3
    assert validate_bootstrap_execute_payload(json.loads(boot_blocks[2]))[0] == "handoff"

    reason_txt = (prompts_dir / "reason.md").read_text(encoding="utf-8")
    reason_jsons = _re.findall(r'`(\{"accepted".*?\})`', reason_txt)
    assert len(reason_jsons) >= 3
    assert validate_reason_payload(json.loads(reason_jsons[0]), open_intents_empty=True, max_intents=2)[0] == "complete"
    assert validate_reason_payload(json.loads(reason_jsons[1]), open_intents_empty=True, max_intents=2)[0] == "intents"
    assert validate_reason_payload(json.loads(reason_jsons[2]), open_intents_empty=True, max_intents=2)[0] == "rejected"

    # Verify dirty JSON repair preserves already-escaped \"ok\"
    mixed_dirty = '{"description": "already \\\"ok\\\" and raw "bad" quote"}'
    repaired = extract_json_object(mixed_dirty)
    assert repaired["description"] == 'already "ok" and raw "bad" quote'


def test_v3_7_cairn_client_list_executions_calls_request_json_cleanly(monkeypatch: pytest.MonkeyPatch) -> None:
    from cairn.dispatcher.protocol.client import CairnClient

    client = CairnClient("http://127.0.0.1:8080")
    fake_resp = SimpleNamespace(status_code=200, text="[]", headers={"content-type": "application/json"}, json=lambda: [])
    fake_session = SimpleNamespace(request=MagicMock(return_value=fake_resp))
    monkeypatch.setattr(client, "_session", lambda: fake_session)
    items = client.list_executions("proj_015", limit=50)
    assert items == []
    fake_session.request.assert_called_once()


def test_v3_8_live_traces_matches_bootstrap_intent_without_reason_worker(tmp_path: Path) -> None:
    db.configure(tmp_path / "boot_trace.db")
    with db.get_conn() as conn:
        conn.execute(
            "INSERT INTO projects(id, title, status, created_at, workdir, reason_worker) VALUES (?, ?, ?, ?, ?, NULL)",
            ("p_boot", "t", "active", "2026-12-09T00:00:00Z", str(tmp_path)),
        )
        conn.execute(
            "INSERT INTO intents(id, project_id, description, creator, worker, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            ("i001", "p_boot", "bootstrap", "human", "pi-exec-fast", "2026-12-09T00:00:01Z"),
        )
        sess_dir = tmp_path / ".cairn-pi-sessions"
        sess_dir.mkdir(parents=True)
        jf = sess_dir / "2026-12-09_boot-s1.jsonl"
        jf.write_text(
            "\n".join([
                json.dumps({"type": "session", "timestamp": "2026-12-09T00:00:02Z"}),
                json.dumps({"message": {"role": "user", "content": [{"type": "text", "text": "## Origin, Goal, and Hints\nOrigin: http://target"}]}}),
                json.dumps({"message": {"role": "assistant", "stopReason": "toolUse", "usage": {"input": 50, "output": 10}, "content": [{"type": "toolCall", "id": "b1", "name": "bash", "arguments": {"command": "curl -ksS http://target"}}]}}),
                json.dumps({"message": {"role": "toolResult", "toolCallId": "b1", "content": [{"type": "text", "text": "200 OK"}]}}),
            ]) + "\n",
            encoding="utf-8",
        )
        live = collect_live_traces(conn, "p_boot")
        assert len(live) == 1
        assert live[0]["kind"] == "bootstrap"
        assert live[0]["intent_id"] == "i001"
        assert live[0]["worker"] == "pi-exec-fast"
        assert live[0]["total_steps"] == 1


# ==================== C6: Zero-race conclude, anti-race-ahead, bootstrap handoff, budget 40 + strong ====================

def test_v3_6a_conclude_409_zero_false_kill_and_single_release(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from cairn.dispatcher.runtime.heartbeat import HeartbeatLease
    from cairn.dispatcher.tasks import reason as reason_task

    killed: list[bool] = []
    class _FakeProc:
        def poll(self):
            return 0
        def kill(self):
            killed.append(True)

    lease = HeartbeatLease(lambda: SimpleNamespace(ok=True, status_code=200, text=""), "s", "w", 10)
    lease.attach_process(_FakeProc())
    lease._stop.set()
    lease._fail(409, "conflict")
    lease._fail(403, "Project is completed")
    assert killed == []

    cfg = DispatchConfig.model_validate({
        "server": "http://127.0.0.1:8080",
        "execution_mode": "local",
        "workspace_root": str(tmp_path),
        "runtime": {"interval": 1, "healthcheck_timeout": 5, "prompt_group": "default", "max_workers": 2, "max_running_projects": 2, "max_project_workers": 2},
        "tasks": {"bootstrap": {"timeout": 30, "conclude_timeout": 15}, "reason": {"timeout": 60, "max_intents": 2}, "explore": {"timeout": 30, "conclude_timeout": 15}},
        "workers": [{"name": "pi-main", "type": "pi", "env": {}, "task_types": ["explore", "reason"], "max_running": 2, "priority": 0}],
    })
    proj = ProjectDetail(
        project=ProjectMeta(id="p_409", title="t", status="active", created_at="2026-12-09T00:00:00Z", workdir=str(tmp_path)),
        facts=[Fact(id="origin", description="http://127.0.0.1")],
        intents=[],
        hints=[],
    )
    concluded_intent = Intent(id="i001", **{"from": ["origin"]}, to="f001", description="x", creator="reason", worker="pi-main", created_at="2026-12-09T00:00:00Z", concluded_at="2026-12-09T00:01:00Z")
    refreshed_proj = ProjectDetail(project=proj.project, facts=proj.facts, intents=[concluded_intent], hints=[])
    client = MagicMock()
    client.get_project.return_value = refreshed_proj
    rt = MagicMock()
    rt.ensure_running.return_value = "ctx"
    monkeypatch.setattr(explore_task, "run_healthcheck", lambda *a, **kw: SimpleNamespace(result=ProcessResult(returncode=0, stdout="ok", stderr=""), duration_ms=5))
    class _FailingLease:
        failure = None
        def start(self): pass
        def stop(self): pass
        def attach_process(self, p): pass
    exp_lease = _FailingLease()
    def _exp_run(*a, **kw):
        exp_lease.failure = SimpleNamespace(status_code=409, text="already concluded")
        return ProcessResult(returncode=-9, stdout="", stderr="")
    monkeypatch.setattr(explore_task, "_run_process", _exp_run)
    monkeypatch.setattr(explore_task.HeartbeatLease, "for_intent", classmethod(lambda cls, *a, **kw: exp_lease))

    intent = Intent(id="i001", **{"from": ["origin"]}, to=None, description="x", creator="reason", worker="pi-main", created_at="2026-12-09T00:00:00Z")
    out = explore_task.run_explore_task(cfg, client, rt, proj, "facts:\n  origin: x\n", intent, cfg.workers[0], TaskCancellation())
    assert out == "success"
    assert client.create_execution_record.call_args.args[1]["status"] == "success"

    client_r = MagicMock()
    completed_proj = ProjectDetail(
        project=ProjectMeta(id="p_409", title="t", status="completed", created_at="2026-12-09T00:00:00Z", workdir=str(tmp_path)),
        facts=proj.facts,
        intents=[],
        hints=[],
    )
    client_r.get_project.return_value = completed_proj
    monkeypatch.setattr(reason_task, "run_healthcheck", lambda *a, **kw: SimpleNamespace(result=ProcessResult(returncode=0, stdout="ok", stderr=""), duration_ms=5))
    rsn_lease = _FailingLease()
    def _rsn_run(*a, **kw):
        rsn_lease.failure = SimpleNamespace(status_code=409, text="completed")
        return ProcessResult(returncode=0, stdout="Done", stderr="")
    monkeypatch.setattr(reason_task, "run_worker_process", _rsn_run)
    monkeypatch.setattr(reason_task.HeartbeatLease, "for_reason", classmethod(lambda cls, *a, **kw: rsn_lease))
    out_r = reason_task.run_reason_task(cfg, client_r, rt, proj, "facts:\n  origin: x\n", cfg.workers[0], TaskCancellation())
    assert out_r == "success"
    assert client_r.release_reason.call_count == 1


def test_v3_6b_anti_race_ahead_barriers(tmp_path: Path) -> None:
    from concurrent.futures import Future
    from cairn.server.models import ProjectSummary
    from cairn.dispatcher.scheduler.loop import DispatcherLoop, RunningTask

    cfg_dict = {
        "server": "http://127.0.0.1:8080",
        "execution_mode": "local",
        "workspace_root": str(tmp_path),
        "runtime": {"interval": 1, "healthcheck_timeout": 5, "prompt_group": "default", "max_workers": 2, "max_running_projects": 2, "max_project_workers": 2},
        "tasks": {"bootstrap": {"timeout": 30, "conclude_timeout": 15}, "reason": {"timeout": 60, "max_intents": 2}, "explore": {"timeout": 30, "conclude_timeout": 15}},
        "workers": [{"name": "pi-main", "type": "pi", "env": {}, "task_types": ["explore", "reason"], "max_running": 2, "priority": 0}],
    }
    client = MagicMock()
    loop = _make_loop(tmp_path, "race", cfg_dict, client)
    summary = ProjectSummary(id="p_race", title="t", status="active", created_at="2026-12-09T00:00:00Z", workdir=str(tmp_path), fact_count=2, intent_count=1, working_intent_count=0, unclaimed_intent_count=1, hint_count=0)

    unclaimed = Intent(id="i002", **{"from": ["f001"]}, to=None, description="next", creator="reason", worker=None, created_at="2026-12-09T00:01:00Z")
    proj1 = ProjectDetail(
        project=ProjectMeta(id="p_race", title="t", status="active", created_at="2026-12-09T00:00:00Z", workdir=str(tmp_path)),
        facts=[Fact(id="origin", description="http://127.0.0.1"), Fact(id="f001", description="init")],
        intents=[unclaimed],
        hints=[],
    )
    client.get_project.return_value = proj1
    f_reason: Future = Future()
    loop.futures[f_reason] = RunningTask("p_race", "reason", "pi-main", TaskCancellation())
    assert loop._try_dispatch_project(summary) is False
    client.export_project.assert_not_called()

    loop.futures.clear()
    concluded = Intent(id="i002", **{"from": ["f001"]}, to="f002", description="next", creator="reason", worker="pi-main", created_at="2026-12-09T00:01:00Z", concluded_at="2026-12-09T00:02:00Z")
    proj2 = ProjectDetail(
        project=proj1.project,
        facts=[Fact(id="origin", description="http://127.0.0.1"), Fact(id="f001", description="init"), Fact(id="f002", description="done")],
        intents=[concluded],
        hints=[],
    )
    client.get_project.return_value = proj2
    f_exp: Future = Future()
    loop.futures[f_exp] = RunningTask("p_race", "explore", "pi-main", TaskCancellation(), intent_id="i002")
    assert loop._try_dispatch_project(summary) is False
    client.claim_reason.assert_not_called()


def test_v3_6d_bootstrap_graceful_handoff(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from cairn.dispatcher.contracts import validate_bootstrap_execute_payload
    from cairn.dispatcher.tasks import bootstrap as bootstrap_task

    kind, desc = validate_bootstrap_execute_payload({"accepted": True, "data": {"handoff": True, "fact": {"description": "recon summary"}}})
    assert kind == "handoff"
    assert desc == "recon summary"

    cfg = DispatchConfig.model_validate({
        "server": "http://127.0.0.1:8080",
        "execution_mode": "local",
        "workspace_root": str(tmp_path),
        "runtime": {"interval": 1, "healthcheck_timeout": 5, "prompt_group": "default", "max_workers": 2, "max_running_projects": 2, "max_project_workers": 2},
        "tasks": {"bootstrap": {"timeout": 30, "conclude_timeout": 15}, "reason": {"timeout": 60, "max_intents": 2}, "explore": {"timeout": 30, "conclude_timeout": 15}},
        "workers": [{"name": "pi-exec-fast", "type": "pi", "env": {}, "task_types": ["bootstrap", "explore"], "max_running": 2, "priority": 0}],
    })
    proj = ProjectDetail(
        project=ProjectMeta(id="p_ho", title="t", status="active", created_at="2026-12-09T00:00:00Z", workdir=str(tmp_path)),
        facts=[Fact(id="origin", description="http://127.0.0.1")],
        intents=[],
        hints=[],
    )
    intent = Intent(id="i001", **{"from": ["origin"]}, to=None, description="bootstrap", creator="human", worker="pi-exec-fast", created_at="2026-12-09T00:00:00Z")
    client = MagicMock()
    client.conclude.return_value = SimpleNamespace(ok=True, status_code=200, text="ok", data={"fact": {"id": "f001"}})
    rt = MagicMock()
    rt.ensure_running.return_value = "ctx"
    monkeypatch.setattr(bootstrap_task, "run_healthcheck", lambda *a, **kw: SimpleNamespace(result=ProcessResult(returncode=0, stdout="ok", stderr=""), duration_ms=5))
    monkeypatch.setattr(
        bootstrap_task,
        "run_worker_process",
        lambda *a, **kw: ProcessResult(returncode=0, stdout=json.dumps({"accepted": True, "data": {"handoff": True, "fact": {"description": "graceful handoff fact"}}}), stderr=""),
    )
    out = bootstrap_task.run_bootstrap_task(cfg, client, rt, proj, intent, cfg.workers[0], TaskCancellation())
    assert out == "success"
    client.conclude.assert_called_once()
    assert client.conclude.call_args.args[3] == "graceful handoff fact"


def test_v3_6e_budget_counts_bootstrap_and_strong_escalation_sync(tmp_path: Path) -> None:
    from cairn.dispatcher.scheduler.loop import DispatcherLoop

    cfg_dict = {
        "server": "http://127.0.0.1:8080",
        "execution_mode": "local",
        "workspace_root": str(tmp_path),
        "runtime": {"interval": 1, "healthcheck_timeout": 5, "prompt_group": "default", "max_workers": 2, "max_running_projects": 2, "max_project_workers": 2},
        "tasks": {"bootstrap": {"timeout": 30, "conclude_timeout": 15}, "reason": {"timeout": 60, "max_intents": 2}, "explore": {"timeout": 30, "conclude_timeout": 15}},
        "workers": [
            {"name": "pi-exec-fast", "type": "pi", "tier": "standard", "env": {}, "task_types": ["bootstrap", "explore"], "max_running": 2, "priority": 0},
            {"name": "pi-exec-strong", "type": "pi", "tier": "strong", "env": {}, "task_types": ["explore"], "max_running": 1, "priority": 0},
        ],
    }
    cfg = DispatchConfig.model_validate(cfg_dict)
    assert cfg.runtime.default_max_sessions_per_project == 40

    client = MagicMock()
    loop = _make_loop(tmp_path, "budget_strong", cfg_dict, client)
    proj_b = ProjectDetail(
        project=ProjectMeta(id="p_b", title="t", status="active", created_at="2026-12-09T00:00:00Z", workdir=str(tmp_path), max_sessions=2),
        facts=[Fact(id="origin", description="x")],
        intents=[],
        hints=[],
    )
    client.list_executions.return_value = [
        {"phase": "bootstrap", "status": "success"},
        {"phase": "explore_execute", "status": "success"},
    ]
    assert loop._check_and_enforce_budget(proj_b) is True
    client.stop_project.assert_called_once()

    client2 = MagicMock()
    client2.list_executions.return_value = [
        {"phase": "explore_execute", "status": "success", "finished_at": "2026-12-09T00:02:00Z"},
        {"phase": "explore_execute", "status": "timed_out", "finished_at": "2026-12-09T00:01:00Z"},
        {"phase": "explore_execute", "status": "success", "finished_at": "2026-12-09T00:00:30Z"},
    ]
    loop2 = _make_loop(tmp_path, "budget_strong2", cfg_dict, client2)
    assert loop2.config.runtime.auto_escalate_after_explores == 0

    normal_intent = Intent(id="i002", **{"from": ["f001"]}, to=None, description="normal web probe", creator="reason", worker=None, created_at="2026-12-09T00:02:00Z")
    strong_intent = Intent(id="i003", **{"from": ["f002"]}, to=None, description="[STRONG] reverse ELF", creator="reason", worker=None, created_at="2026-12-09T00:02:00Z")
    proj_s = ProjectDetail(
        project=ProjectMeta(id="p_s", title="t", status="active", created_at="2026-12-09T00:00:00Z", workdir=str(tmp_path), escalated=False),
        facts=[Fact(id="origin", description="x")],
        intents=[normal_intent, strong_intent],
        hints=[],
    )
    # Latest explore succeeded (earlier timed_out recovered) + 2+ explores -> falls back to fast worker
    assert loop2._should_escalate_explore(proj_s, normal_intent) is False
    sel_fast = loop2._select_worker("p_s", "explore", prefer_strong=False)
    assert sel_fast.worker is not None and sel_fast.worker.name == "pi-exec-fast"

    # [STRONG] intent routes to pi-exec-strong without flipping project.escalated
    assert loop2._should_escalate_explore(proj_s, strong_intent) is True
    client2.set_project_escalated.assert_not_called()
    sel = loop2._select_worker("p_s", "explore", prefer_strong=True)
    assert sel.worker is not None
    assert sel.worker.name == "pi-exec-strong"


# ==================== C7: bwrap isolation, reason_conclude fallback, workspace index, complete bug fix ====================

def test_v3_7a_bwrap_filesystem_isolation(tmp_path: Path) -> None:
    import shutil
    from cairn.dispatcher.runtime.local_process import LocalProcess, _maybe_wrap_bwrap

    root = tmp_path / "ctfwork"
    wd = root / "proj_curr"
    sibling = root / "proj_other"
    wd.mkdir(parents=True)
    sibling.mkdir(parents=True)
    (wd / "mine.txt").write_text("ok", encoding="utf-8")
    (sibling / "secret.txt").write_text("secret", encoding="utf-8")

    # 1. CAIRN_SANDBOX_BWRAP=0 disables wrapping
    cmd_off = _maybe_wrap_bwrap(["ls"], wd, {"CAIRN_ISOLATE_ROOTS": str(root), "CAIRN_SANDBOX_BWRAP": "0"})
    assert cmd_off == ["ls"]

    # 2. Enabled bwrap hides sibling while preserving workdir & /tmp
    if shutil.which("bwrap") is not None:
        proc = LocalProcess(
            [
                "python3",
                "-c",
                "import os, sys; "
                "assert open(\"mine.txt\").read() == \"ok\"; "
                "assert not os.path.exists(sys.argv[1]); "
                "assert os.path.isdir(\"/tmp\"); "
                "print(\"BWRAP_OK\")",
                str(sibling / "secret.txt"),
            ],
            env={"CAIRN_ISOLATE_ROOTS": str(root), "CAIRN_SANDBOX_BWRAP": "1"},
            workdir=wd,
            timeout_seconds=10,
        )
        proc.start()
        res = proc.communicate(timeout=10)
        assert res.returncode == 0, f"stderr={res.stderr}"
        assert "BWRAP_OK" in res.stdout


def test_v3_7c_reason_timeout_conclude_fallback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from cairn.dispatcher.tasks import reason as reason_task
    from cairn.dispatcher.workers.adapters.pi import PiDriver

    cfg = DispatchConfig.model_validate({
        "server": "http://127.0.0.1:8080",
        "execution_mode": "local",
        "workspace_root": str(tmp_path),
        "runtime": {"interval": 1, "healthcheck_timeout": 5, "prompt_group": "ctf-web", "max_workers": 2, "max_running_projects": 2, "max_project_workers": 2},
        "tasks": {"bootstrap": {"timeout": 30, "conclude_timeout": 15}, "reason": {"timeout": 30, "conclude_timeout": 20, "max_intents": 2}, "explore": {"timeout": 30, "conclude_timeout": 15}},
        "workers": [{"name": "pi-reason-strong", "type": "pi", "env": {}, "task_types": ["reason"], "max_running": 2, "priority": 0}],
    })
    proj = ProjectDetail(
        project=ProjectMeta(id="p_rc", title="t", status="active", created_at="2026-12-09T00:00:00Z", workdir=str(tmp_path)),
        facts=[Fact(id="origin", description="http://127.0.0.1"), Fact(id="f001", description="recon")],
        intents=[],
        hints=[],
    )
    client = MagicMock()
    client.get_project.return_value = proj
    client.create_intent.return_value = SimpleNamespace(ok=True, status_code=200, text="ok")
    rt = MagicMock()
    rt.ensure_running.return_value = "ctx"
    monkeypatch.setattr(reason_task, "run_healthcheck", lambda *a, **kw: SimpleNamespace(result=ProcessResult(returncode=0, stdout="ok", stderr=""), duration_ms=5))

    calls: list[str] = []
    def _fake_run(*a, **kw):
        phase = kw.get("phase")
        calls.append(str(phase))
        if phase == "reason_execute":
            return ProcessResult(returncode=124, stdout="", stderr="timed out", timed_out=True)
        return ProcessResult(
            returncode=0,
            stdout=json.dumps({"accepted": True, "data": {"intents": [{"from": ["f001"], "description": "next step", "tier": "strong"}]}}),
            stderr="",
        )

    monkeypatch.setattr(reason_task, "run_worker_process", _fake_run)
    monkeypatch.setattr(PiDriver, "prepare_session", lambda self: "sess-rc-1")
    monkeypatch.setattr(PiDriver, "build_execute", lambda self, w, p, s: SimpleNamespace(argv=["pi", "-p", p], session=s, stdin=None))
    monkeypatch.setattr(PiDriver, "build_conclude_command", lambda self, w, p, s: SimpleNamespace(argv=["pi", "--no-tools", "-p", p], session=s, stdin=None))

    out = reason_task.run_reason_task(cfg, client, rt, proj, "facts:\n  origin: x\n", cfg.workers[0], TaskCancellation())
    assert out == "success"
    assert calls == ["reason_execute", "reason_conclude"]
    client.create_intent.assert_called_once()
    assert client.create_intent.call_args.args[2] == "[STRONG] next step"


def test_v3_7d_workspace_index_and_complete_valid_fact_ids(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from cairn.dispatcher.tasks.common import build_workspace_index_appendix
    from cairn.dispatcher.tasks import reason as reason_task

    (tmp_path / ".cairn-pi-sessions").mkdir()
    (tmp_path / ".cairn-pi-sessions" / "sess.jsonl").write_text("SECRET_SHOULD_NOT_APPEAR", encoding="utf-8")
    (tmp_path / "exp.py").write_text("# DO_NOT_OPEN_CONTENT\nprint(1)\n", encoding="utf-8")
    (tmp_path / ".work" / "i004").mkdir(parents=True)
    (tmp_path / ".work" / "i004" / "probe.py").write_text("x = 1\n", encoding="utf-8")

    idx = build_workspace_index_appendix(tmp_path, latest_intent_id="i004", max_chars=1000)
    assert len(idx) <= 1000
    assert "exp.py" in idx
    assert ".work/i004/probe.py" in idx
    assert ".cairn-pi-sessions" not in idx
    assert "DO_NOT_OPEN_CONTENT" not in idx

    # Verify non-tool JSON fallback complete path does not hit UnboundLocalError on valid_fact_ids
    cfg = DispatchConfig.model_validate({
        "server": "http://127.0.0.1:8080",
        "execution_mode": "local",
        "workspace_root": str(tmp_path),
        "runtime": {"interval": 1, "healthcheck_timeout": 5, "prompt_group": "ctf-web", "max_workers": 2, "max_running_projects": 2, "max_project_workers": 2},
        "tasks": {"bootstrap": {"timeout": 30, "conclude_timeout": 15}, "reason": {"timeout": 30, "conclude_timeout": 20, "max_intents": 2}, "explore": {"timeout": 30, "conclude_timeout": 15}},
        "workers": [{"name": "pi-reason-strong", "type": "pi", "env": {}, "task_types": ["reason"], "max_running": 2, "priority": 0}],
    })
    proj = ProjectDetail(
        project=ProjectMeta(id="p_cmp", title="t", status="active", created_at="2026-12-09T00:00:00Z", workdir=str(tmp_path)),
        facts=[Fact(id="origin", description="http://127.0.0.1"), Fact(id="f001", description="verified flag{real_one}")],
        intents=[],
        hints=[],
    )
    # Write observed-flags ledger so strict flag_guard passes
    out_dir = tmp_path / ".cairn-outputs"
    out_dir.mkdir(exist_ok=True)
    (out_dir / "observed-flags.jsonl").write_text(json.dumps({"ts": 1, "tool": "bash", "flag": "flag{real_one}"}) + "\n", encoding="utf-8")

    client = MagicMock()
    client.get_project.return_value = proj
    client.complete.return_value = SimpleNamespace(ok=True, status_code=200, text="ok")
    rt = MagicMock()
    rt.ensure_running.return_value = "ctx"
    monkeypatch.setattr(reason_task, "run_healthcheck", lambda *a, **kw: SimpleNamespace(result=ProcessResult(returncode=0, stdout="ok", stderr=""), duration_ms=5))
    monkeypatch.setattr(
        reason_task,
        "run_worker_process",
        lambda *a, **kw: ProcessResult(
            returncode=0,
            stdout=json.dumps({"accepted": True, "data": {"complete": {"from": ["f001", "h001"], "description": "Solved flag{real_one}"}}}),
            stderr="",
        ),
    )
    out = reason_task.run_reason_task(cfg, client, rt, proj, "facts:\n  origin: x\n", cfg.workers[0], TaskCancellation())
    assert out == "success"
    client.complete.assert_called_once()
    assert client.complete.call_args.args[1] == ["f001"]


def test_bootstrap_crash_records_process_result(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from cairn.dispatcher.tasks import bootstrap as bootstrap_task
    from cairn.server.models import Intent

    cfg = DispatchConfig.model_validate({
        "server": "http://127.0.0.1:8080",
        "execution_mode": "local",
        "workspace_root": str(tmp_path),
        "runtime": {"interval": 1, "healthcheck_timeout": 5, "prompt_group": "ctf-web", "max_workers": 2, "max_running_projects": 2, "max_project_workers": 2},
        "tasks": {"bootstrap": {"timeout": 30, "conclude_timeout": 15}, "reason": {"timeout": 30, "conclude_timeout": 20, "max_intents": 2}, "explore": {"timeout": 30, "conclude_timeout": 15}},
        "workers": [{"name": "pi-exec-fast", "type": "pi", "env": {}, "task_types": ["bootstrap"], "max_running": 2, "priority": 0}],
    })
    proj = ProjectDetail(
        project=ProjectMeta(id="p_boot_crash", title="t", status="active", created_at="2026-12-09T00:00:00Z", workdir=str(tmp_path)),
        facts=[Fact(id="origin", description="http://127.0.0.1"), Fact(id="goal", description="flag")],
        intents=[],
        hints=[],
    )
    intent = Intent(id="i001", **{"from": ["origin"]}, description="bootstrap", creator="dispatcher.bootstrap", created_at="2026-12-09T00:00:00Z")
    client = MagicMock()
    rt = MagicMock()
    rt.ensure_running.side_effect = RuntimeError("boom")
    posted = []
    monkeypatch.setattr(bootstrap_task, "post_execution_record", lambda **kw: posted.append(kw))
    monkeypatch.setattr(bootstrap_task, "best_effort_release", lambda *a, **kw: None)
    monkeypatch.setattr(bootstrap_task, "best_effort_reconcile_steers", lambda *a, **kw: None)

    out = bootstrap_task.run_bootstrap_task(cfg, client, rt, proj, intent, cfg.workers[0], TaskCancellation())
    assert out == "failed"
    assert len(posted) == 1
    assert posted[0]["status"] == "failed"
    assert "[TASK_CRASH] RuntimeError: boom" in posted[0]["result"].stderr


def test_v3_7f_explore_cancelled_writes_handoff_card(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from cairn.dispatcher.workers.adapters.pi import PiDriver

    cfg = DispatchConfig.model_validate({
        "server": "http://127.0.0.1:8080",
        "execution_mode": "local",
        "workspace_root": str(tmp_path),
        "runtime": {"interval": 1, "healthcheck_timeout": 5, "prompt_group": "default", "max_workers": 2, "max_running_projects": 2, "max_project_workers": 2},
        "tasks": {"bootstrap": {"timeout": 30, "conclude_timeout": 15}, "reason": {"timeout": 60, "max_intents": 2}, "explore": {"timeout": 30, "conclude_timeout": 15}},
        "workers": [{"name": "pi-main", "type": "pi", "env": {}, "task_types": ["explore"], "max_running": 2, "priority": 0}],
    })
    proj = ProjectDetail(
        project=ProjectMeta(id="p_cancel", title="t", status="active", created_at="2026-12-09T00:00:00Z", workdir=str(tmp_path)),
        facts=[Fact(id="origin", description="http://127.0.0.1")],
        intents=[],
        hints=[],
    )
    intent = Intent(id="i009", **{"from": ["origin"]}, to=None, description="probe", creator="reason", worker="pi-main", created_at="2026-12-09T00:00:00Z")
    sess_dir = tmp_path / ".cairn-pi-sessions"
    sess_dir.mkdir(parents=True)
    sess_id = "2026-12-09_cancel-s1"
    (sess_dir / f"{sess_id}.jsonl").write_text(
        "\n".join([
            json.dumps({"type": "session", "timestamp": "2026-12-09T00:00:00Z"}),
            json.dumps({"message": {"role": "assistant", "content": [{"type": "toolCall", "id": "t1", "name": "bash", "arguments": {"command": "curl -s http://target/1"}}]}}),
            json.dumps({"message": {"role": "toolResult", "toolCallId": "t1", "content": [{"type": "text", "text": "ok1"}]}}),
            json.dumps({"message": {"role": "assistant", "content": [{"type": "toolCall", "id": "t2", "name": "bash", "arguments": {"command": "python3 probe.py"}}]}}),
            json.dumps({"message": {"role": "toolResult", "toolCallId": "t2", "content": [{"type": "text", "text": "ok2"}]}}),
        ]) + "\n",
        encoding="utf-8",
    )

    client = MagicMock()
    rt = MagicMock()
    rt.ensure_running.return_value = "ctx"
    monkeypatch.setattr(explore_task, "run_healthcheck", lambda *a, **kw: SimpleNamespace(result=ProcessResult(returncode=0, stdout="ok", stderr=""), duration_ms=5))
    monkeypatch.setattr(PiDriver, "prepare_session", lambda self: sess_id)
    monkeypatch.setattr(PiDriver, "build_execute", lambda self, w, p, s: SimpleNamespace(argv=["pi", "-p", p], session=s, stdin=None))
    monkeypatch.setattr(explore_task, "_run_process", lambda *a, **kw: ProcessResult(returncode=-15, stdout="", stderr="", cancelled=True, cancel_reason="project_stopped"))

    out = explore_task.run_explore_task(cfg, client, rt, proj, "facts:\n  origin: x\n", intent, cfg.workers[0], TaskCancellation())
    assert out == "cancelled"
    handoff_file = tmp_path / ".cairn-outputs" / "handoff-i009.md"
    assert handoff_file.is_file(), "cancelled explore_execute must write handoff card"
    content = handoff_file.read_text(encoding="utf-8")
    assert "python3 probe.py" not in content
    pointer = json.loads(content.split("\n", 1)[1])
    assert pointer["session_id"] == sess_id and pointer["outcome"] == "cancelled"
    assert pointer["records"][-1]["line"] == 4
    assert pointer["records"][-1]["result_line"] == 5
