"""Stage 10 (Cairn v4 · C1-C5) offline verification tests."""
from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
import yaml

from cairn.dispatcher.config import DispatchConfig, WorkerConfig
from cairn.dispatcher.contracts import extract_explore_handoff_brief, validate_explore_payload
from cairn.dispatcher.prompting import load_prompt
from cairn.dispatcher.runtime.cancellation import TaskCancellation
from cairn.dispatcher.runtime.process import ProcessResult
from cairn.dispatcher.models import ReasonCheckpoint, RunningTask
from cairn.dispatcher.scheduler.loop import DispatcherLoop
from cairn.dispatcher.tasks.bootstrap import run_bootstrap_task
from cairn.dispatcher.tasks.common import (
    compact_graph_yaml_for_worker,
    extract_handoff_card,
    extract_session_token_usage,
    load_handoff_card,
    post_execution_record,
    write_handoff_brief,
)
from cairn.dispatcher.tasks.explore import run_explore_task
from cairn.dispatcher.tasks.reason import run_reason_task
from cairn.server.models import Fact, Hint, Intent, ProjectDetail, ProjectMeta, ProjectSummary


def _make_config(tmp_path: Path, **runtime_overrides) -> DispatchConfig:
    runtime = {
        "interval": 1,
        "healthcheck_timeout": 5,
        "prompt_group": "ctf-web",
        "max_workers": 3,
        "max_running_projects": 2,
        "max_project_workers": 3,
        "wait_running_explores_before_reason": True,
        **runtime_overrides,
    }
    return DispatchConfig.model_validate(
        {
            "server": "http://127.0.0.1:8080",
            "execution_mode": "local",
            "workspace_root": str(tmp_path),
            "runtime": runtime,
            "tasks": {
                "bootstrap": {"timeout": 30, "conclude_timeout": 15},
                "reason": {"timeout": 30, "conclude_timeout": 15, "max_intents": 2},
                "explore": {"timeout": 30, "conclude_timeout": 15},
            },
            "workers": [
                {
                    "name": "exec-fast",
                    "type": "mock",
                    "task_types": ["bootstrap", "explore", "reason"],
                    "max_running": 2,
                    "priority": 0,
                },
                {
                    "name": "exec-strong",
                    "type": "mock",
                    "tier": "strong",
                    "task_types": ["explore"],
                    "max_running": 1,
                    "priority": 0,
                },
            ],
        }
    )


def _make_config_file(tmp_path: Path, **runtime_overrides) -> Path:
    cfg = _make_config(tmp_path, **runtime_overrides)
    cfg_path = tmp_path / "dispatch.yaml"
    cfg_path.write_text(yaml.dump(cfg.model_dump(mode="json"), allow_unicode=True, sort_keys=False), encoding="utf-8")
    return cfg_path


def _make_project(
    tmp_path: Path,
    *,
    facts: list[Fact] | None = None,
    intents: list[Intent] | None = None,
    hints: list[Hint] | None = None,
) -> ProjectDetail:
    proj = ProjectMeta(
        id="proj_s10",
        title="stage10-demo",
        status="active",
        workdir=str(tmp_path),
        created_at="2026-12-25 10:00:00",
        reason=None,
    )
    return ProjectDetail(
        project=proj,
        facts=facts
        or [
            Fact(id="origin", description="http://127.0.0.1:8000"),
            Fact(id="goal", description="find flag"),
            Fact(id="f001", description="recon done"),
        ],
        intents=intents or [],
        hints=hints or [],
    )


def _ok_resp(payload=None):
    return SimpleNamespace(ok=True, status_code=200, text="ok", json=lambda: payload or {})


def _make_fake_driver(captured_prompts: list[str], stdout: str, session_id: str = "sess-s10-01"):
    driver = MagicMock()
    driver.build_healthcheck.return_value = ["echo", "ok"]
    driver.prepare_session.return_value = session_id

    def build_execute(worker, prompt, session):
        captured_prompts.append(prompt)
        return SimpleNamespace(argv=["echo", "run"], session=session, stdin=None)

    driver.build_execute.side_effect = build_execute
    driver.extract_session.side_effect = lambda s, stderr: s
    driver.supports_conclude.return_value = False
    return driver


# --- C1 ---


def test_c1_wait_running_explores_before_reason_and_hint_interrupt(tmp_path: Path):
    cfg_path = _make_config_file(tmp_path, wait_running_explores_before_reason=True)
    i1 = Intent(
        id="i001",
        from_=["origin"],
        to="f001",
        description="first explore done",
        creator="reason",
        worker="exec-fast",
        created_at="2026-12-25 10:00:10",
        concluded_at="2026-12-25 10:01:00",
    )
    i2 = Intent(
        id="i002",
        from_=["origin"],
        to=None,
        description="second explore still running",
        creator="reason",
        worker="exec-fast",
        created_at="2026-12-25 10:00:15",
        concluded_at=None,
    )
    project = _make_project(tmp_path, intents=[i1, i2])
    client = MagicMock()
    client.get_project.return_value = project
    client.export_project.return_value = "facts: []\nintents: []\n"
    client.list_executions.return_value = []
    client.claim_reason.return_value = _ok_resp()

    loop = DispatcherLoop(cfg_path)
    loop.client = client
    loop.runtime_executor = MagicMock()
    try:
        # Simulate i002 currently running locally
        fut = MagicMock()
        fut.done.return_value = False
        loop.futures[fut] = RunningTask("proj_s10", "explore", "exec-fast", TaskCancellation(), intent_id="i002")
        loop.reason_checkpoints["proj_s10"] = ReasonCheckpoint(
            fact_count=2,
            hint_count=0,
            open_intent_count=1,
        )
        summary = ProjectSummary(
            id="proj_s10",
            title="stage10-demo",
            status="active",
            created_at="2026-12-25 10:00:00",
            fact_count=3,
            intent_count=2,
            working_intent_count=1,
            unclaimed_intent_count=0,
            hint_count=0,
        )

        # No new hint -> must wait for i002 instead of waking reason
        assert loop._try_dispatch_project(summary) is False
        client.claim_reason.assert_not_called()

        # New human hint -> must interrupt and dispatch reason immediately
        project.hints.append(
            Hint(id="h001", content="check /admin", creator="human", created_at="2026-12-25 10:02:00")
        )
        summary_with_hint = summary.model_copy(update={"hint_count": 1})
        assert loop._try_dispatch_project(summary_with_hint) is True
        client.claim_reason.assert_called_once()
    finally:
        loop.close()


def test_c1_compact_graph_folds_concluded_and_cancelled_first_line():
    first_line = "Summary first line " + ("A" * 150)
    raw = {
        "project": {"title": "demo"},
        "facts": [{"id": "f001", "description": "fact1"}],
        "intents": [
            {
                "id": "i001",
                "from": ["origin"],
                "to": "f001",
                "status": "concluded",
                "description": f"{first_line}\nsecond detail line\nthird detail line",
                "concluded_at": "2026-12-25 10:01:00",
            },
            {
                "id": "i002",
                "from": ["origin"],
                "to": None,
                "status": "cancelled",
                "description": f"Cancelled first line\nvery long body {'B' * 200}",
                "cancelled_at": "2026-12-25 10:02:00",
            },
        ],
    }
    raw_yaml = yaml.dump(raw, allow_unicode=True, sort_keys=False)
    compacted = yaml.safe_load(
        compact_graph_yaml_for_worker(
            raw_yaml,
            keep_recent_concluded=0,
            max_folded_chars=120,
            full_graph_ref=".cairn-outputs/graph-full.yaml",
        )
    )
    i1_desc = compacted["intents"][0]["description"]
    i2_desc = compacted["intents"][1]["description"]
    assert "second detail line" not in i1_desc
    assert len(i1_desc.split(" ... ")[0]) <= 120
    assert "[concluded -> f001; full details in .cairn-outputs/graph-full.yaml]" in i1_desc
    assert compacted["intents"][0]["id"] == "i001"
    assert compacted["intents"][0]["to"] == "f001"

    assert "very long body" not in i2_desc
    assert "[cancelled; full details in .cairn-outputs/graph-full.yaml]" in i2_desc


# --- C2 ---


def test_c2_handoff_brief_preferred_and_d1_pointer_slice_hint(tmp_path: Path):
    sess_dir = tmp_path / ".cairn-pi-sessions"
    sess_dir.mkdir(parents=True)
    sess_id = "sess-c2-001"
    sess_file = sess_dir / f"2026-12-25_{sess_id}.jsonl"
    sess_file.write_text(
        "\n".join(
            [
                json.dumps({"message": {"role": "assistant", "content": [{"type": "toolCall", "id": "tc1", "name": "bash", "arguments": {"command": "ls -la"}}]}}),
                json.dumps({"message": {"role": "toolResult", "toolCallId": "tc1", "content": [{"type": "text", "text": "exp.py"}]}}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    # Track B: D1 pointer card includes copyable sed -n slice_hint
    card_path = extract_handoff_card(tmp_path, sess_id, "i009", phase="explore_execute", outcome="timed_out")
    assert card_path is not None
    raw_d1 = load_handoff_card(tmp_path, "i009")
    d1_json = json.loads(raw_d1.split("\n", 1)[1])
    assert "sed -n '" in d1_json["slice_hint"]
    assert f"p' .cairn-pi-sessions/2026-12-25_{sess_id}.jsonl | head -c 4000" in d1_json["slice_hint"]

    # Track A: handoff-brief.md takes priority and clips to <=15 non-empty lines
    brief_lines = [f"line-{idx}" for idx in range(1, 20)]
    brief_path = write_handoff_brief(tmp_path, "i009", "\n".join(brief_lines))
    assert brief_path is not None
    assert Path(brief_path).name == "handoff-brief.md"
    loaded = load_handoff_card(tmp_path, "i009")
    assert "cairn-handoff-brief-v1" in loaded
    assert "line-15" in loaded
    assert "line-16" not in loaded
    assert "旧 session 路径备查，严禁全文读取" in loaded


def test_c2_explore_payload_optional_handoff_brief():
    payload = {
        "accepted": True,
        "data": {
            "description": "partial recon",
            "handoff_brief": "VERIFIED:\n- addr=0x401000\nFALSIFIED:\n- none\nNEXT_STEP:\n- python3 .work/i001/check.py",
        },
    }
    kind, desc = validate_explore_payload(payload)
    assert kind == "fact"
    assert desc == "partial recon"
    assert "addr=0x401000" in (extract_explore_handoff_brief(payload) or "")


# --- C3 ---


def test_c3_static_before_dynamic_in_all_three_tasks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    manifest = tmp_path / "env-manifest.md"
    manifest.write_text("TOOL_STATIC_ENV_MARKER: pwntools=4.12", encoding="utf-8")
    monkeypatch.setenv("CAIRN_ENV_MANIFEST_FILE", str(manifest))

    cfg = _make_config(tmp_path)
    worker = cfg.workers[0]
    intent = Intent(
        id="i001",
        from_=["origin"],
        to=None,
        description="DYNAMIC_INTENT_DESC",
        creator="reason",
        worker=worker.name,
        created_at="2026-12-25 10:00:00",
    )
    project = _make_project(
        tmp_path,
        intents=[intent],
        hints=[Hint(id="h001", content="DYNAMIC_HINT_TEXT", creator="human", created_at="2026-12-25 10:01:00")],
    )
    write_handoff_brief(tmp_path, "i001", "VERIFIED:\n- DYNAMIC_HANDOFF_TEXT")

    client = MagicMock()
    client.get_project.return_value = project
    client.create_execution_record.return_value = _ok_resp()
    client.conclude_intent.return_value = _ok_resp({"id": "f002"})
    client.heartbeat.return_value = _ok_resp()
    client.release_intent.return_value = _ok_resp()
    client.complete.return_value = _ok_resp()
    client.create_intent.return_value = _ok_resp()
    client.claim_reason.return_value = _ok_resp()
    client.release_reason.return_value = _ok_resp()
    client.heartbeat_reason.return_value = _ok_resp()

    rt_exec = MagicMock()
    rt_exec.ensure_running.return_value = "ctx"

    def _run_ok(*args, **kwargs):
        return ProcessResult(
            returncode=0,
            stdout=json.dumps({"accepted": True, "data": {"description": "done"}}),
            stderr="",
        )

    # explore
    exp_prompts: list[str] = []
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr("cairn.dispatcher.tasks.explore.get_driver", lambda _: _make_fake_driver(exp_prompts, ""))
        mp.setattr("cairn.dispatcher.tasks.explore.run_healthcheck", lambda *a, **k: SimpleNamespace(result=ProcessResult(0, "ok", ""), duration_ms=1))
        mp.setattr("cairn.dispatcher.tasks.explore._run_process", _run_ok)
        run_explore_task(
            cfg, client, rt_exec, project, "facts:\n- id: f001\n  description: DYNAMIC_GRAPH_YAML\n", intent, worker, TaskCancellation(), diagnostics={}, escalated=True
        )
    ep = exp_prompts[0]
    assert ep.index("TOOL_STATIC_ENV_MARKER") < ep.index("DYNAMIC_GRAPH_YAML") < ep.index("DYNAMIC_HINT_TEXT") < ep.index("DYNAMIC_HANDOFF_TEXT") < ep.index("[ESCALATED_STRONG]")
    assert "严禁将前轮 `.cairn-pi-sessions/*.jsonl` 全文读入或转储到文件" in ep

    # reason
    reason_prompts: list[str] = []
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr("cairn.dispatcher.tasks.reason.get_driver", lambda _: _make_fake_driver(reason_prompts, ""))
        mp.setattr("cairn.dispatcher.tasks.reason.run_healthcheck", lambda *a, **k: SimpleNamespace(result=ProcessResult(0, "ok", ""), duration_ms=1))
        mp.setattr(
            "cairn.dispatcher.tasks.reason.run_worker_process",
            lambda *a, **k: ProcessResult(0, json.dumps({"accepted": True, "data": {"intents": [{"from": ["f001"], "description": "next"}]}}), ""),
        )
        run_reason_task(
            cfg, client, rt_exec, project, "facts:\n- id: f001\n  description: DYNAMIC_GRAPH_YAML\n", worker, TaskCancellation(), diagnostics={}
        )
    rp = reason_prompts[0]
    assert rp.index("TOOL_STATIC_ENV_MARKER") < rp.index("DYNAMIC_GRAPH_YAML") < rp.index("DYNAMIC_HINT_TEXT")

    # bootstrap
    boot_prompts: list[str] = []
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr("cairn.dispatcher.tasks.bootstrap.get_driver", lambda _: _make_fake_driver(boot_prompts, ""))
        mp.setattr("cairn.dispatcher.tasks.bootstrap.run_healthcheck", lambda *a, **k: SimpleNamespace(result=ProcessResult(0, "ok", ""), duration_ms=1))
        mp.setattr(
            "cairn.dispatcher.tasks.bootstrap.run_worker_process",
            lambda *a, **k: ProcessResult(0, json.dumps({"accepted": True, "data": {"handoff": True, "fact": {"description": "boot ok"}}}), ""),
        )
        run_bootstrap_task(cfg, client, rt_exec, project, intent, worker, TaskCancellation(), diagnostics={})
    bp = boot_prompts[0]
    assert bp.index("TOOL_STATIC_ENV_MARKER") < bp.index("DYNAMIC_HINT_TEXT")


def test_c3_extract_session_token_usage_and_diagnostics(tmp_path: Path):
    sess_dir = tmp_path / ".cairn-pi-sessions"
    sess_dir.mkdir(parents=True)
    # Target session
    (sess_dir / "2026-12-25_sess-target.jsonl").write_text(
        "\n".join(
            [
                json.dumps({"message": {"usage": {"input": 2000, "output": 300, "cacheRead": 8000}}}),
                json.dumps({"message": {"usage": {"input": 500, "output": 100, "cacheRead": 1500}}}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    # Unrelated session must NOT be counted
    (sess_dir / "2026-12-25_sess-other.jsonl").write_text(
        json.dumps({"message": {"usage": {"input": 99999, "output": 99999, "cacheRead": 99999}}}) + "\n",
        encoding="utf-8",
    )

    usage = extract_session_token_usage(tmp_path, "sess-target")
    assert usage["input_tokens"] == 2500
    assert usage["output_tokens"] == 400
    assert usage["cache_read_tokens"] == 9500
    assert usage["cache_hit_pct"] == 79

    diags: dict[str, str] = {}
    client = MagicMock()
    client.create_execution_record.return_value = _ok_resp()
    post_execution_record(
        client=client,
        project_id="proj_s10",
        intent_id="i001",
        worker="exec-fast",
        phase="explore_execute",
        status="success",
        started_at="2026-12-25 10:00:00",
        finished_at="2026-12-25 10:00:10",
        duration_ms=10000,
        result=ProcessResult(0, "", ""),
        session_id="sess-target",
        diagnostics=diags,
        workdir=tmp_path,
    )
    assert diags["input_tokens"] == "2500"
    assert diags["output_tokens"] == "400"
    assert diags["cache_read_tokens"] == "9500"
    assert diags["cache_hit_pct"] == "79"


# --- C4 ---


def test_c4_escalated_flag_passed_and_prompt_toggle(tmp_path: Path):
    cfg = _make_config(tmp_path, auto_escalate_after_explores=1)
    worker = cfg.workers[0]
    intent = Intent(
        id="i001",
        from_=["origin"],
        to=None,
        description="[STRONG] reverse binary",
        creator="reason",
        worker=worker.name,
        created_at="2026-12-25 10:00:00",
    )
    project = _make_project(tmp_path, intents=[intent])
    client = MagicMock()
    client.get_project.return_value = project
    client.create_execution_record.return_value = _ok_resp()
    client.conclude_intent.return_value = _ok_resp({"id": "f002"})
    client.heartbeat.return_value = _ok_resp()
    client.release_intent.return_value = _ok_resp()
    rt_exec = MagicMock()
    rt_exec.ensure_running.return_value = "ctx"

    for flag in (True, False):
        prompts: list[str] = []
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr("cairn.dispatcher.tasks.explore.get_driver", lambda _: _make_fake_driver(prompts, ""))
            mp.setattr("cairn.dispatcher.tasks.explore.run_healthcheck", lambda *a, **k: SimpleNamespace(result=ProcessResult(0, "ok", ""), duration_ms=1))
            mp.setattr(
                "cairn.dispatcher.tasks.explore._run_process",
                lambda *a, **k: ProcessResult(0, json.dumps({"accepted": True, "data": {"description": "done"}}), ""),
            )
            run_explore_task(
                cfg, client, rt_exec, project, "facts: []\n", intent, worker, TaskCancellation(), diagnostics={}, escalated=flag
            )
        assert ("[ESCALATED_STRONG]" in prompts[0]) is flag

    # Loop passes escalated=prefer_strong
    cfg_path = _make_config_file(tmp_path, auto_escalate_after_explores=1)
    loop = DispatcherLoop(cfg_path)
    loop.client = client
    loop.runtime_executor = rt_exec
    submitted_kwargs = {}

    class _FakeExec:
        def submit(self, fn, *args, **kwargs):
            submitted_kwargs.update(kwargs)
            return MagicMock()

        def shutdown(self, wait=True):
            return None

    loop.task_executor = _FakeExec()
    try:
        assert loop._dispatch_explore(project, "facts: []\n", intent) is True
        assert submitted_kwargs["escalated"] is True
    finally:
        loop.close()


# --- C5 ---


def test_c5_prompts_contain_unverified_hypothesis_boundary():
    for name in ("bootstrap.md", "explore.md", "explore_conclude.md"):
        content = load_prompt("ctf-web", name)
        assert "[UNVERIFIED_HYPOTHESIS]" in content
        assert "严禁写成既定前提" in content
