from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
import time

import pytest

from cairn.dispatcher.runtime.local_process import LocalProcess
from cairn.dispatcher.runtime.process import ProcessResult
from cairn.dispatcher.tasks.common import (
    _RECOVERY_MARKER,
    build_workspace_index_appendix,
    extract_handoff_card,
    load_handoff_card,
    post_execution_record,
    write_last_trace_index,
)
from cairn.server.trace import parse_session_trace


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    stat_path = Path(f"/proc/{pid}/stat")
    if stat_path.is_file():
        try:
            raw = stat_path.read_text(encoding="ascii", errors="replace")
            rp = raw.rfind(")")
            if rp != -1 and raw[rp + 2 :].split()[0] == "Z":
                return False
        except OSError:
            return False
    return True


def _bwrap_env(tmp_path: Path) -> dict[str, str]:
    if shutil.which("bwrap") is None:
        return {}
    return {
        "CAIRN_SANDBOX_BWRAP": "1",
        "CAIRN_ISOLATE_ROOTS": str(tmp_path.parent),
    }


def test_d2_leader_exits_descendant_holds_pipe_preserves_output_and_reclaims(tmp_path: Path) -> None:
    """Reproduces the exact proj_030 §3 P0 bwrap gap: leader exits 0 while child holds stdout."""
    pid_file = tmp_path / "child.pid"
    script = (
        "import subprocess, sys, pathlib; "
        "p = subprocess.Popen([sys.executable, '-c', 'import sys, time; print(\"CHILD_MARKER_1\", flush=True); time.sleep(30)']); "
        f"pathlib.Path({str(pid_file)!r}).write_text(str(p.pid)); "
        "print('LEADER_MARKER_0', flush=True); "
        "sys.exit(0)"
    )
    proc = LocalProcess(
        [sys.executable, "-c", script],
        _bwrap_env(tmp_path),
        tmp_path,
        kill_after_seconds=1,
    )
    proc.start()
    res = proc.communicate(timeout=0.8)

    assert res.timed_out is True
    assert res.cleanup_complete is True
    assert "LEADER_MARKER_0" in res.stdout
    assert "CHILD_MARKER_1" in res.stdout
    assert res.output_path is not None
    out_file = tmp_path / res.output_path
    assert out_file.is_file()
    disk_text = out_file.read_text(encoding="utf-8")
    assert "LEADER_MARKER_0" in disk_text
    assert "CHILD_MARKER_1" in disk_text
    child_pid = int(pid_file.read_text().strip())
    assert not _pid_alive(child_pid)


def test_d2_setsid_descendant_and_sigterm_ignorer_reclaimed_without_touching_bystander(tmp_path: Path) -> None:
    """Covers §11.2: leader exits 1, setsid child with DEVNULL + SIGTERM-ignoring child are reclaimed; bystander lives."""
    bystander = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    try:
        pids_file = tmp_path / "desc.json"
        ready_file = tmp_path / "p2.ready"
        p2_script = tmp_path / "p2_ign.py"
        p2_script.write_text(
            "import pathlib, signal, time\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            f"pathlib.Path({str(ready_file)!r}).write_text('ok')\n"
            "time.sleep(30)\n",
            encoding="utf-8",
        )
        leader_script = tmp_path / "leader.py"
        leader_script.write_text(
            "import json, pathlib, subprocess, sys, time\n"
            "p1 = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'], "
            "stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)\n"
            f"p2 = subprocess.Popen([sys.executable, {str(p2_script)!r}], "
            "stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)\n"
            "dl = time.monotonic() + 3.0\n"
            f"while not pathlib.Path({str(ready_file)!r}).exists() and time.monotonic() < dl:\n"
            "    time.sleep(0.02)\n"
            f"pathlib.Path({str(pids_file)!r}).write_text(json.dumps([p1.pid, p2.pid]))\n"
            "sys.exit(1)\n",
            encoding="utf-8",
        )
        proc = LocalProcess(
            [sys.executable, str(leader_script)],
            _bwrap_env(tmp_path),
            tmp_path,
            kill_after_seconds=1,
        )
        proc.start()
        res = proc.communicate(timeout=5)
        assert res.returncode == 1
        assert res.timed_out is False
        assert res.cleanup_complete is True

        desc_pids = json.loads(pids_file.read_text())
        for dpid in desc_pids:
            if _pid_alive(dpid):
                st = Path(f"/proc/{dpid}/stat").read_text(errors="replace") if Path(f"/proc/{dpid}/stat").exists() else "GONE"
                try:
                    env_has = f"CAIRN_RUN_ID={res.run_id}".encode() in Path(f"/proc/{dpid}/environ").read_bytes()
                except OSError as exc:
                    env_has = f"ERR:{exc}"
                raise AssertionError(f"descendant {dpid} alive! run_id={res.run_id} env_has={env_has} stat={st!r}")

        # Next execution runs cleanly while bystander is untouched
        proc2 = LocalProcess([sys.executable, "-c", "print('NEXT_OK')"], {}, tmp_path)
        proc2.start()
        res2 = proc2.communicate(timeout=5)
        assert res2.returncode == 0
        assert "NEXT_OK" in res2.stdout
        assert _pid_alive(bystander.pid), "bystander process must remain alive"
    finally:
        bystander.kill()
        bystander.wait()


def test_d2_large_dual_streams_chunked_utf8_and_repeated_cancel(tmp_path: Path) -> None:
    # 1. Large dual streams + chunked multibyte UTF-8
    script = (
        "import sys; "
        "b = '中文测试块'.encode('utf-8'); "
        "sys.stdout.buffer.write(b[:2]); sys.stdout.buffer.flush(); "
        "sys.stdout.buffer.write(b[2:] + b'\\n'); sys.stdout.buffer.flush(); "
        "sys.stdout.write('O' * 150000 + '\\n'); "
        "sys.stderr.write('E' * 150000 + '\\n'); "
    )
    proc = LocalProcess([sys.executable, "-c", script], {}, tmp_path)
    proc.start()
    res = proc.communicate(timeout=10)
    assert res.returncode == 0
    assert res.output_complete is True
    assert "中文测试块" in res.stdout
    assert len(res.stdout) >= 150000
    assert len(res.stderr) >= 150000

    # 2. Repeated cancel is idempotent and preserves first reason
    proc_c = LocalProcess([sys.executable, "-c", "import time; time.sleep(30)"], {}, tmp_path, kill_after_seconds=1)
    proc_c.start()

    def _do_cancel() -> None:
        proc_c.cancel("first-reason")
        proc_c.cancel("second-reason")

    t = threading.Timer(0.1, _do_cancel)
    t.start()
    try:
        res_c = proc_c.communicate(timeout=5)
    finally:
        t.cancel()
    assert res_c.cancelled is True
    assert res_c.cancel_reason == "first-reason"
    assert res_c.cleanup_complete is True


def test_d2_pi_bash_sdk_detached_group_reclaimed(tmp_path: Path) -> None:
    """Verifies §11.2 / §7.3 with the actual installed Pi createLocalBashOperations()."""
    pi_bash_mod = Path("/usr/lib/node_modules/@earendil-works/pi-coding-agent/dist/core/tools/bash.js")
    if not pi_bash_mod.is_file() or shutil.which("node") is None:
        pytest.skip("installed pi-coding-agent bash module not present")

    pid_file = tmp_path / "pi_bash_child.pid"
    runner_js = tmp_path / "run_pi_bash.mjs"
    runner_js.write_text(
        f"""
import fs from "node:fs";
import {{ createLocalBashOperations }} from {json.dumps(str(pi_bash_mod))};
const ops = createLocalBashOperations();
await ops.exec(
  "python3 -c 'import time; time.sleep(30)' </dev/null >/dev/null 2>&1 & echo $! > {pid_file}; exit 1",
  {json.dumps(str(tmp_path))},
  {{ onData: () => {{}} }}
);
process.exit(1);
""",
        encoding="utf-8",
    )
    proc = LocalProcess(["node", str(runner_js)], {}, tmp_path, kill_after_seconds=1)
    proc.start()
    res = proc.communicate(timeout=10)
    assert res.cleanup_complete is True
    assert pid_file.is_file()
    child_pid = int(pid_file.read_text().strip())
    assert not _pid_alive(child_pid), f"Pi Bash detached child {child_pid} must be reclaimed"


def test_d1_handoff_card_early_results_work_dirs_partial_tail_and_isolation(tmp_path: Path) -> None:
    ws = tmp_path / "proj_a"
    sibling = tmp_path / "proj_b"
    ws.mkdir()
    sibling.mkdir()
    (sibling / "secret.txt").write_text("SIBLING_SECRET", encoding="utf-8")

    # Bash-generated files in .work/i002 + symlink escaping workspace
    (ws / ".work" / "i002").mkdir(parents=True)
    (ws / ".work" / "i002" / "pb.py").write_text("print(1)\n", encoding="utf-8")
    (ws / ".work" / "i002" / "escape_link").symlink_to(sibling / "secret.txt")
    (ws / "script.py").write_text("print('ok')\n", encoding="utf-8")

    sid = "sess_d1_test_001"
    sdir = ws / ".cairn-pi-sessions"
    sdir.mkdir(parents=True)
    sfile = sdir / f"20261216_{sid}.jsonl"

    lines = [
        json.dumps({"type": "session", "id": sid}),
        # Early call 1: write script.py (ok)
        json.dumps({"type": "message", "message": {"role": "assistant", "content": [{"type": "toolCall", "id": "c1", "name": "write", "arguments": {"path": "script.py"}}]}}),
        json.dumps({"type": "message", "message": {"role": "toolResult", "toolCallId": "c1", "isError": False, "content": [{"type": "text", "text": "EARLY_MARKER_OK"}]}}),
        # Call 2: bash error result
        json.dumps({"type": "message", "message": {"role": "assistant", "content": [{"type": "toolCall", "id": "c2", "name": "bash", "arguments": {"command": "false"}}]}}),
        json.dumps({"type": "message", "message": {"role": "toolResult", "toolCallId": "c2", "isError": True, "content": [{"type": "text", "text": "boom"}]}}),
        # Call 3: write attempting path escape -> must NOT appear in artifacts
        json.dumps({"type": "message", "message": {"role": "assistant", "content": [{"type": "toolCall", "id": "c3", "name": "write", "arguments": {"path": "../proj_b/secret.txt"}}]}}),
        json.dumps({"type": "message", "message": {"role": "toolResult", "toolCallId": "c3", "isError": False, "content": [{"type": "text", "text": "ok"}]}}),
        # Call 4: incomplete call (no toolResult)
        json.dumps({"type": "message", "message": {"role": "assistant", "content": [{"type": "toolCall", "id": "c4", "name": "bash", "arguments": {"command": "sleep 99"}}]}}),
        # Partial truncated JSON tail line
        '{"type":"message","message":{"role":"toolResult","toolCallId":"c4"',
    ]
    sfile.write_text("\n".join(lines) + "\n", encoding="utf-8")

    fake_proc = ProcessResult(
        returncode=137,
        stdout="",
        stderr="",
        timed_out=True,
        run_id="run-abc",
        output_path=".cairn-outputs/proc-run-abc.log",
        output_complete=False,
        cleanup_complete=True,
    )
    card_path = extract_handoff_card(ws, sid, "i003", phase="explore", outcome="timed_out", process_result=fake_proc)
    assert card_path is not None

    raw = load_handoff_card(ws, "i003")
    assert raw.startswith(_RECOVERY_MARKER)
    card = json.loads(raw[len(_RECOVERY_MARKER) :])
    assert card["last_complete_line"] == 8
    assert card["partial_tail_line"] == 9
    assert card["total_tool_calls"] == 4
    assert card["artifacts"] == ["script.py"]
    assert all("proj_b" not in a for a in card["artifacts"])
    assert any(".work/i002/" in d for d in card["work_dirs"])
    assert len(card["incomplete_calls"]) == 1 and card["incomplete_calls"][0]["call_id"] == "c4"
    by_id = {r["call_id"]: r for r in card["records"]}
    assert "result_line" in by_id["c1"] and not by_id["c1"].get("is_error")
    assert by_id["c2"].get("is_error") is True
    assert "result_line" not in by_id["c4"]
    assert card["process_output_path"] == ".cairn-outputs/proc-run-abc.log"
    assert card["output_complete"] is False

    # Workspace index exposes .work/ entry
    idx_text = build_workspace_index_appendix(ws, latest_intent_id="i003", interrupted_handoff_id="i003")
    assert ".work/" in idx_text
    assert "proj_b" not in idx_text

    # Normal finish resolves the card
    write_last_trace_index(ws, "sess_d1_resolved", intent_id="i003", phase="explore", outcome="success")
    assert load_handoff_card(ws, "i003") == ""


def test_d1_readonly_replay_of_proj030_three_truncated_sessions(tmp_path: Path) -> None:
    obs_sessions = Path("/home/user/ctfwork/pwn/ezbuf/.cairn-pi-sessions")
    if not obs_sessions.is_dir():
        obs_sessions = Path("/home/user/.cache/cairn-v4-observations/proj030-20261212T035415Z/.cairn-pi-sessions")
    if not obs_sessions.is_dir():
        pytest.skip("proj030 session logs not present")

    # Copy read-only session logs into isolated tmp workspace; NEVER execute historical commands
    ws = tmp_path / "replay_ws"
    sdir = ws / ".cairn-pi-sessions"
    sdir.mkdir(parents=True)
    target_prefixes = ("f89c8006", "06170792", "8d101002")
    total_calls = 0
    for prefix in target_prefixes:
        matches = list(obs_sessions.glob(f"*{prefix}*.jsonl"))
        assert matches, f"missing session for prefix {prefix}"
        src = matches[0]
        dst = sdir / src.name
        shutil.copy2(src, dst)
        sid = src.stem.split("_", 1)[1] if "_" in src.stem else src.stem
        card_p = extract_handoff_card(ws, sid, f"i003_{prefix}", phase="explore", outcome="unhealthy")
        assert card_p is not None
        raw = load_handoff_card(ws, f"i003_{prefix}")
        card = json.loads(raw[len(_RECOVERY_MARKER) :])
        total_calls += card["total_tool_calls"]
        assert card["incomplete_calls"] == []
        # Also verify trace parsing marks length termination as OUTPUT_LIMIT with error_count=0
        parsed = parse_session_trace(dst, max_steps=60)
        assert parsed["stop_reason"] == "length"
        assert parsed["termination_reason"] == "OUTPUT_LIMIT"
        assert parsed["output_limit_count"] >= 1
        assert parsed["error_count"] == 0
        # Quoted [BUDGET_ALERT] in 8d101002 must NOT be misclassified as real BUDGET_ALERT
        if prefix == "8d101002":
            assert all("BUDGET_ALERT" not in (st.get("tags") or []) for st in parsed["steps"])

    assert total_calls == 47


def test_ui_real_pi_sdk_session_manager_serialization_roundtrip(tmp_path: Path) -> None:
    """Verifies §9.2.3: real Pi SDK SessionManager serializes custom guard alerts and trace.py reads them back."""
    sm_mod = Path("/usr/lib/node_modules/@earendil-works/pi-coding-agent/dist/core/session-manager.js")
    if not sm_mod.is_file() or shutil.which("node") is None:
        pytest.skip("installed pi-coding-agent session-manager not present")

    session_dir = tmp_path / "sessions"
    session_dir.mkdir()
    script = tmp_path / "serialize_guard.mjs"
    script.write_text(
        f"""
import {{ SessionManager }} from {json.dumps(str(sm_mod))};
const sm = SessionManager.create({json.dumps(str(tmp_path))}, {json.dumps(str(session_dir))});
sm.appendMessage({{
  role: "assistant",
  stopReason: "toolUse",
  content: [{{ type: "toolCall", id: "sdk_call_1", name: "bash", arguments: {{ command: "echo ok" }} }}],
  timestamp: Date.now(),
}});
sm.appendCustomEntry("cairn_guard_alert", {{
  source: "ctf-guard",
  toolCallId: "sdk_call_1",
  toolName: "bash",
  alerts: [{{ source: "ctf-guard", tag: "BUDGET_ALERT", kind: "explore:time:30" }}],
}});
sm.appendMessage({{
  role: "toolResult",
  toolCallId: "sdk_call_1",
  toolName: "bash",
  isError: false,
  details: {{ cairn_guard_alerts: [{{ source: "ctf-guard", tag: "BUDGET_ALERT", kind: "explore:time:30" }}] }},
  content: [{{ type: "text", text: "ok\\n[BUDGET_ALERT] 剩余 25 秒" }}],
  timestamp: Date.now(),
}});
console.log(sm.getSessionFile());
""",
        encoding="utf-8",
    )
    res = subprocess.run(["node", str(script)], capture_output=True, text=True, check=True)
    sess_file = Path(res.stdout.strip().splitlines()[-1])
    assert sess_file.is_file()
    parsed = parse_session_trace(sess_file, max_steps=10)
    assert parsed["total_steps"] == 1
    assert parsed["steps"][0]["tags"] == ["BUDGET_ALERT"]
    assert parsed["steps"][0]["quoted_tags"] == []


def test_d3_and_ui_prompt_contract_and_structured_alert_source(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[2]
    explore_prompt = (repo_root / "cairn" / "src" / "cairn" / "dispatcher" / "prompts" / "ctf-web" / "explore.md").read_text(encoding="utf-8")
    assert "收到 `[BUDGET_ALERT]` 时**：立即停止新探测" not in explore_prompt
    assert "步数提醒用于检查是否机械重复" in explore_prompt
    assert "90 秒" in explore_prompt
    assert "30 秒" in explore_prompt

    # Verify trace.py distinguishes quoted [BUDGET_ALERT] vs controller-emitted alert + real Pi SessionManager serialization
    sfile = tmp_path / "sess_ui.jsonl"
    entries = [
        {"type": "session", "id": "sess_ui", "timestamp": "2026-12-16T00:00:00Z"},
        {
            "type": "message",
            "timestamp": "2026-12-16T00:00:01Z",
            "message": {
                "role": "assistant",
                "stopReason": "toolUse",
                "content": [
                    {"type": "toolCall", "id": "call_read_prompt", "name": "read", "arguments": {"path": "explore.md"}},
                    {"type": "toolCall", "id": "call_real_budget", "name": "bash", "arguments": {"command": "echo hi"}},
                ],
            },
        },
        # Step 1: reads old prompt text containing [BUDGET_ALERT] without controller metadata -> NOT a real alert
        {
            "type": "message",
            "timestamp": "2026-12-16T00:00:02Z",
            "message": {
                "role": "toolResult",
                "toolCallId": "call_read_prompt",
                "isError": False,
                "content": [{"type": "text", "text": "6. 收到 [BUDGET_ALERT] 时：立即停止新探测"}],
            },
        },
        # Step 2: controller emits structured custom entry + details
        {
            "type": "custom",
            "customType": "cairn_guard_alert",
            "data": {
                "source": "ctf-guard",
                "toolCallId": "call_real_budget",
                "toolName": "bash",
                "alerts": [{"source": "ctf-guard", "tag": "BUDGET_ALERT", "kind": "explore:time:90"}],
            },
        },
        {
            "type": "message",
            "timestamp": "2026-12-16T00:00:03Z",
            "message": {
                "role": "toolResult",
                "toolCallId": "call_real_budget",
                "isError": False,
                "details": {"cairn_guard_alerts": [{"source": "ctf-guard", "tag": "BUDGET_ALERT", "kind": "explore:time:90"}]},
                "content": [{"type": "text", "text": "hi\n[BUDGET_ALERT] 剩余 85 秒"}],
            },
        },
        {
            "type": "message",
            "timestamp": "2026-12-16T00:00:05Z",
            "message": {
                "role": "assistant",
                "stopReason": "length",
                "usage": {"input": 1000, "output": 17000},
                "content": [{"type": "text", "text": "truncated"}],
            },
        },
    ]
    sfile.write_text("\n".join(json.dumps(e, ensure_ascii=False) for e in entries) + "\n", encoding="utf-8")

    parsed = parse_session_trace(sfile, max_steps=20)
    assert parsed["steps"][0]["tags"] == []
    assert parsed["steps"][0]["quoted_tags"] == ["BUDGET_ALERT_UNVERIFIED"]
    assert parsed["steps"][1]["tags"] == ["BUDGET_ALERT"]
    assert parsed["steps"][1]["quoted_tags"] == []
    assert parsed["stop_reason"] == "length"
    assert parsed["termination_reason"] == "OUTPUT_LIMIT"
    assert parsed["output_limit_count"] == 1
    assert parsed["error_count"] == 0


def test_f1_explore_and_bootstrap_forward_process_result_to_handoff_card(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from types import SimpleNamespace
    from unittest.mock import MagicMock

    from cairn.dispatcher.config import DispatchConfig
    from cairn.dispatcher.runtime.cancellation import TaskCancellation
    from cairn.dispatcher.tasks import bootstrap as bootstrap_task
    from cairn.dispatcher.tasks import explore as explore_task
    from cairn.dispatcher.workers.adapters.pi import PiDriver
    from cairn.server.models import Fact, Intent, ProjectDetail, ProjectMeta

    cfg = DispatchConfig.model_validate({
        "server": "http://127.0.0.1:8080",
        "execution_mode": "local",
        "workspace_root": str(tmp_path),
        "runtime": {
            "interval": 1,
            "healthcheck_timeout": 5,
            "prompt_group": "default",
            "max_workers": 2,
            "max_running_projects": 2,
            "max_project_workers": 2,
        },
        "tasks": {
            "bootstrap": {"timeout": 30, "conclude_timeout": 15},
            "reason": {"timeout": 60, "max_intents": 2},
            "explore": {"timeout": 30, "conclude_timeout": 15},
        },
        "workers": [
            {
                "name": "pi-main",
                "type": "pi",
                "env": {},
                "task_types": ["bootstrap", "explore"],
                "max_running": 2,
                "priority": 0,
            }
        ],
    })
    sess_dir = tmp_path / ".cairn-pi-sessions"
    sess_dir.mkdir(parents=True, exist_ok=True)
    sess_id = "2026-12-16_f1-test"
    (sess_dir / f"{sess_id}.jsonl").write_text(
        json.dumps({"type": "session", "timestamp": "2026-12-16T00:00:00Z"})
        + "\n"
        + json.dumps({
            "message": {
                "role": "assistant",
                "content": [{"type": "toolCall", "id": "c1", "name": "bash", "arguments": {"command": "id"}}],
            }
        })
        + "\n",
        encoding="utf-8",
    )

    client = MagicMock()
    rt = MagicMock()
    rt.ensure_running.return_value = "ctx"
    monkeypatch.setattr(PiDriver, "prepare_session", lambda self: sess_id)
    monkeypatch.setattr(
        PiDriver,
        "build_execute",
        lambda self, w, p, s: SimpleNamespace(argv=["pi", "-p", p], session=s, stdin=None),
    )

    # 1) explore timeout with incomplete cleanup + spilled output_path
    proj_exp = ProjectDetail(
        project=ProjectMeta(
            id="p_f1_exp",
            title="t",
            status="active",
            created_at="2026-12-16T00:00:00Z",
            workdir=str(tmp_path),
        ),
        facts=[Fact(id="origin", description="http://127.0.0.1")],
        intents=[],
        hints=[],
    )
    intent_exp = Intent(
        id="i011",
        **{"from": ["origin"]},
        to=None,
        description="probe",
        creator="reason",
        worker="pi-main",
        created_at="2026-12-16T00:00:00Z",
    )
    monkeypatch.setattr(
        explore_task,
        "run_healthcheck",
        lambda *a, **kw: SimpleNamespace(result=ProcessResult(returncode=0, stdout="ok", stderr=""), duration_ms=5),
    )
    monkeypatch.setattr(
        explore_task,
        "post_execution_record",
        lambda **kw: None,
    )
    monkeypatch.setattr(
        explore_task,
        "_run_process",
        lambda *a, **kw: ProcessResult(
            returncode=124,
            stdout="",
            stderr="timed out",
            timed_out=True,
            output_path=".cairn-outputs/explore-i011.log",
            cleanup_complete=False,
        ),
    )

    out_exp = explore_task.run_explore_task(
        cfg, client, rt, proj_exp, "facts:\n  origin: x\n", intent_exp, cfg.workers[0], TaskCancellation()
    )
    assert out_exp == "failed"
    handoff_exp = tmp_path / ".cairn-outputs" / "handoff-i011.md"
    assert handoff_exp.is_file()
    raw_exp = handoff_exp.read_text(encoding="utf-8")
    assert '"cleanup_complete": false' in raw_exp
    ptr_exp = json.loads(raw_exp.split("\n", 1)[1])
    assert ptr_exp["process_output_path"] == ".cairn-outputs/explore-i011.log"
    assert ptr_exp["cleanup_complete"] is False

    # 2) bootstrap failure with incomplete cleanup + spilled output_path
    proj_boot = ProjectDetail(
        project=ProjectMeta(
            id="p_f1_boot",
            title="t",
            status="active",
            created_at="2026-12-16T00:00:00Z",
            workdir=str(tmp_path),
        ),
        facts=[Fact(id="origin", description="http://127.0.0.1")],
        intents=[],
        hints=[],
    )
    intent_boot = Intent(
        id="i012",
        **{"from": ["origin"]},
        to=None,
        description="bootstrap",
        creator="dispatcher.bootstrap",
        worker="pi-main",
        created_at="2026-12-16T00:00:00Z",
    )
    monkeypatch.setattr(
        bootstrap_task,
        "run_healthcheck",
        lambda *a, **kw: SimpleNamespace(result=ProcessResult(returncode=0, stdout="ok", stderr=""), duration_ms=5),
    )
    monkeypatch.setattr(
        bootstrap_task,
        "post_execution_record",
        lambda **kw: None,
    )
    monkeypatch.setattr(
        bootstrap_task,
        "run_worker_process",
        lambda *a, **kw: ProcessResult(
            returncode=1,
            stdout="",
            stderr="boom",
            timed_out=False,
            output_path=".cairn-outputs/bootstrap-i012.log",
            cleanup_complete=False,
        ),
    )

    out_boot = bootstrap_task.run_bootstrap_task(
        cfg, client, rt, proj_boot, intent_boot, cfg.workers[0], TaskCancellation()
    )
    assert out_boot == "failed"
    handoff_boot = tmp_path / ".cairn-outputs" / "handoff-i012.md"
    assert handoff_boot.is_file()
    raw_boot = handoff_boot.read_text(encoding="utf-8")
    assert '"cleanup_complete": false' in raw_boot
    ptr_boot = json.loads(raw_boot.split("\n", 1)[1])
    assert ptr_boot["process_output_path"] == ".cairn-outputs/bootstrap-i012.log"
    assert ptr_boot["cleanup_complete"] is False

def _boot_test_cfg(tmp_path: Path):
    from cairn.dispatcher.config import DispatchConfig
    return DispatchConfig.model_validate({
        "server": "http://127.0.0.1:8080",
        "execution_mode": "local",
        "workspace_root": str(tmp_path),
        "runtime": {
            "interval": 1,
            "healthcheck_timeout": 5,
            "prompt_group": "default",
            "max_workers": 2,
            "max_running_projects": 2,
            "max_project_workers": 2,
        },
        "tasks": {
            "bootstrap": {"timeout": 30, "conclude_timeout": 15},
            "reason": {"timeout": 60, "max_intents": 2},
            "explore": {"timeout": 30, "conclude_timeout": 15},
        },
        "workers": [
            {
                "name": "pi-main",
                "type": "pi",
                "env": {},
                "task_types": ["bootstrap", "explore"],
                "max_running": 2,
                "priority": 0,
            }
        ],
    })


def test_bootstrap_skips_json_and_conclude_when_already_settled_via_tool(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from types import SimpleNamespace
    from unittest.mock import MagicMock
    from cairn.dispatcher.runtime.cancellation import TaskCancellation
    from cairn.dispatcher.runtime.process import ProcessResult
    from cairn.dispatcher.tasks import bootstrap as bootstrap_task
    from cairn.dispatcher.workers.adapters.pi import PiDriver
    from cairn.server.models import Fact, Intent, ProjectDetail, ProjectMeta

    cfg = _boot_test_cfg(tmp_path)
    rt = MagicMock()
    rt.ensure_running.return_value = "ctx"
    monkeypatch.setattr(PiDriver, "prepare_session", lambda self: "sess-boot-1")
    monkeypatch.setattr(
        PiDriver,
        "build_execute",
        lambda self, w, p, s: SimpleNamespace(argv=["pi", "-p", p], session=s, stdin=None),
    )

    completed_proj = ProjectDetail(
        project=ProjectMeta(
            id="p_boot_tool",
            title="t",
            status="completed",
            created_at="2026-12-18T00:00:00Z",
            workdir=str(tmp_path),
        ),
        facts=[Fact(id="origin", description="http://127.0.0.1")],
        intents=[],
        hints=[],
    )
    active_proj = ProjectDetail(
        project=ProjectMeta(
            id="p_boot_tool",
            title="t",
            status="active",
            created_at="2026-12-18T00:00:00Z",
            workdir=str(tmp_path),
        ),
        facts=[Fact(id="origin", description="http://127.0.0.1")],
        intents=[],
        hints=[],
    )
    intent_boot = Intent(
        id="i000",
        **{"from": ["origin"]},
        to=None,
        description="bootstrap",
        creator="dispatcher.bootstrap",
        worker="pi-main",
        created_at="2026-12-18T00:00:00Z",
    )

    client = MagicMock()
    client.get_project.return_value = completed_proj
    monkeypatch.setattr(
        bootstrap_task,
        "run_healthcheck",
        lambda *a, **kw: SimpleNamespace(result=ProcessResult(returncode=0, stdout="ok", stderr=""), duration_ms=5),
    )
    monkeypatch.setattr(bootstrap_task, "post_execution_record", lambda **kw: None)
    monkeypatch.setattr(
        bootstrap_task,
        "run_worker_process",
        lambda *a, **kw: ProcessResult(returncode=0, stdout="Done! Project completed via tool.", stderr="", timed_out=False),
    )
    conclude_called = False

    def _fail_if_conclude(*a, **kw):
        nonlocal conclude_called
        conclude_called = True
        raise AssertionError("should not invoke bootstrap_conclude when already_settled")

    monkeypatch.setattr(bootstrap_task, "build_bootstrap_conclude_prompt", _fail_if_conclude, raising=False)

    out = bootstrap_task.run_bootstrap_task(
        cfg, client, rt, active_proj, intent_boot, cfg.workers[0], TaskCancellation()
    )
    assert out == "success"
    assert conclude_called is False


def test_bootstrap_legacy_json_fallback_still_works(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import json
    from types import SimpleNamespace
    from unittest.mock import MagicMock
    from cairn.dispatcher.runtime.cancellation import TaskCancellation
    from cairn.dispatcher.runtime.process import ProcessResult
    from cairn.dispatcher.tasks import bootstrap as bootstrap_task
    from cairn.dispatcher.workers.adapters.pi import PiDriver
    from cairn.server.models import Fact, Intent, ProjectDetail, ProjectMeta

    cfg = _boot_test_cfg(tmp_path)
    rt = MagicMock()
    rt.ensure_running.return_value = "ctx"
    monkeypatch.setattr(PiDriver, "prepare_session", lambda self: "sess-boot-2")
    monkeypatch.setattr(
        PiDriver,
        "build_execute",
        lambda self, w, p, s: SimpleNamespace(argv=["pi", "-p", p], session=s, stdin=None),
    )

    active_proj = ProjectDetail(
        project=ProjectMeta(
            id="p_boot_json",
            title="t",
            status="active",
            created_at="2026-12-18T00:00:00Z",
            workdir=str(tmp_path),
        ),
        facts=[Fact(id="origin", description="http://127.0.0.1")],
        intents=[],
        hints=[],
    )
    intent_boot = Intent(
        id="i000",
        **{"from": ["origin"]},
        to=None,
        description="bootstrap",
        creator="dispatcher.bootstrap",
        worker="pi-main",
        created_at="2026-12-18T00:00:00Z",
    )

    client = MagicMock()
    client.get_project.return_value = active_proj
    client.conclude.return_value = SimpleNamespace(ok=True, status_code=200, text="ok", data={"fact": {"id": "f001"}}, json=lambda: {"fact": {"id": "f001"}})
    client.complete.return_value = SimpleNamespace(ok=True, status_code=200, text="ok", data={"ok": True})
    monkeypatch.setattr(
        bootstrap_task,
        "run_healthcheck",
        lambda *a, **kw: SimpleNamespace(result=ProcessResult(returncode=0, stdout="ok", stderr=""), duration_ms=5),
    )
    monkeypatch.setattr(bootstrap_task, "post_execution_record", lambda **kw: None)
    legacy_json = json.dumps(
        {
            "accepted": True,
            "data": {
                "fact": {"description": "chain"},
                "complete": {"description": "flag{legacy}"},
            },
        }
    )
    monkeypatch.setattr(
        bootstrap_task,
        "run_worker_process",
        lambda *a, **kw: ProcessResult(returncode=0, stdout=legacy_json, stderr="", timed_out=False),
    )

    out = bootstrap_task.run_bootstrap_task(
        cfg, client, rt, active_proj, intent_boot, cfg.workers[0], TaskCancellation()
    )
    assert out == "success"
    client.complete.assert_called_once()
