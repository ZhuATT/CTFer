from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
import yaml

from cairn.dispatcher.config import DispatchConfig, WorkerConfig
from cairn.dispatcher.runtime.cancellation import TaskCancellation
from cairn.dispatcher.runtime.local_process import LocalProcess
from cairn.dispatcher.runtime.process import ProcessResult
from cairn.dispatcher.tasks import explore as explore_task
from cairn.dispatcher.tasks import reason as reason_task
from cairn.dispatcher.tasks.common import compact_graph_yaml_for_worker, save_full_graph_snapshot
from cairn.dispatcher.workers.adapters.pi import PiDriver
from cairn.server.models import Fact, Intent, ProjectDetail, ProjectMeta


def test_a20_pi_driver_execute_and_conclude_use_stdin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    driver = PiDriver()
    worker = WorkerConfig(
        name="pi-exec",
        type="pi",
        task_types=["explore"],
        max_running=1,
        priority=0,
        env={"PI_MODEL": "claude-sonnet-4-5"},
    )
    session = driver.prepare_session()
    assert session is not None

    prompt = "x" * 200_000
    exec_cmd = driver.build_execute(worker, prompt, session)
    assert "--" not in exec_cmd.argv
    assert prompt not in exec_cmd.argv
    assert exec_cmd.argv[-1] == "-p"
    assert exec_cmd.stdin == prompt

    conc_cmd = driver.build_conclude_command(worker, prompt, session)
    assert "--no-tools" in conc_cmd.argv
    assert "--session-id" in conc_cmd.argv
    assert "--" not in conc_cmd.argv
    assert prompt not in conc_cmd.argv
    assert conc_cmd.argv[-1] == "-p"
    assert conc_cmd.stdin == prompt


def test_a20_local_process_large_200kb_stdin_and_broken_pipe(tmp_path: Path) -> None:
    payload = ("中文测试载荷-" * 15000)[:200 * 1024]
    proc = LocalProcess(
        [sys.executable, "-c", "import sys; data=sys.stdin.read(); print(len(data))"],
        {},
        tmp_path,
        stdin_input=payload,
    )
    proc.start()
    res = proc.communicate(timeout=10)
    assert res.returncode == 0
    assert res.stdout.strip() == str(len(payload))

    # Child exits immediately without reading stdin -> BrokenPipeError handled gracefully
    proc_early = LocalProcess(
        [sys.executable, "-c", "import sys; sys.stdout.write('early-out'); sys.exit(2)"],
        {},
        tmp_path,
        stdin_input=payload,
    )
    proc_early.start()
    res_early = proc_early.communicate(timeout=10)
    assert res_early.returncode == 2
    assert "early-out" in res_early.stdout

    # stdin_input=None keeps DEVNULL
    proc_none = LocalProcess(
        [sys.executable, "-c", "import sys; print(repr(sys.stdin.read()))"],
        {},
        tmp_path,
        stdin_input=None,
    )
    proc_none.start()
    res_none = proc_none.communicate(timeout=10)
    assert res_none.returncode == 0
    assert res_none.stdout.strip() == "''"


def test_a20_compact_graph_yaml_and_snapshot(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CAIRN_COMPACT_GRAPH_YAML", "1")
    monkeypatch.setenv("CAIRN_COMPACT_KEEP_RECENT_INTENTS", "2")

    long_desc = "DETAILED_DIRECTION_" + ("A" * 300)
    graph = {
        "project": {"title": "demo", "origin": "http://127.0.0.1", "goal": "find flag"},
        "hints": [{"content": "h1", "creator": "Human", "created_at": "2026-12-07 10:00:00"}],
        "facts": [{"id": f"f00{i}", "description": f"fact {i}", "created_at": f"2026-12-07 10:0{i}:00"} for i in range(1, 6)],
        "intents": [
            {
                "from": ["origin"],
                "to": f"f00{i}",
                "description": f"i{i}_{long_desc}",
                "creator": "reason",
                "worker": "exec",
                "created_at": f"2026-12-07 10:0{i}:00",
                "concluded_at": f"2026-12-07 10:0{i}:30",
            }
            for i in range(1, 6)
        ]
        + [
            {
                "from": ["f005"],
                "to": None,
                "description": f"open_{long_desc}",
                "creator": "reason",
                "worker": None,
                "created_at": "2026-12-07 10:06:00",
                "concluded_at": None,
            }
        ],
    }
    raw_yaml = yaml.dump(graph, allow_unicode=True, default_flow_style=False, sort_keys=False)

    ref = save_full_graph_snapshot(tmp_path, raw_yaml)
    assert ref == ".cairn-outputs/graph-full.yaml"
    assert (tmp_path / ".cairn-outputs" / "graph-full.yaml").read_text(encoding="utf-8") == raw_yaml

    compacted_yaml = compact_graph_yaml_for_worker(raw_yaml, full_graph_ref=ref)
    compacted = yaml.safe_load(compacted_yaml)
    assert compacted["project"] == graph["project"]
    assert compacted["hints"] == graph["hints"]
    assert compacted["facts"] == graph["facts"]
    # First 3 concluded intents folded
    for idx in range(3):
        desc = compacted["intents"][idx]["description"]
        assert "[concluded -> f00" in desc
        assert "full details in .cairn-outputs/graph-full.yaml" in desc
        assert compacted["intents"][idx]["to"] == f"f00{idx + 1}"
    # Recent 2 concluded intents + open intent kept verbatim
    assert compacted["intents"][3]["description"] == f"i4_{long_desc}"
    assert compacted["intents"][4]["description"] == f"i5_{long_desc}"
    assert compacted["intents"][5]["description"] == f"open_{long_desc}"

    # Switch off returns verbatim
    monkeypatch.setenv("CAIRN_COMPACT_GRAPH_YAML", "0")
    assert compact_graph_yaml_for_worker(raw_yaml, full_graph_ref=ref) == raw_yaml


def test_a20_task_crash_writes_execution_record_and_releases_lease(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = DispatchConfig.model_validate(
        {
            "server": "http://127.0.0.1:8080",
            "execution_mode": "local",
            "workspace_root": str(tmp_path),
            "runtime": {"interval": 1, "healthcheck_timeout": 5, "prompt_group": "default", "max_workers": 2, "max_running_projects": 2, "max_project_workers": 2},
            "tasks": {
                "bootstrap": {"timeout": 30, "conclude_timeout": 15},
                "reason": {"timeout": 60, "max_intents": 2},
                "explore": {"timeout": 30, "conclude_timeout": 15},
            },
            "workers": [{"name": "pi-main", "type": "pi", "env": {}, "task_types": ["reason", "explore"], "max_running": 1, "priority": 0}],
        }
    )
    proj = ProjectDetail(
        project=ProjectMeta(id="proj_crash", title="t", status="active", created_at="2026-12-07T00:00:00Z", workdir=str(tmp_path)),
        facts=[Fact(id="origin", description="http://127.0.0.1")],
        intents=[],
        hints=[],
    )
    intent = Intent(id="i001", **{"from": ["origin"]}, to=None, description="test", creator="reason", worker="pi-main", created_at="2026-12-07T00:00:00Z")

    client = MagicMock()
    rt = MagicMock()
    rt.ensure_running.return_value = "ctx"
    monkeypatch.setattr(explore_task, "run_healthcheck", lambda *a, **kw: SimpleNamespace(
        result=ProcessResult(returncode=0, stdout="ok", stderr=""), duration_ms=10
    ))
    monkeypatch.setattr(explore_task, "_run_process", MagicMock(side_effect=OSError(7, "Argument list too long")))

    out_exp = explore_task.run_explore_task(cfg, client, rt, proj, "project:\n  title: t\n", intent, cfg.workers[0], TaskCancellation())
    assert out_exp == "failed"
    client.release.assert_called_with("proj_crash", "i001", "pi-main")
    calls = [c.args[1] for c in client.create_execution_record.call_args_list]
    assert any("[TASK_CRASH] OSError:" in (rec.get("stderr") or "") and rec.get("status") == "failed" for rec in calls)

    client.reset_mock()
    monkeypatch.setattr(reason_task, "run_healthcheck", lambda *a, **kw: SimpleNamespace(
        result=ProcessResult(returncode=0, stdout="ok", stderr=""), duration_ms=10
    ))
    monkeypatch.setattr(reason_task, "run_worker_process", MagicMock(side_effect=OSError(7, "Argument list too long")))
    out_rsn = reason_task.run_reason_task(cfg, client, rt, proj, "project:\n  title: t\n", cfg.workers[0], TaskCancellation())
    assert out_rsn == "failed"
    client.release_reason.assert_called()
    calls_rsn = [c.args[1] for c in client.create_execution_record.call_args_list]
    assert any("[TASK_CRASH] OSError:" in (rec.get("stderr") or "") and rec.get("status") == "failed" for rec in calls_rsn)
