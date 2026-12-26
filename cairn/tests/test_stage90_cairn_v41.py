"""Stage 9.0 (Cairn v4.1) verification tests."""
from __future__ import annotations

import json
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from cairn.dispatcher.flag_guard import check_complete_payload, is_structural_noise_flag
from cairn.dispatcher.scheduler.loop import COOLDOWN_LADDER_SECONDS
from cairn.dispatcher.tasks.common import aggregate_project_token_usage, build_budget_status_line


def test_flag_guard_filters_brace_enumerations():
    assert is_structural_noise_flag("ProxyPool{Sources,Discover,Health,Check}") is True
    assert is_structural_noise_flag("scan/{active,route,shiro}") is True
    assert is_structural_noise_flag("flag{real_ctf_secret_12345}") is False


def test_flag_guard_open_research_allows_no_flag(monkeypatch):
    monkeypatch.setenv("CAIRN_FLAG_GUARD", "strict")
    ok_strict, reason_strict = check_complete_payload(
        "逆向分析完成：ProxyPool{Sources,Discover,Health,Check}",
        "已输出完整逆向报告，无 CTF flag。",
        mode="strict",
        task_mode="ctf_flag",
    )
    assert ok_strict is False
    assert "strict" in reason_strict

    ok_open, reason_open = check_complete_payload(
        "逆向分析完成：ProxyPool{Sources,Discover,Health,Check}",
        "已输出完整逆向报告，无 CTF flag。",
        mode="strict",
        task_mode="open_research",
    )
    assert ok_open is True
    assert reason_open == "no_flag_pattern_allowed"


def test_flag_guard_open_research_still_rejects_decoy():
    ok, reason = check_complete_payload(
        "test",
        "flag{sample}",
        task_mode="open_research",
    )
    assert ok is False
    assert "decoy" in reason


def test_budget_token_aggregation_and_status_line(tmp_path: Path):
    sess_dir = tmp_path / ".cairn-pi-sessions"
    sess_dir.mkdir()
    lines = [
        json.dumps({"message": {"role": "assistant", "usage": {"input": 12000, "output": 800, "cacheRead": 8000}}}),
        json.dumps({"message": {"role": "assistant", "usage": {"input": 3000, "output": 200, "cacheRead": 2000}}}),
    ]
    (sess_dir / "s1.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")

    usage = aggregate_project_token_usage(tmp_path)
    assert usage["input_tokens"] == 15000
    assert usage["output_tokens"] == 1000
    assert usage["cache_read_tokens"] == 10000

    project = SimpleNamespace(
        project=SimpleNamespace(max_sessions=40, escalated=False),
        intents=[
            SimpleNamespace(to=None, cancelled_at=None),
            SimpleNamespace(to="f001", cancelled_at=None),
        ],
    )
    config = SimpleNamespace(runtime=SimpleNamespace(default_max_sessions_per_project=40))
    line = build_budget_status_line(project, config, stats=usage, used_sessions=5)
    assert "会话=5/40" in line
    assert "累计Input=15k" in line
    assert "缓存命中40%" in line
    assert "运行中Intent=1" in line
    assert "阶段=normal" in line


def test_cooldown_ladder_values():
    assert COOLDOWN_LADDER_SECONDS == (60, 300, 1800)


def test_pi_driver_whitelists_hold_and_wait():
    from cairn.dispatcher.workers.adapters.pi import PiDriver
    from cairn.dispatcher.config import WorkerConfig

    driver = PiDriver()
    worker = WorkerConfig(
        name="reason-test",
        type="pi",
        task_types=["reason"],
        max_running=1,
        priority=0,
        env={"PI_EXTENSION": "/tmp/cairn-graph.ts", "PI_TOOLS": "read,grep"},
    )
    args = driver._base_isolation_args(worker)
    tools_idx = args.index("--tools")
    tools = args[tools_idx + 1].split(",")
    assert "hold_and_wait" in tools
