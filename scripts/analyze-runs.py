#!/usr/bin/env python3
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import shlex
import sqlite3


SPECIAL_TOOLS = ("ctf-kb", "ctf-help", "js-intel", "gdb-batch", "rz-batch", "ctf-tmux", "ctf-doctor")


def _discover_workdirs(args_dirs: list[str]) -> list[Path]:
    if args_dirs:
        return [Path(d).expanduser().resolve() for d in args_dirs if Path(d).expanduser().is_dir()]
    found: dict[Path, None] = {}
    ctfwork = Path.home() / "ctfwork"
    if ctfwork.is_dir():
        for p in sorted(ctfwork.iterdir()):
            if p.is_dir():
                found[p.resolve()] = None
    db_path = Path.home() / ".local" / "share" / "cairn" / "cairn.db"
    if db_path.is_file():
        try:
            conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
            for (wd,) in conn.execute("SELECT DISTINCT workdir FROM projects WHERE workdir IS NOT NULL AND workdir != ''"):
                p = Path(wd).expanduser()
                if p.is_dir():
                    found[p.resolve()] = None
            conn.close()
        except Exception:
            pass
    return list(found.keys())


def _head_cmd(cmd: str) -> str:
    s = cmd.strip()
    if not s:
        return ""
    if s.startswith("http_proxy=") or s.startswith("unset "):
        parts = s.split("&&", 1)
        if len(parts) == 2:
            s = parts[1].strip()
    try:
        tokens = shlex.split(s)
    except ValueError:
        tokens = s.split()
    for tok in tokens:
        if "=" in tok and not tok.startswith("-"):
            continue
        return Path(tok).name
    return ""


def main() -> int:
    ap = argparse.ArgumentParser(description="Analyze Cairn .cairn-pi-sessions and telemetry.jsonl offline")
    ap.add_argument("workdirs", nargs="*", help="Workspace directories (default: ~/ctfwork/* + cairn.db)")
    args = ap.parse_args()

    workdirs = _discover_workdirs(args.workdirs)
    if not workdirs:
        print("No workspace directories found.")
        return 0

    cmd_freq: Counter[str] = Counter()
    special_freq: Counter[str] = Counter()
    err_samples: Counter[str] = Counter()
    total_sessions = 0
    total_bash = 0
    total_bash_err = 0
    loop_guard_hits = 0
    budget_alert_hits = 0

    print("=== Workspace Summary ===")
    for wd in workdirs:
        sess_files = sorted((wd / ".cairn-pi-sessions").glob("*.jsonl")) if (wd / ".cairn-pi-sessions").is_dir() else []
        tel_file = wd / ".cairn-outputs" / "telemetry.jsonl"
        if not sess_files and not tel_file.is_file():
            continue
        w_bash = 0
        w_err = 0
        total_sessions += len(sess_files)
        for sf in sess_files:
            calls: dict[str, str] = {}
            for line in sf.read_text(encoding="utf-8", errors="ignore").splitlines():
                if not line.strip():
                    continue
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if "[LOOP_GUARD" in line:
                    loop_guard_hits += 1
                if "[BUDGET_ALERT]" in line:
                    budget_alert_hits += 1
                msg = ev.get("message") if isinstance(ev, dict) else None
                if not isinstance(msg, dict):
                    continue
                role = msg.get("role")
                if role == "assistant" and isinstance(msg.get("content"), list):
                    for block in msg["content"]:
                        if isinstance(block, dict) and block.get("type") == "toolCall" and block.get("name") == "bash":
                            cid = block.get("id")
                            cmd = (block.get("arguments") or {}).get("command", "")
                            if isinstance(cid, str) and isinstance(cmd, str):
                                calls[cid] = cmd
                elif role == "toolResult" and msg.get("toolName") == "bash":
                    cid = msg.get("toolCallId")
                    cmd = calls.get(cid, "")
                    head = _head_cmd(cmd)
                    if head:
                        cmd_freq[head] += 1
                    for sp in SPECIAL_TOOLS:
                        if sp in cmd:
                            special_freq[sp] += 1
                    w_bash += 1
                    total_bash += 1
                    if msg.get("isError"):
                        w_err += 1
                        total_bash_err += 1
                        err_samples[cmd.strip().replace("\n", " ")[:100]] += 1
        if tel_file.is_file():
            for line in tel_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                if "[LOOP_GUARD" in line:
                    loop_guard_hits += 1
                if "[BUDGET_ALERT]" in line:
                    budget_alert_hits += 1
        err_rate = (w_err / w_bash * 100.0) if w_bash else 0.0
        print(f"  {wd.name:<28} sessions={len(sess_files):<4} bash={w_bash:<5} err={w_err:<4} ({err_rate:.1f}%)")

    overall_rate = (total_bash_err / total_bash * 100.0) if total_bash else 0.0
    print(f"\nTotal: workspaces={len(workdirs)} sessions={total_sessions} bash={total_bash} isError={total_bash_err} ({overall_rate:.1f}%)")
    print(f"Guards: LOOP_GUARD={loop_guard_hits} BUDGET_ALERT={budget_alert_hits}")
    print("\n=== Top 15 Commands ===")
    for k, v in cmd_freq.most_common(15):
        print(f"  {k:<18} {v}")
    print("\n=== Special Tool Usage ===")
    for sp in SPECIAL_TOOLS:
        cnt = special_freq.get(sp, 0)
        pct = (cnt / total_bash * 100.0) if total_bash else 0.0
        print(f"  {sp:<14} {cnt:<5} ({pct:.2f}%)")
    print("\n=== Top 15 Error Commands ===")
    for k, v in err_samples.most_common(15):
        print(f"  [{v}x] {k}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
