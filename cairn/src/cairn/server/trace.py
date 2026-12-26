from __future__ import annotations

import json
import os
import re
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any

_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_-]{6,80}$")
_PROXY_PREFIX_RE = re.compile(
    r"^\s*unset\s+HTTP_PROXY[^;\n]*;\s*export\s+NO_PROXY=[^;\n]*;\s*",
    re.IGNORECASE,
)
_CURRENT_INTENT_RE = re.compile(r"##\s*Current Intent\s*```\s*([^\s`]+)")


def resolve_project_workdir(project_id: str, workdir: str | None) -> Path:
    if workdir and workdir.strip():
        return Path(workdir.strip()).expanduser()
    ws_root = Path(
        os.getenv("CAIRN_WORKSPACE_ROOT", "~/.local/share/cairn/workspaces")
    ).expanduser()
    return ws_root / f"cairn-local-{project_id}"


def resolve_session_dir(project_id: str, workdir: str | None) -> Path:
    session_subdir = os.getenv("CAIRN_PI_SESSION_DIR", "").strip() or ".cairn-pi-sessions"
    return resolve_project_workdir(project_id, workdir) / session_subdir


def collect_observed_flags(project_id: str, workdir: str | None, *, limit: int = 10) -> list[dict[str, Any]]:
    ledger = resolve_project_workdir(project_id, workdir) / ".cairn-outputs" / "observed-flags.jsonl"
    if not ledger.is_file():
        return []
    dedup: dict[str, dict[str, Any]] = {}
    try:
        lines = ledger.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return []
    for line in lines:
        raw = line.strip()
        if not raw:
            continue
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        flag = obj.get("flag")
        if not isinstance(flag, str) or not flag.strip():
            continue
        ts_val = obj.get("ts")
        ts_int = int(ts_val) if isinstance(ts_val, (int, float)) else None
        tool_val = obj.get("tool")
        tool_str = str(tool_val) if isinstance(tool_val, str) and tool_val else None
        dedup[flag] = {"flag": flag, "ts": ts_int, "tool": tool_str}
    items = list(dedup.values())
    return items[-limit:] if limit > 0 else items


def find_session_file(session_dir: Path, session_id: str | None) -> Path | None:
    if not session_id or not _SESSION_ID_RE.match(session_id.strip()):
        return None
    sid = session_id.strip()
    if not session_dir.is_dir():
        return None
    exact = session_dir / f"{sid}.jsonl"
    if exact.is_file():
        return exact
    matches = sorted(
        (p for p in session_dir.glob(f"*_{sid}.jsonl") if p.is_file()),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    return matches[0] if matches else None


def _extract_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, dict) and isinstance(item.get("text"), str):
                parts.append(item["text"])
        return "\n".join(parts)
    return ""


def _parse_ts_ms(ts: Any) -> int | None:
    if isinstance(ts, (int, float)):
        return int(ts) if ts > 1e11 else int(ts * 1000)
    if isinstance(ts, str) and ts.strip():
        try:
            dt = datetime.fromisoformat(ts.strip().replace("Z", "+00:00"))
            return int(dt.timestamp() * 1000)
        except ValueError:
            return None
    return None


def _summarize_tool_call(tool_name: str, args: dict[str, Any]) -> str:
    if tool_name == "bash":
        cmd = str(args.get("command") or "")
        cmd = _PROXY_PREFIX_RE.sub("", cmd).strip()
        cmd = " ".join(cmd.split())
        return cmd[:180]
    if tool_name in ("read", "edit", "write"):
        p = str(args.get("path") or args.get("file_path") or "").strip()
        return p[:180]
    if tool_name == "web_search":
        q = str(args.get("query") or "").strip()
        return q[:180]
    compact = json.dumps(args, ensure_ascii=False)
    return compact[:180]


def _extract_structured_guard_tags(details: Any) -> list[str] | None:
    if not isinstance(details, dict):
        return None
    alerts = details.get("cairn_guard_alerts")
    if not isinstance(alerts, list):
        return None
    tags: list[str] = []
    for item in alerts:
        if not isinstance(item, dict):
            continue
        if item.get("source") != "ctf-guard":
            continue
        tag = item.get("tag")
        if isinstance(tag, str) and tag and tag not in tags:
            tags.append(tag)
    return tags


def _detect_tags_and_quotes(
    text: str,
    *,
    structured_tags: list[str] | None = None,
) -> tuple[list[str], list[str]]:
    """Distinguish controller-emitted alerts from unverified quoted text in tool output."""
    quoted: list[str] = []
    if structured_tags is not None:
        tags = list(dict.fromkeys(structured_tags))
        if "[BUDGET_ALERT]" in text and "BUDGET_ALERT" not in tags:
            quoted.append("BUDGET_ALERT_QUOTED")
        return tags, quoted

    # Legacy session without controller metadata: never treat plain quoted [BUDGET_ALERT]
    # as a verified controller budget alert; keep legacy LOOP_GUARD / FLAG_DETECTED compatibility.
    tags = []
    if "[LOOP_GUARD" in text or "LOOP_GUARD_BLOCK" in text:
        tags.append("LOOP_GUARD")
    if "FLAG_DETECTED_IN_OUTPUT" in text:
        tags.append("FLAG_DETECTED")
    if "[BUDGET_ALERT]" in text:
        quoted.append("BUDGET_ALERT_UNVERIFIED")
    return tags, quoted


def _usage_int(usage: dict[str, Any], *keys: str) -> int:
    for k in keys:
        v = usage.get(k)
        if isinstance(v, (int, float)):
            return int(v)
    return 0


def _session_id_from_filename(path: Path) -> str:
    stem = path.stem
    if "_" in stem:
        return stem.split("_", 1)[1]
    return stem


def collect_live_traces(conn: sqlite3.Connection, project_id: str) -> list[dict[str, Any]]:
    proj = conn.execute(
        """
        SELECT workdir, reason_worker, reason_trigger, reason_started_at, reason_last_heartbeat_at
        FROM projects WHERE id = ?
        """,
        (project_id,),
    ).fetchone()
    if proj is None:
        return []

    reason_worker = proj["reason_worker"]
    active_intents = conn.execute(
        """
        SELECT id, worker, description, created_at, last_heartbeat_at
        FROM intents
        WHERE project_id = ? AND worker IS NOT NULL AND concluded_at IS NULL
        ORDER BY id
        """,
        (project_id,),
    ).fetchall()

    if not reason_worker and not active_intents:
        return []

    session_dir = resolve_session_dir(project_id, proj["workdir"])
    if not session_dir.is_dir():
        return []

    finished_rows = conn.execute(
        "SELECT DISTINCT session_id FROM execution_records WHERE project_id = ? AND session_id IS NOT NULL",
        (project_id,),
    ).fetchall()
    finished_sessions = {row["session_id"] for row in finished_rows if row["session_id"]}

    active_intent_map = {row["id"]: row for row in active_intents}
    bootstrap_intent = next(
        (row for row in active_intents if (row["description"] or "").strip().lower() == "bootstrap"),
        None,
    )
    matched_targets: set[str] = set()
    live_items: list[dict[str, Any]] = []

    jsonl_files = sorted(
        (p for p in session_dir.glob("*.jsonl") if p.is_file()),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )

    for jf in jsonl_files:
        sid = _session_id_from_filename(jf)
        if sid in finished_sessions:
            continue
        parsed = parse_session_trace(jf, max_steps=5)
        first_user = parsed.pop("_first_user_text", "")
        if not first_user:
            continue

        kind: str | None = None
        intent_id: str | None = None
        worker: str | None = None
        started_at: str | None = None
        last_heartbeat_at: str | None = None
        target_key: str | None = None

        m_intent = _CURRENT_INTENT_RE.search(first_user)
        if m_intent:
            cand_id = m_intent.group(1).strip()
            if cand_id in active_intent_map:
                row = active_intent_map[cand_id]
                kind = "explore"
                intent_id = cand_id
                worker = row["worker"]
                started_at = parsed.get("session_started_at") or row["created_at"]
                last_heartbeat_at = row["last_heartbeat_at"]
                target_key = f"explore:{cand_id}"
        elif "Origin, Goal, and Hints" in first_user and (bootstrap_intent is not None or reason_worker):
            kind = "bootstrap"
            if bootstrap_intent is not None:
                intent_id = bootstrap_intent["id"]
                worker = bootstrap_intent["worker"]
                started_at = parsed.get("session_started_at") or bootstrap_intent["created_at"]
                last_heartbeat_at = bootstrap_intent["last_heartbeat_at"]
                target_key = f"bootstrap:{bootstrap_intent['id']}"
            else:
                worker = reason_worker
                started_at = parsed.get("session_started_at") or proj["reason_started_at"]
                last_heartbeat_at = proj["reason_last_heartbeat_at"]
                target_key = "reason_slot"
        elif "Facts represent key objective facts" in first_user and reason_worker:
            kind = "reason"
            worker = reason_worker
            started_at = parsed.get("session_started_at") or proj["reason_started_at"]
            last_heartbeat_at = proj["reason_last_heartbeat_at"]
            target_key = "reason_slot"

        if not kind or not target_key or target_key in matched_targets:
            continue

        matched_targets.add(target_key)
        live_items.append(
            {
                "kind": kind,
                "intent_id": intent_id,
                "worker": worker or "",
                "started_at": started_at,
                "last_heartbeat_at": last_heartbeat_at,
                "session_id": sid,
                "provider": parsed["provider"],
                "model": parsed["model"],
                "thinking_level": parsed["thinking_level"],
                "total_steps": parsed["total_steps"],
                "recent_steps": parsed["steps"],
                "usage": parsed["usage"],
                "error_count": parsed["error_count"],
                "last_error": parsed["last_error"],
                "stop_reason": parsed["stop_reason"],
                "termination_reason": parsed["termination_reason"],
                "output_limit_count": parsed["output_limit_count"],
            }
        )

    return live_items


def parse_session_trace(path: Path, max_steps: int = 40) -> dict[str, Any]:
    provider: str | None = None
    model: str | None = None
    thinking_level: str | None = None

    session_started_at: str | None = None
    turns = 0
    error_count = 0
    output_limit_count = 0
    last_error: str | None = None
    last_stop_reason: str | None = None
    input_tokens = 0
    output_tokens = 0
    cache_read_tokens = 0
    cache_write_tokens = 0
    last_context_tokens = 0

    call_index: dict[str, int] = {}
    custom_guard_alerts: dict[str, list[str]] = {}
    steps: list[dict[str, Any]] = []
    first_user_text = ""

    for raw_line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(entry, dict):
            continue

        if session_started_at is None and isinstance(entry.get("timestamp"), str) and entry.get("timestamp"):
            session_started_at = entry["timestamp"]
        etype = entry.get("type")
        if etype == "model_change":
            if isinstance(entry.get("provider"), str):
                provider = entry["provider"]
            if isinstance(entry.get("modelId"), str):
                model = entry["modelId"]
            continue
        if etype == "thinking_level_change":
            if isinstance(entry.get("thinkingLevel"), str):
                thinking_level = entry["thinkingLevel"]
            continue
        if etype == "custom" and entry.get("customType") == "cairn_guard_alert":
            cdata = entry.get("data")
            if isinstance(cdata, dict) and cdata.get("source") == "ctf-guard":
                cid_raw = cdata.get("toolCallId")
                alerts_raw = cdata.get("alerts")
                if isinstance(cid_raw, str) and cid_raw and isinstance(alerts_raw, list):
                    bucket = custom_guard_alerts.setdefault(cid_raw, [])
                    for item in alerts_raw:
                        if isinstance(item, dict) and item.get("source") == "ctf-guard":
                            tag = item.get("tag")
                            if isinstance(tag, str) and tag and tag not in bucket:
                                bucket.append(tag)
                    if cid_raw in call_index:
                        step = steps[call_index[cid_raw]]
                        for tag in bucket:
                            if tag not in step["tags"]:
                                step["tags"].append(tag)
                        if "BUDGET_ALERT" in step["tags"]:
                            step["quoted_tags"] = [
                                q for q in step["quoted_tags"] if q not in ("BUDGET_ALERT_UNVERIFIED", "BUDGET_ALERT_QUOTED")
                            ]
            continue

        msg = entry.get("message") if isinstance(entry.get("message"), dict) else entry
        role = msg.get("role")
        ts_ms = _parse_ts_ms(entry.get("timestamp") or msg.get("timestamp"))

        if role == "user" and not first_user_text:
            first_user_text = _extract_text(msg.get("content"))
        elif role == "assistant":
            if isinstance(msg.get("provider"), str):
                provider = msg["provider"]
            if isinstance(msg.get("model"), str):
                model = msg["model"]
            stop_reason = msg.get("stopReason")
            if isinstance(stop_reason, str) and stop_reason.strip():
                last_stop_reason = stop_reason.strip()
            is_error_turn = stop_reason == "error"
            if stop_reason == "length":
                output_limit_count += 1
            if is_error_turn:
                error_count += 1
                err_msg = msg.get("errorMessage") or _extract_text(msg.get("content")) or "error"
                last_error = " ".join(str(err_msg).split())[:200]
            usage = msg.get("usage")
            if isinstance(usage, dict) and not is_error_turn:
                turns += 1
                inp = _usage_int(usage, "input", "input_tokens")
                out = _usage_int(usage, "output", "output_tokens")
                cr = _usage_int(usage, "cacheRead", "cache_read_input_tokens")
                cw = _usage_int(usage, "cacheWrite", "cache_creation_input_tokens")
                input_tokens += inp
                output_tokens += out
                cache_read_tokens += cr
                cache_write_tokens += cw
                last_context_tokens = inp + cr + cw + out

            content = msg.get("content")
            if isinstance(content, list):
                for blk in content:
                    if not isinstance(blk, dict) or blk.get("type") != "toolCall":
                        continue
                    cid = blk.get("id")
                    tname = str(blk.get("name") or "tool")
                    args = blk.get("arguments") if isinstance(blk.get("arguments"), dict) else {}
                    step = {
                        "index": len(steps) + 1,
                        "tool": tname,
                        "summary": _summarize_tool_call(tname, args),
                        "is_error": False,
                        "duration_ms": None,
                        "output_preview": "",
                        "tags": [],
                        "quoted_tags": [],
                        "_start_ms": ts_ms,
                    }
                    if isinstance(cid, str):
                        call_index[cid] = len(steps)
                    steps.append(step)
        elif role == "toolResult":
            cid = msg.get("toolCallId")
            txt = _extract_text(msg.get("content"))
            is_err = bool(msg.get("isError"))
            details_tags = _extract_structured_guard_tags(msg.get("details"))
            custom_tags = custom_guard_alerts.get(cid) if isinstance(cid, str) else None
            if details_tags is not None or custom_tags is not None:
                merged_struct: list[str] = []
                for src in (details_tags or [], custom_tags or []):
                    for t in src:
                        if t not in merged_struct:
                            merged_struct.append(t)
                tags, quoted_tags = _detect_tags_and_quotes(txt, structured_tags=merged_struct)
            else:
                tags, quoted_tags = _detect_tags_and_quotes(txt, structured_tags=None)
            preview_txt = " ".join(txt.split())[:240]
            if isinstance(cid, str) and cid in call_index:
                step = steps[call_index[cid]]
                step["is_error"] = is_err
                step["output_preview"] = preview_txt
                step["tags"] = tags
                step["quoted_tags"] = quoted_tags
                start_ms = step.get("_start_ms")
                if start_ms is not None and ts_ms is not None and ts_ms >= start_ms:
                    step["duration_ms"] = ts_ms - start_ms

    for s in steps:
        s.pop("_start_ms", None)

    total_steps = len(steps)
    sliced_steps = steps[-max_steps:] if max_steps > 0 else []

    denom = input_tokens + cache_read_tokens + cache_write_tokens
    cache_hit_rate = round(cache_read_tokens / denom, 4) if (cache_read_tokens > 0 and denom > 0) else None

    termination_reason: str | None = None
    if last_stop_reason == "length":
        termination_reason = "OUTPUT_LIMIT"
    elif last_stop_reason == "error":
        termination_reason = "ERROR"
    elif last_stop_reason:
        termination_reason = last_stop_reason

    return {
        "provider": provider,
        "model": model,
        "thinking_level": thinking_level,
        "total_steps": total_steps,
        "steps": sliced_steps,
        "usage": {
            "turns": turns,
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "cache_read_tokens": cache_read_tokens,
            "cache_write_tokens": cache_write_tokens,
            "last_context_tokens": last_context_tokens,
            "cache_hit_rate": cache_hit_rate,
        },
        "session_started_at": session_started_at,
        "error_count": error_count,
        "last_error": last_error,
        "stop_reason": last_stop_reason,
        "termination_reason": termination_reason,
        "output_limit_count": output_limit_count,
        "_first_user_text": first_user_text,
    }
