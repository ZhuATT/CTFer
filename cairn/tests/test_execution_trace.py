from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from cairn.server import db
from cairn.server.app import app


def _write_pi_session(path: Path, prompt_text: str, *, cache_read: int = 100) -> None:
    lines = [
        {"type": "session", "id": "sess-hdr", "timestamp": "2026-01-01T00:00:00Z"},
        {"type": "model_change", "provider": "workbuddy", "modelId": "glm-5"},
        {"type": "thinking_level_change", "thinkingLevel": "medium"},
        {
            "type": "message",
            "timestamp": "2026-01-01T00:00:01Z",
            "message": {"role": "user", "content": [{"type": "text", "text": prompt_text}]},
        },
        {
            "type": "message",
            "timestamp": "2026-01-01T00:00:02Z",
            "message": {
                "role": "assistant",
                "usage": {"input": 500, "output": 80, "cacheRead": cache_read, "cacheWrite": 20},
                "content": [
                    {
                        "type": "toolCall",
                        "id": "call_1",
                        "name": "bash",
                        "arguments": {
                            "command": "unset HTTP_PROXY HTTPS_PROXY; export NO_PROXY='*'; curl -s http://target/"
                        },
                    }
                ],
            },
        },
        {
            "type": "message",
            "timestamp": "2026-01-01T00:00:05Z",
            "message": {
                "role": "toolResult",
                "toolCallId": "call_1",
                "isError": False,
                "content": [
                    {
                        "type": "text",
                        "text": "⚠️ [LOOP_GUARD] test\n⚠️ [FLAG_DETECTED_IN_OUTPUT]: flag{ok_1234}",
                    }
                ],
            },
        },
    ]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8")


def test_a16_execution_trace_parsing_cache_rate_and_security(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(db, "_db_path", None)
    monkeypatch.setattr(db, "DEFAULT_DB", tmp_path / "test.db")
    db.configure(tmp_path / "test.db")

    ws = tmp_path / "proj_ws"
    ws.mkdir()
    sid = "sess_abc123"
    _write_pi_session(ws / ".cairn-pi-sessions" / f"20260101_{sid}.jsonl", "## Current Intent\n```\ni001\n```", cache_read=100)

    with TestClient(app) as client:
        pid = client.post(
            "/projects",
            json={"title": "t1", "origin": "o", "goal": "g", "workdir": str(ws)},
        ).json()["project"]["id"]

        ex_ok = client.post(
            f"/projects/{pid}/executions",
            json={
                "intent_id": "i001",
                "worker": "pi-main",
                "phase": "explore_execute",
                "status": "success",
                "started_at": "2026-01-01T00:00:00Z",
                "finished_at": "2026-01-01T00:00:06Z",
                "duration_ms": 6000,
                "returncode": 0,
                "session_id": sid,
            },
        ).json()

        tr = client.get(f"/projects/{pid}/executions/{ex_ok['id']}/trace")
        assert tr.status_code == 200
        body = tr.json()
        assert body["available"] is True
        assert body["provider"] == "workbuddy"
        assert body["model"] == "glm-5"
        assert body["thinking_level"] == "medium"
        assert body["total_steps"] == 1
        step = body["steps"][0]
        assert step["tool"] == "bash"
        assert step["summary"] == "curl -s http://target/"
        assert step["duration_ms"] == 3000
        assert set(step["tags"]) == {"LOOP_GUARD", "FLAG_DETECTED"}
        assert body["usage"]["input_tokens"] == 500
        assert body["usage"]["cache_read_tokens"] == 100
        assert body["usage"]["cache_hit_rate"] == round(100 / 620, 4)

        ex_miss = client.post(
            f"/projects/{pid}/executions",
            json={
                "worker": "pi-main",
                "phase": "explore_execute",
                "status": "failed",
                "started_at": "2026-01-01T00:00:00Z",
                "finished_at": "2026-01-01T00:00:01Z",
                "duration_ms": 1000,
                "returncode": 1,
                "session_id": "nonexistent_sid_999",
            },
        ).json()
        tr_miss = client.get(f"/projects/{pid}/executions/{ex_miss['id']}/trace").json()
        assert tr_miss["available"] is False
        assert tr_miss["steps"] == []

        ex_evil = client.post(
            f"/projects/{pid}/executions",
            json={
                "worker": "pi-main",
                "phase": "explore_execute",
                "status": "failed",
                "started_at": "2026-01-01T00:00:00Z",
                "finished_at": "2026-01-01T00:00:01Z",
                "duration_ms": 1000,
                "returncode": 1,
                "session_id": "../../etc/passwd",
            },
        ).json()
        tr_evil = client.get(f"/projects/{pid}/executions/{ex_evil['id']}/trace").json()
        assert tr_evil["available"] is False

        sid_nocache = "sess_nocache1"
        _write_pi_session(ws / ".cairn-pi-sessions" / f"{sid_nocache}.jsonl", "hi", cache_read=0)
        ex_nc = client.post(
            f"/projects/{pid}/executions",
            json={
                "worker": "pi-main",
                "phase": "explore_execute",
                "status": "success",
                "started_at": "2026-01-01T00:00:00Z",
                "finished_at": "2026-01-01T00:00:01Z",
                "duration_ms": 1000,
                "returncode": 0,
                "session_id": sid_nocache,
            },
        ).json()
        tr_nc = client.get(f"/projects/{pid}/executions/{ex_nc['id']}/trace").json()
        assert tr_nc["usage"]["cache_hit_rate"] is None


def test_a16_live_traces_concurrent_matching_and_zombie_filtering(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(db, "_db_path", None)
    monkeypatch.setattr(db, "DEFAULT_DB", tmp_path / "test.db")
    db.configure(tmp_path / "test.db")

    ws = tmp_path / "proj_live"
    ws.mkdir()
    s_dir = ws / ".cairn-pi-sessions"
    _write_pi_session(s_dir / "20260101_live_i001.jsonl", "# Context\n## Current Intent\n```\ni001\n```")
    _write_pi_session(s_dir / "20260101_live_i002.jsonl", "# Context\n## Current Intent\n```\ni002\n```")
    _write_pi_session(s_dir / "20260101_live_reason.jsonl", "# Task\nFacts represent key objective facts")
    _write_pi_session(s_dir / "20260101_zombie_old.jsonl", "# Context\n## Current Intent\n```\ni999\n```")

    with TestClient(app) as client:
        pid = client.post(
            "/projects",
            json={"title": "live", "origin": "o", "goal": "g", "workdir": str(ws)},
        ).json()["project"]["id"]

        with db.get_conn() as conn:
            conn.execute(
                "UPDATE projects SET reason_worker = ?, reason_trigger = ?, reason_started_at = ?, reason_last_heartbeat_at = ? WHERE id = ?",
                ("pi-reason", "manual", "2026-01-01T00:00:00Z", "2026-01-01T00:00:05Z", pid),
            )
            for iid, w in (("i001", "pi-fast-1"), ("i002", "pi-fast-2")):
                conn.execute(
                    "INSERT INTO intents (id, project_id, description, creator, created_at, worker, last_heartbeat_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (iid, pid, "desc", "pi-reason", "2026-01-01T00:00:00Z", w, "2026-01-01T00:00:05Z"),
                )

        res = client.get(f"/projects/{pid}/live-traces")
        assert res.status_code == 200
        items = res.json()["items"]
        by_key = {(x["kind"], x["intent_id"]): x for x in items}
        assert ("reason", None) in by_key
        assert ("explore", "i001") in by_key
        assert ("explore", "i002") in by_key
        assert by_key[("explore", "i001")]["session_id"] == "live_i001"
        assert by_key[("explore", "i002")]["session_id"] == "live_i002"
        assert by_key[("reason", None)]["session_id"] == "live_reason"
        assert len(items) == 3

        with db.get_conn() as conn:
            conn.execute("UPDATE projects SET reason_worker = NULL WHERE id = ?", (pid,))
            conn.execute("UPDATE intents SET worker = NULL WHERE project_id = ?", (pid,))
        res2 = client.get(f"/projects/{pid}/live-traces")
        assert res2.status_code == 200
        assert res2.json()["items"] == []


def test_a16_frontend_monitor_default_goal_and_wp_prompts() -> None:
    from cairn.dispatcher.config import validate_prompt_resources

    validate_prompt_resources("ctf-web")
    root = Path(__file__).resolve().parents[1] / "src" / "cairn"
    html = (root / "server" / "static" / "index.html").read_text(encoding="utf-8")
    for marker in (
        "DEFAULT_PROJECT_GOAL",
        "filteredExecutionList()",
        "cleanStderrPreview(",
        "focusIntentFromExecution(",
        "filterExecutionsByIntent(",
        "renderStructuredFact(",
        "submitQuickHint()",
        "loadLiveTraces()",
        "loadExecutionTrace(",
        "execTraceCache",
        "liveTraces",
        "goalDefaultPlaceholder",
        "!newProject.title.trim() || !newProject.origin.trim()",
    ):
        assert marker in html, f"missing A16 UI marker: {marker}"

    # Neutral default Goal must NOT contain sensitive words like exploit/攻击/漏洞利用
    goal_section = html.split("const DEFAULT_PROJECT_GOAL", 1)[1].split("function cairnApp()", 1)[0]
    for bad in ("exploit", "漏洞利用", "攻击"):
        assert bad not in goal_section.lower()

    for pname in ("bootstrap.md", "explore.md"):
        ptxt_chk = (root / "dispatcher" / "prompts" / "ctf-web" / pname).read_text(encoding="utf-8")
        assert "observed-flags.jsonl" not in ptxt_chk
        assert "curl -ksS" not in ptxt_chk
        assert "127.0.0.1:7897" in ptxt_chk
        ptxt = (root / "dispatcher" / "prompts" / "ctf-web" / pname).read_text(encoding="utf-8")
        assert "Flag-First 极速结单" in ptxt
        assert "最终 Flag" in ptxt
