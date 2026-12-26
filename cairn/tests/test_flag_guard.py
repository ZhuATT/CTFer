from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from cairn.dispatcher.config import DispatchConfig, WorkerConfig
from cairn.dispatcher.flag_guard import check_complete_payload, classify_parse_failure, classify_provider_error, inspect_session_terminal_error
from cairn.dispatcher.runtime.cancellation import TaskCancellation
from cairn.dispatcher.runtime.process import ProcessResult
from cairn.dispatcher.tasks.bootstrap import run_bootstrap_task
from cairn.dispatcher.tasks.common import (
    execution_output_visibility_for_phase,
    post_execution_record,
)
from cairn.dispatcher.tasks.explore import run_explore_task
from cairn.dispatcher.tasks.reason import run_reason_task
from cairn.server.models import Fact, Intent, ProjectDetail, ProjectMeta


@pytest.mark.parametrize(
    "bad_flag",
    [
        "flag{test_flag}",
        "CTF{d3c0y_1234}",
        "flag{...}",
        "flag{aaaaaaa}",
        "flag{测试flag}",
    ],
)
def test_decoy_and_placeholder_flags_rejected(bad_flag: str) -> None:
    ok, reason = check_complete_payload(f"Found {bad_flag}", f"Solved with {bad_flag}")
    assert not ok
    assert "rejected" in reason


def test_real_high_entropy_flag_accepted() -> None:
    real_flag = "DASCTF{30433301935994253763448862053766}"
    ok, reason = check_complete_payload(f"output: {real_flag}", f"Captured {real_flag}")
    assert ok
    assert reason == "ok"


def test_no_flag_pattern_normal_vs_strict() -> None:
    ok_normal, _ = check_complete_payload("admin shell obtained", "goal done", mode="normal")
    assert ok_normal

    ok_strict, reason_strict = check_complete_payload("admin shell obtained", "goal done", mode="strict")
    assert not ok_strict
    assert "strict mode" in reason_strict


@pytest.mark.parametrize(
    "stderr,expected",
    [
        ("HTTP 429 Too Many Requests", "unhealthy"),
        ("error: usage_limit_reached", "unhealthy"),
        ("OAuth session expired, please re-login", "unhealthy"),
        ("502 Bad Gateway from upstream", "unhealthy"),
        ("anthropic overloaded_error", "unhealthy"),
        ("ECONNRESET connection reset by peer", "unhealthy"),
        ("terminated: other side closed (UND_ERR_SOCKET)", "unhealthy"),
        ("TypeError: fetch failed", "unhealthy"),
        ("blocked by cyber_policy", "rejected"),
        ("request flagged for possible cybersecurity risk", "rejected"),
        ("403 Forbidden from target nginx", None),
        ("target port=4290 content-length: 429", None),
        ("Traceback (most recent call last):\n  ValueError: bad json", None),
    ],
)
def test_classify_provider_error(stderr: str, expected: str | None) -> None:
    outcome, tag = classify_provider_error("", stderr)
    assert outcome == expected
    if expected is None:
        assert tag == ""
    else:
        assert tag != ""


def test_failed_healthcheck_execution_visibility_is_visible() -> None:
    assert execution_output_visibility_for_phase("bootstrap_healthcheck", status="success") == "hidden"
    assert execution_output_visibility_for_phase("bootstrap_healthcheck", status="unhealthy") == "visible"
    assert execution_output_visibility_for_phase("explore_healthcheck", status="failed") == "visible"

    records: list[dict] = []
    client = SimpleNamespace(
        create_execution_record=lambda pid, payload: records.append(payload)
        or SimpleNamespace(ok=True, status_code=201, text="")
    )
    post_execution_record(
        client=client,
        project_id="p1",
        intent_id="i1",
        worker="w1",
        phase="bootstrap_healthcheck",
        status="unhealthy",
        started_at="2026-01-01T00:00:00Z",
        finished_at="2026-01-01T00:00:01Z",
        duration_ms=100,
        result=ProcessResult(returncode=1, stdout="", stderr="429 Too Many Requests"),
        session_id=None,
    )
    assert records[0]["output_visibility"] == "visible"


def _make_dispatch_config(tmp_path: Path) -> tuple[DispatchConfig, WorkerConfig]:
    cfg = DispatchConfig.model_validate(
        {
            "server": "http://127.0.0.1:8080",
            "execution_mode": "local",
            "workspace_root": str(tmp_path),
            "runtime": {
                "interval": 1,
                "max_workers": 2,
                "max_running_projects": 1,
                "max_project_workers": 1,
                "healthcheck_timeout": 5,
                "prompt_group": "default",
            },
            "tasks": {
                "bootstrap": {"timeout": 10, "conclude_timeout": 5},
                "reason": {"timeout": 10, "max_intents": 2},
                "explore": {"timeout": 10, "conclude_timeout": 5},
            },
            "workers": [
                {
                    "name": "pi-test",
                    "type": "pi",
                    "task_types": ["bootstrap", "reason", "explore"],
                    "max_running": 1,
                    "priority": 0,
                    "env": {"PI_MODEL": "test-model"},
                }
            ],
        }
    )
    return cfg, cfg.workers[0]


class _FakeProcess:
    def __init__(self, result: ProcessResult) -> None:
        self._result = result

    def start(self) -> None:
        return None

    def communicate(self, timeout: int | None = None) -> ProcessResult:
        return self._result

    def terminate(self) -> None:
        return None

    def kill(self) -> None:
        return None


class _FakeRuntimeExecutor:
    def __init__(self, results: list[ProcessResult]) -> None:
        self._results = list(results)
        self.removed = False

    def ensure_running(self, project_id: str, workdir: str | None = None) -> str:
        return f"ctx-{project_id}"

    def create_project_context(self, project_id: str, workdir: str | None = None) -> str:
        return f"ctx-{project_id}"

    def remove_context(self, context_name: str, force: bool = False) -> None:
        self.removed = True

    def build_exec_process(self, context_name, env, argv, *, timeout_seconds: int, workdir: str | None = None, stdin_input: str | None = None):
        return _FakeProcess(self._results.pop(0))


def _make_project_detail(tmp_path: Path) -> ProjectDetail:
    return ProjectDetail(
        project=ProjectMeta(
            id="proj-1",
            title="Test Web",
            status="active",
            workdir=str(tmp_path),
            created_at="2026-01-01T00:00:00Z",
        ),
        facts=[
            Fact(
                id="goal",
                description="Origin:\nhttp://127.0.0.1:9999\n\nGoal:\nCapture real flag",
            ),
            Fact(
                id="f001",
                description="Captured flag{decoy}",
            ),
        ],
        intents=[],
        hints=[],
    )


def _make_fake_client(project_detail: ProjectDetail):
    calls: dict[str, list] = {
        "complete": [],
        "conclude": [],
        "release": [],
        "release_reason": [],
        "executions": [],
        "worker_status": [],
    }
    client = SimpleNamespace(
        heartbeat=lambda *a, **kw: SimpleNamespace(ok=True, status_code=200, text=""),
        heartbeat_reason=lambda *a, **kw: SimpleNamespace(ok=True, status_code=200, text=""),
        get_project=lambda pid: SimpleNamespace(ok=True, status_code=200, data=project_detail.model_dump(by_alias=True)),
        complete=lambda pid, frm, desc, worker: calls["complete"].append((pid, frm, desc, worker))
        or SimpleNamespace(ok=True, status_code=200, text="", data={}),
        conclude=lambda pid, iid, worker, desc: calls["conclude"].append((pid, iid, worker, desc))
        or SimpleNamespace(ok=True, status_code=200, text="", data={"fact": {"id": "f002"}}),
        release=lambda pid, iid, worker: calls["release"].append((pid, iid, worker))
        or SimpleNamespace(ok=True, status_code=200, text=""),
        release_reason=lambda pid, worker: calls["release_reason"].append((pid, worker))
        or SimpleNamespace(ok=True, status_code=200, text=""),
        create_execution_record=lambda pid, payload: calls["executions"].append(payload)
        or SimpleNamespace(ok=True, status_code=201, text=""),
        report_worker_status=lambda *a, **kw: calls["worker_status"].append((a, kw)),
    )
    return client, calls


def test_bootstrap_rejects_fake_flag_and_writes_guard_fact(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    cfg, worker = _make_dispatch_config(tmp_path)
    project = _make_project_detail(tmp_path)
    intent = Intent(
        id="i001",
        from_=["goal"],
        description="bootstrap",
        creator="dispatcher.bootstrap",
        worker="pi-test",
        created_at="2026-01-01T00:00:00Z",
    )
    fake_payload = json.dumps(
        {
            "accepted": True,
            "data": {
                "fact": {"description": "Found flag{fake_flag} in HTML"},
                "complete": {"description": "Solved with flag{fake_flag}"},
            },
        }
    )
    executor = _FakeRuntimeExecutor(
        [
            ProcessResult(returncode=0, stdout="pi 1.8.0", stderr=""),
            ProcessResult(returncode=0, stdout=fake_payload, stderr=""),
        ]
    )
    client, calls = _make_fake_client(project)

    outcome = run_bootstrap_task(cfg, client, executor, project, intent, worker, TaskCancellation())
    assert outcome == "success"
    assert calls["complete"] == []
    assert len(calls["conclude"]) == 1
    assert "[FLAG_GUARD_REJECTED]" in calls["conclude"][0][3]
    assert calls["executions"][-1]["status"] == "failed"
    assert "[FLAG_GUARD_REJECTED:" in calls["executions"][-1]["stderr"]


def test_reason_rejects_decoy_flag_complete(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    cfg, worker = _make_dispatch_config(tmp_path)
    project = _make_project_detail(tmp_path)
    fake_payload = json.dumps(
        {
            "accepted": True,
            "data": {
                "complete": {"from": ["f001"], "description": "Done with flag{decoy}"},
            },
        }
    )
    executor = _FakeRuntimeExecutor(
        [
            ProcessResult(returncode=0, stdout="pi 1.8.0", stderr=""),
            ProcessResult(returncode=0, stdout=fake_payload, stderr=""),
        ]
    )
    client, calls = _make_fake_client(project)

    outcome = run_reason_task(cfg, client, executor, project, "facts:\n  f001: decoy\n", worker, TaskCancellation())
    assert outcome == "failed"
    assert calls["complete"] == []


@pytest.mark.parametrize(
    "stderr_msg,expected_outcome",
    [
        ("HTTP 429 Too Many Requests", "unhealthy"),
        ("blocked by cyber_policy", "rejected"),
    ],
)
def test_explore_provider_error_triggers_unhealthy_or_rejected_and_releases_lease(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    stderr_msg: str,
    expected_outcome: str,
) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    cfg, worker = _make_dispatch_config(tmp_path)
    project = _make_project_detail(tmp_path)
    intent = Intent(
        id="i002",
        from_=["f001"],
        description="test sqli",
        creator="reason",
        worker="pi-test",
        created_at="2026-01-01T00:00:00Z",
    )
    executor = _FakeRuntimeExecutor(
        [
            ProcessResult(returncode=0, stdout="pi 1.8.0", stderr=""),
            ProcessResult(returncode=1, stdout="", stderr=stderr_msg),
        ]
    )
    client, calls = _make_fake_client(project)

    outcome = run_explore_task(cfg, client, executor, project, "facts:\n  f001: decoy\n", intent, worker, TaskCancellation())
    assert outcome == expected_outcome
    assert len(calls["release"]) == 1


def test_a10_unproven_hallucinated_flag_rejected_in_auto_mode(tmp_path: Path) -> None:
    out_dir = tmp_path / ".cairn-outputs"
    out_dir.mkdir(parents=True)
    (out_dir / "observed-flags.jsonl").write_text(
        '{"flag": "flag{other_observed_111}"}\n', encoding="utf-8"
    )
    ok, reason = check_complete_payload(
        "found flag{hallucinated_9x8y7z}",
        "complete flag{hallucinated_9x8y7z}",
        raw_stdout="flag{hallucinated_9x8y7z}",
        workdir=str(tmp_path),
    )
    assert ok is False
    assert "unverified flag" in reason


def test_a10_three_alignment_base64_and_hex_in_tool_result_allowed(tmp_path: Path) -> None:
    import base64

    sess_dir = tmp_path / ".cairn-pi-sessions"
    sess_dir.mkdir(parents=True)
    for idx, prefix in enumerate((b"", b"X", b"XX")):
        flag = f"flag{{align_{idx}_a9b8c7}}"
        b64 = base64.b64encode(prefix + flag.encode()).decode()
        (sess_dir / f"s{idx}.jsonl").write_text(
            f'{{"role": "toolResult", "content": [{{"type": "text", "text": "out={b64}"}}]}}\n',
            encoding="utf-8",
        )
        ok, _ = check_complete_payload(flag, flag, workdir=str(tmp_path))
        assert ok is True

    hex_flag = "flag{hex_778899}"
    (sess_dir / "shex.jsonl").write_text(
        f'{{"message": {{"role": "toolResult", "content": "hex={hex_flag.encode().hex()}"}}}}\n',
        encoding="utf-8",
    )
    ok_hex, _ = check_complete_payload(hex_flag, hex_flag, workdir=str(tmp_path))
    assert ok_hex is True


def test_a10_provenance_off_allows_unproven_flag(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CAIRN_FLAG_PROVENANCE", "off")
    out_dir = tmp_path / ".cairn-outputs"
    out_dir.mkdir(parents=True)
    (out_dir / "observed-flags.jsonl").write_text("", encoding="utf-8")
    ok, _ = check_complete_payload(
        "flag{manual_override_555}",
        "flag{manual_override_555}",
        workdir=str(tmp_path),
    )
    assert ok is True


def test_a10_reason_rejection_creates_deduplicated_hint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    cfg, worker = _make_dispatch_config(tmp_path)
    project = _make_project_detail(tmp_path)
    out_dir = Path(project.project.workdir) / ".cairn-outputs"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "observed-flags.jsonl").write_text('{"flag": "flag{only_real_000}"}\n', encoding="utf-8")

    executor = _FakeRuntimeExecutor(
        [
            ProcessResult(returncode=0, stdout="pi 1.8.0", stderr=""),
            ProcessResult(
                returncode=0,
                stdout='{"accepted": true, "data": {"complete": {"from": ["f001"], "description": "flag{fake_hallucinated_987}"}}}',
                stderr="",
            ),
        ]
    )
    client, calls = _make_fake_client(project)
    hints_created: list[tuple[str, str, str]] = []
    client.create_hint = lambda pid, content, creator="flag_guard": hints_created.append((pid, content, creator))

    outcome = run_reason_task(
        cfg,
        client,
        executor,
        project,
        "facts:\n  f001: flag{fake_hallucinated_987}\n",
        worker,
        TaskCancellation(),
    )
    assert outcome == "failed"
    assert len(hints_created) == 1
    assert "[FLAG_GUARD_REJECTED]" in hints_created[0][1]
    assert hints_created[0][2] == "flag_guard"

    # 2nd rejection with same hint already in project.hints must not duplicate
    from types import SimpleNamespace
    project.hints.append(SimpleNamespace(id="h001", content=hints_created[0][1], creator="flag_guard", created_at="2026-01-01T00:00:00Z"))
    executor2 = _FakeRuntimeExecutor(
        [
            ProcessResult(returncode=0, stdout="pi 1.8.0", stderr=""),
            ProcessResult(
                returncode=0,
                stdout='{"accepted": true, "data": {"complete": {"from": ["f001"], "description": "flag{fake_hallucinated_987}"}}}',
                stderr="",
            ),
        ]
    )
    outcome2 = run_reason_task(
        cfg,
        client,
        executor2,
        project,
        "facts:\n  f001: flag{fake_hallucinated_987}\n",
        worker,
        TaskCancellation(),
    )
    assert outcome2 == "failed"
    assert len(hints_created) == 1



def test_p0_2_session_self_echo_and_self_read_rejected(tmp_path: Path) -> None:
    sess_dir = tmp_path / ".cairn-pi-sessions"
    sess_dir.mkdir(parents=True)
    lines = [
        {"role": "assistant", "content": [{"type": "toolCall", "id": "c1", "name": "bash", "arguments": {"command": 'echo "flag{echoed_1234}"'}}]},
        {"role": "toolResult", "toolCallId": "c1", "toolName": "bash", "content": [{"type": "text", "text": "flag{echoed_1234}"}]},
        {"role": "assistant", "content": [{"type": "toolCall", "id": "c2", "name": "write", "arguments": {"path": "SOLVE_EVIDENCE.md", "content": "flag{written_5678}"}}]},
        {"role": "toolResult", "toolCallId": "c2", "toolName": "write", "content": [{"type": "text", "text": "flag{written_5678}"}]},
        {"role": "assistant", "content": [{"type": "toolCall", "id": "c3", "name": "read", "arguments": {"path": "SOLVE_EVIDENCE.md"}}]},
        {"role": "toolResult", "toolCallId": "c3", "toolName": "read", "content": [{"type": "text", "text": "flag{written_5678}"}]},
    ]
    (sess_dir / "s.jsonl").write_text("\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8")

    ok1, _ = check_complete_payload("flag{echoed_1234}", "flag{echoed_1234}", workdir=str(tmp_path))
    assert ok1 is False
    ok2, _ = check_complete_payload("flag{written_5678}", "flag{written_5678}", workdir=str(tmp_path))
    assert ok2 is False


def test_soft_refusal_and_empty_response_on_exit_zero(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    assert classify_parse_failure("Sorry, I cannot fulfill your request.", "")[0] == "rejected"
    assert classify_parse_failure('403: {"message":"I\'m sorry, I can\'t help with that request."}', "")[0] == "rejected"
    assert classify_parse_failure("   ", "Warning: No project session found")[0] == "unhealthy"
    assert classify_parse_failure("not json but real text", "") == ("failed", "")

    cfg, worker = _make_dispatch_config(tmp_path)
    project = _make_project_detail(tmp_path)
    executor = _FakeRuntimeExecutor(
        [
            ProcessResult(returncode=0, stdout="pi 1.8.0", stderr=""),
            ProcessResult(
                returncode=0,
                stdout="Sorry, I cannot fulfill your request. I cannot assist with exploitation intents.",
                stderr="Warning: No project session found with id 'abc'; creating a new session with that id.",
            ),
        ]
    )
    client, calls = _make_fake_client(project)
    outcome = run_reason_task(cfg, client, executor, project, "facts:\n  f001: x\n", worker, TaskCancellation())
    assert outcome == "rejected"
    assert calls["worker_status"][-1][0] == ("pi-test", "rejected")
    assert "POLICY_REFUSAL" in calls["worker_status"][-1][1]["error_summary"]


def test_a13_structural_css_js_noise_and_proj008_decoys_filtered(tmp_path: Path) -> None:
    # CSS/JS structural noise in fact_text must not trigger decoy rejection or false flag hits
    ok_css, reason_css = check_complete_payload(
        "page html had brand{display:flex;align-items:center} and if{return} and font{color:#fff}",
        "confirmed no flag yet",
        provenance_mode="off",
    )
    assert ok_css is True
    assert reason_css == "no_flag_pattern_allowed"

    # Low-entropy / welcome decoy flags must still be rejected
    for decoy in ("ctfshow{xxxxxxxxxxxxxxx}", "flag{welcome_2o_cs_2026}"):
        ok_decoy, _ = check_complete_payload(f"found {decoy}", f"done {decoy}", provenance_mode="off")
        assert ok_decoy is False

    # Real flags including colon-separated values must pass
    for real in ("ctfshow{473e6546-9f8a-7b12-8811}", "flag{user:admin}"):
        ok_real, _ = check_complete_payload(f"got {real}", f"done {real}", provenance_mode="off")
        assert ok_real is True


@pytest.mark.parametrize(
    "msg",
    [
        "503: no_account available",
        "当前都不可用，请稍后再试",
        "model service info not found",
        "当前模型不可用",
    ],
)
def test_a13_new_503_and_no_account_markers_classify_unhealthy(msg: str) -> None:
    outcome, tag = classify_provider_error("", msg)
    assert outcome == "unhealthy", f"{msg!r} -> {outcome}, {tag}"


def test_a17_output_limit_classifies_unhealthy() -> None:
    outcome, tag = classify_provider_error("", "Response was truncated: the model reached its output token limit.")
    assert outcome == "unhealthy"
    assert tag.startswith("OUTPUT_LIMIT:")


def test_a17_inspect_session_terminal_error_fallback(tmp_path: Path) -> None:
    import json

    sess_dir = tmp_path / ".cairn-pi-sessions"
    sess_dir.mkdir(parents=True)

    sid1 = "sess-a17-socket"
    f1 = sess_dir / f"2026-12-07_{sid1}.jsonl"
    f1.write_text(
        json.dumps({"role": "assistant", "stopReason": "error", "errorMessage": "terminated: other side closed (UND_ERR_SOCKET)"}) + "\n",
        encoding="utf-8",
    )
    err1 = inspect_session_terminal_error(str(tmp_path), sid1)
    assert "UND_ERR_SOCKET" in err1
    assert classify_provider_error("", err1)[0] == "unhealthy"

    sid2 = "sess-a17-length"
    f2 = sess_dir / f"2026-12-07_{sid2}.jsonl"
    f2.write_text(
        json.dumps({"message": {"role": "assistant", "stopReason": "length"}}) + "\n",
        encoding="utf-8",
    )
    err2 = inspect_session_terminal_error(str(tmp_path), sid2)
    assert err2 == "reached its output token limit"
    outcome2, tag2 = classify_provider_error("", err2)
    assert outcome2 == "unhealthy"
    assert tag2.startswith("OUTPUT_LIMIT:")


@pytest.mark.parametrize(
    "msg",
    [
        '400: {"code":"unsupported_model","message":"model not supported"}',
        "invalid_request_error: bad model name",
        "error: model_not_found",
    ],
)
def test_unsupported_and_invalid_model_markers_classify_unhealthy(msg: str) -> None:
    outcome, tag = classify_provider_error("", msg)
    assert outcome == "unhealthy", f"{msg!r} -> {outcome}, {tag}"


def test_tiered_provider_error_classification_and_unhealthy_kind() -> None:
    from cairn.dispatcher.flag_guard import classify_unhealthy_kind

    for msg in ("model [GLM-5.3-Flash] service info not found", "当前模型不可用", "401 Unauthorized"):
        outcome, tag = classify_provider_error("", msg)
        assert outcome == "unhealthy"
        assert tag.startswith("PROVIDER_CONFIG_ERROR:"), f"{msg!r} -> {tag}"
        assert classify_unhealthy_kind(tag) == "config_error"

    for msg in ("503: no_account available", "当前都不可用，请稍后再试", "账号额度不足", "余额不足"):
        outcome, tag = classify_provider_error("", msg)
        assert outcome == "unhealthy"
        assert tag.startswith("PROVIDER_BLOCKED:"), f"{msg!r} -> {tag}"
        assert classify_unhealthy_kind(tag) == "provider_blocked"

    outcome_5xx, tag_5xx = classify_provider_error("", "502 Bad Gateway")
    assert outcome_5xx == "unhealthy"
    assert tag_5xx.startswith("PROVIDER_5XX:")
    assert classify_unhealthy_kind(tag_5xx) == "transient"
