from __future__ import annotations

import logging
import time

from cairn.dispatcher.config import DispatchConfig, WorkerConfig
from cairn.dispatcher.contracts import (
    parse_json_output,
    validate_bootstrap_conclude_payload,
    validate_bootstrap_execute_payload,
)
from cairn.dispatcher.flag_guard import check_complete_payload, classify_parse_failure, classify_provider_error, inspect_session_terminal_error
from cairn.dispatcher.prompting import format_hints, load_prompt, render_prompt
from cairn.dispatcher.protocol.client import CairnClient
from cairn.dispatcher.runtime.cancellation import TaskCancellation
from cairn.dispatcher.runtime.executor_protocol import ExecutorProtocol
from cairn.dispatcher.runtime.heartbeat import HeartbeatLease
from cairn.dispatcher.runtime.process import ProcessResult
from cairn.dispatcher.tasks.common import (
    best_effort_reconcile_steers,
    best_effort_release,
    build_runtime_env_appendix,
    build_steer_env,
    cancel_reason,
    did_timeout,
    fetch_project_status_for_403,
    get_unconsumed_human_hints,
    insert_env_appendix_before_marker,
    load_handoff_card,
    normalize_execution_status,
    post_execution_record,
    prepend_stderr_tag,
    project_allows_conclude_fallback,
    preview,
    resolve_effective_workdir,
    resolve_project_workdir,
    run_healthcheck,
    run_worker_process,
    write_conclude_result,
    write_conclude_result_with_fact_id,
    write_last_trace_index,
)
from cairn.dispatcher.workers.registry import get_driver
from cairn.server.services import utcnow
from cairn.server.models import Intent, ProjectDetail

LOG = logging.getLogger(__name__)


def _handle_bootstrap_infra_blocked(
    *,
    client,
    project,
    intent,
    worker,
    phase: str,
    started_at,
    finished_at,
    duration_ms: int,
    total_ms: int,
    result,
    raw_reason: str,
    diagnostics,
    session_id,
):
    pending_hints = get_unconsumed_human_hints(project)
    if pending_hints:
        guard_tag = "INFRA_BLOCKED_REJECTED_PENDING_HINT: 存在晚于最新 Fact 的未消费人工 Hint，禁止跳过验证直接停机"
        LOG.warning(
            "[%s] project=%s intent=%s worker=%s pending_hints=%s raw_reason=%s",
            guard_tag,
            project.project.id,
            intent.id,
            worker.name,
            [h.id for h in pending_hints],
            raw_reason,
        )
        post_execution_record(
            client=client,
            project_id=project.project.id,
            intent_id=intent.id,
            worker=worker.name,
            phase=phase,
            status="failed",
            started_at=started_at,
            finished_at=finished_at,
            duration_ms=duration_ms,
            result=prepend_stderr_tag(result, guard_tag),
            diagnostics=diagnostics,
            session_id=session_id,
        )
        best_effort_release(client, project.project.id, intent.id, worker.name)
        return "failed"

    pause_reason_text = raw_reason[:300]
    post_execution_record(
        client=client,
        project_id=project.project.id,
        intent_id=intent.id,
        worker=worker.name,
        phase=phase,
        status="infra_blocked",
        started_at=started_at,
        finished_at=finished_at,
        duration_ms=duration_ms,
        result=result,
        diagnostics=diagnostics,
        session_id=session_id,
    )
    LOG.warning(
        "bootstrap infra_blocked project=%s intent=%s worker=%s reason=%s duration_ms=%s total_ms=%s",
        project.project.id,
        intent.id,
        worker.name,
        pause_reason_text,
        duration_ms,
        total_ms,
    )
    best_effort_release(client, project.project.id, intent.id, worker.name)
    return ("infra_blocked", pause_reason_text)


def run_bootstrap_task(
    config: DispatchConfig,
    client: CairnClient,
    runtime_executor: ExecutorProtocol,
    project: ProjectDetail,
    intent: Intent,
    worker: WorkerConfig,
    cancellation: TaskCancellation,
    diagnostics: dict[str, str] | None = None,
) -> str:
    driver = get_driver(worker.type)
    task_started = time.perf_counter()
    healthcheck_timeout = config.runtime.healthcheck_timeout
    session: str | None = None
    effective_workdir = None
    final_outcome: object = "unknown"
    last_process_result: ProcessResult | None = None
    lease = HeartbeatLease.for_intent(client, project.project.id, intent.id, worker.name, config.runtime.interval)
    lease.start()
    try:
        context_name = runtime_executor.ensure_running(project.project.id)
        resolved_workdir = resolve_project_workdir(config, project)
        effective_workdir = resolve_effective_workdir(config, resolved_workdir, context_name)

        LOG.info(
            "starting worker healthcheck project=%s intent=%s worker=%s phase=bootstrap_healthcheck timeout=%ss",
            project.project.id,
            intent.id,
            worker.name,
            healthcheck_timeout,
        )
        healthcheck_started_at = utcnow()
        try:
            healthcheck_argv = driver.build_healthcheck(worker)
        except ValueError as exc:
            post_execution_record(
                client=client,
                project_id=project.project.id,
                intent_id=intent.id,
                worker=worker.name,
                phase="bootstrap_healthcheck",
                status="unhealthy",
                started_at=healthcheck_started_at,
                finished_at=utcnow(),
                duration_ms=0,
                result=ProcessResult(returncode=1, stdout="", stderr=f"[PROVIDER_CONFIG_ERROR] {exc}"),
                diagnostics=diagnostics,
            )
            best_effort_release(client, project.project.id, intent.id, worker.name)
            return "unhealthy"
        healthcheck = run_healthcheck(
            runtime_executor,
            context_name,
            worker,
            healthcheck_argv,
            timeout_seconds=healthcheck_timeout,
            workdir=resolved_workdir,
            lease=lease,
            cancellation=cancellation,
        )
        healthcheck_finished_at = utcnow()
        cancelled = cancel_reason(healthcheck.result, cancellation)
        healthcheck_status = normalize_execution_status(
            returncode=healthcheck.result.returncode,
            timed_out=did_timeout(healthcheck.result),
            cancelled=cancelled is not None,
            unhealthy=healthcheck.result.returncode != 0,
        )
        hc_result_for_record = healthcheck.result
        if healthcheck.result.returncode != 0:
            _, hc_err_tag = classify_provider_error(healthcheck.result.stdout, healthcheck.result.stderr)
            if hc_err_tag:
                hc_result_for_record = prepend_stderr_tag(healthcheck.result, hc_err_tag)
        hc_cancel_status = None
        if lease.failure is not None:
            if lease.failure.status_code == 403:
                latest = fetch_project_status_for_403(client, project.project.id)
                latest_status = getattr(getattr(latest, "project", None), "status", None)
                if latest_status in ("stopped", "completed"):
                    hc_cancel_status = latest_status
            healthcheck_status = "cancelled" if hc_cancel_status is not None else "failed"
        post_execution_record(
            client=client,
            project_id=project.project.id,
            intent_id=intent.id,
            worker=worker.name,
            phase="bootstrap_healthcheck",
            status=healthcheck_status,
            started_at=healthcheck_started_at,
            finished_at=healthcheck_finished_at,
            duration_ms=healthcheck.duration_ms,
            result=hc_result_for_record,
        diagnostics=diagnostics,
        session_id=None,
        )
        if cancelled is not None:
            LOG.info(
                "bootstrap cancelled during healthcheck project=%s intent=%s worker=%s reason=%s",
                project.project.id,
                intent.id,
                worker.name,
                cancelled,
            )
            best_effort_release(client, project.project.id, intent.id, worker.name)
            return "cancelled"
        if lease.failure is not None:
            if hc_cancel_status is not None:
                best_effort_release(client, project.project.id, intent.id, worker.name)
                return "cancelled"
            LOG.warning(
                "heartbeat lost during bootstrap healthcheck project=%s intent=%s worker=%s status=%s",
                project.project.id,
                intent.id,
                worker.name,
                lease.failure.status_code,
            )
            best_effort_release(client, project.project.id, intent.id, worker.name)
            return "failed"
        if healthcheck.result.returncode != 0:
            LOG.warning(
                "worker unhealthy project=%s intent=%s worker=%s healthcheck_ms=%s stderr=%s",
                project.project.id,
                intent.id,
                worker.name,
                healthcheck.duration_ms,
                preview(healthcheck.result.stderr),
            )
            best_effort_release(client, project.project.id, intent.id, worker.name)
            return "unhealthy"

        prompt = render_prompt(
            load_prompt(config.runtime.prompt_group, "bootstrap.md"),
            _bootstrap_prompt_replacements(project),
        )
        env_appendix = build_runtime_env_appendix()
        if env_appendix:
            prompt = insert_env_appendix_before_marker(prompt, env_appendix, "## Origin, Goal, and Hints")
        handoff = load_handoff_card(effective_workdir, intent.id)
        if handoff:
            prompt = (
                f"{prompt}\n\n## Interrupted Attempt Recovery\n"
                "前轮中断；以下仅为恢复定位信息，实验尚未完成，不代表结论已验证。"
                "严禁将前轮 `.cairn-pi-sessions/*.jsonl` 全文读入或转储到文件；"
                "优先直接读取 `.work/<intent_id>/` 已有脚本与卡片末尾最近 3 条工具结果，"
                "确需回溯早期单步输出时，只允许按卡片行号用 `sed -n '<L>p' ... | head -c 4000` 精准切片单行：\n\n"
                f"{handoff}"
            )

        session = driver.prepare_session()
        execute = driver.build_execute(worker, prompt, session)
        session = execute.session
        execute_started_at = utcnow()
        execute_started = time.perf_counter()
        first = run_worker_process(
            runtime_executor,
            context_name,
            worker,
            execute.argv,
            phase="bootstrap",
            timeout_seconds=config.tasks.bootstrap.timeout,
            workdir=resolved_workdir,
            lease=lease,
            cancellation=cancellation,
            stdin_input=getattr(execute, "stdin", None),
            extra_env={**build_steer_env(config, project, intent.id, session), "CAIRN_TASK_ROLE": "bootstrap", "CAIRN_WORKER_NAME": worker.name},
        )
        last_process_result = first
        execute_ms = int((time.perf_counter() - execute_started) * 1000)
        execute_finished_at = utcnow()
        session = driver.extract_session(session, first.stderr)
        cancelled = cancel_reason(first, cancellation)
        execute_status = normalize_execution_status(
            returncode=first.returncode,
            timed_out=did_timeout(first),
            cancelled=cancelled is not None,
        )
        if cancelled is not None:
            post_execution_record(
                client=client,
                project_id=project.project.id,
                intent_id=intent.id,
                worker=worker.name,
                phase="bootstrap",
                status=execute_status,
                started_at=execute_started_at,
                finished_at=execute_finished_at,
                duration_ms=execute_ms,
                result=first,
        diagnostics=diagnostics,
        session_id=session,
        workdir=effective_workdir,
            )
            LOG.info(
                "bootstrap cancelled project=%s intent=%s worker=%s reason=%s execute_ms=%s",
                project.project.id,
                intent.id,
                worker.name,
                cancelled,
                execute_ms,
            )
            best_effort_release(client, project.project.id, intent.id, worker.name)
            final_outcome = "cancelled"
            return "cancelled"
        already_settled = False
        if hasattr(client, "get_project"):
            try:
                refreshed = client.get_project(project.project.id)
                if getattr(getattr(refreshed, "project", None), "status", None) == "completed":
                    already_settled = True
                elif refreshed is not None and hasattr(refreshed, "intents"):
                    for it in refreshed.intents:
                        if (
                            getattr(it, "id", None) == intent.id
                            and getattr(it, "concluded_at", None)
                            and getattr(it, "worker", None) in (None, worker.name)
                        ):
                            already_settled = True
                            break
            except Exception:
                pass
        if already_settled:
            post_execution_record(
                client=client,
                project_id=project.project.id,
                intent_id=intent.id,
                worker=worker.name,
                phase="bootstrap",
                status="success",
                started_at=execute_started_at,
                finished_at=execute_finished_at,
                duration_ms=execute_ms,
                result=first,
                diagnostics=diagnostics,
                session_id=session,
        workdir=effective_workdir,
            )
            final_outcome = "success"
            return "success"
        if lease.failure is not None:
            cancel_status = None
            if lease.failure.status_code == 403:
                latest = fetch_project_status_for_403(client, project.project.id)
                latest_status = getattr(getattr(latest, "project", None), "status", None)
                if latest_status in ("stopped", "completed"):
                    cancel_status = latest_status
            if cancel_status is not None:
                post_execution_record(
                    client=client,
                    project_id=project.project.id,
                    intent_id=intent.id,
                    worker=worker.name,
                    phase="bootstrap",
                    status="cancelled",
                    started_at=execute_started_at,
                    finished_at=execute_finished_at,
                    duration_ms=execute_ms,
                    result=first,
                    diagnostics=diagnostics,
                    session_id=session,
        workdir=effective_workdir,
                )
                LOG.info(
                    "bootstrap cancelled on heartbeat 403 project=%s intent=%s worker=%s cancel_reason=%s execute_ms=%s",
                    project.project.id,
                    intent.id,
                    worker.name,
                    cancel_status,
                    execute_ms,
                )
                best_effort_release(client, project.project.id, intent.id, worker.name)
                final_outcome = "cancelled"
                return "cancelled"
            post_execution_record(
                client=client,
                project_id=project.project.id,
                intent_id=intent.id,
                worker=worker.name,
                phase="bootstrap",
                status="failed",
                started_at=execute_started_at,
                finished_at=execute_finished_at,
                duration_ms=execute_ms,
                result=first,
                diagnostics=diagnostics,
                session_id=session,
        workdir=effective_workdir,
            )
            LOG.warning(
                "heartbeat lost during bootstrap project=%s intent=%s worker=%s status=%s execute_ms=%s",
                project.project.id,
                intent.id,
                worker.name,
                lease.failure.status_code,
                execute_ms,
            )
            best_effort_release(client, project.project.id, intent.id, worker.name)
            final_outcome = "failed"
            return "failed"
        if not did_timeout(first) and first.returncode == 0:
            try:
                payload = parse_json_output(first.stdout)
                kind, data = validate_bootstrap_execute_payload(payload)
            except Exception as exc:
                parse_outcome, parse_tag = classify_parse_failure(first.stdout, first.stderr)
                post_execution_record(
                    client=client,
                    project_id=project.project.id,
                    intent_id=intent.id,
                    worker=worker.name,
                    phase="bootstrap",
                    status=parse_outcome,
                    started_at=execute_started_at,
                    finished_at=execute_finished_at,
                    duration_ms=execute_ms,
                    result=prepend_stderr_tag(first, parse_tag) if parse_tag else first,
        diagnostics=diagnostics,
        session_id=session,
        workdir=effective_workdir,
                )
                if parse_outcome in ("rejected", "unhealthy"):
                    best_effort_release(client, project.project.id, intent.id, worker.name)
                    final_outcome = parse_outcome
                    return parse_outcome
                LOG.warning(
                    "bootstrap parse failed project=%s intent=%s worker=%s error=%s execute_ms=%s total_ms=%s stdout_preview=%s stderr_preview=%s",
                    project.project.id,
                    intent.id,
                    worker.name,
                    exc,
                    execute_ms,
                    int((time.perf_counter() - task_started) * 1000),
                    preview(first.stdout),
                    preview(first.stderr),
                )
                fb_outcome = _try_conclude_fallback(
                    config,
                    client,
                    runtime_executor,
                    context_name,
                    worker,
                    driver,
                    project,
                    intent,
                    session,
                    lease,
                    cancellation,
                    workdir=resolved_workdir,
                    diagnostics=diagnostics,
                )
                final_outcome = fb_outcome
                return fb_outcome
            if kind == "rejected":
                raw_reason = str(payload.get("reason") or "").strip() if isinstance(payload, dict) else ""
                if raw_reason.lower().startswith("infra_blocked"):
                    final_outcome = _handle_bootstrap_infra_blocked(
                        client=client,
                        project=project,
                        intent=intent,
                        worker=worker,
                        phase="bootstrap",
                        started_at=execute_started_at,
                        finished_at=execute_finished_at,
                        duration_ms=execute_ms,
                        total_ms=int((time.perf_counter() - task_started) * 1000),
                        result=first,
                        raw_reason=raw_reason,
                        diagnostics=diagnostics,
                        session_id=session,
                    )
                    return final_outcome
                post_execution_record(
                    client=client,
                    project_id=project.project.id,
                    intent_id=intent.id,
                    worker=worker.name,
                    phase="bootstrap",
                    status="rejected",
                    started_at=execute_started_at,
                    finished_at=execute_finished_at,
                    duration_ms=execute_ms,
                    result=first,
        diagnostics=diagnostics,
        session_id=session,
        workdir=effective_workdir,
                )
                LOG.warning(
                    "bootstrap rejected project=%s intent=%s worker=%s execute_ms=%s total_ms=%s stdout_preview=%s",
                    project.project.id,
                    intent.id,
                    worker.name,
                    execute_ms,
                    int((time.perf_counter() - task_started) * 1000),
                    preview(first.stdout),
                )
                best_effort_release(client, project.project.id, intent.id, worker.name)
                final_outcome = "rejected"
                return "rejected"
            if kind == "handoff":
                post_execution_record(
                    client=client,
                    project_id=project.project.id,
                    intent_id=intent.id,
                    worker=worker.name,
                    phase="bootstrap",
                    status="success",
                    started_at=execute_started_at,
                    finished_at=execute_finished_at,
                    duration_ms=execute_ms,
                    result=first,
                    diagnostics=diagnostics,
                    session_id=session,
        workdir=effective_workdir,
                )
                final_outcome = write_conclude_result(
                    client,
                    project.project.id,
                    intent.id,
                    worker.name,
                    str(data),
                    source="bootstrap_handoff",
                    phase_ms=execute_ms,
                    total_ms=int((time.perf_counter() - task_started) * 1000),
                )
                return final_outcome
            ok, guard_reason = check_complete_payload(
                data["fact_description"],
                data["complete_description"],
                first.stdout,
                workdir=str(resolved_workdir) if resolved_workdir is not None else None,
                task_mode=getattr(project.project, "task_mode", "ctf_flag"),
            )
            if not ok:
                LOG.warning(
                    "flag guard rejected bootstrap complete project=%s intent=%s worker=%s reason=%s",
                    project.project.id,
                    intent.id,
                    worker.name,
                    guard_reason,
                )
                post_execution_record(
                    client=client,
                    project_id=project.project.id,
                    intent_id=intent.id,
                    worker=worker.name,
                    phase="bootstrap",
                    status="failed",
                    started_at=execute_started_at,
                    finished_at=execute_finished_at,
                    duration_ms=execute_ms,
                    result=prepend_stderr_tag(first, f"FLAG_GUARD_REJECTED: {guard_reason}"),
        diagnostics=diagnostics,
        session_id=session,
        workdir=effective_workdir,
                )
                final_outcome = write_conclude_result(
                    client,
                    project.project.id,
                    intent.id,
                    worker.name,
                    f"[FLAG_GUARD_REJECTED] {guard_reason}\n原汇报事实：{data['fact_description'][:600]}",
                    source="bootstrap_flag_guard",
                    phase_ms=execute_ms,
                    total_ms=int((time.perf_counter() - task_started) * 1000),
                )
                return final_outcome
            post_execution_record(
                client=client,
                project_id=project.project.id,
                intent_id=intent.id,
                worker=worker.name,
                phase="bootstrap",
                status="success",
                started_at=execute_started_at,
                finished_at=execute_finished_at,
                duration_ms=execute_ms,
                result=first,
        diagnostics=diagnostics,
        session_id=session,
        workdir=effective_workdir,
            )
            final_outcome = _write_bootstrap_complete_result(
                client,
                project.project.id,
                intent.id,
                worker.name,
                data["fact_description"],
                data["complete_description"],
                source="bootstrap",
                phase_ms=execute_ms,
                total_ms=int((time.perf_counter() - task_started) * 1000),
            )
            return final_outcome
        if did_timeout(first):
            post_execution_record(
                client=client,
                project_id=project.project.id,
                intent_id=intent.id,
                worker=worker.name,
                phase="bootstrap",
                status=execute_status,
                started_at=execute_started_at,
                finished_at=execute_finished_at,
                duration_ms=execute_ms,
                result=first,
        diagnostics=diagnostics,
        session_id=session,
        workdir=effective_workdir,
            )
            LOG.warning(
                "bootstrap timed out project=%s intent=%s worker=%s execute_ms=%s total_ms=%s stdout_preview=%s stderr_preview=%s",
                project.project.id,
                intent.id,
                worker.name,
                execute_ms,
                int((time.perf_counter() - task_started) * 1000),
                preview(first.stdout),
                preview(first.stderr),
            )
            fb_outcome = _try_conclude_fallback(
                config,
                client,
                runtime_executor,
                context_name,
                worker,
                driver,
                project,
                intent,
                session,
                lease,
                cancellation,
                workdir=resolved_workdir,
                diagnostics=diagnostics,
            )
            final_outcome = fb_outcome
            return fb_outcome
        err_outcome, err_tag = classify_provider_error(first.stdout, first.stderr)
        if err_outcome is None and session:
            term_err = inspect_session_terminal_error(
                str(resolved_workdir) if resolved_workdir is not None else None,
                session,
            )
            if term_err:
                err_outcome, err_tag = classify_provider_error("", term_err)
        if err_outcome in ("unhealthy", "rejected"):
            LOG.error(
                "[%s] project=%s intent=%s worker=%s code=%s",
                err_tag,
                project.project.id,
                intent.id,
                worker.name,
                first.returncode,
            )
            post_execution_record(
                client=client,
                project_id=project.project.id,
                intent_id=intent.id,
                worker=worker.name,
                phase="bootstrap",
                status=err_outcome,
                started_at=execute_started_at,
                finished_at=execute_finished_at,
                duration_ms=execute_ms,
                result=prepend_stderr_tag(first, err_tag),
        diagnostics=diagnostics,
        session_id=session,
        workdir=effective_workdir,
            )
            best_effort_release(client, project.project.id, intent.id, worker.name)
            final_outcome = err_outcome
            return err_outcome
        post_execution_record(
            client=client,
            project_id=project.project.id,
            intent_id=intent.id,
            worker=worker.name,
            phase="bootstrap",
            status=execute_status,
            started_at=execute_started_at,
            finished_at=execute_finished_at,
            duration_ms=execute_ms,
            result=first,
        diagnostics=diagnostics,
        session_id=session,
        workdir=effective_workdir,
        )
        LOG.warning(
            "bootstrap command failed project=%s intent=%s worker=%s code=%s execute_ms=%s total_ms=%s stdout_preview=%s stderr_preview=%s",
            project.project.id,
            intent.id,
            worker.name,
            first.returncode,
            execute_ms,
            int((time.perf_counter() - task_started) * 1000),
            preview(first.stdout),
            preview(first.stderr),
        )
        best_effort_release(client, project.project.id, intent.id, worker.name)
        final_outcome = "failed"
        return "failed"
    except ValueError as exc:
        LOG.error(
            "project workdir unavailable project=%s task=bootstrap worker=%s workdir=%s error=%s",
            project.project.id,
            worker.name,
            project.project.workdir,
            exc,
        )
        best_effort_release(client, project.project.id, intent.id, worker.name)
        final_outcome = "failed"
        return "failed"
    except Exception as exc:
        LOG.exception("bootstrap task crashed project=%s intent=%s worker=%s", project.project.id, intent.id, worker.name)
        try:
            now_crash = utcnow()
            post_execution_record(
                client=client,
                project_id=project.project.id,
                intent_id=intent.id,
                worker=worker.name,
                phase="bootstrap_execute",
                status="failed",
                started_at=now_crash,
                finished_at=now_crash,
                duration_ms=int((time.perf_counter() - task_started) * 1000),
                result=ProcessResult(returncode=-1, stdout="", stderr=f"[TASK_CRASH] {type(exc).__name__}: {exc}"),
        diagnostics=diagnostics,
        session_id=locals().get("session"),
            )
        except Exception:
            LOG.debug("best-effort crash record failed project=%s", project.project.id, exc_info=True)
        best_effort_release(client, project.project.id, intent.id, worker.name)
        final_outcome = "failed"
        return "failed"
    finally:
        if session and effective_workdir:
            outcome_label = final_outcome[0] if isinstance(final_outcome, tuple) else str(final_outcome)
            write_last_trace_index(
                effective_workdir,
                session,
                intent_id=intent.id,
                phase="bootstrap",
                outcome=outcome_label,
                process_result=last_process_result,
            )
        best_effort_reconcile_steers(client, project.project.id, intent.id, session)
        lease.stop()


def _try_conclude_fallback(
    config: DispatchConfig,
    client: CairnClient,
    runtime_executor: ExecutorProtocol,
    context_name: str,
    worker: WorkerConfig,
    driver,
    project: ProjectDetail,
    intent: Intent,
    session: str | None,
    lease: HeartbeatLease,
    cancellation: TaskCancellation,
    workdir: str | None = None,
    diagnostics: dict[str, str] | None = None,
) -> str:
    if not driver.supports_conclude() or not session:
        LOG.info(
            "bootstrap conclude fallback unavailable project=%s intent=%s worker=%s supports_conclude=%s has_session=%s",
            project.project.id,
            intent.id,
            worker.name,
            driver.supports_conclude(),
            bool(session),
        )
        best_effort_release(client, project.project.id, intent.id, worker.name)
        return "failed"
    if lease.failure is not None:
        LOG.warning(
            "bootstrap conclude fallback skipped because heartbeat already lost project=%s intent=%s worker=%s",
            project.project.id,
            intent.id,
            worker.name,
        )
        best_effort_release(client, project.project.id, intent.id, worker.name)
        return "failed"
    if cancellation.is_cancelled:
        LOG.info(
            "bootstrap conclude fallback skipped because task was cancelled project=%s intent=%s worker=%s reason=%s",
            project.project.id,
            intent.id,
            worker.name,
            cancellation.reason,
        )
        best_effort_release(client, project.project.id, intent.id, worker.name)
        return "cancelled"

    if not project_allows_conclude_fallback(
        client,
        project.project.id,
        worker_name=worker.name,
        intent_id=intent.id,
    ):
        best_effort_release(client, project.project.id, intent.id, worker.name)
        return "failed"

    context_name = runtime_executor.ensure_running(project.project.id)

    prompt = render_prompt(
        load_prompt(config.runtime.prompt_group, "bootstrap_conclude.md"),
        _bootstrap_prompt_replacements(project),
    )
    conclude_cmd = driver.build_conclude_command(worker, prompt, session)
    LOG.info("starting bootstrap conclude fallback project=%s intent=%s worker=%s", project.project.id, intent.id, worker.name)
    conclude_started_at = utcnow()
    conclude_started = time.perf_counter()
    result = run_worker_process(
        runtime_executor,
        context_name,
        worker,
        conclude_cmd.argv,
        phase="bootstrap_conclude",
        timeout_seconds=config.tasks.bootstrap.conclude_timeout,
        workdir=workdir,
        lease=lease,
        cancellation=cancellation,
        stdin_input=getattr(conclude_cmd, "stdin", None),
    )
    conclude_ms = int((time.perf_counter() - conclude_started) * 1000)
    conclude_finished_at = utcnow()
    cancelled = cancel_reason(result, cancellation)
    conclude_status = normalize_execution_status(
        returncode=result.returncode,
        timed_out=did_timeout(result),
        cancelled=cancelled is not None,
    )
    if cancelled is not None:
        post_execution_record(
            client=client,
            project_id=project.project.id,
            intent_id=intent.id,
            worker=worker.name,
            phase="bootstrap_conclude",
            status=conclude_status,
            started_at=conclude_started_at,
            finished_at=conclude_finished_at,
            duration_ms=conclude_ms,
            result=result,
        diagnostics=diagnostics,
        session_id=session,
        workdir=workdir,
        )
        LOG.info(
            "bootstrap conclude cancelled project=%s intent=%s worker=%s reason=%s conclude_ms=%s",
            project.project.id,
            intent.id,
            worker.name,
            cancelled,
            conclude_ms,
        )
        best_effort_release(client, project.project.id, intent.id, worker.name)
        return "cancelled"
    if lease.failure is not None:
        cancel_status = None
        if lease.failure.status_code == 403:
            latest = fetch_project_status_for_403(client, project.project.id)
            latest_status = getattr(getattr(latest, "project", None), "status", None)
            if latest_status in ("stopped", "completed"):
                cancel_status = latest_status
        if cancel_status is not None:
            post_execution_record(
                client=client,
                project_id=project.project.id,
                intent_id=intent.id,
                worker=worker.name,
                phase="bootstrap_conclude",
                status="cancelled",
                started_at=conclude_started_at,
                finished_at=conclude_finished_at,
                duration_ms=conclude_ms,
                result=result,
                diagnostics=diagnostics,
                session_id=session,
        workdir=workdir,
            )
            LOG.info(
                "bootstrap conclude cancelled on heartbeat 403 project=%s intent=%s worker=%s cancel_reason=%s conclude_ms=%s",
                project.project.id,
                intent.id,
                worker.name,
                cancel_status,
                conclude_ms,
            )
            best_effort_release(client, project.project.id, intent.id, worker.name)
            return "cancelled"
        post_execution_record(
            client=client,
            project_id=project.project.id,
            intent_id=intent.id,
            worker=worker.name,
            phase="bootstrap_conclude",
            status="failed",
            started_at=conclude_started_at,
            finished_at=conclude_finished_at,
            duration_ms=conclude_ms,
            result=result,
            diagnostics=diagnostics,
            session_id=session,
        workdir=workdir,
        )
        best_effort_release(client, project.project.id, intent.id, worker.name)
        return "failed"
    if result.timed_out or result.returncode != 0:
        post_execution_record(
            client=client,
            project_id=project.project.id,
            intent_id=intent.id,
            worker=worker.name,
            phase="bootstrap_conclude",
            status=conclude_status,
            started_at=conclude_started_at,
            finished_at=conclude_finished_at,
            duration_ms=conclude_ms,
            result=result,
        diagnostics=diagnostics,
        session_id=session,
        workdir=workdir,
        )
        LOG.warning(
            "bootstrap conclude failed project=%s intent=%s worker=%s code=%s timed_out=%s conclude_ms=%s stdout_preview=%s stderr_preview=%s",
            project.project.id,
            intent.id,
            worker.name,
            result.returncode,
            result.timed_out,
            conclude_ms,
            preview(result.stdout),
            preview(result.stderr),
        )
        best_effort_release(client, project.project.id, intent.id, worker.name)
        return "failed"
    try:
        payload = parse_json_output(result.stdout)
        conclude_data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
        if isinstance(conclude_data, dict) and isinstance(conclude_data.get("complete"), dict):
            LOG.warning(
                "bootstrap conclude returned unexpected complete payload project=%s intent=%s worker=%s complete_preview=%s",
                project.project.id,
                intent.id,
                worker.name,
                preview(str(conclude_data.get("complete"))),
            )
        kind, fact_description = validate_bootstrap_conclude_payload(payload)
    except Exception as exc:
        post_execution_record(
            client=client,
            project_id=project.project.id,
            intent_id=intent.id,
            worker=worker.name,
            phase="bootstrap_conclude",
            status="failed",
            started_at=conclude_started_at,
            finished_at=conclude_finished_at,
            duration_ms=conclude_ms,
            result=result,
        diagnostics=diagnostics,
        session_id=session,
        workdir=workdir,
        )
        LOG.warning(
            "bootstrap conclude parse failed project=%s intent=%s worker=%s error=%s conclude_ms=%s stdout_preview=%s stderr_preview=%s",
            project.project.id,
            intent.id,
            worker.name,
            exc,
            conclude_ms,
            preview(result.stdout),
            preview(result.stderr),
        )
        best_effort_release(client, project.project.id, intent.id, worker.name)
        return "failed"
    if kind == "rejected":
        raw_reason = str(payload.get("reason") or "").strip() if isinstance(payload, dict) else ""
        if raw_reason.lower().startswith("infra_blocked"):
            return _handle_bootstrap_infra_blocked(
                client=client,
                project=project,
                intent=intent,
                worker=worker,
                phase="bootstrap_conclude",
                started_at=conclude_started_at,
                finished_at=conclude_finished_at,
                duration_ms=conclude_ms,
                total_ms=conclude_ms,
                result=result,
                raw_reason=raw_reason,
                diagnostics=diagnostics,
                session_id=session,
            )
        post_execution_record(
            client=client,
            project_id=project.project.id,
            intent_id=intent.id,
            worker=worker.name,
            phase="bootstrap_conclude",
            status="rejected",
            started_at=conclude_started_at,
            finished_at=conclude_finished_at,
            duration_ms=conclude_ms,
            result=result,
        diagnostics=diagnostics,
        session_id=session,
        workdir=workdir,
        )
        LOG.warning(
            "bootstrap conclude rejected project=%s intent=%s worker=%s conclude_ms=%s stdout_preview=%s",
            project.project.id,
            intent.id,
            worker.name,
            conclude_ms,
            preview(result.stdout),
        )
        best_effort_release(client, project.project.id, intent.id, worker.name)
        return "rejected"
    post_execution_record(
        client=client,
        project_id=project.project.id,
        intent_id=intent.id,
        worker=worker.name,
        phase="bootstrap_conclude",
        status="success",
        started_at=conclude_started_at,
        finished_at=conclude_finished_at,
        duration_ms=conclude_ms,
        result=result,
        diagnostics=diagnostics,
        session_id=session,
        workdir=workdir,
    )
    return write_conclude_result(
        client,
        project.project.id,
        intent.id,
        worker.name,
        fact_description,
        source="bootstrap_conclude",
        phase_ms=conclude_ms,
    )


def _bootstrap_prompt_replacements(project: ProjectDetail) -> dict[str, str]:
    facts = {fact.id: fact.description for fact in project.facts}
    hints = [
        {
            "id": hint.id,
            "content": hint.content,
            "creator": hint.creator,
            "created_at": hint.created_at,
        }
        for hint in project.hints
    ]
    return {
        "origin": facts.get("origin", ""),
        "goal": facts.get("goal", ""),
        "hints": format_hints(hints),
    }


def _write_bootstrap_complete_result(
    client: CairnClient,
    project_id: str,
    intent_id: str,
    worker_name: str,
    fact_description: str,
    complete_description: str,
    *,
    source: str,
    phase_ms: int,
    total_ms: int | None = None,
) -> str:
    conclude = write_conclude_result_with_fact_id(
        client,
        project_id,
        intent_id,
        worker_name,
        fact_description,
        source=source,
        phase_ms=phase_ms,
        total_ms=total_ms,
    )
    if conclude.status != "success":
        return "failed"
    if conclude.fact_id is None:
        LOG.warning(
            "bootstrap complete deferred because conclude response omitted fact id project=%s intent=%s worker=%s source=%s",
            project_id,
            intent_id,
            worker_name,
            source,
        )
        return "success"

    response = client.complete(project_id, [conclude.fact_id], complete_description, worker_name)
    if response.status_code in (403, 409):
        LOG.info(
            "bootstrap complete deferred project=%s intent=%s worker=%s source=%s status=%s fact_id=%s",
            project_id,
            intent_id,
            worker_name,
            source,
            response.status_code,
            conclude.fact_id,
        )
        return "success"
    if not response.ok:
        LOG.warning(
            "bootstrap complete write failed project=%s intent=%s worker=%s source=%s fact_id=%s status=%s body=%s",
            project_id,
            intent_id,
            worker_name,
            source,
            conclude.fact_id,
            response.status_code,
            response.text,
        )
        return "success"
    if total_ms is None:
        LOG.info(
            "bootstrap completed project=%s intent=%s worker=%s source=%s from=%s phase_ms=%s",
            project_id,
            intent_id,
            worker_name,
            source,
            [conclude.fact_id],
            phase_ms,
        )
    else:
        LOG.info(
            "bootstrap completed project=%s intent=%s worker=%s source=%s from=%s phase_ms=%s total_ms=%s",
            project_id,
            intent_id,
            worker_name,
            source,
            [conclude.fact_id],
            phase_ms,
            total_ms,
        )
    return "success"
