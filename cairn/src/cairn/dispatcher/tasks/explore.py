from __future__ import annotations

import logging
from pathlib import Path
import time

from cairn.dispatcher.config import DispatchConfig, WorkerConfig
from cairn.dispatcher.contracts import extract_explore_handoff_brief, parse_json_output, validate_explore_payload
from cairn.dispatcher.flag_guard import classify_parse_failure, classify_provider_error, inspect_session_terminal_error
from cairn.dispatcher.prompting import load_prompt, render_prompt
from cairn.dispatcher.protocol.client import CairnClient
from cairn.dispatcher.runtime.cancellation import TaskCancellation
from cairn.dispatcher.runtime.executor_protocol import ExecutorProtocol
from cairn.dispatcher.runtime.heartbeat import HeartbeatLease
from cairn.dispatcher.tasks.common import (
    best_effort_reconcile_steers,
    best_effort_release,
    build_runtime_env_appendix,
    build_runtime_hint_appendix,
    build_steer_env,
    build_budget_status_line,
    compact_graph_yaml_for_worker,
    insert_env_appendix_before_marker,
    resolve_effective_workdir,
    save_full_graph_snapshot,
    cancel_reason,
    did_timeout,
    fetch_project_status_for_403,
    load_handoff_card,
    normalize_execution_status,
    post_execution_record,
    prepend_stderr_tag,
    project_allows_conclude_fallback,
    preview,
    resolve_project_workdir,
    run_healthcheck,
    run_worker_process,
    write_conclude_result,
    write_handoff_brief,
    write_last_trace_index,
)
from cairn.dispatcher.workers.registry import get_driver
from cairn.server.services import utcnow
from cairn.server.models import Intent, ProjectDetail

LOG = logging.getLogger(__name__)


def run_explore_task(
    config: DispatchConfig,
    client: CairnClient,
    runtime_executor: ExecutorProtocol,
    project: ProjectDetail,
    export_yaml: str,
    intent: Intent,
    worker: WorkerConfig,
    cancellation: TaskCancellation,
    diagnostics: dict[str, str] | None = None,
    escalated: bool = False,
) -> str:
    driver = get_driver(worker.type)
    task_started = time.perf_counter()
    healthcheck_timeout = config.runtime.healthcheck_timeout
    session: str | None = None
    effective_workdir = None
    final_outcome: str = "unknown"
    last_process_result: ProcessResult | None = None
    lease = HeartbeatLease.for_intent(client, project.project.id, intent.id, worker.name, config.runtime.interval)
    lease.start()
    try:
        context_name = runtime_executor.ensure_running(project.project.id)
        resolved_workdir = resolve_project_workdir(config, project)

        LOG.info(
            "starting worker healthcheck project=%s intent=%s worker=%s phase=explore_healthcheck timeout=%ss",
            project.project.id,
            intent.id,
            worker.name,
            healthcheck_timeout,
        )
        healthcheck_started_at = utcnow()
        try:
            healthcheck_argv = driver.build_healthcheck(worker)
        except ValueError as exc:
            from cairn.dispatcher.runtime.process import ProcessResult
            post_execution_record(
                client=client,
                project_id=project.project.id,
                intent_id=intent.id,
                worker=worker.name,
                phase="explore_healthcheck",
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
            phase="explore_healthcheck",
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
                "explore cancelled during healthcheck project=%s intent=%s worker=%s reason=%s",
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
                final_outcome = "cancelled"
                return "cancelled"
            LOG.warning(
                "heartbeat lost during explore healthcheck project=%s intent=%s worker=%s status=%s",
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

        effective_workdir = resolve_effective_workdir(config, resolved_workdir, context_name)
        full_ref = save_full_graph_snapshot(effective_workdir, export_yaml)
        compact_yaml = compact_graph_yaml_for_worker(export_yaml, full_graph_ref=full_ref).strip()
        prompt = render_prompt(
            load_prompt(config.runtime.prompt_group, "explore.md"),
            {
                "graph_yaml": compact_yaml,
                "intent_id": intent.id,
                "intent_description": intent.description,
            },
        )
        env_appendix = build_runtime_env_appendix()
        if env_appendix:
            prompt = insert_env_appendix_before_marker(prompt, env_appendix, "## Knowledge Graph")
        appendix = build_runtime_hint_appendix(project)
        if appendix:
            prompt = f"{prompt}{appendix}"
        used_sessions = sum(
            1
            for it in getattr(project, "intents", ())
            if getattr(it, "concluded_at", None) or getattr(it, "worker", None)
        )
        prompt = f"{prompt}{build_budget_status_line(project, config, workdir=effective_workdir, used_sessions=used_sessions)}"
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
        if escalated:
            prompt = (
                f"{prompt}\n\n"
                "[ESCALATED_STRONG] 前轮常规探索已超时或失败，本轮已升级为强力档位接管。"
                "严禁沿用前轮参数原地微调重跑；请先核查并证伪前轮核心假设，切换观察或利用路径突破卡点。"
            )

        session = driver.prepare_session()
        execute = driver.build_execute(worker, prompt, session)
        session = execute.session
        explore_env = build_steer_env(config, project, intent.id, session)
        digits = "".join(ch for ch in intent.id if ch.isdigit())
        intent_num = int(digits) if digits else (abs(hash(intent.id)) % 200)
        explore_env["CAIRN_LOCAL_PORT_BASE"] = str(18000 + (intent_num % 200) * 20)
        explore_env["CAIRN_TASK_ROLE"] = "explore"
        explore_env["CAIRN_WORKER_NAME"] = worker.name
        if effective_workdir:
            scratch_dir = Path(effective_workdir).expanduser() / ".work" / intent.id
            try:
                scratch_dir.mkdir(parents=True, exist_ok=True)
            except OSError:
                pass
            explore_env["CAIRN_INTENT_SCRATCH"] = str(scratch_dir)
        execute_started_at = utcnow()
        execute_started = time.perf_counter()
        first = _run_process(
            runtime_executor,
            context_name,
            worker,
            execute.argv,
            phase="explore_execute",
            timeout=config.tasks.explore.timeout,
            workdir=resolved_workdir,
            lease=lease,
            cancellation=cancellation,
            stdin_input=getattr(execute, "stdin", None),
            extra_env=explore_env,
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
                phase="explore_execute",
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
                "explore cancelled project=%s intent=%s worker=%s reason=%s execute_ms=%s",
                project.project.id,
                intent.id,
                worker.name,
                cancelled,
                execute_ms,
            )
            best_effort_release(client, project.project.id, intent.id, worker.name)
            final_outcome = "cancelled"
            return "cancelled"
        already_concluded = False
        if hasattr(client, "get_project"):
            try:
                refreshed = client.get_project(project.project.id)
                if refreshed is not None and hasattr(refreshed, "intents"):
                    for it in refreshed.intents:
                        if (
                            getattr(it, "id", None) == intent.id
                            and getattr(it, "concluded_at", None)
                            and getattr(it, "worker", None) in (None, worker.name)
                        ):
                            already_concluded = True
                            break
            except Exception:
                pass
        if already_concluded:
            post_execution_record(
                client=client,
                project_id=project.project.id,
                intent_id=intent.id,
                worker=worker.name,
                phase="explore_execute",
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
                    phase="explore_execute",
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
                    "explore cancelled on heartbeat 403 project=%s intent=%s worker=%s cancel_reason=%s execute_ms=%s",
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
                phase="explore_execute",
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
                "heartbeat lost during explore project=%s intent=%s worker=%s status=%s execute_ms=%s",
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
                kind, description = validate_explore_payload(payload)
            except Exception as exc:
                parse_outcome, parse_tag = classify_parse_failure(first.stdout, first.stderr)
                post_execution_record(
                    client=client,
                    project_id=project.project.id,
                    intent_id=intent.id,
                    worker=worker.name,
                    phase="explore_execute",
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
                    "explore parse failed project=%s intent=%s worker=%s error=%s execute_ms=%s total_ms=%s stdout_preview=%s stderr_preview=%s",
                    project.project.id,
                    intent.id,
                    worker.name,
                    exc,
                    execute_ms,
                    int((time.perf_counter() - task_started) * 1000),
                    preview(first.stdout),
                    preview(first.stderr),
                )
                final_outcome = _try_conclude_fallback(
                    config,
                    client,
                    runtime_executor,
                    context_name,
                    worker,
                    driver,
                    project.project.id,
                    intent,
                    export_yaml,
                    session,
                    lease,
                    cancellation,
                    workdir=resolved_workdir,
                    diagnostics=diagnostics,
                )
                return final_outcome
            if kind == "rejected":
                post_execution_record(
                    client=client,
                    project_id=project.project.id,
                    intent_id=intent.id,
                    worker=worker.name,
                    phase="explore_execute",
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
                    "explore rejected project=%s intent=%s worker=%s execute_ms=%s total_ms=%s stdout_preview=%s",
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
            post_execution_record(
                client=client,
                project_id=project.project.id,
                intent_id=intent.id,
                worker=worker.name,
                phase="explore_execute",
                status="success",
                started_at=execute_started_at,
                finished_at=execute_finished_at,
                duration_ms=execute_ms,
                result=first,
                diagnostics=diagnostics,
                session_id=session,
                workdir=effective_workdir,
            )
            brief = extract_explore_handoff_brief(payload)
            if brief and effective_workdir:
                write_handoff_brief(effective_workdir, intent.id, brief)
            final_outcome = write_conclude_result(
                client,
                project.project.id,
                intent.id,
                worker.name,
                description,
                source="explore_execute",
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
                phase="explore_execute",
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
                "explore timed out project=%s intent=%s worker=%s execute_ms=%s total_ms=%s stdout_preview=%s stderr_preview=%s",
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
                project.project.id,
                intent,
                export_yaml,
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
                phase="explore_execute",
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
            phase="explore_execute",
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
            "explore command failed project=%s intent=%s worker=%s code=%s execute_ms=%s total_ms=%s stdout_preview=%s stderr_preview=%s",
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
            "project workdir unavailable project=%s task=explore worker=%s workdir=%s error=%s",
            project.project.id,
            worker.name,
            project.project.workdir,
            exc,
        )
        best_effort_release(client, project.project.id, intent.id, worker.name)
        final_outcome = "failed"
        return "failed"
    except Exception as exc:
        LOG.exception("explore task crashed project=%s intent=%s worker=%s", project.project.id, intent.id, worker.name)
        try:
            now_crash = utcnow()
            from cairn.dispatcher.runtime.process import ProcessResult
            post_execution_record(
                client=client,
                project_id=project.project.id,
                intent_id=intent.id,
                worker=worker.name,
                phase="explore_execute",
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
            write_last_trace_index(
                effective_workdir,
                session,
                intent_id=intent.id,
                phase="explore",
                outcome=final_outcome,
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
    project_id: str,
    intent: Intent,
    export_yaml: str,
    session: str | None,
    lease: HeartbeatLease,
    cancellation: TaskCancellation,
    workdir: str | None = None,
    diagnostics: dict[str, str] | None = None,
) -> str:
    if not driver.supports_conclude() or not session:
        LOG.info(
            "conclude fallback unavailable project=%s intent=%s worker=%s supports_conclude=%s has_session=%s",
            project_id,
            intent.id,
            worker.name,
            driver.supports_conclude(),
            bool(session),
        )
        best_effort_release(client, project_id, intent.id, worker.name)
        return "failed"
    if lease.failure is not None:
        LOG.warning("conclude fallback skipped because heartbeat already lost project=%s intent=%s worker=%s", project_id, intent.id, worker.name)
        best_effort_release(client, project_id, intent.id, worker.name)
        return "failed"
    if cancellation.is_cancelled:
        LOG.info(
            "conclude fallback skipped because task was cancelled project=%s intent=%s worker=%s reason=%s",
            project_id,
            intent.id,
            worker.name,
            cancellation.reason,
        )
        best_effort_release(client, project_id, intent.id, worker.name)
        return "cancelled"

    if not project_allows_conclude_fallback(
        client,
        project_id,
        worker_name=worker.name,
        intent_id=intent.id,
    ):
        best_effort_release(client, project_id, intent.id, worker.name)
        return "failed"

    context_name = runtime_executor.ensure_running(project_id)

    effective_workdir = resolve_effective_workdir(config, workdir, context_name)
    full_ref = save_full_graph_snapshot(effective_workdir, export_yaml)
    compact_yaml = compact_graph_yaml_for_worker(export_yaml, full_graph_ref=full_ref).strip()
    prompt = render_prompt(
        load_prompt(config.runtime.prompt_group, "explore_conclude.md"),
        {
            "graph_yaml": compact_yaml,
            "intent_id": intent.id,
            "intent_description": intent.description,
        },
    )
    conclude_cmd = driver.build_conclude_command(worker, prompt, session)
    LOG.info("starting conclude fallback project=%s intent=%s worker=%s", project_id, intent.id, worker.name)
    conclude_started_at = utcnow()
    conclude_started = time.perf_counter()
    result = _run_process(
        runtime_executor,
        context_name,
        worker,
        conclude_cmd.argv,
        phase="explore_conclude",
        timeout=config.tasks.explore.conclude_timeout,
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
            project_id=project_id,
            intent_id=intent.id,
            worker=worker.name,
            phase="explore_conclude",
            status=conclude_status,
            started_at=conclude_started_at,
            finished_at=conclude_finished_at,
            duration_ms=conclude_ms,
            result=result,
        diagnostics=diagnostics,
        session_id=session,
        workdir=effective_workdir,
        )
        LOG.info(
            "conclude cancelled project=%s intent=%s worker=%s reason=%s conclude_ms=%s",
            project_id,
            intent.id,
            worker.name,
            cancelled,
            conclude_ms,
        )
        best_effort_release(client, project_id, intent.id, worker.name)
        return "cancelled"
    if lease.failure is not None:
        cancel_status = None
        if lease.failure.status_code == 403:
            latest = fetch_project_status_for_403(client, project_id)
            latest_status = getattr(getattr(latest, "project", None), "status", None)
            if latest_status in ("stopped", "completed"):
                cancel_status = latest_status
        if cancel_status is not None:
            post_execution_record(
                client=client,
                project_id=project_id,
                intent_id=intent.id,
                worker=worker.name,
                phase="explore_conclude",
                status="cancelled",
                started_at=conclude_started_at,
                finished_at=conclude_finished_at,
                duration_ms=conclude_ms,
                result=result,
                diagnostics=diagnostics,
                session_id=session,
        workdir=effective_workdir,
            )
            LOG.info(
                "explore conclude cancelled on heartbeat 403 project=%s intent=%s worker=%s cancel_reason=%s conclude_ms=%s",
                project_id,
                intent.id,
                worker.name,
                cancel_status,
                conclude_ms,
            )
            best_effort_release(client, project_id, intent.id, worker.name)
            return "cancelled"
        post_execution_record(
            client=client,
            project_id=project_id,
            intent_id=intent.id,
            worker=worker.name,
            phase="explore_conclude",
            status="failed",
            started_at=conclude_started_at,
            finished_at=conclude_finished_at,
            duration_ms=conclude_ms,
            result=result,
            diagnostics=diagnostics,
            session_id=session,
        workdir=effective_workdir,
        )
        best_effort_release(client, project_id, intent.id, worker.name)
        return "failed"
    if result.timed_out or result.returncode != 0:
        post_execution_record(
            client=client,
            project_id=project_id,
            intent_id=intent.id,
            worker=worker.name,
            phase="explore_conclude",
            status=conclude_status,
            started_at=conclude_started_at,
            finished_at=conclude_finished_at,
            duration_ms=conclude_ms,
            result=result,
        diagnostics=diagnostics,
        session_id=session,
        workdir=effective_workdir,
        )
        LOG.warning(
            "conclude failed project=%s intent=%s worker=%s code=%s timed_out=%s conclude_ms=%s stdout_preview=%s stderr_preview=%s",
            project_id,
            intent.id,
            worker.name,
            result.returncode,
            result.timed_out,
            conclude_ms,
            preview(result.stdout),
            preview(result.stderr),
        )
        best_effort_release(client, project_id, intent.id, worker.name)
        return "failed"
    try:
        payload = parse_json_output(result.stdout)
        kind, description = validate_explore_payload(payload)
    except Exception as exc:
        post_execution_record(
            client=client,
            project_id=project_id,
            intent_id=intent.id,
            worker=worker.name,
            phase="explore_conclude",
            status="failed",
            started_at=conclude_started_at,
            finished_at=conclude_finished_at,
            duration_ms=conclude_ms,
            result=result,
        diagnostics=diagnostics,
        session_id=session,
        workdir=effective_workdir,
        )
        LOG.warning(
            "conclude parse failed project=%s intent=%s worker=%s error=%s conclude_ms=%s stdout_preview=%s stderr_preview=%s",
            project_id,
            intent.id,
            worker.name,
            exc,
            conclude_ms,
            preview(result.stdout),
            preview(result.stderr),
        )
        best_effort_release(client, project_id, intent.id, worker.name)
        return "failed"
    if kind == "rejected":
        post_execution_record(
            client=client,
            project_id=project_id,
            intent_id=intent.id,
            worker=worker.name,
            phase="explore_conclude",
            status="rejected",
            started_at=conclude_started_at,
            finished_at=conclude_finished_at,
            duration_ms=conclude_ms,
            result=result,
        diagnostics=diagnostics,
        session_id=session,
        workdir=effective_workdir,
        )
        LOG.warning(
            "conclude rejected project=%s intent=%s worker=%s conclude_ms=%s stdout_preview=%s",
            project_id,
            intent.id,
            worker.name,
            conclude_ms,
            preview(result.stdout),
        )
        best_effort_release(client, project_id, intent.id, worker.name)
        return "rejected"
    post_execution_record(
        client=client,
        project_id=project_id,
        intent_id=intent.id,
        worker=worker.name,
        phase="explore_conclude",
        status="success",
        started_at=conclude_started_at,
        finished_at=conclude_finished_at,
        duration_ms=conclude_ms,
        result=result,
        diagnostics=diagnostics,
        session_id=session,
        workdir=effective_workdir,
    )
    brief = extract_explore_handoff_brief(payload)
    if brief and effective_workdir:
        write_handoff_brief(effective_workdir, intent.id, brief)
    return write_conclude_result(
        client,
        project_id,
        intent.id,
        worker.name,
        description,
        source="explore_conclude",
        phase_ms=conclude_ms,
    )


def _run_process(
    runtime_executor: ExecutorProtocol,
    context_name: str,
    worker: WorkerConfig,
    argv: list[str],
    *,
    phase: str,
    timeout: int,
    workdir: str | None,
    lease: HeartbeatLease,
    cancellation: TaskCancellation,
    stdin_input: str | None = None,
    extra_env: dict[str, str] | None = None,
):
    return run_worker_process(
        runtime_executor,
        context_name,
        worker,
        argv,
        phase=phase,
        timeout_seconds=timeout,
        workdir=workdir,
        lease=lease,
        cancellation=cancellation,
        stdin_input=stdin_input,
        extra_env=extra_env,
    )
