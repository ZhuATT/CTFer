from __future__ import annotations

import logging
from pathlib import Path
import time

from cairn.dispatcher.config import DispatchConfig, WorkerConfig
from cairn.dispatcher.contracts import extract_reason_cancel_intents, parse_json_output, validate_reason_payload
from cairn.dispatcher.flag_guard import check_complete_payload, classify_parse_failure, classify_provider_error, inspect_session_terminal_error
from cairn.dispatcher.prompting import (
    format_fact_ids,
    format_open_intents,
    load_prompt,
    render_prompt,
)
from cairn.dispatcher.protocol.client import CairnClient
from cairn.dispatcher.runtime.cancellation import TaskCancellation
from cairn.dispatcher.runtime.executor_protocol import ExecutorProtocol
from cairn.dispatcher.runtime.heartbeat import HeartbeatLease
from cairn.dispatcher.tasks.common import (
    best_effort_release_reason,
    build_budget_status_line,
    compact_graph_yaml_for_worker,
    insert_env_appendix_before_marker,
    resolve_effective_workdir,
    save_full_graph_snapshot,
    build_runtime_env_appendix,
    build_workspace_index_appendix,
    load_handoff_card,
    build_runtime_hint_appendix,
    build_steer_env,
    get_unconsumed_human_hints,
    cancel_reason,
    did_timeout,
    extract_infra_blocked_reason,
    fetch_project_status_for_403,
    normalize_execution_status,
    post_execution_record,
    prepend_stderr_tag,
    preview,
    resolve_project_workdir,
    run_healthcheck,
    run_worker_process,
)
from cairn.dispatcher.workers.registry import get_driver
from cairn.server.services import utcnow
from cairn.server.models import ProjectDetail

LOG = logging.getLogger(__name__)



def _sanitize_from_facts(raw_from: object, valid_fact_ids: set[str], *, allow_origin_fallback: bool) -> list[str]:
    if not isinstance(raw_from, list):
        return ["origin"] if (allow_origin_fallback and "origin" in valid_fact_ids) else []
    cleaned: list[str] = []
    seen: set[str] = set()
    for item in raw_from:
        fid = str(item).strip()
        if fid in valid_fact_ids and fid not in seen:
            cleaned.append(fid)
            seen.add(fid)
    if not cleaned and allow_origin_fallback and "origin" in valid_fact_ids:
        return ["origin"]
    return cleaned


def run_reason_task(
    config: DispatchConfig,
    client: CairnClient,
    runtime_executor: ExecutorProtocol,
    project: ProjectDetail,
    export_yaml: str,
    worker: WorkerConfig,
    cancellation: TaskCancellation,
    diagnostics: dict[str, str] | None = None,
) -> str | tuple[str, str]:
    driver = get_driver(worker.type)
    task_started = time.perf_counter()
    healthcheck_timeout = config.runtime.healthcheck_timeout
    lease = HeartbeatLease.for_reason(client, project.project.id, worker.name, config.runtime.interval)
    lease.start()
    try:
        context_name = runtime_executor.ensure_running(project.project.id)
        resolved_workdir = resolve_project_workdir(config, project)

        LOG.info(
            "starting worker healthcheck project=%s worker=%s phase=reason_healthcheck timeout=%ss",
            project.project.id,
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
                intent_id=None,
                worker=worker.name,
                phase="reason_healthcheck",
                status="unhealthy",
                started_at=healthcheck_started_at,
                finished_at=utcnow(),
                duration_ms=0,
                result=ProcessResult(returncode=1, stdout="", stderr=f"[PROVIDER_CONFIG_ERROR] {exc}"),
                diagnostics=diagnostics,
            )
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
        hc_infra_reason = None
        if lease.failure is not None:
            if lease.failure.status_code == 403:
                latest = fetch_project_status_for_403(client, project.project.id)
                hc_infra_reason = extract_infra_blocked_reason(latest)
                if not hc_infra_reason:
                    latest_status = getattr(getattr(latest, "project", None), "status", None)
                    if latest_status in ("stopped", "completed"):
                        hc_cancel_status = latest_status
            if hc_infra_reason:
                healthcheck_status = "infra_blocked"
            elif hc_cancel_status is not None:
                healthcheck_status = "cancelled"
            else:
                healthcheck_status = "failed"
        post_execution_record(
            client=client,
            project_id=project.project.id,
            intent_id=None,
            worker=worker.name,
            phase="reason_healthcheck",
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
                "reason cancelled during healthcheck project=%s worker=%s reason=%s",
                project.project.id,
                worker.name,
                cancelled,
            )
            return "cancelled"
        if lease.failure is not None:
            if hc_infra_reason:
                return ("infra_blocked", hc_infra_reason)
            if hc_cancel_status is not None:
                return "cancelled"
            LOG.warning(
                "heartbeat lost during reason healthcheck project=%s worker=%s status=%s",
                project.project.id,
                worker.name,
                lease.failure.status_code,
            )
            return "failed"
        if healthcheck.result.returncode != 0:
            LOG.warning(
                "worker unhealthy project=%s worker=%s healthcheck_ms=%s stderr=%s",
                project.project.id,
                worker.name,
                healthcheck.duration_ms,
                preview(healthcheck.result.stderr),
            )
            return "unhealthy"
        open_intents = [
            {
                "id": intent.id,
                "from": intent.from_,
                "description": intent.description,
                "worker": intent.worker,
            }
            for intent in project.intents
            if intent.to is None and intent.cancelled_at is None
        ]
        allowed_fact_ids = [fact.id for fact in project.facts if fact.id != "goal"]
        LOG.debug(
            "reason context prepared project=%s worker=%s facts=%s allowed_fact_ids=%s hints=%s open_intents=%s",
            project.project.id,
            worker.name,
            len(project.facts),
            len(allowed_fact_ids),
            len(project.hints),
            len(open_intents),
        )
        effective_workdir = resolve_effective_workdir(config, resolved_workdir, context_name)
        full_ref = save_full_graph_snapshot(effective_workdir, export_yaml)
        compact_yaml = compact_graph_yaml_for_worker(
            export_yaml,
            keep_recent_concluded=0,
            max_folded_chars=120,
            full_graph_ref=full_ref,
        ).strip()
        unconsumed_hints = get_unconsumed_human_hints(project)
        effective_max_intents = (
            1
            if (
                getattr(project.project, "focus_mode", False)
                or getattr(project.project, "escalated", False)
                or unconsumed_hints
            )
            else config.tasks.reason.max_intents
        )
        prompt = render_prompt(
            load_prompt(config.runtime.prompt_group, "reason.md"),
            {
                "graph_yaml": compact_yaml,
                "fact_ids": format_fact_ids(allowed_fact_ids),
                "open_intents": format_open_intents(open_intents),
                "max_intents": str(effective_max_intents),
            },
        )
        env_appendix = build_runtime_env_appendix()
        if env_appendix:
            prompt = insert_env_appendix_before_marker(prompt, env_appendix, "## Knowledge Graph")
        appendix = build_runtime_hint_appendix(project)
        if appendix:
            prompt = f"{prompt}{appendix}"
        latest_intent_id = (
            max(project.intents, key=lambda it: it.created_at).id
            if getattr(project, "intents", None)
            else None
        )
        interrupted_handoff_id = None
        if effective_workdir and getattr(project, "intents", None):
            for it in sorted(project.intents, key=lambda x: x.created_at, reverse=True):
                if getattr(it, "to", None) is None and load_handoff_card(effective_workdir, it.id):
                    interrupted_handoff_id = it.id
                    break
        ws_index = build_workspace_index_appendix(
            effective_workdir,
            latest_intent_id=latest_intent_id,
            interrupted_handoff_id=interrupted_handoff_id,
        )
        if ws_index:
            prompt = f"{prompt}{ws_index}"
        used_sessions = sum(
            1
            for it in getattr(project, "intents", ())
            if getattr(it, "concluded_at", None) or getattr(it, "worker", None)
        )
        prompt = f"{prompt}{build_budget_status_line(project, config, workdir=effective_workdir, used_sessions=used_sessions)}"

        session = driver.prepare_session()
        command = driver.build_execute(worker, prompt, session)
        execute_started_at = utcnow()
        execute_started = time.perf_counter()
        reason_env = build_steer_env(config, project, "", command.session)
        reason_env["CAIRN_TASK_ROLE"] = "reason"
        reason_env["CAIRN_WORKER_NAME"] = worker.name
        reason_env["CAIRN_MAX_INTENTS"] = str(effective_max_intents)
        # 9.0.2: adaptive thinking tier - escalate to high only when escalated or last 2 explores stalled
        need_high_thinking = bool(getattr(project.project, "escalated", False))
        if not need_high_thinking and hasattr(client, "list_executions"):
            try:
                recent_execs = [
                    rec
                    for rec in client.list_executions(project.project.id, limit=50)
                    if isinstance(rec, dict)
                    and rec.get("phase") == "explore_execute"
                    and rec.get("status") not in ("unhealthy", "rejected")
                ]
                recent_execs = sorted(
                    recent_execs,
                    key=lambda r: str(r.get("finished_at") or r.get("started_at") or ""),
                    reverse=True,
                )
                if len(recent_execs) >= 2 and all(
                    r.get("status") in ("failed", "timed_out") for r in recent_execs[:2]
                ):
                    need_high_thinking = True
            except Exception:
                pass
        if need_high_thinking:
            reason_env["PI_THINKING"] = "high"
        result = run_worker_process(
            runtime_executor,
            context_name,
            worker,
            command.argv,
            phase="reason_execute",
            timeout_seconds=config.tasks.reason.timeout,
            workdir=resolved_workdir,
            lease=lease,
            cancellation=cancellation,
            stdin_input=getattr(command, "stdin", None),
            extra_env=reason_env,
        )
        execute_ms = int((time.perf_counter() - execute_started) * 1000)
        execute_finished_at = utcnow()
        total_ms = int((time.perf_counter() - task_started) * 1000)
        cancelled = cancel_reason(result, cancellation)
        execute_status = normalize_execution_status(
            returncode=result.returncode,
            timed_out=did_timeout(result),
            cancelled=cancelled is not None,
        )
        if cancelled == "completed" and hasattr(client, "get_project"):
            try:
                old_ids = {it.id for it in project.intents}
                refreshed = client.get_project(project.project.id)
                if refreshed is not None and hasattr(refreshed, "project"):
                    if getattr(refreshed.project, "status", None) == "completed" and any(
                        getattr(it, "to", None) == "goal"
                        and getattr(it, "worker", None) == worker.name
                        and it.id not in old_ids
                        for it in getattr(refreshed, "intents", ())
                    ):
                        post_execution_record(
                            client=client,
                            project_id=project.project.id,
                            intent_id=None,
                            worker=worker.name,
                            phase="reason_execute",
                            status="success",
                            started_at=execute_started_at,
                            finished_at=execute_finished_at,
                            duration_ms=execute_ms,
                            result=result,
                            diagnostics=diagnostics,
                            session_id=command.session,
        workdir=effective_workdir,
                        )
                        return "success"
            except Exception:
                pass
        if cancelled == "stopped":
            latest_for_stop = fetch_project_status_for_403(client, project.project.id)
            infra_reason = extract_infra_blocked_reason(latest_for_stop)
            if infra_reason:
                post_execution_record(
                    client=client,
                    project_id=project.project.id,
                    intent_id=None,
                    worker=worker.name,
                    phase="reason_execute",
                    status="infra_blocked",
                    started_at=execute_started_at,
                    finished_at=execute_finished_at,
                    duration_ms=execute_ms,
                    result=result,
                    diagnostics=diagnostics,
                    session_id=command.session,
        workdir=effective_workdir,
                )
                LOG.warning(
                    "reason infra_blocked on stopped cancel project=%s worker=%s reason=%s execute_ms=%s",
                    project.project.id,
                    worker.name,
                    infra_reason,
                    execute_ms,
                )
                return ("infra_blocked", infra_reason)
        if cancelled is not None:
            post_execution_record(
                client=client,
                project_id=project.project.id,
                intent_id=None,
                worker=worker.name,
                phase="reason_execute",
                status=execute_status,
                started_at=execute_started_at,
                finished_at=execute_finished_at,
                duration_ms=execute_ms,
                result=result,
        diagnostics=diagnostics,
        session_id=command.session,
        workdir=effective_workdir,
            )
            LOG.info(
                "reason cancelled project=%s worker=%s reason=%s execute_ms=%s",
                project.project.id,
                worker.name,
                cancelled,
                execute_ms,
            )
            return "cancelled"
        acted_via_tool = False
        if hasattr(client, "get_project"):
            try:
                refreshed = client.get_project(project.project.id)
                infra_reason = extract_infra_blocked_reason(refreshed)
                if infra_reason:
                    post_execution_record(
                        client=client,
                        project_id=project.project.id,
                        intent_id=None,
                        worker=worker.name,
                        phase="reason_execute",
                        status="infra_blocked",
                        started_at=execute_started_at,
                        finished_at=execute_finished_at,
                        duration_ms=execute_ms,
                        result=result,
                        diagnostics=diagnostics,
                        session_id=command.session,
        workdir=effective_workdir,
                    )
                    LOG.warning(
                        "reason infra_blocked via tool project=%s worker=%s reason=%s execute_ms=%s",
                        project.project.id,
                        worker.name,
                        infra_reason,
                        execute_ms,
                    )
                    return ("infra_blocked", infra_reason)
                if refreshed is not None and hasattr(refreshed, "project"):
                    refreshed_reason = getattr(refreshed.project, "reason", None)
                    old_reason = getattr(project.project, "reason", None)
                    if getattr(refreshed.project, "status", None) == "completed":
                        acted_via_tool = True
                    elif (
                        refreshed_reason is not None
                        and getattr(refreshed_reason, "trigger", None) == "hold_and_wait"
                        and (
                            old_reason is None
                            or getattr(old_reason, "trigger", None) != "hold_and_wait"
                            or getattr(refreshed_reason, "last_heartbeat_at", None) != getattr(old_reason, "last_heartbeat_at", None)
                        )
                    ):
                        acted_via_tool = True
                    elif hasattr(refreshed, "intents"):
                        old_ids = {it.id for it in project.intents}
                        old_cancelled = {it.id for it in project.intents if getattr(it, "cancelled_at", None)}
                        for it in refreshed.intents:
                            if it.id not in old_ids or (getattr(it, "cancelled_at", None) and it.id not in old_cancelled):
                                acted_via_tool = True
                                break
            except Exception:
                pass
        if not acted_via_tool and "OK: holding on running intents (noop)" in (result.stdout or ""):
            acted_via_tool = True
        if acted_via_tool:
            post_execution_record(
                client=client,
                project_id=project.project.id,
                intent_id=None,
                worker=worker.name,
                phase="reason_execute",
                status="success",
                started_at=execute_started_at,
                finished_at=execute_finished_at,
                duration_ms=execute_ms,
                result=result,
                diagnostics=diagnostics,
                session_id=command.session,
        workdir=effective_workdir,
            )
            return "success"
        if lease.failure is not None:
            if lease.failure.status_code == 403:
                latest = fetch_project_status_for_403(client, project.project.id)
                infra_reason = extract_infra_blocked_reason(latest)
                if infra_reason:
                    post_execution_record(
                        client=client,
                        project_id=project.project.id,
                        intent_id=None,
                        worker=worker.name,
                        phase="reason_execute",
                        status="infra_blocked",
                        started_at=execute_started_at,
                        finished_at=execute_finished_at,
                        duration_ms=execute_ms,
                        result=result,
                        diagnostics=diagnostics,
                        session_id=command.session,
        workdir=effective_workdir,
                    )
                    LOG.warning(
                        "reason infra_blocked on heartbeat 403 project=%s worker=%s reason=%s execute_ms=%s",
                        project.project.id,
                        worker.name,
                        infra_reason,
                        execute_ms,
                    )
                    return ("infra_blocked", infra_reason)
                latest_status = getattr(getattr(latest, "project", None), "status", None)
                if latest_status in ("stopped", "completed"):
                    post_execution_record(
                        client=client,
                        project_id=project.project.id,
                        intent_id=None,
                        worker=worker.name,
                        phase="reason_execute",
                        status="cancelled",
                        started_at=execute_started_at,
                        finished_at=execute_finished_at,
                        duration_ms=execute_ms,
                        result=result,
                        diagnostics=diagnostics,
                        session_id=command.session,
        workdir=effective_workdir,
                    )
                    LOG.info(
                        "reason cancelled on heartbeat 403 project=%s worker=%s cancel_reason=%s execute_ms=%s",
                        project.project.id,
                        worker.name,
                        latest_status,
                        execute_ms,
                    )
                    return "cancelled"
            post_execution_record(
                client=client,
                project_id=project.project.id,
                intent_id=None,
                worker=worker.name,
                phase="reason_execute",
                status="failed",
                started_at=execute_started_at,
                finished_at=execute_finished_at,
                duration_ms=execute_ms,
                result=result,
                diagnostics=diagnostics,
                session_id=command.session,
        workdir=effective_workdir,
            )
            LOG.warning(
                "heartbeat lost during reason project=%s worker=%s status=%s execute_ms=%s",
                project.project.id,
                worker.name,
                lease.failure.status_code,
                execute_ms,
            )
            return "failed"
        if did_timeout(result):
            post_execution_record(
                client=client,
                project_id=project.project.id,
                intent_id=None,
                worker=worker.name,
                phase="reason_execute",
                status=execute_status,
                started_at=execute_started_at,
                finished_at=execute_finished_at,
                duration_ms=execute_ms,
                result=result,
                diagnostics=diagnostics,
                session_id=command.session,
        workdir=effective_workdir,
            )
            LOG.warning(
                "reason timed out project=%s worker=%s execute_ms=%s total_ms=%s stdout_preview=%s stderr_preview=%s",
                project.project.id,
                worker.name,
                execute_ms,
                total_ms,
                preview(result.stdout),
                preview(result.stderr),
            )
            return _try_reason_conclude_fallback(
                config=config,
                client=client,
                runtime_executor=runtime_executor,
                context_name=context_name,
                worker=worker,
                driver=driver,
                project=project,
                allowed_fact_ids=allowed_fact_ids,
                open_intents=open_intents,
                effective_max_intents=effective_max_intents,
                resolved_workdir=resolved_workdir,
                session=command.session,
                lease=lease,
                cancellation=cancellation,
                task_started=task_started,
                diagnostics=diagnostics,
            )
        if result.returncode != 0:
            err_outcome, err_tag = classify_provider_error(result.stdout, result.stderr)
            if err_outcome is None and command.session:
                term_err = inspect_session_terminal_error(
                    str(resolved_workdir) if resolved_workdir is not None else None,
                    command.session,
                )
                if term_err:
                    err_outcome, err_tag = classify_provider_error("", term_err)
            if err_outcome in ("unhealthy", "rejected"):
                LOG.error(
                    "[%s] project=%s worker=%s code=%s",
                    err_tag,
                    project.project.id,
                    worker.name,
                    result.returncode,
                )
                post_execution_record(
                    client=client,
                    project_id=project.project.id,
                    intent_id=None,
                    worker=worker.name,
                    phase="reason_execute",
                    status=err_outcome,
                    started_at=execute_started_at,
                    finished_at=execute_finished_at,
                    duration_ms=execute_ms,
                    result=prepend_stderr_tag(result, err_tag),
                    diagnostics=diagnostics,
                    session_id=command.session,
        workdir=effective_workdir,
                )
                return err_outcome
            post_execution_record(
                client=client,
                project_id=project.project.id,
                intent_id=None,
                worker=worker.name,
                phase="reason_execute",
                status=execute_status,
                started_at=execute_started_at,
                finished_at=execute_finished_at,
                duration_ms=execute_ms,
                result=result,
                diagnostics=diagnostics,
                session_id=command.session,
        workdir=effective_workdir,
            )
            LOG.warning(
                "reason command failed project=%s worker=%s code=%s execute_ms=%s total_ms=%s stdout_preview=%s stderr_preview=%s",
                project.project.id,
                worker.name,
                result.returncode,
                execute_ms,
                total_ms,
                preview(result.stdout),
                preview(result.stderr),
            )
            return "failed"
        outcome = _apply_reason_payload(
            client=client,
            project=project,
            worker=worker,
            result=result,
            phase="reason_execute",
            started_at=execute_started_at,
            finished_at=execute_finished_at,
            duration_ms=execute_ms,
            total_ms=total_ms,
            open_intents=open_intents,
            effective_max_intents=effective_max_intents,
            resolved_workdir=resolved_workdir,
            session_id=command.session,
            diagnostics=diagnostics,
        )
        if outcome == "__PARSE_FALLBACK__":
            return _try_reason_conclude_fallback(
                config=config,
                client=client,
                runtime_executor=runtime_executor,
                context_name=context_name,
                worker=worker,
                driver=driver,
                project=project,
                allowed_fact_ids=allowed_fact_ids,
                open_intents=open_intents,
                effective_max_intents=effective_max_intents,
                resolved_workdir=resolved_workdir,
                session=command.session,
                lease=lease,
                cancellation=cancellation,
                task_started=task_started,
                diagnostics=diagnostics,
            )
        return outcome
    except ValueError as exc:
        LOG.error(
            "project workdir unavailable project=%s task=reason worker=%s workdir=%s error=%s",
            project.project.id,
            worker.name,
            project.project.workdir,
            exc,
        )
        return "failed"
    except Exception as exc:
        LOG.exception("reason task crashed project=%s worker=%s", project.project.id, worker.name)
        try:
            now_crash = utcnow()
            from cairn.dispatcher.runtime.process import ProcessResult
            post_execution_record(
                client=client,
                project_id=project.project.id,
                intent_id=None,
                worker=worker.name,
                phase="reason_execute",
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
        return "failed"
    finally:
        lease.stop()
        best_effort_release_reason(client, project.project.id, worker.name)


def _apply_reason_payload(
    *,
    client: CairnClient,
    project,
    worker: WorkerConfig,
    result,
    phase: str,
    started_at: str,
    finished_at: str,
    duration_ms: int,
    total_ms: int,
    open_intents: list,
    effective_max_intents: int,
    resolved_workdir,
    session_id: str | None,
    diagnostics: dict[str, str],
) -> str | tuple[str, str]:
    try:
        payload = parse_json_output(result.stdout)
        kind, data = validate_reason_payload(
            payload, open_intents_empty=not open_intents, max_intents=effective_max_intents,
        )
        cancel_items = extract_reason_cancel_intents(payload)
    except Exception as exc:
        parse_outcome, parse_tag = classify_parse_failure(result.stdout, result.stderr)
        post_execution_record(
            client=client,
            project_id=project.project.id,
            intent_id=None,
            worker=worker.name,
            phase=phase,
            status=parse_outcome,
            started_at=started_at,
            finished_at=finished_at,
            duration_ms=duration_ms,
            result=prepend_stderr_tag(result, parse_tag) if parse_tag else result,
            diagnostics=diagnostics,
            session_id=session_id,
        workdir=resolved_workdir,
        )
        if parse_outcome in ("rejected", "unhealthy"):
            return parse_outcome
        LOG.warning(
            "reason parse failed project=%s worker=%s phase=%s error=%s execute_ms=%s total_ms=%s stdout_preview=%s stderr_preview=%s",
            project.project.id,
            worker.name,
            phase,
            exc,
            duration_ms,
            total_ms,
            preview(result.stdout),
            preview(result.stderr),
        )
        if phase == "reason_execute":
            return "__PARSE_FALLBACK__"
        return parse_outcome

    valid_fact_ids = {fact.id for fact in project.facts if fact.id != "goal"}

    if kind == "rejected":
        raw_reason = str(payload.get("reason") or "").strip() if isinstance(payload, dict) else ""
        if raw_reason.lower().startswith("infra_blocked"):
            pending_hints = get_unconsumed_human_hints(project)
            if pending_hints:
                guard_tag = "INFRA_BLOCKED_REJECTED_PENDING_HINT: 存在晚于最新 Fact 的未消费人工 Hint，禁止跳过验证直接停机"
                LOG.warning(
                    "[%s] project=%s worker=%s pending_hints=%s raw_reason=%s",
                    guard_tag,
                    project.project.id,
                    worker.name,
                    [h.id for h in pending_hints],
                    raw_reason,
                )
                post_execution_record(
                    client=client,
                    project_id=project.project.id,
                    intent_id=None,
                    worker=worker.name,
                    phase=phase,
                    status="failed",
                    started_at=started_at,
                    finished_at=finished_at,
                    duration_ms=duration_ms,
                    result=prepend_stderr_tag(result, guard_tag),
                    diagnostics=diagnostics,
                    session_id=session_id,
        workdir=resolved_workdir,
                )
                return "failed"
            pause_reason_text = raw_reason[:300]
            post_execution_record(
                client=client,
                project_id=project.project.id,
                intent_id=None,
                worker=worker.name,
                phase=phase,
                status="infra_blocked",
                started_at=started_at,
                finished_at=finished_at,
                duration_ms=duration_ms,
                result=result,
                diagnostics=diagnostics,
                session_id=session_id,
        workdir=resolved_workdir,
            )
            LOG.warning(
                "reason infra_blocked project=%s worker=%s reason=%s execute_ms=%s total_ms=%s",
                project.project.id,
                worker.name,
                pause_reason_text,
                duration_ms,
                total_ms,
            )
            return ("infra_blocked", pause_reason_text)
        post_execution_record(
            client=client,
            project_id=project.project.id,
            intent_id=None,
            worker=worker.name,
            phase=phase,
            status="rejected",
            started_at=started_at,
            finished_at=finished_at,
            duration_ms=duration_ms,
            result=result,
            diagnostics=diagnostics,
            session_id=session_id,
        workdir=resolved_workdir,
        )
        LOG.warning(
            "reason rejected project=%s worker=%s execute_ms=%s total_ms=%s stdout_preview=%s",
            project.project.id,
            worker.name,
            duration_ms,
            total_ms,
            preview(result.stdout),
        )
        return "rejected"

    if cancel_items:
        for item in cancel_items:
            c_resp = client.cancel_intent(
                project.project.id,
                item["id"],
                reason=item["reason"] or "cancelled by reason",
                cancelled_by=worker.name,
            )
            if c_resp.ok:
                LOG.info(
                    "reason cancelled intent project=%s worker=%s intent=%s reason=%s",
                    project.project.id,
                    worker.name,
                    item["id"],
                    item["reason"],
                )

    if kind == "complete":
        referenced_facts = "\n".join(
            f.description for f in project.facts if f.id in set(data["from"])
        )
        ok, guard_reason = check_complete_payload(
            referenced_facts,
            data["description"],
            result.stdout,
            workdir=str(resolved_workdir) if resolved_workdir is not None else None,
            task_mode=getattr(project.project, "task_mode", "ctf_flag"),
        )
        if not ok:
            hint_msg = f"[FLAG_GUARD_REJECTED] {guard_reason} — 严禁再提交该候选 Flag，必须重新核查来源或切换方向"
            existing_hints = {h.content for h in getattr(project, "hints", [])}
            if hint_msg not in existing_hints:
                try:
                    client.create_hint(project.project.id, hint_msg, creator="flag_guard")
                except Exception:
                    LOG.debug("best-effort create_hint failed project=%s", project.project.id, exc_info=True)
            LOG.warning(
                "flag guard rejected reason complete project=%s worker=%s reason=%s",
                project.project.id,
                worker.name,
                guard_reason,
            )
            post_execution_record(
                client=client,
                project_id=project.project.id,
                intent_id=None,
                worker=worker.name,
                phase=phase,
                status="failed",
                started_at=started_at,
                finished_at=finished_at,
                duration_ms=duration_ms,
                result=prepend_stderr_tag(result, f"FLAG_GUARD_REJECTED: {guard_reason}"),
                diagnostics=diagnostics,
                session_id=session_id,
        workdir=resolved_workdir,
            )
            return "failed"
        complete_from = _sanitize_from_facts(data.get("from"), valid_fact_ids, allow_origin_fallback=True)
        response = client.complete(project.project.id, complete_from, data["description"], worker.name)
        post_execution_record(
            client=client,
            project_id=project.project.id,
            intent_id=None,
            worker=worker.name,
            phase=phase,
            status="success",
            started_at=started_at,
            finished_at=finished_at,
            duration_ms=duration_ms,
            result=result,
            diagnostics=diagnostics,
            session_id=session_id,
        workdir=resolved_workdir,
        )
        if response.status_code == 403:
            LOG.info("project became inactive during reason complete project=%s worker=%s", project.project.id, worker.name)
            return "success"
        if not response.ok:
            LOG.warning(
                "reason complete write failed project=%s worker=%s status=%s body=%s",
                project.project.id,
                worker.name,
                response.status_code,
                response.text,
            )
            return "failed"
        LOG.info(
            "project completed project=%s worker=%s from=%s execute_ms=%s total_ms=%s",
            project.project.id,
            worker.name,
            data["from"],
            duration_ms,
            total_ms,
        )
        return "success"

    if kind == "intents":
        created = 0
        for intent_data in data:
            raw_from = intent_data["from"]
            clean_from = _sanitize_from_facts(raw_from, valid_fact_ids, allow_origin_fallback=True)
            if clean_from != raw_from:
                LOG.warning(
                    "sanitized invalid fact ids in reason intent from project=%s worker=%s raw=%s cleaned=%s",
                    project.project.id,
                    worker.name,
                    raw_from,
                    clean_from,
                )
            intent_desc = intent_data["description"]
            if str(intent_data.get("tier") or "").strip().lower() == "strong" and not intent_desc.lstrip().startswith("[STRONG]"):
                intent_desc = f"[STRONG] {intent_desc}"
            response = client.create_intent(project.project.id, clean_from, intent_desc, worker.name)
            if response.status_code == 403:
                LOG.info("project became inactive during reason intent create project=%s worker=%s created=%s", project.project.id, worker.name, created)
                return "success"
            if response.status_code == 409:
                LOG.info("reason intent lost race project=%s worker=%s from=%s", project.project.id, worker.name, intent_data["from"])
                continue
            if not response.ok:
                LOG.warning(
                    "reason intent write failed project=%s worker=%s status=%s body=%s",
                    project.project.id,
                    worker.name,
                    response.status_code,
                    response.text,
                )
                continue
            created += 1
            LOG.info(
                "reason created intent project=%s worker=%s from=%s description=%s",
                project.project.id,
                worker.name,
                intent_data["from"],
                intent_data["description"],
            )
        post_execution_record(
            client=client,
            project_id=project.project.id,
            intent_id=None,
            worker=worker.name,
            phase=phase,
            status="success" if created > 0 else "failed",
            started_at=started_at,
            finished_at=finished_at,
            duration_ms=duration_ms,
            result=result,
            diagnostics=diagnostics,
            session_id=session_id,
        workdir=resolved_workdir,
        )
        LOG.info(
            "reason finished project=%s worker=%s created_intents=%s/%s execute_ms=%s total_ms=%s",
            project.project.id,
            worker.name,
            created,
            len(data),
            duration_ms,
            total_ms,
        )
        if created == 0:
            LOG.warning(
                "reason created no intents project=%s worker=%s attempted=%s execute_ms=%s total_ms=%s",
                project.project.id,
                worker.name,
                len(data),
                duration_ms,
                total_ms,
            )
            return "failed"
        return "success"

    post_execution_record(
        client=client,
        project_id=project.project.id,
        intent_id=None,
        worker=worker.name,
        phase=phase,
        status="success",
        started_at=started_at,
        finished_at=finished_at,
        duration_ms=duration_ms,
        result=result,
        diagnostics=diagnostics,
        session_id=session_id,
        workdir=resolved_workdir,
    )
    LOG.info(
        "reason finished without graph change project=%s worker=%s execute_ms=%s total_ms=%s",
        project.project.id,
        worker.name,
        duration_ms,
        total_ms,
    )
    return "success"


def _try_reason_conclude_fallback(
    *,
    config: DispatchConfig,
    client: CairnClient,
    runtime_executor: ExecutorProtocol,
    context_name: str,
    worker: WorkerConfig,
    driver,
    project,
    allowed_fact_ids: list[str],
    open_intents: list,
    effective_max_intents: int,
    resolved_workdir,
    session: str | None,
    lease: HeartbeatLease,
    cancellation: TaskCancellation,
    task_started: float,
    diagnostics: dict[str, str],
) -> str | tuple[str, str]:
    if not driver.supports_conclude() or not session:
        return "failed"
    if lease.failure is not None or cancellation.is_cancelled:
        return "failed"
    if hasattr(client, "get_project"):
        try:
            refreshed_proj = client.get_project(project.project.id)
            proj_status = getattr(getattr(refreshed_proj, "project", None), "status", "active")
            if proj_status != "active":
                LOG.info("skip reason conclude fallback because project is no longer active project=%s status=%s", project.project.id, proj_status)
                return "failed"
        except Exception:
            pass
    try:
        tmpl = load_prompt(config.runtime.prompt_group, "reason_conclude.md")
    except FileNotFoundError:
        tmpl = load_prompt("ctf-web", "reason_conclude.md")
    conclude_prompt = render_prompt(
        tmpl,
        {
            "fact_ids": format_fact_ids(allowed_fact_ids),
            "max_intents": str(effective_max_intents),
        },
    )
    conclude_cmd = driver.build_conclude_command(worker, conclude_prompt, session)
    conclude_timeout = getattr(config.tasks.reason, "conclude_timeout", 180)
    LOG.info("starting reason conclude fallback project=%s worker=%s timeout=%ss", project.project.id, worker.name, conclude_timeout)
    conclude_started_at = utcnow()
    conclude_started = time.perf_counter()
    conclude_env = build_steer_env(config, project, "", session)
    conclude_env["CAIRN_TASK_ROLE"] = "reason"
    conclude_env["CAIRN_WORKER_NAME"] = worker.name
    conclude_result = run_worker_process(
        runtime_executor,
        context_name,
        worker,
        conclude_cmd.argv,
        phase="reason_conclude",
        timeout_seconds=conclude_timeout,
        workdir=resolved_workdir,
        lease=lease,
        cancellation=cancellation,
        stdin_input=getattr(conclude_cmd, "stdin", None),
        extra_env=conclude_env,
    )
    conclude_ms = int((time.perf_counter() - conclude_started) * 1000)
    conclude_finished_at = utcnow()
    total_ms = int((time.perf_counter() - task_started) * 1000)
    cancelled = cancel_reason(conclude_result, cancellation)
    if cancelled is not None:
        post_execution_record(
            client=client,
            project_id=project.project.id,
            intent_id=None,
            worker=worker.name,
            phase="reason_conclude",
            status=normalize_execution_status(
                returncode=conclude_result.returncode,
                timed_out=did_timeout(conclude_result),
                cancelled=True,
            ),
            started_at=conclude_started_at,
            finished_at=conclude_finished_at,
            duration_ms=conclude_ms,
            result=conclude_result,
            diagnostics=diagnostics,
            session_id=session,
        workdir=resolved_workdir,
        )
        return "cancelled"
    if lease.failure is not None:
        if lease.failure.status_code == 403:
            latest = fetch_project_status_for_403(client, project.project.id)
            infra_reason = extract_infra_blocked_reason(latest)
            if infra_reason:
                post_execution_record(
                    client=client,
                    project_id=project.project.id,
                    intent_id=None,
                    worker=worker.name,
                    phase="reason_conclude",
                    status="infra_blocked",
                    started_at=conclude_started_at,
                    finished_at=conclude_finished_at,
                    duration_ms=conclude_ms,
                    result=conclude_result,
                    diagnostics=diagnostics,
                    session_id=session,
        workdir=resolved_workdir,
                )
                return ("infra_blocked", infra_reason)
            latest_status = getattr(getattr(latest, "project", None), "status", None)
            if latest_status in ("stopped", "completed"):
                post_execution_record(
                    client=client,
                    project_id=project.project.id,
                    intent_id=None,
                    worker=worker.name,
                    phase="reason_conclude",
                    status="cancelled",
                    started_at=conclude_started_at,
                    finished_at=conclude_finished_at,
                    duration_ms=conclude_ms,
                    result=conclude_result,
                    diagnostics=diagnostics,
                    session_id=session,
        workdir=resolved_workdir,
                )
                LOG.info(
                    "reason conclude cancelled on heartbeat 403 project=%s worker=%s cancel_reason=%s conclude_ms=%s",
                    project.project.id,
                    worker.name,
                    latest_status,
                    conclude_ms,
                )
                return "cancelled"
        post_execution_record(
            client=client,
            project_id=project.project.id,
            intent_id=None,
            worker=worker.name,
            phase="reason_conclude",
            status="failed",
            started_at=conclude_started_at,
            finished_at=conclude_finished_at,
            duration_ms=conclude_ms,
            result=conclude_result,
            diagnostics=diagnostics,
            session_id=session,
        workdir=resolved_workdir,
        )
        return "failed"
    if did_timeout(conclude_result):
        post_execution_record(
            client=client,
            project_id=project.project.id,
            intent_id=None,
            worker=worker.name,
            phase="reason_conclude",
            status=normalize_execution_status(
                returncode=conclude_result.returncode,
                timed_out=True,
                cancelled=False,
            ),
            started_at=conclude_started_at,
            finished_at=conclude_finished_at,
            duration_ms=conclude_ms,
            result=conclude_result,
            diagnostics=diagnostics,
            session_id=session,
        workdir=resolved_workdir,
        )
        return "failed"
    if conclude_result.returncode != 0:
        err_outcome, err_tag = classify_provider_error(conclude_result.stdout, conclude_result.stderr)
        if err_outcome is None and session:
            term_err = inspect_session_terminal_error(
                str(resolved_workdir) if resolved_workdir is not None else None,
                session,
            )
            if term_err:
                err_outcome, err_tag = classify_provider_error("", term_err)
        if err_outcome in ("unhealthy", "rejected"):
            post_execution_record(
                client=client,
                project_id=project.project.id,
                intent_id=None,
                worker=worker.name,
                phase="reason_conclude",
                status=err_outcome,
                started_at=conclude_started_at,
                finished_at=conclude_finished_at,
                duration_ms=conclude_ms,
                result=prepend_stderr_tag(conclude_result, err_tag),
                diagnostics=diagnostics,
                session_id=session,
        workdir=resolved_workdir,
            )
            return err_outcome
        post_execution_record(
            client=client,
            project_id=project.project.id,
            intent_id=None,
            worker=worker.name,
            phase="reason_conclude",
            status="failed",
            started_at=conclude_started_at,
            finished_at=conclude_finished_at,
            duration_ms=conclude_ms,
            result=conclude_result,
            diagnostics=diagnostics,
            session_id=session,
        workdir=resolved_workdir,
        )
        return "failed"
    return _apply_reason_payload(
        client=client,
        project=project,
        worker=worker,
        result=conclude_result,
        phase="reason_conclude",
        started_at=conclude_started_at,
        finished_at=conclude_finished_at,
        duration_ms=conclude_ms,
        total_ms=total_ms,
        open_intents=open_intents,
        effective_max_intents=effective_max_intents,
        resolved_workdir=resolved_workdir,
        session_id=session,
        diagnostics=diagnostics,
    )
