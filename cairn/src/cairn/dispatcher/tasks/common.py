from __future__ import annotations

from datetime import datetime, timezone
import logging
import json
import os
import re
import time
import uuid
import yaml
from dataclasses import dataclass, replace
from pathlib import Path, PurePosixPath

from cairn.dispatcher.config import DispatchConfig, WorkerConfig
from cairn.dispatcher.flag_guard import (
    DEFAULT_FLAG_REGEX,
    _is_decoy_flag,
    classify_provider_error,
    classify_unhealthy_kind,
    is_structural_noise_flag,
)
from cairn.dispatcher.protocol.client import CairnClient
from cairn.dispatcher.runtime.cancellation import TaskCancellation
from cairn.dispatcher.runtime.executor_protocol import ExecutorProtocol
from cairn.dispatcher.runtime.heartbeat import HeartbeatLease
from cairn.dispatcher.runtime.process import ProcessResult
from cairn.server.models import Hint, ProjectDetail
from cairn.server.services import utcnow

HEALTHCHECK_COMMUNICATE_GRACE_SECONDS = 10
PROCESS_COMMUNICATE_GRACE_SECONDS = 15
LOG_PREVIEW_LIMIT = 1200
LOG = logging.getLogger(__name__)


@dataclass(slots=True)
class HealthcheckRun:
    result: ProcessResult
    duration_ms: int


@dataclass(slots=True)
class ConcludeWriteResult:
    status: str
    fact_id: str | None = None


def preview(text: str, limit: int = LOG_PREVIEW_LIMIT) -> str:
    compact = " ".join(text.split())
    if len(compact) <= limit:
        return compact
    return compact[:limit] + "..."


def did_timeout(result: ProcessResult) -> bool:
    return not result.cancelled and (result.timed_out or result.returncode in (124, 137))


def execution_output_visibility_for_phase(phase: str, *, status: str | None = None) -> str:
    if phase.endswith("_healthcheck"):
        if status is None or status == "success":
            return "hidden"
        return "visible"
    return "visible"


def prepend_stderr_tag(result: ProcessResult, tag: str) -> ProcessResult:
    if not tag:
        return result
    prefix = f"[{tag}]\n"
    if result.stderr.startswith(prefix):
        return result
    return replace(result, stderr=prefix + result.stderr)


def normalize_execution_status(
    *,
    returncode: int,
    timed_out: bool,
    cancelled: bool,
    unhealthy: bool = False,
    rejected: bool = False,
) -> str:
    if cancelled:
        return "cancelled"
    if timed_out:
        return "timed_out"
    if unhealthy:
        return "unhealthy"
    if rejected:
        return "rejected"
    if returncode != 0:
        return "failed"
    return "success"


def cancel_reason(result: ProcessResult, cancellation: TaskCancellation | None = None) -> str | None:
    if result.cancelled:
        return result.cancel_reason or "cancelled"
    if cancellation is not None:
        return cancellation.reason
    return None


def post_execution_record(
    *,
    client: CairnClient,
    project_id: str,
    intent_id: str | None,
    worker: str,
    phase: str,
    status: str,
    output_visibility: str | None = None,
    started_at: str,
    finished_at: str | None,
    duration_ms: int,
    result: ProcessResult,
    session_id: str | None,
    diagnostics: dict[str, str] | None = None,
    workdir: str | Path | None = None,
) -> None:
    if not hasattr(client, "create_execution_record"):
        return
    stderr_payload = result.stderr
    if not result.cleanup_complete or not result.output_complete:
        diag_parts = [
            f"run_id={result.run_id or ''}",
            f"output_complete={str(result.output_complete).lower()}",
            f"cleanup_complete={str(result.cleanup_complete).lower()}",
        ]
        if result.output_path:
            diag_parts.append(f"output_path={result.output_path}")
        if result.cleanup_diagnostics:
            diag_parts.append(f"detail={result.cleanup_diagnostics}")
        diag_line = f"[CAIRN_PROCESS_DIAG] {' '.join(diag_parts)}"
        if diag_line not in stderr_payload:
            stderr_payload = f"{stderr_payload}\n{diag_line}".lstrip("\n")
        LOG.warning(
            "process diagnostics incomplete project=%s phase=%s %s",
            project_id,
            phase,
            " ".join(diag_parts),
        )
    if diagnostics is not None:
        if workdir and session_id:
            record_session_token_diagnostics(diagnostics, workdir, session_id)
        if result.run_id:
            diagnostics["run_id"] = result.run_id
        if result.output_path:
            diagnostics["output_path"] = result.output_path
        diagnostics["output_complete"] = str(result.output_complete).lower()
        diagnostics["cleanup_complete"] = str(result.cleanup_complete).lower()
        if result.cleanup_diagnostics:
            diagnostics["cleanup_diagnostics"] = result.cleanup_diagnostics
    response = client.create_execution_record(
        project_id,
        {
            "intent_id": intent_id,
            "worker": worker,
            "phase": phase,
            "status": status,
            "output_visibility": output_visibility or execution_output_visibility_for_phase(phase, status=status),
            "started_at": started_at,
            "finished_at": finished_at or utcnow(),
            "duration_ms": duration_ms,
            "returncode": result.returncode,
            "timed_out": result.timed_out,
            "cancelled": result.cancelled,
            "cancel_reason": result.cancel_reason,
            "session_id": session_id,
            "stdout": result.stdout,
            "stderr": stderr_payload,
        },
    )
    if not response.ok:
        LOG.warning(
            "execution record write failed project=%s phase=%s status=%s http_status=%s",
            project_id,
            phase,
            status,
            response.status_code,
        )
    if status in ("unhealthy", "rejected"):
        _, err_tag = classify_provider_error(result.stdout, result.stderr)
        cleaned_stderr = "\n".join(
            line
            for line in result.stderr.splitlines()
            if not line.strip().startswith("Warning: No project session found with id ")
        ).strip()
        summary = err_tag or preview(cleaned_stderr or result.stdout.strip() or f"exit={result.returncode}", 300)
        if diagnostics is not None and status == "unhealthy":
            diagnostics["error_kind"] = classify_unhealthy_kind(err_tag or summary)
            diagnostics["error_summary"] = summary
        if hasattr(client, "report_worker_status"):
            client.report_worker_status(
                worker,
                status,
                phase=phase,
                error_summary=summary,
            )


def communicate_timeout(timeout_seconds: int, grace_seconds: int = PROCESS_COMMUNICATE_GRACE_SECONDS) -> int:
    return timeout_seconds + grace_seconds


def resolve_project_workdir(config: DispatchConfig, project: ProjectDetail) -> str | None:
    if config.execution_mode != "local":
        return None
    workdir = project.project.workdir
    if not workdir:
        return None

    if not PurePosixPath(workdir).is_absolute():
        raise ValueError("project workdir must be an absolute Linux path")

    path = Path(workdir)
    try:
        resolved = path.resolve(strict=True)
    except FileNotFoundError as exc:
        raise ValueError("project workdir does not exist") from exc
    except OSError as exc:
        raise ValueError(f"project workdir is not accessible: {exc}") from exc
    if not resolved.is_dir():
        raise ValueError("project workdir is not a directory")
    if not os.access(resolved, os.W_OK | os.X_OK):
        raise ValueError("project workdir is not writable")
    try:
        with os.scandir(resolved) as entries:
            next(entries, None)
    except OSError as exc:
        raise ValueError(f"project workdir is not accessible: {exc}") from exc
    return workdir


def run_healthcheck(
    runtime_executor: ExecutorProtocol,
    context_name: str,
    worker: WorkerConfig,
    command: list[str],
    *,
    timeout_seconds: int,
    workdir: str | None = None,
    lease: HeartbeatLease | None = None,
    cancellation: TaskCancellation | None = None,
) -> HealthcheckRun:
    process = runtime_executor.build_exec_process(
        context_name,
        dict(worker.env),
        command,
        timeout_seconds=timeout_seconds,
        workdir=workdir,
    )
    process.start()
    if lease is not None:
        lease.attach_process(process)
    if cancellation is not None:
        cancellation.attach_process(process)
    started = time.perf_counter()
    try:
        result = process.communicate(timeout=communicate_timeout(timeout_seconds, HEALTHCHECK_COMMUNICATE_GRACE_SECONDS))
    finally:
        if lease is not None:
            lease.attach_process(None)
        if cancellation is not None:
            cancellation.attach_process(None)
    duration_ms = int((time.perf_counter() - started) * 1000)
    return HealthcheckRun(result=result, duration_ms=duration_ms)


def build_steer_env(
    config: DispatchConfig,
    project: ProjectDetail,
    intent_id: str,
    session_id: str | None,
) -> dict[str, str]:
    server_url = os.getenv("CAIRN_INTERNAL_SERVER_URL", "").strip() or config.server
    if getattr(config, "execution_mode", "local") == "container" and not os.getenv("CAIRN_INTERNAL_SERVER_URL", "").strip():
        server_url = re.sub(r"://(127\.0\.0\.1|localhost)(?=[:/]|$)", "://host.docker.internal", server_url)
    env = {
        "CAIRN_SERVER_URL": server_url.rstrip("/"),
        "CAIRN_PROJECT_ID": project.project.id,
        "CAIRN_INTENT_ID": intent_id,
        "CAIRN_SESSION_ID": session_id or "",
        "CAIRN_HIGH_RISK_GATE": "1" if getattr(project.project, "high_risk_gate", False) else "0",
    }
    if getattr(config, "execution_mode", "local") == "local":
        raw_roots = [getattr(config, "workspace_root", None), *getattr(config.runtime, "isolate_roots", [])]
        seen_roots: list[str] = []
        for r in raw_roots:
            if not r:
                continue
            try:
                rp = str(Path(str(r)).expanduser().resolve())
            except Exception:
                continue
            if os.path.isdir(rp) and rp not in seen_roots:
                seen_roots.append(rp)
        if seen_roots:
            env["CAIRN_ISOLATE_ROOTS"] = os.pathsep.join(seen_roots)
        raw_wd = getattr(project.project, "workdir", None)
        if raw_wd:
            try:
                env["CAIRN_WORKDIR"] = str(Path(str(raw_wd)).expanduser().resolve())
            except Exception:
                env["CAIRN_WORKDIR"] = str(raw_wd)
    return env


def best_effort_reconcile_steers(
    client: CairnClient,
    project_id: str,
    intent_id: str,
    session_id: str | None,
) -> None:
    try:
        client.reconcile_steers(project_id, intent_id, session_id=session_id)
    except Exception:
        LOG.debug("best-effort reconcile_steers failed project=%s intent=%s", project_id, intent_id, exc_info=True)


def run_worker_process(
    runtime_executor: ExecutorProtocol,
    context_name: str,
    worker: WorkerConfig,
    argv: list[str],
    *,
    phase: str,
    timeout_seconds: int,
    workdir: str | None = None,
    lease: HeartbeatLease | None = None,
    cancellation: TaskCancellation | None = None,
    stdin_input: str | None = None,
    extra_env: dict[str, str] | None = None,
) -> ProcessResult:
    LOG.info(
        "starting worker process context=%s worker=%s phase=%s timeout=%ss",
        context_name,
        worker.name,
        phase,
        timeout_seconds,
    )
    env = dict(worker.env)
    if extra_env:
        env.update(extra_env)
    if not env.get("CAIRN_RUN_ID", "").strip():
        env["CAIRN_RUN_ID"] = f"run-{uuid.uuid4().hex}"
    env["CAIRN_TASK_DEADLINE_EPOCH"] = str(int(time.time()) + timeout_seconds)
    env["CAIRN_TASK_PHASE"] = phase
    if workdir is not None and "CAIRN_WORKDIR" not in env:
        try:
            env["CAIRN_WORKDIR"] = str(Path(str(workdir)).expanduser().resolve())
        except Exception:
            env["CAIRN_WORKDIR"] = str(workdir)
    if stdin_input is not None:
        process = runtime_executor.build_exec_process(
            context_name,
            env,
            argv,
            timeout_seconds=timeout_seconds,
            workdir=workdir,
            stdin_input=stdin_input,
        )
    else:
        process = runtime_executor.build_exec_process(
            context_name,
            env,
            argv,
            timeout_seconds=timeout_seconds,
            workdir=workdir,
        )
    process.start()
    if lease is not None:
        lease.attach_process(process)
    if cancellation is not None:
        cancellation.attach_process(process)
    try:
        return process.communicate(timeout=communicate_timeout(timeout_seconds))
    finally:
        if lease is not None:
            lease.attach_process(None)
        if cancellation is not None:
            cancellation.attach_process(None)


def project_allows_conclude_fallback(client: CairnClient, project_id: str, *, worker_name: str, intent_id: str) -> bool:
    project = client.get_project(project_id)
    if project.project.status == "active":
        return True
    LOG.info(
        "skip conclude fallback because project is no longer active project=%s intent=%s worker=%s status=%s",
        project_id,
        intent_id,
        worker_name,
        project.project.status,
    )
    return False


def best_effort_release_reason(client: CairnClient, project_id: str, worker_name: str) -> None:
    response = client.release_reason(project_id, worker_name)
    if not response.ok and response.status_code not in (403, 409):
        LOG.warning(
            "reason release failed project=%s worker=%s status=%s",
            project_id,
            worker_name,
            response.status_code,
        )
    elif response.ok:
        LOG.info("released reason project=%s worker=%s", project_id, worker_name)
    else:
        LOG.info(
            "reason release skipped project=%s worker=%s status=%s",
            project_id,
            worker_name,
            response.status_code,
        )


def write_conclude_result(
    client: CairnClient,
    project_id: str,
    intent_id: str,
    worker_name: str,
    description: str,
    *,
    source: str,
    phase_ms: int,
    total_ms: int | None = None,
) -> str:
    return write_conclude_result_with_fact_id(
        client,
        project_id,
        intent_id,
        worker_name,
        description,
        source=source,
        phase_ms=phase_ms,
        total_ms=total_ms,
    ).status


def write_conclude_result_with_fact_id(
    client: CairnClient,
    project_id: str,
    intent_id: str,
    worker_name: str,
    description: str,
    *,
    source: str,
    phase_ms: int,
    total_ms: int | None = None,
) -> ConcludeWriteResult:
    response = client.conclude(project_id, intent_id, worker_name, description)
    if response.ok:
        fact_id: str | None = None
        if isinstance(response.data, dict):
            fact = response.data.get("fact")
            if isinstance(fact, dict):
                candidate = fact.get("id")
                if isinstance(candidate, str) and candidate:
                    fact_id = candidate
        if total_ms is None:
            LOG.info(
                "intent concluded project=%s intent=%s worker=%s source=%s phase_ms=%s",
                project_id,
                intent_id,
                worker_name,
                source,
                phase_ms,
            )
        else:
            LOG.info(
                "intent concluded project=%s intent=%s worker=%s source=%s phase_ms=%s total_ms=%s",
                project_id,
                intent_id,
                worker_name,
                source,
                phase_ms,
                total_ms,
            )
        return ConcludeWriteResult(status="success", fact_id=fact_id)
    if response.status_code == 403:
        LOG.info(
            "project became inactive during conclude project=%s intent=%s worker=%s",
            project_id,
            intent_id,
            worker_name,
        )
    else:
        LOG.warning(
            "conclude write failed project=%s intent=%s worker=%s status=%s body=%s",
            project_id,
            intent_id,
            worker_name,
            response.status_code,
            response.text,
        )
    best_effort_release(client, project_id, intent_id, worker_name)
    return ConcludeWriteResult(status="failed", fact_id=None)


def best_effort_release(client: CairnClient, project_id: str, intent_id: str, worker_name: str) -> None:
    response = client.release(project_id, intent_id, worker_name)
    if not response.ok and response.status_code not in (403, 409):
        LOG.warning(
            "release failed project=%s intent=%s worker=%s status=%s",
            project_id,
            intent_id,
            worker_name,
            response.status_code,
        )
    elif response.ok:
        LOG.info("released intent project=%s intent=%s worker=%s", project_id, intent_id, worker_name)
    else:
        LOG.info(
            "release skipped project=%s intent=%s worker=%s status=%s",
            project_id,
            intent_id,
            worker_name,
            response.status_code,
        )


_URL_ASCII_CHAR_CLASS = r"[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+"
_EXPLICIT_TARGET_RE = re.compile(
    rf"(?im)^\s*(?:TARGET|URL)\s*[:：]\s*(https?://{_URL_ASCII_CHAR_CLASS})"
)
_TARGET_CHANGE_KW_RE = re.compile(
    r"(?:新靶机|新的靶机|靶机地址|换靶机|重开|刷新|新实例|新地址|new\s+target|new\s+url)",
    re.IGNORECASE,
)
_URL_RE = re.compile(rf"https?://{_URL_ASCII_CHAR_CLASS}")


def _parse_utc(value: str | None) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    s = value.strip()
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _is_system_guard_hint(hint: Hint) -> bool:
    if (hint.creator or "").strip() in ("flag_guard", "system_attachments"):
        return True
    if "[FLAG_GUARD_REJECTED]" in (hint.content or ""):
        return True
    return False


def _clean_url_token(raw: str) -> str:
    return raw.strip().rstrip(".,;:!?，。；：！？'\"）】」』")


def get_unconsumed_human_hints(project: ProjectDetail) -> list[Hint]:
    concluded_times = [
        dt
        for intent in project.intents
        if intent.concluded_at is not None and intent.to is not None
        for dt in (_parse_utc(intent.concluded_at),)
        if dt is not None
    ]
    last_fact_dt = max(concluded_times) if concluded_times else _parse_utc(project.project.created_at)
    pending: list[tuple[datetime, Hint]] = []
    for hint in project.hints:
        if _is_system_guard_hint(hint):
            continue
        hdt = _parse_utc(hint.created_at)
        if hdt is None:
            continue
        if last_fact_dt is None or hdt > last_fact_dt:
            pending.append((hdt, hint))
    pending.sort(key=lambda item: item[0])
    return [item[1] for item in pending]


def extract_active_target_override(project: ProjectDetail) -> str | None:
    human_hints = [h for h in project.hints if not _is_system_guard_hint(h)]
    if not human_hints:
        return None

    pending_ids = {h.id for h in get_unconsumed_human_hints(project)}
    for hint in reversed(human_hints):
        content = hint.content or ""
        m = _EXPLICIT_TARGET_RE.search(content)
        if m:
            cleaned = _clean_url_token(m.group(1))
            if cleaned:
                return cleaned
        if hint.id in pending_ids or _TARGET_CHANGE_KW_RE.search(content):
            urls = _URL_RE.findall(content)
            if urls:
                cleaned = _clean_url_token(urls[-1])
                if cleaned:
                    return cleaned
    return None


def build_runtime_hint_appendix(project: ProjectDetail) -> str:
    pending = get_unconsumed_human_hints(project)
    override = extract_active_target_override(project)
    if not pending and not override:
        return ""

    sections: list[str] = []
    if pending:
        lines = [
            f"- [{h.id}] ({h.created_at}, creator={h.creator}): {h.content}"
            for h in pending
        ]
        sections.append(
            "### Pending Human Hints (NEWER than all Facts — MUST HANDLE)\n"
            "The following human hints arrived AFTER the latest concluded Fact. "
            "Prior `INFRA_BLOCKED` conclusions are superseded; you MUST NOT return `infra_blocked` without testing them first.\n"
            + "\n".join(lines)
        )
    if override:
        sections.append(
            "### Active Target Override\n"
            f"TARGET: {override}\n"
            "Use this URL instead of any earlier `origin` or previous instance URL."
        )
    return "\n\n" + "\n\n".join(sections) + "\n"


def resolve_effective_workdir(
    config: DispatchConfig,
    resolved_workdir: str | None,
    context_name: str,
) -> Path | None:
    if resolved_workdir:
        return Path(resolved_workdir)
    if config.execution_mode == "local" and config.workspace_root:
        return Path(config.workspace_root).expanduser() / context_name
    return None


def save_full_graph_snapshot(workdir: str | Path | None, export_yaml: str) -> str | None:
    if not workdir:
        return None
    tmp_file: Path | None = None
    try:
        out_dir = Path(workdir) / ".cairn-outputs"
        out_dir.mkdir(parents=True, exist_ok=True)
        target = out_dir / "graph-full.yaml"
        tmp_file = out_dir / f".graph-full.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
        tmp_file.write_text(export_yaml, encoding="utf-8")
        os.replace(tmp_file, target)
        return ".cairn-outputs/graph-full.yaml"
    except Exception:
        if tmp_file is not None:
            try:
                tmp_file.unlink(missing_ok=True)
            except OSError:
                pass
        LOG.debug("best-effort save_full_graph_snapshot failed workdir=%s", workdir, exc_info=True)
        return None


_ARTIFACT_FILE_RE = re.compile(
    r"[\w./-]+\.(?:py|md|txt|bin|json|html|php|js|c|cpp|h|elf|so|pcap|pcapng|log|sh|sql|yml|yaml)(?![A-Za-z0-9_])"
)


def _extract_section_snippet(desc: str, marker: str, limit: int) -> str | None:
    idx = desc.find(marker)
    if idx == -1:
        return None
    rest = desc[idx + len(marker):].lstrip(" :：\n\r\t")
    para = rest.split("\n\n", 1)[0].strip()
    para = " ".join(para.split())
    if not para:
        return None
    return para[:limit].rstrip()


def _fold_fact_description(desc: str, full_graph_ref: str | None) -> str:
    parts: list[str] = []
    ev = _extract_section_snippet(desc, "【铁证事实】", 160)
    if ev:
        parts.append(f"【铁证事实】{ev}")
    dead = _extract_section_snippet(desc, "【已证死路】", 120)
    if dead:
        parts.append(f"【已证死路】{dead}")
    for debrief_marker in ("【DEBRIEF】", "DEBRIEF:", "已证伪:", "观测变化:", "建议下一步:"):
        snip = _extract_section_snippet(desc, debrief_marker, 120)
        if snip:
            parts.append(f"{debrief_marker}{snip}")
    artifacts: list[str] = []
    for m in _ARTIFACT_FILE_RE.findall(desc):
        if m not in artifacts:
            artifacts.append(m)
        if len(artifacts) >= 6:
            break
    if artifacts:
        parts.append(f"artifacts: {', '.join(artifacts)}")
    summary = " | ".join(parts) if parts else " ".join(desc[:240].split()).rstrip()
    ref_suffix = f"; full fact in {full_graph_ref}" if full_graph_ref else ""
    return f"{summary} [folded{ref_suffix}]"


def _has_real_flag(desc: str) -> bool:
    for hit in re.findall(DEFAULT_FLAG_REGEX, desc):
        if not is_structural_noise_flag(hit) and not _is_decoy_flag(hit):
            return True
    return False


def compact_graph_yaml_for_worker(
    export_yaml: str,
    *,
    keep_recent_concluded: int | None = None,
    max_folded_chars: int = 120,
    full_graph_ref: str | None = None,
) -> str:
    enabled = os.getenv("CAIRN_COMPACT_GRAPH_YAML", "1").strip().lower()
    if enabled in ("0", "false", "no", "off"):
        return export_yaml
    if keep_recent_concluded is None:
        try:
            keep_recent_concluded = max(0, int(os.getenv("CAIRN_COMPACT_KEEP_RECENT_INTENTS", "2")))
        except ValueError:
            keep_recent_concluded = 2
    try:
        keep_recent_facts = max(0, int(os.getenv("CAIRN_COMPACT_KEEP_RECENT_FACTS", "4")))
    except ValueError:
        keep_recent_facts = 4

    try:
        data = yaml.safe_load(export_yaml)
    except Exception:
        return export_yaml

    if not isinstance(data, dict):
        return export_yaml

    changed = False
    ref_suffix = f"; full details in {full_graph_ref}" if full_graph_ref else ""

    intents = data.get("intents")
    active_from_ids: set[str] = set()
    if isinstance(intents, list) and intents:
        concluded_indices = [
            idx
            for idx, item in enumerate(intents)
            if isinstance(item, dict) and item.get("concluded_at") and item.get("to")
        ]
        if len(concluded_indices) > keep_recent_concluded:
            fold_until_count = len(concluded_indices) - keep_recent_concluded
            for idx in concluded_indices[:fold_until_count]:
                item = intents[idx]
                desc = item.get("description")
                if isinstance(desc, str):
                    lines = desc.splitlines()
                    first_line = lines[0].strip() if lines else ""
                    if len(desc) > max_folded_chars or len(lines) > 1:
                        to_fact = item.get("to")
                        summary = first_line[:max_folded_chars].rstrip()
                        item["description"] = f"{summary} ... [concluded -> {to_fact}{ref_suffix}]"
                        changed = True

        for item in intents:
            if not isinstance(item, dict):
                continue
            is_cancelled = bool(item.get("cancelled_at") or item.get("status") == "cancelled")
            if is_cancelled:
                desc = item.get("description")
                if isinstance(desc, str):
                    lines = desc.splitlines()
                    first_line = lines[0].strip() if lines else ""
                    if len(desc) > max_folded_chars or len(lines) > 1:
                        summary = first_line[:max_folded_chars].rstrip()
                        item["description"] = f"{summary} ... [cancelled{ref_suffix}]"
                        changed = True
            elif not item.get("concluded_at"):
                src = item.get("from")
                if isinstance(src, list):
                    for fid in src:
                        if isinstance(fid, str):
                            active_from_ids.add(fid)

    facts = data.get("facts")
    if isinstance(facts, list) and facts:
        recent_start = max(0, len(facts) - keep_recent_facts) if keep_recent_facts > 0 else len(facts)
        for idx, item in enumerate(facts):
            if not isinstance(item, dict):
                continue
            fid = item.get("id")
            desc = item.get("description")
            if not isinstance(desc, str) or len(desc) <= 360:
                continue
            if idx >= recent_start:
                continue
            if fid in ("origin", "goal") or (isinstance(fid, str) and fid in active_from_ids):
                continue
            if _has_real_flag(desc):
                continue
            item["description"] = _fold_fact_description(desc, full_graph_ref)
            changed = True

    if not changed:
        return export_yaml
    try:
        return yaml.dump(data, allow_unicode=True, default_flow_style=False, sort_keys=False)
    except Exception:
        return export_yaml


_RECOVERY_MARKER = "# Cairn Recovery Pointer v1\n"


def _atomic_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        with tmp.open("x", encoding="utf-8") as stream:
            stream.write(text)
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def _recovery_cards(wd: Path, intent_id: str) -> list[tuple[Path, dict]]:
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", intent_id):
        return []
    cards = []
    for path in (wd / ".cairn-outputs").glob(f"handoff-{intent_id}*.md"):
        try:
            path.resolve().relative_to(wd.resolve())
            with path.open(encoding="utf-8") as stream:
                raw = stream.read(16385)
            if len(raw) > 16384 or not raw.startswith(_RECOVERY_MARKER):
                continue
            data = json.loads(raw[len(_RECOVERY_MARKER):])
            if not isinstance(data, dict):
                continue
            if data.get("format") != "cairn-recovery-v1" or data.get("intent_id") != intent_id:
                continue
            source = (wd / data["session_path"]).resolve()
            source.relative_to(wd.resolve())
            sid = data.get("session_id")
            if not isinstance(sid, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", sid):
                continue
            if not source.is_file() or not (source.stem == sid or source.stem.endswith(f"_{sid}")):
                continue
            if path.name == data.get("recovery_path", "").rsplit("/", 1)[-1]:
                cards.append((path, data))
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return sorted(cards, key=lambda pair: pair[0].stat().st_mtime_ns, reverse=True)


def _collect_work_dirs(wd: Path, *, max_entries: int = 12) -> list[str]:
    """Collect safe relative metadata entries under .work/ so Bash-generated files stay discoverable."""
    work_root = wd / ".work"
    if not work_root.is_dir():
        return []
    try:
        wd_resolved = wd.resolve()
        work_root.resolve().relative_to(wd_resolved)
    except (OSError, ValueError):
        return []
    entries: list[tuple[float, str]] = []
    try:
        children = list(work_root.iterdir())
    except OSError:
        return []
    for child in children:
        if child.name.startswith("."):
            continue
        try:
            resolved_child = child.resolve()
            rel = resolved_child.relative_to(wd_resolved).as_posix()
            st = resolved_child.stat()
        except (OSError, ValueError):
            continue
        if resolved_child.is_dir():
            file_count = 0
            try:
                for sub in resolved_child.iterdir():
                    if sub.name.startswith("."):
                        continue
                    try:
                        sub.resolve().relative_to(wd_resolved)
                        file_count += 1
                    except (OSError, ValueError):
                        continue
            except OSError:
                pass
            entries.append((st.st_mtime, f"{rel}/ ({file_count} items)"))
        elif resolved_child.is_file():
            entries.append((st.st_mtime, f"{rel} ({_fmt_size(st.st_size)})"))
    entries.sort(key=lambda item: item[0], reverse=True)
    return [label for _, label in entries[:max_entries]]


def _recovery_locations(wd: Path, source: Path) -> tuple[list, list, int, dict[str, Any]]:
    records, artifacts = [], []
    complete = 0
    partial_tail_line: int | None = None
    last_nonempty_line = 0
    wd_resolved = wd.resolve()
    with source.open(encoding="utf-8", errors="replace") as stream:
        for number, line in enumerate(stream, 1):
            stripped = line.strip()
            if not stripped:
                continue
            last_nonempty_line = number
            try:
                entry = json.loads(stripped)
            except ValueError:
                partial_tail_line = number
                continue
            if not isinstance(entry, dict):
                partial_tail_line = number
                continue
            complete = number
            partial_tail_line = None
            msg = entry.get("message", entry)
            if not isinstance(msg, dict):
                continue
            if msg.get("role") == "assistant":
                for block in msg.get("content", []) if isinstance(msg.get("content"), list) else []:
                    if not isinstance(block, dict) or block.get("type") != "toolCall":
                        continue
                    record = {
                        "line": number,
                        "call_id": str(block.get("id", ""))[:160],
                        "tool": str(block.get("name", ""))[:64],
                    }
                    args = block.get("arguments")
                    if record["tool"] in {"write", "edit"} and isinstance(args, dict):
                        record["path"] = args.get("path", args.get("file_path"))
                    records.append(record)
            elif msg.get("role") == "toolResult":
                for record in reversed(records):
                    if record["call_id"] != msg.get("toolCallId"):
                        continue
                    record["result_line"] = number
                    is_err = bool(msg.get("isError"))
                    if is_err:
                        record["is_error"] = True
                    target = record.get("path")
                    if isinstance(target, str) and not is_err:
                        try:
                            path = (wd_resolved / target).resolve()
                            rel = path.relative_to(wd_resolved).as_posix()
                            if path.is_file():
                                artifacts.append(rel)
                        except (OSError, ValueError):
                            pass
                    break
    for record in records:
        record.pop("path", None)
    incomplete_calls = [
        {"line": r["line"], "call_id": r["call_id"], "tool": r["tool"]}
        for r in records
        if "result_line" not in r
    ]
    meta: dict[str, Any] = {
        "total_calls": len(records),
        "incomplete_calls": incomplete_calls,
        "partial_tail_line": partial_tail_line if partial_tail_line == last_nonempty_line else None,
    }
    return records[-12:], list(dict.fromkeys(artifacts))[-10:], complete, meta


def extract_handoff_card(
    workdir: str | Path | None, session_id: str | None, intent_id: str,
    *, phase: str = "unknown", outcome: str = "interrupted", max_bytes: int = 3072,
    process_result: ProcessResult | None = None,
) -> str | None:
    """Persist metadata locators, never inferred facts or clipped tool output."""
    if not workdir or not session_id or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", intent_id):
        return None
    try:
        from cairn.server.trace import find_session_file, resolve_session_dir
        wd = Path(workdir).expanduser().resolve()
        source = find_session_file(resolve_session_dir("", str(wd)), session_id)
        if source is None:
            return None
        source = source.resolve()
        relative = source.relative_to(wd).as_posix()
        records, artifacts, complete, meta = _recovery_locations(wd, source)
        work_dirs = _collect_work_dirs(wd)
        tag = uuid.uuid5(uuid.NAMESPACE_URL, session_id).hex
        target = wd / ".cairn-outputs" / f"handoff-{intent_id}-{tag}.md"
        sample_line = "<行号>"
        if records:
            last_rec = records[-1]
            cand = last_rec.get("result_line") or last_rec.get("line")
            if cand is not None:
                sample_line = str(cand)
        data: dict[str, Any] = dict(
            format="cairn-recovery-v1",
            intent_id=intent_id,
            session_id=session_id,
            notice="前轮中断，记录包含未完成实验，不代表结论已验证。",
            phase=phase,
            outcome=outcome,
            session_path=relative,
            slice_hint=f"sed -n '{sample_line}p' {relative} | head -c 4000",
            read_from_line=1,
            last_complete_line=complete,
            total_tool_calls=meta["total_calls"],
            recovery_path=target.relative_to(wd).as_posix(),
            records=records,
            incomplete_calls=meta["incomplete_calls"],
            artifacts=artifacts,
            work_dirs=work_dirs,
            resolved=False,
        )
        if meta.get("partial_tail_line") is not None:
            data["partial_tail_line"] = meta["partial_tail_line"]
        if not artifacts:
            data["artifacts_note"] = "无已定位 write/edit 工件"
        if process_result is not None:
            if process_result.output_path:
                data["process_output_path"] = process_result.output_path
            if not process_result.output_complete:
                data["output_complete"] = False
            if not process_result.cleanup_complete:
                data["cleanup_complete"] = False
            if process_result.cleanup_diagnostics:
                data["cleanup_diagnostics"] = process_result.cleanup_diagnostics[:240]
        while True:
            text = _RECOVERY_MARKER + json.dumps(data, ensure_ascii=False, indent=2) + "\n"
            if len(text.encode("utf-8")) <= max_bytes:
                break
            if data["records"]:
                data["records"].pop(0)
            elif data["artifacts"]:
                data["artifacts"].pop(0)
            elif data["incomplete_calls"]:
                data["incomplete_calls"].pop(0)
            elif len(data["work_dirs"]) > 3:
                data["work_dirs"].pop()
            else:
                return None
        _atomic_text(target, text)
        alias = wd / ".cairn-outputs" / f"handoff-{intent_id}.md"
        # Preserve legacy cards byte-for-byte; readers prefer the session record.
        if not alias.exists() or alias.read_text(encoding="utf-8").startswith(_RECOVERY_MARKER):
            _atomic_text(alias, text)
        return str(target)
    except Exception:
        LOG.debug("recovery pointer unavailable intent=%s", intent_id, exc_info=True)
        return None


def write_handoff_brief(
    workdir: str | Path | None,
    intent_id: str,
    brief_text: str,
    *,
    max_lines: int = 15,
) -> str | None:
    if not workdir or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", intent_id):
        return None
    lines = [line.rstrip() for line in (brief_text or "").splitlines() if line.strip()]
    if not lines:
        return None
    clipped = "\n".join(lines[:max_lines]) + "\n"
    try:
        target = Path(workdir).expanduser() / ".work" / intent_id / "handoff-brief.md"
        _atomic_text(target, clipped)
        return str(target)
    except OSError:
        LOG.debug("failed to write handoff brief intent=%s", intent_id, exc_info=True)
        return None


def load_handoff_card(workdir: str | Path | None, intent_id: str, max_bytes: int = 3072) -> str:
    if not workdir:
        return ""
    try:
        wd = Path(workdir).expanduser()
        if re.fullmatch(r"[A-Za-z0-9_-]{1,64}", intent_id):
            brief_path = wd / ".work" / intent_id / "handoff-brief.md"
            if brief_path.is_file():
                brief = brief_path.read_text(encoding="utf-8", errors="ignore").strip()
                if brief:
                    brief_lines = [line for line in brief.splitlines() if line.strip()][:15]
                    body = "\n".join(brief_lines)
                    footer = ""
                    try:
                        cards = _recovery_cards(wd, intent_id)
                        if cards and not cards[0][1].get("resolved"):
                            sess_path = cards[0][1].get("session_path")
                            if sess_path:
                                footer = f"\n\n(旧 session 路径备查，严禁全文读取: {sess_path})"
                    except (OSError, ValueError, TypeError):
                        pass
                    text = f"<!-- cairn-handoff-brief-v1 -->\n{body}{footer}"
                    if len(text.encode("utf-8")) <= max_bytes:
                        return text
                    return body.encode("utf-8")[:max_bytes].decode("utf-8", errors="ignore")
        cards = _recovery_cards(wd, intent_id)
        if not cards or cards[0][1].get("resolved"):
            return ""
        text = _RECOVERY_MARKER + json.dumps(cards[0][1], ensure_ascii=False, indent=2)
        return text if len(text.encode("utf-8")) <= max_bytes else ""
    except (OSError, ValueError, TypeError):
        return ""


def _finish_recovery(
    workdir: str | Path,
    session_id: str,
    intent_id: str,
    phase: str,
    outcome: str,
    *,
    process_result: ProcessResult | None = None,
) -> None:
    if outcome not in {"success", "complete", "rejected", "infra_blocked"}:
        extract_handoff_card(
            workdir,
            session_id,
            intent_id,
            phase=phase,
            outcome=outcome,
            process_result=process_result,
        )
        return
    cards = _recovery_cards(Path(workdir).expanduser(), intent_id)
    if cards:
        path, data = cards[0]
        data.update(resolved=True, resolved_by_session=session_id)
        text = _RECOVERY_MARKER + json.dumps(data, ensure_ascii=False, indent=2) + "\n"
        _atomic_text(path, text)
        alias = path.parent / f"handoff-{intent_id}.md"
        if alias.is_file():
            with alias.open(encoding="utf-8") as stream:
                current_marker = stream.read(len(_RECOVERY_MARKER))
            if current_marker == _RECOVERY_MARKER:
                _atomic_text(alias, text)





def build_runtime_env_appendix(max_chars: int = 1600) -> str:
    manifest_path = os.getenv("CAIRN_ENV_MANIFEST_FILE", "").strip()
    if not manifest_path:
        return ""
    p = Path(manifest_path).expanduser()
    if not p.is_file():
        return ""
    try:
        content = p.read_text(encoding="utf-8", errors="ignore").strip()
    except OSError:
        return ""
    if not content:
        return ""
    if len(content) > max_chars:
        content = content[:max_chars].rstrip() + "\n... [truncated]"
    return f"\n\n## Runtime Environment & Toolkit\n{content}"

_INDEX_EXCLUDED_NAMES = frozenset({
    ".cairn-pi-sessions",
    ".cairn-outputs",
    ".git",
    "__pycache__",
    "node_modules",
    ".work",
})


def _fmt_size(num: int) -> str:
    if num < 1024:
        return f"{num}B"
    if num < 1024 * 1024:
        return f"{num / 1024:.1f}KB"
    return f"{num / (1024 * 1024):.1f}MB"


_WORK_HIGH_VALUE_SUFFIXES = frozenset({".py", ".txt", ".log", ".md"})
_BATCH_NUM_RE = re.compile(r"\d+$")


def _collect_dir_entries(base_dir: Path, prefix: str) -> list[tuple[float, str, str, str]]:
    items: list[tuple[float, str, str, str]] = []
    try:
        children = list(base_dir.iterdir())
    except OSError:
        return items
    for entry in children:
        name = entry.name
        if name.startswith(".") or name in _INDEX_EXCLUDED_NAMES or name.endswith(".pyc"):
            continue
        try:
            st = entry.stat()
        except OSError:
            continue
        rel = f"{prefix}{name}"
        if entry.is_dir():
            items.append((st.st_mtime, f"{rel}/", "dir", ""))
        else:
            items.append((st.st_mtime, rel, _fmt_size(st.st_size), entry.suffix.lower()))
    return items


def write_last_trace_index(
    workdir: str | Path | None,
    session_id: str | None,
    *,
    intent_id: str,
    phase: str,
    outcome: str,
    max_bytes: int = 2048,
    process_result: ProcessResult | None = None,
) -> Path | None:
    if not workdir or not session_id or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", intent_id):
        return None
    try:
        from cairn.server.trace import find_session_file, parse_session_trace, resolve_session_dir

        _finish_recovery(workdir, session_id, intent_id, phase, outcome, process_result=process_result)
        session_dir = resolve_session_dir("", str(workdir))
        sess_file = find_session_file(session_dir, session_id)
        if sess_file is None:
            return None

        sess_file = sess_file.resolve()
        sess_file.relative_to(Path(workdir).expanduser().resolve())
        parsed = parse_session_trace(sess_file, max_steps=60)
        total_steps = parsed.get("total_steps", 0)
        steps = parsed.get("steps", [])

        wd_path = Path(workdir).expanduser().resolve()
        header_lines = [
            f"# Last Trace ({intent_id} / {phase} / {outcome} / steps={total_steps})",
            f"session: {session_id}; source: {sess_file.relative_to(wd_path).as_posix()}",
            "操作索引，不代表实验结果已验证；完整输入与输出见对应 session。",
        ]
        if load_handoff_card(workdir, intent_id):
            header_lines.append(f"handoff: .cairn-outputs/handoff-{intent_id}.md")
        header_lines.extend(["", "step | tool | status | dur | cmd_or_path", "--- | --- | --- | --- | ---"])
        header_text = "\n".join(header_lines) + "\n"

        rows: list[str] = []
        for st in steps:
            step_idx = st.get("index", "")
            tool = str(st.get("tool") or "")
            status = "err" if st.get("is_error") else "ok"
            tags = [str(t) for t in (st.get("tags") or []) if t]
            if tags:
                status = f"{status}[{','.join(tags[:2])}]"
            dur_ms = st.get("duration_ms")
            dur = f"{dur_ms / 1000:.1f}s" if isinstance(dur_ms, (int, float)) else "-"
            cmd = " ".join(str(st.get("summary") or "").split()).replace("|", "\\|")[:100]
            rows.append(f"{step_idx} | {tool} | {status} | {dur} | {cmd}")

        full_text = header_text + ("\n".join(rows) + "\n" if rows else "(no tool calls)\n")
        if len(full_text.encode("utf-8")) > max_bytes and rows:
            kept: list[str] = []
            header_bytes = len(header_text.encode("utf-8"))
            for idx in range(len(rows) - 1, -1, -1):
                omitted = idx
                omit_line = f"... ({omitted} earlier steps omitted)\n" if omitted > 0 else ""
                candidate_rows = "\n".join([rows[idx], *kept]) + "\n"
                total_len = header_bytes + len(omit_line.encode("utf-8")) + len(candidate_rows.encode("utf-8"))
                if total_len > max_bytes:
                    break
                kept.insert(0, rows[idx])
            omitted_final = len(rows) - len(kept)
            omit_prefix = f"... ({omitted_final} earlier steps omitted)\n" if omitted_final > 0 else ""
            full_text = header_text + omit_prefix + ("\n".join(kept) + "\n" if kept else "")

        encoded = full_text.encode("utf-8")
        if len(encoded) > max_bytes:
            full_text = encoded[:max_bytes].decode("utf-8", errors="ignore")

        out_dir = wd_path / ".cairn-outputs"
        out_dir.mkdir(parents=True, exist_ok=True)
        tag = uuid.uuid5(uuid.NAMESPACE_URL, session_id).hex
        _atomic_text(out_dir / f"trace-{intent_id}-{tag}.md", full_text)
        out_path = out_dir / "last-trace.md"
        _atomic_text(out_path, full_text)
        return out_path
    except Exception:
        LOG.debug("write_last_trace_index failed intent=%s", intent_id, exc_info=True)
        return None


def build_workspace_index_appendix(
    workdir: str | Path | None,
    *,
    latest_intent_id: str | None = None,
    interrupted_handoff_id: str | None = None,
    max_chars: int = 1000,
) -> str:
    if not workdir:
        return ""
    wd = Path(workdir)
    if not wd.is_dir():
        return ""

    selected: list[tuple[str, str]] = []
    if interrupted_handoff_id:
        card = load_handoff_card(wd, interrupted_handoff_id)
        if card:
            brief_marker = "<!-- cairn-handoff-brief-v1 -->"
            if card.startswith(brief_marker):
                rel = f".work/{interrupted_handoff_id}/handoff-brief.md"
                try:
                    selected.append((rel, f"{_fmt_size((wd / rel).stat().st_size)}] [handoff brief"))
                except OSError:
                    pass
            elif card.startswith(_RECOVERY_MARKER):
                data = json.loads(card[len(_RECOVERY_MARKER):])
                rel = data["recovery_path"]
                try:
                    selected.append((rel, f"{_fmt_size((wd / rel).stat().st_size)}] [interrupted progress"))
                except OSError:
                    pass
    last_trace_path = wd / ".cairn-outputs" / "last-trace.md"
    if last_trace_path.is_file():
        try:
            selected.append((".cairn-outputs/last-trace.md", _fmt_size(last_trace_path.stat().st_size)))
        except OSError:
            pass

    # Tier 1: Root non-hidden files/dirs (up to 15, newest first)
    root_entries = _collect_dir_entries(wd, "")
    root_entries.sort(key=lambda item: item[0], reverse=True)
    selected.extend((rel, size_str) for _, rel, size_str, _ in root_entries[:15])

    # Tier 1.5: Explicit .work/ directory entry so prior Bash-generated files remain discoverable
    work_dir_labels = _collect_work_dirs(wd, max_entries=6)
    if work_dir_labels:
        selected.append((".work/", f"dir: {', '.join(work_dir_labels[:4])}"))

    # Tier 2: Latest intent scratch files (high-value suffixes first, batch snapshots capped at 3)
    if latest_intent_id:
        scratch_dir = wd / ".work" / latest_intent_id
        if scratch_dir.is_dir():
            work_entries = _collect_dir_entries(scratch_dir, f".work/{latest_intent_id}/")
            work_entries.sort(
                key=lambda item: (
                    0 if item[3] in _WORK_HIGH_VALUE_SUFFIXES else 1,
                    -item[0],
                )
            )
            prefix_counts: dict[tuple[str, str], int] = {}
            for _, rel, size_str, suffix in work_entries:
                if len(selected) >= 30:
                    break
                fname = rel.rsplit("/", 1)[-1]
                stem = fname[:-len(suffix)] if suffix else fname
                if _BATCH_NUM_RE.search(stem):
                    group_key = (_BATCH_NUM_RE.sub("", stem), suffix)
                    cnt = prefix_counts.get(group_key, 0)
                    if cnt >= 3:
                        continue
                    prefix_counts[group_key] = cnt + 1
                selected.append((rel, size_str))

    if not selected:
        return ""
    header = "\n\n## Workspace Index\n"
    footer = "\n以上为当前工作区文件索引，无需 ls/find 盲扫；如需核对关键细节请精准 read(path, offset, limit)（本轮上限 8 次）。"
    lines: list[str] = []
    used = len(header) + len(footer)
    for rel, size_str in selected:
        if size_str.endswith("] [interrupted progress"):
            pure_size = size_str[:-len("] [interrupted progress")]
            line = f"- {rel} ({pure_size}) [interrupted progress]"
        else:
            line = f"- {rel} ({size_str})"
        add_len = len(line) + (1 if lines else 0)
        if used + add_len > max_chars:
            break
        lines.append(line)
        used += add_len
    if not lines:
        return ""
    return f"{header}" + "\n".join(lines) + footer


def fetch_project_status_for_403(client: Any, project_id: str) -> Any | None:
    if not hasattr(client, "get_project"):
        return None
    try:
        return client.get_project(project_id)
    except Exception:
        return None


def extract_infra_blocked_reason(project_detail: Any) -> str | None:
    if project_detail is None or not hasattr(project_detail, "project"):
        return None
    proj = project_detail.project
    if getattr(proj, "status", None) != "stopped":
        return None
    raw = str(getattr(proj, "pause_reason", "") or "").strip()
    if raw.lower().startswith("infra_blocked"):
        return raw[:300]
    return None


def insert_env_appendix_before_marker(prompt: str, env_appendix: str, marker: str) -> str:
    """Keep static instructions + env appendix strictly ahead of dynamic marker sections."""
    if not env_appendix:
        return prompt
    idx = prompt.find(marker)
    if idx == -1:
        return f"{prompt}{env_appendix}"
    head = prompt[:idx].rstrip()
    tail = prompt[idx:]
    return f"{head}{env_appendix}\n\n{tail}"


def _sum_usage_from_jsonl(jf: Path, totals: dict[str, int]) -> None:
    try:
        with jf.open("r", encoding="utf-8", errors="ignore") as stream:
            for line in stream:
                if '"usage"' not in line:
                    continue
                try:
                    entry = json.loads(line)
                except Exception:
                    continue
                if not isinstance(entry, dict):
                    continue
                msg = entry.get("message") if isinstance(entry.get("message"), dict) else entry
                usage = msg.get("usage") if isinstance(msg, dict) else None
                if not isinstance(usage, dict):
                    continue
                totals["input_tokens"] += int(usage.get("input") or usage.get("input_tokens") or 0)
                totals["output_tokens"] += int(usage.get("output") or usage.get("output_tokens") or 0)
                totals["cache_read_tokens"] += int(usage.get("cacheRead") or usage.get("cache_read_tokens") or 0)
    except OSError:
        return


def extract_session_token_usage(workdir: str | Path | None, session_id: str | None) -> dict[str, int]:
    """Extract input/output/cache_read tokens and cache_hit_pct from a single session JSONL."""
    totals = {"input_tokens": 0, "output_tokens": 0, "cache_read_tokens": 0, "cache_hit_pct": 0}
    if not workdir or not session_id:
        return totals
    wd = Path(workdir).expanduser()
    source: Path | None = None
    try:
        from cairn.server.trace import find_session_file, resolve_session_dir
        source = find_session_file(resolve_session_dir("", str(wd)), session_id)
    except Exception:
        source = None
    if source is None:
        sess_dir = wd / os.getenv("PI_SESSION_DIR", ".cairn-pi-sessions")
        if sess_dir.is_dir():
            for cand in sorted(sess_dir.glob("*.jsonl")):
                if session_id in cand.name:
                    source = cand
                    break
    if source is None or not source.is_file():
        return totals
    _sum_usage_from_jsonl(source, totals)
    denom = totals["input_tokens"] + totals["cache_read_tokens"]
    totals["cache_hit_pct"] = int(round((totals["cache_read_tokens"] * 100.0) / denom)) if denom > 0 else 0
    return totals


def record_session_token_diagnostics(
    diagnostics: dict[str, str] | None,
    workdir: str | Path | None,
    session_id: str | None,
) -> dict[str, int]:
    usage = extract_session_token_usage(workdir, session_id)
    if diagnostics is not None:
        diagnostics["input_tokens"] = str(usage["input_tokens"])
        diagnostics["output_tokens"] = str(usage["output_tokens"])
        diagnostics["cache_read_tokens"] = str(usage["cache_read_tokens"])
        diagnostics["cache_hit_pct"] = str(usage["cache_hit_pct"])
    return usage


def aggregate_project_token_usage(workdir: str | Path | None) -> dict[str, int]:
    """Aggregate input/output/cache_read tokens from .cairn-pi-sessions/*.jsonl (best effort)."""
    totals = {"input_tokens": 0, "output_tokens": 0, "cache_read_tokens": 0}
    if not workdir:
        return totals
    sess_dir = Path(workdir).expanduser() / os.getenv("PI_SESSION_DIR", ".cairn-pi-sessions")
    if not sess_dir.is_dir():
        return totals
    try:
        files = sorted(sess_dir.glob("*.jsonl"))
    except OSError:
        return totals
    for jf in files:
        _sum_usage_from_jsonl(jf, totals)
    return totals


def build_budget_status_line(
    project: object,
    config: object,
    *,
    stats: dict[str, int] | None = None,
    workdir: str | Path | None = None,
    used_sessions: int = 0,
) -> str:
    proj = getattr(project, "project", project)
    runtime = getattr(config, "runtime", None)
    max_sessions = getattr(proj, "max_sessions", None)
    if max_sessions is None and runtime is not None:
        max_sessions = getattr(runtime, "default_max_sessions_per_project", 0)
    max_sess_str = str(max_sessions) if isinstance(max_sessions, int) and max_sessions > 0 else "∞"
    usage = stats if isinstance(stats, dict) else aggregate_project_token_usage(workdir)
    inp = int(usage.get("input_tokens") or 0)
    cache_read = int(usage.get("cache_read_tokens") or 0)
    denom = inp + cache_read
    cache_pct = int(round((cache_read * 100.0) / denom)) if denom > 0 else 0
    intents = getattr(project, "intents", ()) or ()
    open_cnt = sum(
        1
        for it in intents
        if getattr(it, "to", None) is None and getattr(it, "cancelled_at", None) is None
    )
    stage = "escalated" if getattr(proj, "escalated", False) else "normal"
    return (
        f"\n\n【预算态势】会话={used_sessions}/{max_sess_str} "
        f"| 累计Input={inp // 1000}k(缓存命中{cache_pct}%) "
        f"| 运行中Intent={open_cnt} | 阶段={stage}"
    )
