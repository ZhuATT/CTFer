from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import logging
import os
import time
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

import requests

from cairn.dispatcher.config import DispatchConfig, WorkerConfig
from cairn.dispatcher.flag_guard import classify_provider_error, classify_unhealthy_kind
from cairn.dispatcher.models import ReasonCheckpoint, RunningTask
from cairn.dispatcher.protocol.client import CairnClient
from cairn.dispatcher.runtime.cancellation import TaskCancellation
from cairn.dispatcher.runtime.executor_factory import create_executor
from cairn.dispatcher.runtime.executor_protocol import ExecutorProtocol
from cairn.dispatcher.runtime.startup_healthcheck import (
    StartupHealthcheckResult,
    format_failure_summary,
    run_startup_healthchecks,
)
from cairn.dispatcher.scheduler.worker_select import choose_worker
from cairn.dispatcher.tasks.bootstrap import run_bootstrap_task
from cairn.dispatcher.tasks.common import get_unconsumed_human_hints
from cairn.dispatcher.tasks.explore import run_explore_task
from cairn.dispatcher.tasks.reason import run_reason_task
from cairn.server.models import Intent, ProjectDetail, ProjectSummary

LOG = logging.getLogger(__name__)
UNHEALTHY_RETRY_AFTER_SECONDS = int(os.getenv("CAIRN_UNHEALTHY_COOLDOWN", "5"))
REJECTED_RETRY_AFTER_SECONDS = int(os.getenv("CAIRN_REJECTED_COOLDOWN", "5"))
CONSECUTIVE_FAIL_COOLDOWN_THRESHOLD = max(1, int(os.getenv("CAIRN_CONSECUTIVE_FAIL_COOLDOWN_THRESHOLD", "2")))
CONSECUTIVE_FAIL_COOLDOWN_SECONDS = int(os.getenv("CAIRN_CONSECUTIVE_FAIL_COOLDOWN_SECONDS", "120"))
UNHEALTHY_MAX_COOLDOWN_SECONDS = int(os.getenv("CAIRN_UNHEALTHY_MAX_COOLDOWN", "600"))
HARD_ERROR_CIRCUIT_THRESHOLD = max(1, int(os.getenv("CAIRN_HARD_ERROR_CIRCUIT_THRESHOLD", "1")))
WORKER_UNHEALTHY_MAX_STREAK = max(1, int(os.getenv("CAIRN_WORKER_UNHEALTHY_MAX_STREAK", "5")))
CIRCUIT_HALF_OPEN_SECONDS = int(os.getenv("CAIRN_CIRCUIT_HALF_OPEN_SECONDS", "1800"))
COOLDOWN_LADDER_SECONDS: tuple[int, ...] = (60, 300, 1800)
INTENT_UNHEALTHY_PAUSE_THRESHOLD = max(1, int(os.getenv("CAIRN_INTENT_UNHEALTHY_PAUSE_THRESHOLD", "6")))
BOOTSTRAP_INTENT_DESCRIPTION = "bootstrap"
BOOTSTRAP_INTENT_CREATOR = "dispatcher.bootstrap"
WORKER_PROBE_ENV_KEYS: tuple[str, ...] = (
    "PI_PROVIDER",
    "PI_MODEL",
    "PI_BASE_URL",
    "PI_API",
    "PI_API_KEY",
    "PI_THINKING",
    "PI_BIN",
    "ANTHROPIC_MODEL",
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_AUTH_TOKEN",
    "CODEX_MODEL",
    "CODEX_BASE_URL",
    "OPENAI_API_KEY",
)


@dataclass(slots=True)
class WorkerSelection:
    worker: WorkerConfig | None
    blocked_busy: list[str]
    blocked_unhealthy: list[str]
    blocked_rejected: list[str]
    blocked_task_type: list[str]
    blocked_disabled: list[str] = field(default_factory=list)
    blocked_provider_busy: list[str] = field(default_factory=list)


class DispatcherLoop:
    def __init__(self, config_path: Path):
        self.config_path = config_path
        self.config = DispatchConfig.load(config_path)
        self._config_sha256: str | None = self._read_config_digest()
        self._failed_config_sha256: str | None = None
        self.client = CairnClient(self.config.server)
        self.runtime_executor: ExecutorProtocol = create_executor(self.config)
        self._task_executor_capacity = max(8, self.config.runtime.max_workers)
        self.task_executor = ThreadPoolExecutor(max_workers=self._task_executor_capacity)
        self.cleanup_executor = ThreadPoolExecutor(max_workers=max(1, min(8, self.config.runtime.max_workers)))
        self.futures: dict[Future[str], RunningTask] = {}
        self.cleanup_futures: dict[Future[None], str] = {}
        self.reason_checkpoints: dict[str, ReasonCheckpoint] = {}
        self.runtime_project_ids: set[str] = set()
        self.worker_unhealthy_until: dict[str, float] = {}
        self._worker_last_probe_at: dict[str, float] = {}
        self.worker_rejected_until: dict[tuple[str, str, str], float] = {}
        self._consecutive_failures: dict[tuple[str, str, str], int] = {}
        self._worker_generations: dict[str, int] = {}
        self._future_worker_gen: dict[Future[str], int] = {}
        self._worker_unhealthy_streak: dict[str, int] = {}
        self._worker_circuit_open: dict[str, str] = {}
        self._worker_last_error_summary: dict[str, str] = {}
        self._disabled_workers: set[str] = {w.name for w in self.config.workers if not w.enabled}
        self._provider_unhealthy_until: dict[str, float] = {}
        self._handled_probe_requests: dict[str, str] = {}
        self._target_unhealthy_streak: dict[tuple[str, str], int] = {}
        self._log_state: dict[str, tuple[int, str, tuple[object, ...]]] = {}
        self._cleanup_pending: set[str] = set()
        self.project_cursor = 0
        self._settings_checked = False
        self._startup_healthchecks_checked = False

    def close(self) -> None:
        if self.futures:
            LOG.info(
                "dispatcher shutting down waiting_for_tasks=%s running_projects=%s",
                len(self.futures),
                sorted({task.project_id for task in self.futures.values()}),
            )
        self.task_executor.shutdown(wait=True)
        self.cleanup_executor.shutdown(wait=True)
        self.runtime_executor.close()
        self.client.close()

    def run(self, once: bool = False) -> None:
        try:
            self.run_startup_healthchecks()
            while True:
                try:
                    if not self._settings_checked:
                        self._validate_server_settings()
                        self._settings_checked = True
                    self._reap_futures()
                    self._reap_cleanup_futures()
                    self._maybe_reload_config()
                    self._sync_worker_controls()
                    summaries = self.client.list_projects()
                    self._initialize_reason_checkpoints(summaries)
                    self._refresh_runtime_projects(summaries)
                    self._cancel_inactive_tasks(summaries)
                    self._queue_context_cleanups(summaries)
                    self._dispatch_available(summaries)
                except requests.RequestException as exc:
                    if once:
                        raise
                    LOG.warning(
                        "dispatcher server request failed error=%s retry_in=%ss",
                        exc,
                        self.config.runtime.interval,
                    )
                    time.sleep(self.config.runtime.interval)
                    continue
                if once:
                    break
                time.sleep(self.config.runtime.interval)
        finally:
            self.close()

    def run_startup_healthchecks_only(self) -> None:
        try:
            self.run_startup_healthchecks(show_commands=True)
        finally:
            self.close()

    def run_startup_healthchecks(self, *, show_commands: bool = False) -> None:
        if self._startup_healthchecks_checked:
            return
        self._run_startup_healthchecks(show_commands=show_commands)
        self._startup_healthchecks_checked = True

    def _dispatch_available(self, summaries: list[ProjectSummary]) -> None:
        if len(self.futures) >= self.config.runtime.max_workers:
            self._log_changed(
                "dispatch/global",
                logging.INFO,
                "skip dispatch because max_workers reached running_tasks=%s",
                len(self.futures),
            )
            return
        active = [summary for summary in summaries if summary.status == "active"]
        if not active:
            self._log_changed("dispatch/global", logging.INFO, "skip dispatch because no active projects")
            return

        running_projects = self._ordered_projects(
            [summary for summary in active if summary.id in self.runtime_project_ids]
        )
        idle_projects = self._ordered_projects(
            [summary for summary in active if summary.id not in self.runtime_project_ids]
        )

        dispatched = True
        while dispatched and len(self.futures) < self.config.runtime.max_workers:
            dispatched = False
            for summary in running_projects:
                if self._try_dispatch_project(summary):
                    dispatched = True
                    if len(self.futures) >= self.config.runtime.max_workers:
                        return
            if dispatched:
                continue
            if self._running_project_count(active) >= self.config.runtime.max_running_projects:
                self._log_changed(
                    "dispatch/idle-limit",
                    logging.INFO,
                    "skip idle project dispatch because max_running_projects reached running_projects=%s",
                    self._running_project_count(active),
                )
                return
            for summary in idle_projects:
                if self._running_project_count(active) >= self.config.runtime.max_running_projects:
                    self._log_changed(
                        "dispatch/idle-limit",
                        logging.INFO,
                        "stop idle project dispatch because max_running_projects reached running_projects=%s",
                        self._running_project_count(active),
                    )
                    return
                if self._try_dispatch_project(summary):
                    dispatched = True
                    break

    def _ordered_projects(self, summaries: list[ProjectSummary]) -> list[ProjectSummary]:
        if not summaries:
            return []
        ids = [summary.id for summary in summaries]
        ids.sort()
        offset = self.project_cursor % len(ids)
        ordered_ids = ids[offset:] + ids[:offset]
        by_id = {summary.id: summary for summary in summaries}
        self.project_cursor += 1
        return [by_id[project_id] for project_id in ordered_ids]

    def _try_dispatch_project(self, summary: ProjectSummary) -> bool:
        skip_scope = f"project:{summary.id}:skip"
        context_name = self.runtime_executor.context_name(summary.id)
        if context_name in self._cleanup_pending:
            self._log_changed(
                f"{skip_scope}:cleanup_pending",
                logging.DEBUG,
                "skip project=%s because runtime cleanup is still pending context=%s",
                summary.id,
                context_name,
            )
            return False
        if self._project_running_task_count(summary.id) >= self.config.runtime.max_project_workers:
            self._log_changed(
                f"{skip_scope}:max_project_workers",
                logging.INFO,
                "skip project=%s because max_project_workers reached running_tasks=%s",
                summary.id,
                self._project_running_task_summary(summary.id),
            )
            return False

        project = self.client.get_project(summary.id)
        if project.project.status != "active":
            self._log_changed(
                f"{skip_scope}:status",
                logging.INFO,
                "skip project=%s because status=%s",
                summary.id,
                project.project.status,
            )
            return False
        if self._check_and_enforce_budget(project):
            return False
        if self._is_initial_project(project):
            if project.project.reason is not None:
                return False
            return self._dispatch_initial_project(project)
        running_intent_ids = self._project_running_explore_intents(summary.id)
        unclaimed_intents = [
            intent
            for intent in project.intents
            if intent.to is None
            and intent.cancelled_at is None
            and intent.approval_status != "pending"
            and intent.worker is None
            and intent.id not in running_intent_ids
            and not self._is_bootstrap_intent(intent)
        ]
        checkpoint = self.reason_checkpoints.get(summary.id)
        has_new_hint = checkpoint is not None and len(project.hints) > checkpoint.hint_count
        concluded_ids = {
            it.id
            for it in project.intents
            if getattr(it, "concluded_at", None) is not None or it.to is not None
        }
        finishing_explore_ids = running_intent_ids & concluded_ids
        if has_new_hint:
            if project.project.reason is not None:
                self._log_changed(
                    f"{skip_scope}:waiting_reason_for_hint",
                    logging.DEBUG,
                    "wait for running reason worker=%s to process new hint before dispatching unclaimed intents project=%s",
                    project.project.reason.worker,
                    summary.id,
                )
                return False
            if finishing_explore_ids:
                self._log_changed(
                    f"{skip_scope}:waiting_explore_exit",
                    logging.DEBUG,
                    "wait for concluded explore=%s to finish before dispatching reason project=%s",
                    sorted(finishing_explore_ids),
                    summary.id,
                )
                return False
            reason_trigger = self._reason_trigger(project)
            if reason_trigger is not None:
                export_yaml = self.client.export_project(summary.id)
                if self._dispatch_reason(project, export_yaml, reason_trigger):
                    return True
        if running_intent_ids and not unclaimed_intents:
            if getattr(self.config.runtime, "wait_running_explores_before_reason", True) and not has_new_hint:
                self._log_changed(
                    f"{skip_scope}:waiting_running_explores",
                    logging.DEBUG,
                    "skip reason project=%s waiting_running_explores=%s",
                    summary.id,
                    sorted(running_intent_ids),
                )
                return False
            self._log_changed(
                f"{skip_scope}:explore_running",
                logging.DEBUG,
                "skip explore project=%s because all unclaimed intents are already running locally intents=%s",
                summary.id,
                sorted(running_intent_ids),
            )
        if unclaimed_intents:
            if self._project_has_running_reason(summary.id):
                self._log_changed(
                    f"{skip_scope}:waiting_reason_exit",
                    logging.DEBUG,
                    "wait for running reason future to finish before dispatching explore project=%s",
                    summary.id,
                )
                return False
            if getattr(project.project, "focus_mode", False) and len(running_intent_ids) >= 1:
                self._log_changed(
                    f"{skip_scope}:focus_mode_serial",
                    logging.INFO,
                    "focus_mode active for project=%s; waiting for running explore=%s before dispatching next intent",
                    summary.id,
                    sorted(running_intent_ids),
                )
                return False
            newest = max(unclaimed_intents, key=lambda i: i.created_at)
            export_yaml = self.client.export_project(summary.id)
            return self._dispatch_explore(project, export_yaml, newest)
        if project.project.reason is not None:
            self._log_changed(
                f"{skip_scope}:reason_claimed",
                logging.DEBUG,
                "skip reason project=%s because reason is already claimed by %s",
                summary.id,
                project.project.reason.worker,
            )
            return False
        if finishing_explore_ids:
            self._log_changed(
                f"{skip_scope}:waiting_explore_exit",
                logging.DEBUG,
                "wait for concluded explore=%s to finish before dispatching reason project=%s",
                sorted(finishing_explore_ids),
                summary.id,
            )
            return False
        reason_trigger = self._reason_trigger(project)
        if reason_trigger is None:
            self._log_changed(
                f"{skip_scope}:graph_unchanged",
                logging.DEBUG,
                "skip reason project=%s because reason state unchanged facts=%s hints=%s open_intents=%s intents=%s",
                summary.id,
                len(project.facts),
                len(project.hints),
                self._project_open_intent_count(project),
                len(project.intents),
            )
            return False
        export_yaml = self.client.export_project(summary.id)
        return self._dispatch_reason(project, export_yaml, reason_trigger)

    def _dispatch_initial_project(self, project: ProjectDetail) -> bool:
        intent = self._get_bootstrap_intent(project)
        if intent is None:
            intent = self._create_bootstrap_intent(project.project.id)
            if intent is None:
                return False
        if self._project_has_running_bootstrap(project.project.id):
            self._log_changed(
                f"project:{project.project.id}:skip:bootstrap_running",
                logging.DEBUG,
                "skip bootstrap project=%s because bootstrap task is already running locally",
                project.project.id,
            )
            return False
        if intent.worker is not None:
            self._log_changed(
                f"project:{project.project.id}:skip:bootstrap_claimed",
                logging.DEBUG,
                "skip bootstrap project=%s because bootstrap intent=%s is already claimed by %s",
                project.project.id,
                intent.id,
                intent.worker,
            )
            return False
        return self._dispatch_bootstrap(project, intent)

    def _dispatch_reason(self, project: ProjectDetail, export_yaml: str, trigger: str) -> bool:
        selection = self._select_worker(project.project.id, "reason")
        worker = selection.worker
        if worker is None:
            self._log_changed(
                f"project:{project.project.id}:worker:reason",
                logging.INFO,
                "no worker available for reason project=%s blocked_busy=%s blocked_unhealthy=%s blocked_rejected=%s",
                project.project.id,
                selection.blocked_busy,
                selection.blocked_unhealthy,
                selection.blocked_rejected,
            )
            return False
        self._clear_log_state(f"project:{project.project.id}:worker:reason")
        claim = self.client.claim_reason(project.project.id, worker.name, trigger)
        if claim.status_code in (403, 409):
            level = logging.INFO if claim.status_code == 403 else logging.WARNING
            LOG.log(
                level,
                "reason claim failed project=%s worker=%s status=%s",
                project.project.id,
                worker.name,
                claim.status_code,
            )
            return False
        if not claim.ok:
            LOG.warning(
                "reason claim failed project=%s worker=%s status=%s",
                project.project.id,
                worker.name,
                claim.status_code,
            )
            return False
        try:
            future = self.task_executor.submit(
                run_reason_task,
                self.config,
                self.client,
                self.runtime_executor,
                project,
                export_yaml,
                worker,
                cancellation := TaskCancellation(),
                diagnostics=(diagnostics := {}),
            )
        except Exception:
            LOG.exception("failed to submit reason task project=%s worker=%s", project.project.id, worker.name)
            self._best_effort_release_reason(project.project.id, worker.name)
            return False
        self.futures[future] = RunningTask(
            project.project.id,
            "reason",
            worker.name,
            cancellation,
            intent_id=None,
            fact_count=len(project.facts),
            hint_count=len(project.hints),
            open_intent_count=self._project_open_intent_count(project),
            diagnostics=diagnostics,
        )
        self._future_worker_gen[future] = self._worker_generations.get(worker.name, 0)
        self.runtime_project_ids.add(project.project.id)
        self._clear_project_log_state(project.project.id)
        LOG.info("dispatched reason project=%s worker=%s trigger=%s", project.project.id, worker.name, trigger)
        return True

    def _dispatch_bootstrap(self, project: ProjectDetail, intent: Intent) -> bool:
        preferred_worker = project.project.preferred_bootstrap_worker
        selection = self._select_worker(
            project.project.id,
            "bootstrap",
            preferred_worker=preferred_worker,
        )
        worker = selection.worker
        if worker is None:
            self._log_changed(
                f"project:{project.project.id}:worker:bootstrap",
                logging.INFO,
                "no worker available for bootstrap project=%s intent=%s preferred_worker=%s blocked_busy=%s blocked_unhealthy=%s blocked_rejected=%s blocked_disabled=%s blocked_provider_busy=%s",
                project.project.id,
                intent.id,
                preferred_worker,
                selection.blocked_busy,
                selection.blocked_unhealthy,
                selection.blocked_rejected,
                selection.blocked_disabled,
                selection.blocked_provider_busy,
            )
            return False
        self._clear_log_state(f"project:{project.project.id}:worker:bootstrap")
        claim = self.client.heartbeat(project.project.id, intent.id, worker.name)
        if claim.status_code in (403, 409):
            level = logging.INFO if claim.status_code == 403 else logging.WARNING
            LOG.log(
                level,
                "bootstrap claim failed project=%s intent=%s worker=%s status=%s",
                project.project.id,
                intent.id,
                worker.name,
                claim.status_code,
            )
            return False
        if not claim.ok:
            LOG.warning(
                "bootstrap claim failed project=%s intent=%s worker=%s status=%s",
                project.project.id,
                intent.id,
                worker.name,
                claim.status_code,
            )
            return False
        try:
            future = self.task_executor.submit(
                run_bootstrap_task,
                self.config,
                self.client,
                self.runtime_executor,
                project,
                intent,
                worker,
                cancellation := TaskCancellation(),
                diagnostics=(diagnostics := {}),
            )
        except Exception:
            LOG.exception("failed to submit bootstrap task project=%s intent=%s worker=%s", project.project.id, intent.id, worker.name)
            self._best_effort_release(project.project.id, intent.id, worker.name)
            return False
        self.futures[future] = RunningTask(project.project.id, "bootstrap", worker.name, cancellation, intent_id=intent.id, fact_count=len(project.facts), hint_count=len(project.hints), diagnostics=diagnostics)
        self._future_worker_gen[future] = self._worker_generations.get(worker.name, 0)
        self.runtime_project_ids.add(project.project.id)
        self._clear_project_log_state(project.project.id)
        LOG.info("dispatched bootstrap project=%s intent=%s worker=%s", project.project.id, intent.id, worker.name)
        return True

    def _check_and_enforce_budget(self, project: ProjectDetail) -> bool:
        proj = project.project
        running_cnt = self._project_running_task_count(proj.id)

        # 9.0.2: enforce max_input_tokens budget when configured (> 0)
        token_limit = getattr(proj, "max_input_tokens", None)
        if not isinstance(token_limit, int) or token_limit <= 0:
            token_limit = getattr(self.config.runtime, "default_max_input_tokens_per_project", 0)
        if isinstance(token_limit, int) and token_limit > 0:
            try:
                from cairn.dispatcher.tasks.common import aggregate_project_token_usage
                workdir = getattr(proj, "workdir", None)
                usage = aggregate_project_token_usage(workdir)
                used_input_tokens = int(usage.get("input_tokens") or 0)
                if used_input_tokens >= token_limit:
                    if running_cnt == 0:
                        self.client.stop_project(
                            proj.id,
                            pause_reason=f"budget_reached: 已达累计 Input Token 上限 ({used_input_tokens}/{token_limit})，已自动暂停保现场。",
                        )
                    return True
            except Exception:
                LOG.debug("token budget check failed project=%s", proj.id, exc_info=True)

        limit = proj.max_sessions if proj.max_sessions is not None else self.config.runtime.default_max_sessions_per_project
        if not isinstance(limit, int) or limit <= 0 or not hasattr(self.client, "list_executions"):
            return False
        execs = self.client.list_executions(proj.id, limit=500)
        valid_phases = ("bootstrap", "bootstrap_execute", "explore_execute", "reason_execute")
        used_execs = sum(
            1
            for rec in execs
            if isinstance(rec, dict)
            and rec.get("phase") in valid_phases
            and rec.get("status") != "unhealthy"
        )
        used_sessions = used_execs + running_cnt
        if used_sessions < limit:
            return False
        if running_cnt == 0:
            self.client.stop_project(
                proj.id,
                pause_reason=f"budget_reached: 已达单题会话上限 ({used_sessions}/{limit})，已自动暂停保现场。如需继续请提高上限后点 Resume。",
            )
        return True

    def _should_escalate_explore(self, project: ProjectDetail, intent: Intent) -> bool:
        if getattr(project.project, "escalated", False):
            return True
        if intent.description.lstrip().startswith("[STRONG]"):
            return True
        if not hasattr(self.client, "list_executions"):
            return False
        execs = self.client.list_executions(project.project.id, limit=200)
        valid_explores = [
            rec
            for rec in execs
            if isinstance(rec, dict)
            and rec.get("phase") == "explore_execute"
            and rec.get("status") not in ("unhealthy", "rejected")
        ]
        if not valid_explores:
            return False
        if any(rec.get("finished_at") or rec.get("started_at") for rec in valid_explores):
            valid_explores = sorted(
                valid_explores,
                key=lambda rec: str(rec.get("finished_at") or rec.get("started_at") or ""),
                reverse=True,
            )
        if valid_explores[0].get("status") == "timed_out":
            return True
        threshold = getattr(self.config.runtime, "auto_escalate_after_explores", 0)
        if isinstance(threshold, int) and threshold > 0 and len(valid_explores) >= threshold:
            if all(rec.get("status") in ("failed", "timed_out") for rec in valid_explores[:threshold]):
                return True
        return False

    def _dispatch_explore(self, project: ProjectDetail, export_yaml: str, intent: Intent) -> bool:
        prefer_strong = self._should_escalate_explore(project, intent)
        selection = self._select_worker(project.project.id, "explore", prefer_strong=prefer_strong)
        worker = selection.worker
        if worker is None:
            self._log_changed(
                f"project:{project.project.id}:worker:explore",
                logging.INFO,
                "no worker available for explore project=%s intent=%s blocked_busy=%s blocked_unhealthy=%s blocked_rejected=%s",
                project.project.id,
                intent.id,
                selection.blocked_busy,
                selection.blocked_unhealthy,
                selection.blocked_rejected,
            )
            return False
        self._clear_log_state(f"project:{project.project.id}:worker:explore")
        claim = self.client.heartbeat(project.project.id, intent.id, worker.name)
        if claim.status_code in (403, 409):
            level = logging.INFO if claim.status_code == 403 else logging.WARNING
            LOG.log(
                level,
                "explore claim failed project=%s intent=%s worker=%s status=%s",
                project.project.id,
                intent.id,
                worker.name,
                claim.status_code,
            )
            return False
        if not claim.ok:
            LOG.warning(
                "explore claim failed project=%s intent=%s worker=%s status=%s",
                project.project.id,
                intent.id,
                worker.name,
                claim.status_code,
            )
            return False
        try:
            future = self.task_executor.submit(
                run_explore_task,
                self.config,
                self.client,
                self.runtime_executor,
                project,
                export_yaml,
                intent,
                worker,
                cancellation := TaskCancellation(),
                diagnostics=(diagnostics := {}),
                escalated=prefer_strong,
            )
        except Exception:
            LOG.exception("failed to submit explore task project=%s intent=%s worker=%s", project.project.id, intent.id, worker.name)
            self._best_effort_release(project.project.id, intent.id, worker.name)
            return False
        self.futures[future] = RunningTask(project.project.id, "explore", worker.name, cancellation, intent_id=intent.id, diagnostics=diagnostics)
        self._future_worker_gen[future] = self._worker_generations.get(worker.name, 0)
        self.runtime_project_ids.add(project.project.id)
        self._clear_project_log_state(project.project.id)
        LOG.info("dispatched explore project=%s intent=%s worker=%s", project.project.id, intent.id, worker.name)
        return True

    def _select_worker(self, project_id: str, task_type: str, *, prefer_strong: bool = False, preferred_worker: str | None = None) -> WorkerSelection:
        now = time.time()
        candidates: list[WorkerConfig] = []
        blocked_busy: list[str] = []
        blocked_unhealthy: list[str] = []
        blocked_rejected: list[str] = []
        blocked_task_type: list[str] = []
        blocked_disabled: list[str] = []
        blocked_provider_busy: list[str] = []
        running_counts = self._worker_counts()
        provider_counts = self._provider_counts()
        for worker in self.config.workers:
            if preferred_worker and worker.name != preferred_worker:
                continue
            if task_type not in worker.task_types:
                blocked_task_type.append(worker.name)
                continue
            if worker.name in self._disabled_workers:
                blocked_disabled.append(worker.name)
                continue
            running = running_counts.get(worker.name, 0)
            if running >= worker.max_running:
                blocked_busy.append(f"{worker.name}({running}/{worker.max_running})")
                continue
            group = worker.resolved_provider_group()
            provider_limit = self._provider_limit(group)
            provider_running = provider_counts.get(group, 0)
            if provider_limit > 0 and provider_running >= provider_limit:
                blocked_provider_busy.append(f"{worker.name}({group}:{provider_running}/{provider_limit})")
                continue
            if worker.name in self._worker_circuit_open:
                blocked_unhealthy.append(f"{worker.name}(circuit-open)")
                continue
            unhealthy_until = self.worker_unhealthy_until.get(worker.name, 0)
            if unhealthy_until > 0 and unhealthy_until <= now:
                # 9.0.4: cooldown expired — run debounced real inference healthcheck before restoring
                if not self._probe_cooled_down_worker(worker, now):
                    blocked_unhealthy.append(f"{worker.name}(probe-pending)")
                    continue
            if unhealthy_until > now:
                blocked_unhealthy.append(f"{worker.name}({unhealthy_until - now:.1f}s)")
                continue
            provider_unhealthy_until = self._provider_unhealthy_until.get(group, 0)
            if provider_unhealthy_until > now:
                blocked_unhealthy.append(f"{worker.name}({group}:{provider_unhealthy_until - now:.1f}s)")
                continue
            rejected_until = self.worker_rejected_until.get((project_id, task_type, worker.name), 0)
            if rejected_until > now:
                blocked_rejected.append(f"{worker.name}({rejected_until - now:.1f}s)")
                continue
            candidates.append(worker)
        if not candidates:
            LOG.debug(
                "worker selection project=%s task=%s preferred_worker=%s no candidates blocked_busy=%s blocked_provider_busy=%s blocked_disabled=%s blocked_unhealthy=%s blocked_rejected=%s blocked_task_type=%s",
                project_id,
                task_type,
                preferred_worker,
                blocked_busy,
                blocked_provider_busy,
                blocked_disabled,
                blocked_unhealthy,
                blocked_rejected,
                blocked_task_type,
            )
            return WorkerSelection(
                worker=None,
                blocked_busy=blocked_busy,
                blocked_unhealthy=blocked_unhealthy,
                blocked_rejected=blocked_rejected,
                blocked_task_type=blocked_task_type,
                blocked_disabled=blocked_disabled,
                blocked_provider_busy=blocked_provider_busy,
            )
        if task_type == "explore" and len(candidates) > 1:
            if prefer_strong:
                strong_cands = [w for w in candidates if getattr(w, "tier", "standard") == "strong"]
                if strong_cands:
                    candidates = strong_cands
            else:
                std_cands = [w for w in candidates if getattr(w, "tier", "standard") != "strong"]
                if std_cands:
                    candidates = std_cands
        ordered = choose_worker(candidates, running_counts, provider_counts)
        LOG.debug(
            "worker selection project=%s task=%s candidates=%s blocked_busy=%s blocked_provider_busy=%s blocked_disabled=%s blocked_unhealthy=%s blocked_rejected=%s blocked_task_type=%s chosen=%s",
            project_id,
            task_type,
            [f"{worker.name}({running_counts.get(worker.name, 0)}/{worker.max_running},p{worker.priority})" for worker in candidates],
            blocked_busy,
            blocked_provider_busy,
            blocked_disabled,
            blocked_unhealthy,
            blocked_rejected,
            blocked_task_type,
            ordered[0].name if ordered else None,
        )
        return WorkerSelection(
            worker=ordered[0] if ordered else None,
            blocked_busy=blocked_busy,
            blocked_unhealthy=blocked_unhealthy,
            blocked_rejected=blocked_rejected,
            blocked_task_type=blocked_task_type,
            blocked_disabled=blocked_disabled,
            blocked_provider_busy=blocked_provider_busy,
        )

    def _worker_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for task in self.futures.values():
            counts[task.worker_name] = counts.get(task.worker_name, 0) + 1
        return counts

    def _worker_provider_group(self, worker_name: str) -> str | None:
        for w in self.config.workers:
            if w.name == worker_name:
                return w.resolved_provider_group()
        return None

    def _provider_counts(self) -> dict[str, int]:
        group_by_worker = {w.name: w.resolved_provider_group() for w in self.config.workers}
        counts: dict[str, int] = {}
        for task in self.futures.values():
            group = group_by_worker.get(task.worker_name)
            if group:
                counts[group] = counts.get(group, 0) + 1
        return counts

    def _provider_limit(self, group: str) -> int:
        if group in self.config.runtime.provider_max_running:
            return self.config.runtime.provider_max_running[group]
        return self.config.runtime.default_provider_max_running

    def _project_running_task_count(self, project_id: str) -> int:
        return sum(1 for task in self.futures.values() if task.project_id == project_id)

    def _project_running_task_summary(self, project_id: str) -> list[str]:
        summary: list[str] = []
        for task in self.futures.values():
            if task.project_id != project_id:
                continue
            if task.intent_id is None:
                summary.append(f"{task.task_type}:{task.worker_name}")
            else:
                summary.append(f"{task.task_type}:{task.worker_name}:{task.intent_id}")
        summary.sort()
        return summary

    def _project_has_running_bootstrap(self, project_id: str) -> bool:
        return any(task.project_id == project_id and task.task_type == "bootstrap" for task in self.futures.values())

    def _project_has_running_reason(self, project_id: str) -> bool:
        return any(task.project_id == project_id and task.task_type == "reason" for task in self.futures.values())

    def _project_running_explore_intents(self, project_id: str) -> set[str]:
        return {
            task.intent_id
            for task in self.futures.values()
            if task.project_id == project_id and task.task_type == "explore" and task.intent_id is not None
        }

    def _running_project_count(self, summaries: list[ProjectSummary]) -> int:
        active_ids = {summary.id for summary in summaries if summary.status == "active"}
        return len(self.runtime_project_ids & active_ids)

    def _project_open_intent_count(self, project: ProjectDetail) -> int:
        return sum(1 for intent in project.intents if intent.to is None and intent.cancelled_at is None)

    def _is_bootstrap_intent(self, intent: Intent) -> bool:
        return (
            intent.description == BOOTSTRAP_INTENT_DESCRIPTION
            and intent.creator == BOOTSTRAP_INTENT_CREATOR
            and intent.from_ == ["origin"]
            and intent.to is None
            and intent.cancelled_at is None
        )

    def _get_bootstrap_intent(self, project: ProjectDetail) -> Intent | None:
        intents = [intent for intent in project.intents if self._is_bootstrap_intent(intent)]
        if not intents:
            return None
        if len(intents) > 1:
            LOG.warning("project has multiple bootstrap intents project=%s intents=%s", project.project.id, [intent.id for intent in intents])
        intents.sort(key=lambda intent: (intent.worker is not None, intent.created_at, intent.id))
        return intents[0]

    def _is_initial_project(self, project: ProjectDetail) -> bool:
        fact_ids = {fact.id for fact in project.facts}
        if fact_ids != {"origin", "goal"} or len(project.facts) != 2:
            return False
        if not project.intents:
            return True
        return all(self._is_bootstrap_intent(intent) for intent in project.intents)

    def _create_bootstrap_intent(self, project_id: str) -> Intent | None:
        response = self.client.create_intent(
            project_id,
            ["origin"],
            BOOTSTRAP_INTENT_DESCRIPTION,
            BOOTSTRAP_INTENT_CREATOR,
        )
        if response.status_code == 403:
            LOG.info("project became inactive before bootstrap intent create project=%s", project_id)
            return None
        if not response.ok:
            LOG.warning(
                "bootstrap intent write failed project=%s status=%s body=%s",
                project_id,
                response.status_code,
                response.text,
            )
            return None
        if not isinstance(response.data, dict):
            LOG.warning("bootstrap intent create returned empty body project=%s", project_id)
            return None
        intent = Intent.model_validate(response.data)
        LOG.info("created bootstrap intent project=%s intent=%s", project_id, intent.id)
        return intent

    def _reason_trigger(self, project: ProjectDetail) -> str | None:
        open_intent_count = self._project_open_intent_count(project)
        checkpoint = self.reason_checkpoints.get(project.project.id)
        if checkpoint is None:
            return "initial"
        changes: list[str] = []
        if len(project.facts) > checkpoint.fact_count:
            changes.append(f"facts:{checkpoint.fact_count}->{len(project.facts)}")
        if len(project.hints) > checkpoint.hint_count:
            changes.append(f"hints:{checkpoint.hint_count}->{len(project.hints)}")
        if checkpoint.open_intent_count > 0 and open_intent_count == 0:
            changes.append(f"open_intents:{checkpoint.open_intent_count}->0")
        if not changes:
            return None
        return ",".join(changes)

    def _reap_futures(self) -> None:
        done = [future for future in self.futures if future.done()]
        for future in done:
            task = self.futures.pop(future)
            current_gen = self._worker_generations.get(task.worker_name, 0)
            task_gen = self._future_worker_gen.pop(future, current_gen)
            stale_worker_result = task_gen < current_gen
            try:
                raw_outcome = future.result()
                infra_pause_reason: str | None = None
                if (
                    isinstance(raw_outcome, tuple)
                    and len(raw_outcome) == 2
                    and raw_outcome[0] == "infra_blocked"
                ):
                    outcome = "infra_blocked"
                    infra_pause_reason = str(raw_outcome[1] or "").strip() or "infra_blocked"
                else:
                    outcome = raw_outcome
                if outcome == "cancelled":
                    LOG.info(
                        "task cancelled project=%s task=%s worker=%s",
                        task.project_id,
                        task.task_type,
                        task.worker_name,
                    )
                elif outcome != "success":
                    LOG.warning(
                        "task finished project=%s task=%s worker=%s outcome=%s",
                        task.project_id,
                        task.task_type,
                        task.worker_name,
                        outcome,
                    )
                self._clear_project_log_state(task.project_id)
                if stale_worker_result:
                    LOG.info(
                        "ignoring stale worker status outcome=%s from pre-reload task project=%s task=%s worker=%s",
                        outcome,
                        task.project_id,
                        task.task_type,
                        task.worker_name,
                    )
                else:
                    target_key = (task.project_id, task.intent_id or task.task_type)
                    if outcome == "unhealthy":
                        err_kind = task.diagnostics.get("error_kind", "transient")
                        err_summary = task.diagnostics.get("error_summary", "")
                        if err_summary:
                            self._worker_last_error_summary[task.worker_name] = err_summary
                        streak = self._worker_unhealthy_streak.get(task.worker_name, 0) + 1
                        self._worker_unhealthy_streak[task.worker_name] = streak
                        hard_threshold = max(1, int(os.getenv("CAIRN_HARD_ERROR_CIRCUIT_THRESHOLD", str(HARD_ERROR_CIRCUIT_THRESHOLD))))
                        max_streak = max(1, int(os.getenv("CAIRN_WORKER_UNHEALTHY_MAX_STREAK", str(WORKER_UNHEALTHY_MAX_STREAK))))
                        half_open_seconds = int(os.getenv("CAIRN_CIRCUIT_HALF_OPEN_SECONDS", str(CIRCUIT_HALF_OPEN_SECONDS)))
                        max_cooldown = int(os.getenv("CAIRN_UNHEALTHY_MAX_COOLDOWN", str(UNHEALTHY_MAX_COOLDOWN_SECONDS)))
                        if err_kind == "config_error" and streak >= hard_threshold:
                            reason_msg = err_summary or "PROVIDER_CONFIG_ERROR"
                            self._worker_circuit_open[task.worker_name] = reason_msg
                            self.worker_unhealthy_until.pop(task.worker_name, None)
                            LOG.error("[WORKER_CIRCUIT_OPEN] worker=%s kind=config_error streak=%s reason=%s", task.worker_name, streak, reason_msg)
                            if hasattr(self.client, "report_worker_status"):
                                self.client.report_worker_status(task.worker_name, "unhealthy", phase=task.task_type, error_summary=f"[CIRCUIT_OPEN] {reason_msg}", cooldown_until=None)
                        else:
                            # 9.0.4: stepped cooldown ladder 60s -> 300s -> 1800s for provider_blocked / transient
                            ladder_idx = min(max(0, streak - 1), len(COOLDOWN_LADDER_SECONDS) - 1)
                            retry_after_seconds = COOLDOWN_LADDER_SECONDS[ladder_idx]
                            self.worker_unhealthy_until[task.worker_name] = time.time() + retry_after_seconds
                            if streak >= max_streak:
                                LOG.warning("[WORKER_CIRCUIT_HALF_OPEN] worker=%s kind=%s streak=%s retry_after=%.0fs", task.worker_name, err_kind, streak, retry_after_seconds)
                                if hasattr(self.client, "report_worker_status"):
                                    cooldown_iso = (datetime.now(timezone.utc) + timedelta(seconds=retry_after_seconds)).isoformat()
                                    self.client.report_worker_status(task.worker_name, "unhealthy", phase=task.task_type, error_summary=f"[CIRCUIT_HALF_OPEN streak={streak}] {err_summary}".strip(), cooldown_until=cooldown_iso)
                            if err_kind == "provider_blocked":
                                group = self._worker_provider_group(task.worker_name)
                                if group:
                                    group_cooldown = min(60, max(30, retry_after_seconds))
                                    self._provider_unhealthy_until[group] = max(
                                        self._provider_unhealthy_until.get(group, 0.0),
                                        time.time() + group_cooldown,
                                    )
                                    LOG.warning(
                                        "[PROVIDER_COOLDOWN] provider_group=%s worker=%s cooldown=%.0fs",
                                        group,
                                        task.worker_name,
                                        group_cooldown,
                                    )
                            LOG.info("worker marked unhealthy worker=%s kind=%s streak=%s retry_after=%.0fs", task.worker_name, err_kind, streak, retry_after_seconds)
                            if hasattr(self.client, "report_worker_status"):
                                cooldown_iso = (datetime.now(timezone.utc) + timedelta(seconds=retry_after_seconds)).isoformat()
                                self.client.report_worker_status(task.worker_name, "unhealthy", phase=task.task_type, cooldown_until=cooldown_iso)
                        self._target_unhealthy_streak[target_key] = self._target_unhealthy_streak.get(target_key, 0) + 1
                        self._maybe_pause_project_on_unhealthy(task, target_key)
                    elif outcome == "success":
                        self.worker_unhealthy_until.pop(task.worker_name, None)
                        self._worker_unhealthy_streak.pop(task.worker_name, None)
                        self._worker_circuit_open.pop(task.worker_name, None)
                        self._worker_last_error_summary.pop(task.worker_name, None)
                        group = self._worker_provider_group(task.worker_name)
                        if group:
                            self._provider_unhealthy_until.pop(group, None)
                        self._target_unhealthy_streak.pop(target_key, None)
                    rejection_key = (task.project_id, task.task_type, task.worker_name)
                    if outcome == "rejected":
                        self._consecutive_failures.pop(rejection_key, None)
                        retry_after_seconds = REJECTED_RETRY_AFTER_SECONDS
                        self.worker_rejected_until[rejection_key] = time.time() + retry_after_seconds
                        LOG.info(
                            "worker marked rejected project=%s task=%s worker=%s retry_after=%.0fs",
                            task.project_id,
                            task.task_type,
                            task.worker_name,
                            retry_after_seconds,
                        )
                        if hasattr(self.client, "report_worker_status"):
                            cooldown_iso = (
                                datetime.now(timezone.utc) + timedelta(seconds=retry_after_seconds)
                            ).isoformat()
                            self.client.report_worker_status(
                                task.worker_name,
                                "rejected",
                                phase=task.task_type,
                                cooldown_until=cooldown_iso,
                            )
                    elif outcome == "failed":
                        fail_count = self._consecutive_failures.get(rejection_key, 0) + 1
                        threshold = max(
                            1,
                            int(os.getenv("CAIRN_CONSECUTIVE_FAIL_COOLDOWN_THRESHOLD", str(CONSECUTIVE_FAIL_COOLDOWN_THRESHOLD))),
                        )
                        if fail_count >= threshold:
                            cooldown_seconds = int(
                                os.getenv("CAIRN_CONSECUTIVE_FAIL_COOLDOWN_SECONDS", str(CONSECUTIVE_FAIL_COOLDOWN_SECONDS))
                            )
                            self.worker_rejected_until[rejection_key] = time.time() + cooldown_seconds
                            self._consecutive_failures.pop(rejection_key, None)
                            LOG.warning(
                                "[CONSECUTIVE_FAIL_COOLDOWN] project=%s task=%s worker=%s failures=%s cooldown=%.0fs",
                                task.project_id,
                                task.task_type,
                                task.worker_name,
                                fail_count,
                                cooldown_seconds,
                            )
                        else:
                            self._consecutive_failures[rejection_key] = fail_count
                    else:
                        self._consecutive_failures.pop(rejection_key, None)
                        self.worker_rejected_until.pop(rejection_key, None)
                    if outcome == "success" and hasattr(self.client, "report_worker_status"):
                        self.client.report_worker_status(
                            task.worker_name,
                            "healthy",
                            phase=task.task_type,
                            error_summary="",
                            cooldown_until=None,
                        )
                if outcome == "infra_blocked" and task.task_type in ("reason", "bootstrap"):
                    try:
                        latest = self.client.get_project(task.project_id)
                        pending_human_hints = get_unconsumed_human_hints(latest)
                        if (
                            latest.project.status == "stopped"
                            and str(getattr(latest.project, "pause_reason", "") or "").strip().lower().startswith("infra_blocked")
                        ):
                            pass
                        elif (
                            latest.project.status == "active"
                            and len(latest.facts) == task.fact_count
                            and len(latest.hints) == task.hint_count
                            and not pending_human_hints
                        ):
                            self.client.stop_project(task.project_id, pause_reason=infra_pause_reason)
                            LOG.warning(
                                "auto-stopped infra_blocked project=%s reason=%s",
                                task.project_id,
                                infra_pause_reason,
                            )
                        elif pending_human_hints:
                            LOG.warning(
                                "ignoring infra_blocked with pending human hints project=%s pending_hints=%s",
                                task.project_id,
                                [h.id for h in pending_human_hints],
                            )
                        else:
                            LOG.info(
                                "ignoring stale infra_blocked project=%s status=%s facts=%s->%s hints=%s->%s",
                                task.project_id,
                                latest.project.status,
                                task.fact_count,
                                len(latest.facts),
                                task.hint_count,
                                len(latest.hints),
                            )
                    except Exception:
                        LOG.exception("failed to handle infra_blocked project=%s", task.project_id)
                if outcome == "success" and task.task_type == "reason":
                    assert task.fact_count is not None
                    assert task.hint_count is not None
                    assert task.open_intent_count is not None
                    self.reason_checkpoints[task.project_id] = ReasonCheckpoint(
                        fact_count=task.fact_count,
                        hint_count=task.hint_count,
                        open_intent_count=task.open_intent_count,
                    )
                    LOG.debug(
                        "reason checkpoint updated project=%s facts=%s hints=%s open_intents=%s",
                        task.project_id,
                        task.fact_count,
                        task.hint_count,
                        task.open_intent_count,
                    )
            except Exception:
                LOG.exception("task crashed project=%s task=%s worker=%s", task.project_id, task.task_type, task.worker_name)

    def _cleanup_completed_contexts(self, summaries: list[ProjectSummary]) -> None:
        for summary in summaries:
            if summary.status != "completed":
                continue
            context_name = self.runtime_executor.context_name(summary.id)
            if context_name in self._cleanup_pending:
                continue
            if not self.runtime_executor.needs_completed_cleanup(summary.id):
                continue
            future = self.cleanup_executor.submit(self.runtime_executor.cleanup_completed, summary.id)
            self.cleanup_futures[future] = context_name
            self._cleanup_pending.add(context_name)

    def _cleanup_stopped_contexts(self, summaries: list[ProjectSummary]) -> None:
        for summary in summaries:
            if summary.status != "stopped":
                continue
            if getattr(summary, "pause_reason", None):
                continue
            context_name = self.runtime_executor.context_name(summary.id)
            if context_name in self._cleanup_pending:
                continue
            if not self.runtime_executor.needs_stopped_cleanup(summary.id):
                continue
            future = self.cleanup_executor.submit(self.runtime_executor.cleanup_stopped, summary.id)
            self.cleanup_futures[future] = context_name
            self._cleanup_pending.add(context_name)

    def _queue_context_cleanups(self, summaries: list[ProjectSummary]) -> None:
        self._cleanup_completed_contexts(summaries)
        self._cleanup_stopped_contexts(summaries)
        expected = {self.runtime_executor.context_name(summary.id) for summary in summaries}
        for name in self.runtime_executor.managed_context_names():
            if name in expected or name in self._cleanup_pending:
                continue
            if not self.runtime_executor.needs_orphan_cleanup(name):
                continue
            future = self.cleanup_executor.submit(self.runtime_executor.cleanup_orphan, name)
            self.cleanup_futures[future] = name
            self._cleanup_pending.add(name)

    def _reap_cleanup_futures(self) -> None:
        done = [future for future in self.cleanup_futures if future.done()]
        for future in done:
            name = self.cleanup_futures.pop(future)
            self._cleanup_pending.discard(name)
            try:
                future.result()
            except Exception:
                LOG.exception("context cleanup failed context=%s", name)

    def _refresh_runtime_projects(self, summaries: list[ProjectSummary]) -> None:
        active_ids = {summary.id for summary in summaries if summary.status == "active"}
        self.runtime_project_ids.intersection_update(active_ids)

    def _cancel_inactive_tasks(self, summaries: list[ProjectSummary]) -> None:
        status_by_project = {summary.id: summary.status for summary in summaries}
        project_cache: dict[str, ProjectDetail] = {}
        for task in self.futures.values():
            status = status_by_project.get(task.project_id, "deleted")
            if status != "active" and task.cancellation.cancel(status):
                LOG.info(
                    "cancelling running task for inactive project project=%s task=%s worker=%s status=%s",
                    task.project_id,
                    task.task_type,
                    task.worker_name,
                    status,
                )
                continue
            if status == "active" and task.intent_id and task.task_type in ("explore", "bootstrap"):
                try:
                    proj = project_cache.get(task.project_id)
                    if proj is None:
                        proj = self.client.get_project(task.project_id)
                        project_cache[task.project_id] = proj
                    target_intent = next((i for i in proj.intents if i.id == task.intent_id), None)
                    if target_intent is not None and target_intent.cancelled_at is not None:
                        if task.cancellation.cancel("intent_cancelled"):
                            LOG.info(
                                "cancelling running task for cancelled intent project=%s intent=%s task=%s worker=%s",
                                task.project_id,
                                task.intent_id,
                                task.task_type,
                                task.worker_name,
                            )
                except Exception:
                    LOG.debug("check cancelled intent failed project=%s intent=%s", task.project_id, task.intent_id, exc_info=True)

    def _initialize_reason_checkpoints(self, summaries: list[ProjectSummary]) -> None:
        for summary in summaries:
            if summary.status != "active":
                continue
            if summary.id in self.reason_checkpoints:
                continue
            open_intent_count = summary.working_intent_count + summary.unclaimed_intent_count
            if open_intent_count == 0:
                continue
            self.reason_checkpoints[summary.id] = ReasonCheckpoint(
                fact_count=summary.fact_count,
                hint_count=summary.hint_count,
                open_intent_count=open_intent_count,
            )
            LOG.debug(
                "reason checkpoint initialized project=%s facts=%s hints=%s open_intents=%s",
                summary.id,
                summary.fact_count,
                summary.hint_count,
                open_intent_count,
            )

    def _best_effort_release(self, project_id: str, intent_id: str, worker_name: str) -> None:
        response = self.client.release(project_id, intent_id, worker_name)
        if not response.ok and response.status_code not in (403, 409):
            LOG.warning("release failed project=%s intent=%s worker=%s status=%s", project_id, intent_id, worker_name, response.status_code)

    def _best_effort_release_reason(self, project_id: str, worker_name: str) -> None:
        response = self.client.release_reason(project_id, worker_name)
        if not response.ok and response.status_code not in (403, 409):
            LOG.warning("reason release failed project=%s worker=%s status=%s", project_id, worker_name, response.status_code)

    def _log_changed(self, scope: str, level: int, message: str, *args: object) -> None:
        state = (level, message, args)
        if self._log_state.get(scope) == state:
            return
        self._log_state[scope] = state
        LOG.log(level, message, *args)

    def _clear_log_state(self, scope: str) -> None:
        self._log_state.pop(scope, None)

    def _clear_project_log_state(self, project_id: str) -> None:
        prefix = f"project:{project_id}:"
        for scope in list(self._log_state):
            if scope.startswith(prefix):
                self._log_state.pop(scope, None)

    def _validate_server_settings(self) -> None:
        settings = self.client.get_settings()
        interval = self.config.runtime.interval
        for name, value in (("intent_timeout", settings.intent_timeout), ("reason_timeout", settings.reason_timeout)):
            if value <= interval:
                raise RuntimeError(
                    f"server {name}={value}s must be greater than dispatcher interval={interval}s"
                )
            if value < interval * 2:
                LOG.warning(
                    "server %s is tight %s=%ss interval=%ss; heartbeat slack is only %ss",
                    name,
                    name,
                    value,
                    interval,
                    value - interval,
                )
                continue
            LOG.info(
                "server setting validated %s=%ss interval=%ss",
                name,
                value,
                interval,
            )

    def _read_config_digest(self) -> str | None:
        try:
            return hashlib.sha256(self.config_path.read_bytes()).hexdigest()
        except OSError:
            return None

    @staticmethod
    def _worker_probe_signature(worker: WorkerConfig) -> tuple[str, tuple[tuple[str, str], ...]]:
        return (
            worker.type,
            tuple((key, worker.env.get(key, "")) for key in WORKER_PROBE_ENV_KEYS),
        )

    def _is_worker_circuit_exhausted(self, worker_name: str, max_streak: int) -> bool:
        if worker_name in self._worker_circuit_open:
            return True
        return self._worker_unhealthy_streak.get(worker_name, 0) >= max_streak


    def _probe_cooled_down_worker(self, worker: WorkerConfig, now: float) -> bool:
        """Probe a cooled-down worker using PiDriver._build_model_healthcheck with 30s debounce."""
        last_probe = self._worker_last_probe_at.get(worker.name, 0.0)
        if last_probe > 0 and (now - last_probe) < 30.0:
            return False
        self._worker_last_probe_at[worker.name] = now
        if getattr(worker, "type", "") != "pi":
            self.worker_unhealthy_until.pop(worker.name, None)
            self._worker_unhealthy_streak.pop(worker.name, None)
            return True
        try:
            import subprocess
            from cairn.dispatcher.workers.adapters.pi import PiDriver
            driver = PiDriver()
            if not hasattr(driver, "_build_model_healthcheck"):
                self.worker_unhealthy_until.pop(worker.name, None)
                self._worker_unhealthy_streak.pop(worker.name, None)
                return True
            argv = driver._build_model_healthcheck(worker)
            timeout_s = min(10, max(5, int(getattr(self.config.runtime, "healthcheck_timeout", 10) or 10)))
            env = {**os.environ, **(worker.env or {})}
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout_s, env=env)
            if proc.returncode == 0:
                self.worker_unhealthy_until.pop(worker.name, None)
                self._worker_unhealthy_streak.pop(worker.name, None)
                self._worker_last_error_summary.pop(worker.name, None)
                group = self._worker_provider_group(worker.name)
                if group:
                    self._provider_unhealthy_until.pop(group, None)
                LOG.info("[WORKER_PROBE_RECOVERED] worker=%s", worker.name)
                return True
            LOG.warning("[WORKER_PROBE_FAILED] worker=%s rc=%s", worker.name, proc.returncode)
            self.worker_unhealthy_until[worker.name] = now + 60.0
            return False
        except Exception as exc:
            LOG.warning("[WORKER_PROBE_ERROR] worker=%s err=%s", worker.name, exc)
            self.worker_unhealthy_until[worker.name] = now + 60.0
            return False

    def _maybe_pause_project_on_unhealthy(self, task: RunningTask, target_key: tuple[str, str]) -> None:
        if self._project_running_task_count(task.project_id) > 0:
            return
        max_streak = max(1, int(os.getenv("CAIRN_WORKER_UNHEALTHY_MAX_STREAK", str(WORKER_UNHEALTHY_MAX_STREAK))))
        pause_threshold = max(1, int(os.getenv("CAIRN_INTENT_UNHEALTHY_PAUSE_THRESHOLD", str(INTENT_UNHEALTHY_PAUSE_THRESHOLD))))
        eligible_workers = [
            w
            for w in self.config.workers
            if task.task_type in w.task_types and w.name not in self._disabled_workers
        ]
        all_exhausted = bool(eligible_workers) and all(
            self._is_worker_circuit_exhausted(w.name, max_streak) for w in eligible_workers
        )
        target_streak = self._target_unhealthy_streak.get(target_key, 0)
        if not all_exhausted and target_streak < pause_threshold:
            return
        try:
            latest = self.client.get_project(task.project_id)
            if latest.project.status != "active":
                return
            details: list[str] = []
            for w in eligible_workers:
                err = self._worker_circuit_open.get(w.name) or self._worker_last_error_summary.get(w.name) or "unhealthy"
                details.append(f"{w.name}: {err}")
            detail_str = "; ".join(details) if details else task.worker_name
            pause_reason = (
                f"workers_exhausted: {task.task_type} workers all unhealthy/circuit-open "
                f"({detail_str}). Auto-paused; fix config/quota and click Resume."
            )
            self.client.stop_project(task.project_id, pause_reason=pause_reason)
            for key in [k for k in self._target_unhealthy_streak if k[0] == task.project_id]:
                self._target_unhealthy_streak.pop(key, None)
            LOG.warning("[AUTO_PAUSE_WORKERS_EXHAUSTED] project=%s task=%s target=%s all_exhausted=%s streak=%s", task.project_id, task.task_type, target_key[1], all_exhausted, target_streak)
        except Exception:
            LOG.exception("failed to auto-pause project=%s after unhealthy exhaustion", task.project_id)

    def _clear_worker_cooldown(self, worker_name: str) -> None:
        self.worker_unhealthy_until.pop(worker_name, None)
        self._worker_unhealthy_streak.pop(worker_name, None)
        self._worker_circuit_open.pop(worker_name, None)
        self._worker_last_error_summary.pop(worker_name, None)
        for key in [k for k in self.worker_rejected_until if k[2] == worker_name]:
            self.worker_rejected_until.pop(key, None)
        for key in [k for k in self._consecutive_failures if k[2] == worker_name]:
            self._consecutive_failures.pop(key, None)

    def _apply_restart_only_guards(self, old_config: DispatchConfig, loaded: DispatchConfig) -> DispatchConfig:
        preserved: dict[str, object] = {}
        if loaded.server != old_config.server:
            LOG.warning(
                "config hot-reload ignores restart-only field server old=%r new=%r (restart required)",
                old_config.server,
                loaded.server,
            )
            preserved["server"] = old_config.server
        if loaded.execution_mode != old_config.execution_mode:
            LOG.warning(
                "config hot-reload ignores restart-only field execution_mode old=%r new=%r (restart required)",
                old_config.execution_mode,
                loaded.execution_mode,
            )
            preserved["execution_mode"] = old_config.execution_mode
            preserved["workspace_root"] = old_config.workspace_root
            preserved["container"] = old_config.container
        elif loaded.workspace_root != old_config.workspace_root:
            LOG.warning(
                "config hot-reload ignores restart-only field workspace_root old=%r new=%r (restart required)",
                old_config.workspace_root,
                loaded.workspace_root,
            )
            preserved["workspace_root"] = old_config.workspace_root
        return loaded.model_copy(update=preserved) if preserved else loaded

    def _maybe_reload_config(self) -> bool:
        digest = self._read_config_digest()
        if digest is None or digest == self._config_sha256 or digest == self._failed_config_sha256:
            return False
        try:
            loaded = DispatchConfig.load(self.config_path)
        except Exception as exc:
            self._failed_config_sha256 = digest
            LOG.warning(
                "config hot-reload failed, keeping previous config path=%s error=%s",
                self.config_path,
                exc,
            )
            return False

        old_config = self.config
        effective = self._apply_restart_only_guards(old_config, loaded)
        if effective.runtime.max_workers > self._task_executor_capacity:
            LOG.warning(
                "config hot-reload runtime.max_workers=%s exceeds reserved pool capacity=%s (restart required for >%s)",
                effective.runtime.max_workers,
                self._task_executor_capacity,
                self._task_executor_capacity,
            )

        old_workers = {worker.name: worker for worker in old_config.workers}
        new_workers = {worker.name: worker for worker in effective.workers}
        removed_names = sorted(set(old_workers) - set(new_workers))
        changed_workers = [
            worker
            for worker in effective.workers
            if worker.name not in old_workers
            or self._worker_probe_signature(worker) != self._worker_probe_signature(old_workers[worker.name])
        ]

        self.config = effective
        self._config_sha256 = digest
        self._failed_config_sha256 = None
        self._log_state.clear()
        self._target_unhealthy_streak.clear()

        for name in removed_names:
            self._clear_worker_cooldown(name)
            self._worker_generations.pop(name, None)
            self._disabled_workers.discard(name)
            self._handled_probe_requests.pop(name, None)
            if hasattr(self.client, "delete_worker_status"):
                self.client.delete_worker_status(name)

        for worker in effective.workers:
            old_w = old_workers.get(worker.name)
            if old_w is None or worker.enabled != old_w.enabled:
                if worker.enabled:
                    self._disabled_workers.discard(worker.name)
                else:
                    self._disabled_workers.add(worker.name)

        for worker in changed_workers:
            self._clear_worker_cooldown(worker.name)
            self._worker_generations[worker.name] = self._worker_generations.get(worker.name, 0) + 1

        LOG.info(
            "config hot-reloaded path=%s workers=%s changed_for_probe=%s removed=%s max_workers=%s max_running_projects=%s",
            self.config_path,
            [w.name for w in effective.workers],
            [w.name for w in changed_workers],
            removed_names,
            effective.runtime.max_workers,
            effective.runtime.max_running_projects,
        )

        changed_names = {w.name for w in changed_workers}
        if hasattr(self.client, "report_worker_status"):
            for worker in effective.workers:
                if worker.name in changed_names:
                    continue
                old_worker = old_workers.get(worker.name)
                if old_worker is None or self._build_worker_meta(worker) != self._build_worker_meta(old_worker):
                    self.client.report_worker_status(
                        worker.name,
                        None,
                        meta=self._build_worker_meta(worker),
                    )

        if changed_workers:
            probe_config = effective.model_copy(update={"workers": changed_workers})
            try:
                results = run_startup_healthchecks(probe_config, self.runtime_executor, show_commands=False)
                self._record_healthcheck_results(results, phase="reload_healthcheck")
            except Exception:
                LOG.exception(
                    "config hot-reload healthcheck crashed workers=%s",
                    [w.name for w in changed_workers],
                )
        return True

    def _sync_worker_controls(self) -> None:
        if not hasattr(self.client, "list_worker_status"):
            return
        try:
            items = self.client.list_worker_status()
        except Exception:
            LOG.debug("best-effort list_worker_status failed; keeping cached disabled workers", exc_info=True)
            return

        status_by_name: dict[str, dict[str, object]] = {}
        for item in items:
            if isinstance(item, dict) and isinstance(item.get("worker"), str):
                status_by_name[item["worker"]] = item

        new_disabled: set[str] = set()
        probe_workers: list[WorkerConfig] = []
        for worker in self.config.workers:
            item = status_by_name.get(worker.name)
            raw_meta = item.get("meta") if isinstance(item, dict) else None
            meta = raw_meta if isinstance(raw_meta, dict) else {}
            if "enabled" in meta:
                enabled = bool(meta["enabled"])
            else:
                enabled = worker.enabled
            if not enabled:
                new_disabled.add(worker.name)

            probe_ts = meta.get("probe_requested_at")
            if isinstance(probe_ts, str) and probe_ts.strip():
                if self._handled_probe_requests.get(worker.name) != probe_ts:
                    self._handled_probe_requests[worker.name] = probe_ts
                    self._clear_worker_cooldown(worker.name)
                    self._provider_unhealthy_until.pop(worker.resolved_provider_group(), None)
                    probe_workers.append(worker)

        self._disabled_workers = new_disabled

        if probe_workers:
            probe_config = self.config.model_copy(update={"workers": probe_workers})
            try:
                results = run_startup_healthchecks(probe_config, self.runtime_executor, show_commands=False)
                self._record_healthcheck_results(results, phase="manual_reprobe", clear_probe_request=True)
            except Exception:
                LOG.exception("manual reprobe crashed workers=%s", [w.name for w in probe_workers])

    def _build_worker_meta(self, worker: WorkerConfig) -> dict[str, object]:
        env = worker.env
        if worker.type == "pi":
            provider = env.get("PI_PROVIDER", "").strip()
            model = env.get("PI_MODEL", "").strip()
            thinking = env.get("PI_THINKING", "").strip()
        elif worker.type == "claudecode":
            provider = "anthropic"
            model = env.get("ANTHROPIC_MODEL", "").strip()
            thinking = ""
        elif worker.type == "codex":
            provider = "openai"
            model = env.get("CODEX_MODEL", "").strip()
            thinking = ""
        else:
            provider = worker.type
            model = worker.type
            thinking = ""
        return {
            "config_file": self.config_path.name,
            "provider": provider,
            "provider_group": worker.resolved_provider_group(),
            "model": model,
            "thinking": thinking,
            "task_types": list(worker.task_types),
            "priority": worker.priority,
            "max_running": worker.max_running,
            "config_enabled": worker.enabled,
        }

    def _record_healthcheck_results(
        self,
        results: list[StartupHealthcheckResult],
        *,
        phase: str,
        clear_probe_request: bool = False,
    ) -> None:
        now = time.time()
        workers_by_name = {w.name: w for w in self.config.workers}
        for result in results:
            worker_cfg = workers_by_name.get(result.worker_name)
            meta = self._build_worker_meta(worker_cfg) if worker_cfg is not None else None
            if clear_probe_request and meta is not None:
                meta["probe_requested_at"] = ""
            if result.ok:
                self.worker_unhealthy_until.pop(result.worker_name, None)
                self._worker_unhealthy_streak.pop(result.worker_name, None)
                self._worker_circuit_open.pop(result.worker_name, None)
                self._worker_last_error_summary.pop(result.worker_name, None)
                if hasattr(self.client, "report_worker_status"):
                    self.client.report_worker_status(
                        result.worker_name,
                        "healthy",
                        phase=phase,
                        error_summary="",
                        cooldown_until=None,
                        meta=meta,
                    )
            else:
                _, err_tag = classify_provider_error(result.response_preview, result.stderr_preview)
                summary = err_tag or result.stderr_preview or result.response_preview or f"exit={result.returncode}"
                err_kind = classify_unhealthy_kind(summary)
                self._worker_last_error_summary[result.worker_name] = summary
                if err_kind == "config_error":
                    self._worker_circuit_open[result.worker_name] = summary
                    self.worker_unhealthy_until.pop(result.worker_name, None)
                    cooldown_iso = None
                    effective_summary = f"[CIRCUIT_OPEN] {summary}"
                else:
                    retry_after_seconds = UNHEALTHY_RETRY_AFTER_SECONDS
                    self.worker_unhealthy_until[result.worker_name] = now + retry_after_seconds
                    cooldown_iso = (
                        datetime.now(timezone.utc) + timedelta(seconds=retry_after_seconds)
                    ).isoformat()
                    effective_summary = summary
                if hasattr(self.client, "report_worker_status"):
                    self.client.report_worker_status(
                        result.worker_name,
                        "unhealthy",
                        phase=phase,
                        error_summary=effective_summary,
                        cooldown_until=cooldown_iso,
                        meta=meta,
                    )

    def _run_startup_healthchecks(self, *, show_commands: bool) -> None:
        results = run_startup_healthchecks(self.config, self.runtime_executor, show_commands=show_commands)
        self._record_healthcheck_results(results, phase="startup_healthcheck")
        if any(result.ok for result in results):
            return
        raise RuntimeError(format_failure_summary(results))
