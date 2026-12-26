from __future__ import annotations

import re
from pathlib import PurePosixPath
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


class Settings(BaseModel):
    intent_timeout: int = Field(ge=5)
    reason_timeout: int = Field(ge=5)


class Fact(BaseModel):
    id: str
    description: str


class Intent(BaseModel):
    id: str
    from_: list[str] = Field(alias="from")
    to: str | None = None
    description: str
    creator: str
    worker: str | None = None
    last_heartbeat_at: str | None = None
    created_at: str
    concluded_at: str | None = None
    cancelled_at: str | None = None
    cancel_reason: str | None = None
    cancelled_by: str | None = None
    approval_status: str | None = None

    model_config = {"populate_by_name": True}


class Hint(BaseModel):
    id: str
    content: str
    creator: str
    created_at: str


class Category(BaseModel):
    id: str
    name: str
    created_at: str


class CategoryListResponse(BaseModel):
    items: list[Category]
    total: int


class ProjectReason(BaseModel):
    worker: str
    trigger: str
    started_at: str
    last_heartbeat_at: str


class ProjectMeta(BaseModel):
    id: str
    title: str
    status: Literal["active", "stopped", "completed"]
    created_at: str
    reason: ProjectReason | None = None
    workdir: str | None = None
    category_id: str | None = None
    pause_reason: str | None = None
    active_elapsed_ms: int = 0
    active_started_at: str | None = None
    high_risk_gate: bool = False
    max_sessions: int | None = None
    escalated: bool = False
    focus_mode: bool = False
    preferred_bootstrap_worker: str | None = None
    task_mode: Literal["ctf_flag", "open_research"] = "ctf_flag"


class ProjectSummary(ProjectMeta):
    fact_count: int
    intent_count: int
    working_intent_count: int
    unclaimed_intent_count: int
    hint_count: int
    latest_observed_flag: str | None = None
    observed_flag_count: int = 0


class ProjectDetail(BaseModel):
    project: ProjectMeta
    facts: list[Fact]
    intents: list[Intent]
    hints: list[Hint]


class ExecutionRecordSummary(BaseModel):
    id: str
    project_id: str
    intent_id: str | None = None
    worker: str
    phase: str
    status: Literal["success", "failed", "timed_out", "cancelled", "unhealthy", "rejected", "infra_blocked"]
    output_visibility: Literal["visible", "hidden"]
    started_at: str
    finished_at: str
    duration_ms: int
    returncode: int
    timed_out: bool
    cancelled: bool
    cancel_reason: str | None = None
    session_id: str | None = None
    stdout_preview: str
    stderr_preview: str


class ExecutionRecordDetail(ExecutionRecordSummary):
    stdout: str
    stderr: str


class ExecutionRecordListResponse(BaseModel):
    items: list[ExecutionRecordSummary]
    total: int


class CreateExecutionRecordRequest(BaseModel):
    intent_id: str | None = None
    worker: str
    phase: str
    status: Literal["success", "failed", "timed_out", "cancelled", "unhealthy", "rejected", "infra_blocked"]
    output_visibility: Literal["visible", "hidden"] = "visible"
    started_at: str
    finished_at: str
    duration_ms: int = Field(ge=0)
    returncode: int
    timed_out: bool = False
    cancelled: bool = False
    cancel_reason: str | None = None
    session_id: str | None = None
    stdout: str = ""
    stderr: str = ""

    @field_validator("worker", "phase")
    @classmethod
    def validate_required_text(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("must not be empty")
        return text


class CreateHintInline(BaseModel):
    content: str
    creator: str

    @field_validator("content", "creator")
    @classmethod
    def validate_non_empty_text(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("must not be empty")
        return text



_WSL_UNC_RE = re.compile(r"^[\\/]{2}(?:wsl\.localhost|wsl\$)[\\/][^\\/]+(?:[\\/](.*))?$", re.IGNORECASE)
_WIN_DRIVE_RE = re.compile(r"^([A-Za-z]):(?:[\\/](.*))?$")


def normalize_workdir_path(raw: str) -> str:
    text = raw.strip()
    if len(text) >= 2 and ((text[0] == '"' and text[-1] == '"') or (text[0] == "'" and text[-1] == "'")):
        text = text[1:-1].strip()
    if not text:
        return ""

    wsl_match = _WSL_UNC_RE.match(text)
    if wsl_match:
        rest = (wsl_match.group(1) or "").replace("\\", "/")
        normalized = f"/{rest}" if rest else "/"
    else:
        drive_match = _WIN_DRIVE_RE.match(text)
        if drive_match:
            drive = drive_match.group(1).lower()
            rest = (drive_match.group(2) or "").replace("\\", "/")
            normalized = f"/mnt/{drive}/{rest}" if rest else f"/mnt/{drive}"
        elif text.startswith("//") or text.startswith("\\\\"):
            return text
        elif text.startswith("/") or text.startswith("\\"):
            normalized = text.replace("\\", "/")
        else:
            return text

    normalized = re.sub(r"/+", "/", normalized)
    if len(normalized) > 1:
        normalized = normalized.rstrip("/") or "/"
    return normalized


class CreateProjectRequest(BaseModel):
    title: str
    origin: str
    goal: str
    workdir: str | None = None
    category_id: str | None = None
    hints: list[CreateHintInline] | None = None
    start_paused: bool = False
    preferred_bootstrap_worker: str | None = None
    task_mode: Literal["ctf_flag", "open_research"] = "ctf_flag"

    @field_validator("task_mode", mode="before")
    @classmethod
    def normalize_task_mode(cls, value: str | None) -> str:
        if value is None:
            return "ctf_flag"
        text = str(value).strip().lower()
        return text if text in ("ctf_flag", "open_research") else "ctf_flag"

    @field_validator("preferred_bootstrap_worker", mode="before")
    @classmethod
    def normalize_preferred_bootstrap_worker(cls, value: str | None) -> str | None:
        if value is None:
            return None
        text = str(value).strip()
        return text or None

    @field_validator("title", "origin", "goal")
    @classmethod
    def validate_non_empty_text(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("must not be empty")
        return text

    @field_validator("workdir", mode="before")
    @classmethod
    def validate_workdir(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError("workdir must be a string")
        normalized = normalize_workdir_path(value)
        if not normalized:
            return None
        if normalized.startswith("//") or normalized.startswith("\\\\") or not PurePosixPath(normalized).is_absolute():
            raise ValueError("workdir must be an absolute Linux path")
        return normalized


class CreateHintRequest(BaseModel):
    content: str
    creator: str

    @field_validator("content", "creator")
    @classmethod
    def validate_non_empty_text(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("must not be empty")
        return text


class CreateCategoryRequest(BaseModel):
    name: str

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("must not be empty")
        return text


class UpdateCategoryRequest(BaseModel):
    name: str

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("must not be empty")
        return text


class UpdateProjectCategoryRequest(BaseModel):
    category_id: str | None = None


class CreateIntentRequest(BaseModel):
    from_: list[str] = Field(alias="from", min_length=1)
    description: str
    creator: str
    worker: str | None = None

    model_config = {"populate_by_name": True}

    @field_validator("description", "creator", "worker")
    @classmethod
    def validate_non_empty_text(cls, value: str | None) -> str | None:
        if value is None:
            return None
        text = value.strip()
        if not text:
            raise ValueError("must not be empty")
        return text

    @field_validator("from_")
    @classmethod
    def validate_fact_ids(cls, value: list[str]) -> list[str]:
        cleaned = []
        for item in value:
            text = item.strip()
            if not text:
                raise ValueError("fact ids must not be empty")
            cleaned.append(text)
        return cleaned


class HeartbeatRequest(BaseModel):
    worker: str

    @field_validator("worker")
    @classmethod
    def validate_non_empty_text(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("must not be empty")
        return text


class ReasonClaimRequest(BaseModel):
    worker: str
    trigger: str

    @field_validator("worker", "trigger")
    @classmethod
    def validate_non_empty_text(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("must not be empty")
        return text


class ConcludeRequest(BaseModel):
    worker: str
    description: str

    @field_validator("worker", "description")
    @classmethod
    def validate_non_empty_text(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("must not be empty")
        return text


class CompleteRequest(BaseModel):
    from_: list[str] = Field(alias="from", min_length=1)
    description: str
    worker: str

    model_config = {"populate_by_name": True}

    @field_validator("description", "worker")
    @classmethod
    def validate_non_empty_text(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("must not be empty")
        return text

    @field_validator("from_")
    @classmethod
    def validate_fact_ids(cls, value: list[str]) -> list[str]:
        cleaned = []
        for item in value:
            text = item.strip()
            if not text:
                raise ValueError("fact ids must not be empty")
            cleaned.append(text)
        return cleaned


class ConcludeResponse(BaseModel):
    fact: Fact
    intent: Intent


class UpdateProjectStatusRequest(BaseModel):
    status: Literal["active", "stopped"]
    pause_reason: str | None = None


class UpdateProjectTitleRequest(BaseModel):
    title: str

    @field_validator("title")
    @classmethod
    def validate_non_empty_text(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("must not be empty")
        return text


class ReopenRequest(BaseModel):
    description: str
    creator: str

    @field_validator("description", "creator")
    @classmethod
    def validate_non_empty_text(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("must not be empty")
        return text


class ReopenResponse(BaseModel):
    project: ProjectMeta
    fact: Fact
    intent: Intent


class WorkerStatusUpdate(BaseModel):
    status: Literal["healthy", "unhealthy", "rejected", "failed"] | None = None
    phase: str | None = None
    error_summary: str | None = None
    cooldown_until: str | None = None
    meta: dict[str, Any] | None = None


class WorkerEnabledUpdate(BaseModel):
    enabled: bool


class WorkerStatusItem(BaseModel):
    worker: str
    status: Literal["healthy", "unhealthy", "rejected", "failed"]
    phase: str = ""
    error_summary: str = ""
    last_seen_at: str
    cooldown_until: str | None = None
    meta: dict[str, Any] = Field(default_factory=dict)


class WorkerStatusListResponse(BaseModel):
    items: list[WorkerStatusItem]


class TraceStep(BaseModel):
    index: int
    tool: str
    summary: str
    is_error: bool = False
    duration_ms: int | None = None
    output_preview: str = ""
    tags: list[str] = Field(default_factory=list)
    quoted_tags: list[str] = Field(default_factory=list)


class TraceUsage(BaseModel):
    turns: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    last_context_tokens: int = 0
    cache_hit_rate: float | None = None


class ExecutionTraceResponse(BaseModel):
    available: bool
    session_id: str | None = None
    provider: str | None = None
    model: str | None = None
    thinking_level: str | None = None
    total_steps: int = 0
    steps: list[TraceStep] = Field(default_factory=list)
    usage: TraceUsage = Field(default_factory=TraceUsage)
    error_count: int = 0
    last_error: str | None = None
    stop_reason: str | None = None
    termination_reason: str | None = None
    output_limit_count: int = 0


class LiveTraceItem(BaseModel):
    kind: Literal["reason", "bootstrap", "explore"]
    intent_id: str | None = None
    worker: str
    started_at: str | None = None
    last_heartbeat_at: str | None = None
    session_id: str
    provider: str | None = None
    model: str | None = None
    thinking_level: str | None = None
    total_steps: int = 0
    recent_steps: list[TraceStep] = Field(default_factory=list)
    usage: TraceUsage = Field(default_factory=TraceUsage)
    error_count: int = 0
    last_error: str | None = None
    stop_reason: str | None = None
    termination_reason: str | None = None
    output_limit_count: int = 0


class ObservedFlagItem(BaseModel):
    flag: str
    ts: int | None = None
    tool: str | None = None


class LiveTraceListResponse(BaseModel):
    items: list[LiveTraceItem] = Field(default_factory=list)
    observed_flags: list[ObservedFlagItem] = Field(default_factory=list)


class ProjectDefaultsResponse(BaseModel):
    default_workdir_root: str | None = None
    group_by_category: bool = True
    wsl_distro: str = "Ubuntu-22.04"
    max_upload_bytes: int = 2147483648


class WorkdirPreviewResponse(BaseModel):
    resolved_path: str | None = None
    base_path: str | None = None
    collision: bool = False
    existing_path: str | None = None
    existing_non_empty: bool = False


class AttachmentUploadResponse(BaseModel):
    filename: str
    relpath: str
    path: str
    size_bytes: int
    extracted: bool = False
    extracted_files: list[str] = Field(default_factory=list)
    raw_archive_path: str | None = None
    summary: str = ""


class FetchAttachmentUrlRequest(BaseModel):
    url: str
    filename: str | None = None
    headers: dict[str, str] | None = None
    auto_extract: bool = True
    notify_agent: bool = False


class WorkspaceFileEntry(BaseModel):
    name: str
    relpath: str
    is_dir: bool
    size_bytes: int = 0
    mtime: str = ""
    highlighted: bool = False


class WorkspaceFileListResponse(BaseModel):
    workdir: str | None = None
    unc_path: str | None = None
    entries: list[WorkspaceFileEntry] = Field(default_factory=list)
    truncated: bool = False


class CancelIntentRequest(BaseModel):
    reason: str | None = None
    cancelled_by: str = "human"


class HighRiskGateRequest(BaseModel):
    enabled: bool


class SteerRequest(BaseModel):
    content: str
    delivery_mode: Literal["steer", "followUp"] = "steer"
    creator: str = "human"
    control_request_id: str | None = None
    fallback_to_hint: bool = True

    @field_validator("content", "creator")
    @classmethod
    def validate_non_empty(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("must not be empty")
        return text


class IntentSteerItem(BaseModel):
    id: str
    project_id: str
    intent_id: str
    session_id: str | None = None
    creator: str
    content: str
    delivery_mode: Literal["steer", "followUp"]
    status: Literal["queued", "delivered", "consumed", "dropped_after_exit", "rejected"]
    fallback_hint_id: str | None = None
    created_at: str
    updated_at: str


class SteerAckRequest(BaseModel):
    status: Literal["consumed", "dropped_after_exit", "rejected"]
    session_id: str | None = None
    reason: str | None = None


class SteerReconcileRequest(BaseModel):
    project_id: str
    intent_id: str
    session_id: str | None = None


class CreateApprovalRequest(BaseModel):
    project_id: str
    intent_id: str
    session_id: str | None = None
    tool_name: str = "bash"
    command_preview: str = ""
    reason: str = ""


class ResolveApprovalRequest(BaseModel):
    status: Literal["approved", "rejected"]


class IntentApprovalItem(BaseModel):
    id: str
    project_id: str
    intent_id: str
    session_id: str | None = None
    tool_name: str
    command_preview: str
    reason: str
    status: Literal["pending", "approved", "rejected", "expired"]
    created_at: str
    resolved_at: str | None = None


class BudgetRequest(BaseModel):
    max_sessions: int | None = Field(default=None, ge=0)


class EscalateRequest(BaseModel):
    escalated: bool


class FocusModeRequest(BaseModel):
    enabled: bool


class BlockInfraRequest(BaseModel):
    reason: str = Field(..., min_length=1)
    worker: str = "reason"


class ReasonHoldRequest(BaseModel):
    reason: str
    worker: str = "reason"

    @field_validator("reason")
    @classmethod
    def validate_reason(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("must not be empty")
        return text
