from fastapi import APIRouter

from cairn.server.db import get_conn
from cairn.server.models import (
    CreateExecutionRecordRequest,
    ExecutionRecordDetail,
    ExecutionRecordListResponse,
    ExecutionTraceResponse,
    LiveTraceListResponse,
)
from cairn.server.trace import collect_live_traces, collect_observed_flags, find_session_file, parse_session_trace, resolve_session_dir
from cairn.server.services import (
    create_execution_record_row,
    execution_detail_from_row,
    execution_summary_from_row,
    get_execution_record_or_404,
    get_project_or_404,
    list_execution_records_rows,
)

router = APIRouter(tags=["executions"])


@router.get("/projects/{project_id}/executions", response_model=ExecutionRecordListResponse)
def list_execution_records(project_id: str, limit: int = 50, phase: str | None = None, intent_id: str | None = None):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        rows = list_execution_records_rows(
            conn,
            project_id,
            limit=limit,
            phase=phase,
            intent_id=intent_id,
        )
        return ExecutionRecordListResponse(
            items=[execution_summary_from_row(row) for row in rows],
            total=len(rows),
        )


@router.get("/projects/{project_id}/executions/{execution_id}", response_model=ExecutionRecordDetail)
def get_execution_record(project_id: str, execution_id: str):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        row = get_execution_record_or_404(conn, project_id, execution_id)
        return execution_detail_from_row(row)


@router.post("/projects/{project_id}/executions", response_model=ExecutionRecordDetail, status_code=201)
def create_execution_record(project_id: str, body: CreateExecutionRecordRequest):
    with get_conn() as conn:
        row = create_execution_record_row(conn, project_id, body)
        return execution_detail_from_row(row)


@router.get("/projects/{project_id}/executions/{execution_id}/trace", response_model=ExecutionTraceResponse)
def get_execution_trace(project_id: str, execution_id: str, max_steps: int = 40):
    bounded_steps = max(1, min(max_steps, 200))
    with get_conn() as conn:
        proj = get_project_or_404(conn, project_id)
        rec = get_execution_record_or_404(conn, project_id, execution_id)
        sid = rec["session_id"]
        if not sid:
            return ExecutionTraceResponse(available=False, session_id=None)
        session_dir = resolve_session_dir(project_id, proj["workdir"])
        session_file = find_session_file(session_dir, sid)
        if session_file is None:
            return ExecutionTraceResponse(available=False, session_id=sid)
        parsed = parse_session_trace(session_file, max_steps=bounded_steps)
        parsed.pop("_first_user_text", None)
        return ExecutionTraceResponse(available=True, session_id=sid, **parsed)


@router.get("/projects/{project_id}/live-traces", response_model=LiveTraceListResponse)
def list_live_traces(project_id: str):
    with get_conn() as conn:
        proj = get_project_or_404(conn, project_id)
        items = collect_live_traces(conn, project_id)
        observed_flags = collect_observed_flags(project_id, proj["workdir"])
        return LiveTraceListResponse(items=items, observed_flags=observed_flags)
