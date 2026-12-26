from pathlib import Path
from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import FileResponse, PlainTextResponse

from cairn.server.attachments import (
    build_attachment_inventory_summary,
    fetch_url_to_attachment,
    list_workspace_files,
    resolve_dest_path,
    resolve_safe_relpath,
    save_streamed_attachment,
)
from cairn.dispatcher.flag_guard import check_complete_payload
from cairn.server.db import get_conn
from cairn.server.trace import collect_observed_flags, resolve_project_workdir
from cairn.server.models import (
    AttachmentUploadResponse,
    CompleteRequest,
    CreateProjectRequest,
    Fact,
    FetchAttachmentUrlRequest,
    Hint,
    HeartbeatRequest,
    Intent,
    ProjectDefaultsResponse,
    BlockInfraRequest,
    BudgetRequest,
    EscalateRequest,
    FocusModeRequest,
    ProjectDetail,
    ProjectMeta,
    ReasonHoldRequest,
    ProjectSummary,
    ReopenRequest,
    ReopenResponse,
    ReasonClaimRequest,
    UpdateProjectCategoryRequest,
    UpdateProjectTitleRequest,
    UpdateProjectStatusRequest,
    WorkdirPreviewResponse,
    WorkspaceFileListResponse,
)
from cairn.server.services import (
    build_intents,
    check_project_completed,
    check_project_active,
    clear_project_reason,
    expire_reason_leases,
    expire_workers,
    get_completion_intent_or_409,
    get_default_workdir_root,
    get_max_upload_bytes,
    get_project_or_404,
    get_wsl_distro,
    intent_to_model,
    is_workdir_grouped_by_category,
    next_fact_id,
    next_hint_id,
    next_intent_id,
    next_project_id,
    compute_next_timer_fields,
    posix_to_wsl_unc,
    preview_default_workdir,
    project_meta_from_row,
    project_reason_from_row,
    resolve_or_create_default_workdir,
    resolve_project_attachment_dir,
    utcnow,
    validate_facts_exist,
    validate_project_category,
    validate_goal_not_in_sources,
    validate_project_workdir,
)

router = APIRouter(tags=["projects"])


@router.get("/projects", response_model=list[ProjectSummary])
def list_projects():
    with get_conn() as conn:
        expire_workers(conn)
        expire_reason_leases(conn)
        rows = conn.execute("""
            SELECT p.*,
                (SELECT COUNT(*) FROM facts WHERE project_id = p.id) AS fact_count,
                (SELECT COUNT(*) FROM intents WHERE project_id = p.id) AS intent_count,
                (SELECT COUNT(*) FROM intents WHERE project_id = p.id AND concluded_at IS NULL AND cancelled_at IS NULL AND worker IS NOT NULL) AS working_intent_count,
                (SELECT COUNT(*) FROM intents WHERE project_id = p.id AND concluded_at IS NULL AND cancelled_at IS NULL AND worker IS NULL) AS unclaimed_intent_count,
                (SELECT COUNT(*) FROM hints WHERE project_id = p.id) AS hint_count
            FROM projects p
            ORDER BY p.created_at
        """).fetchall()
        items: list[ProjectSummary] = []
        for row in rows:
            latest_flag: str | None = None
            flag_count = 0
            if row["status"] in ("active", "completed"):
                observed = collect_observed_flags(row["id"], row["workdir"])
                if observed:
                    flag_count = len(observed)
                    latest_flag = observed[-1]["flag"]
            items.append(
                ProjectSummary(
                    **project_meta_from_row(row).model_dump(),
                    fact_count=row["fact_count"],
                    intent_count=row["intent_count"],
                    working_intent_count=row["working_intent_count"],
                    unclaimed_intent_count=row["unclaimed_intent_count"],
                    hint_count=row["hint_count"],
                    latest_observed_flag=latest_flag,
                    observed_flag_count=flag_count,
                )
            )
        return items


@router.get("/projects/defaults", response_model=ProjectDefaultsResponse)
def get_project_defaults():
    return ProjectDefaultsResponse(
        default_workdir_root=get_default_workdir_root(),
        group_by_category=is_workdir_grouped_by_category(),
        wsl_distro=get_wsl_distro(),
        max_upload_bytes=get_max_upload_bytes(),
    )


@router.get("/projects/workdir-preview", response_model=WorkdirPreviewResponse)
def get_project_workdir_preview(title: str = "", category_id: str | None = None):
    with get_conn() as conn:
        return preview_default_workdir(conn, title=title, category_id=category_id or None)


@router.post("/projects", response_model=ProjectDetail, status_code=201)
def create_project(body: CreateProjectRequest):
    with get_conn() as conn:
        pid = next_project_id(conn)
        now = utcnow()
        category_id = validate_project_category(conn, body.category_id)
        if body.workdir:
            workdir = validate_project_workdir(body.workdir)
        else:
            workdir, _ = resolve_or_create_default_workdir(conn, pid, body.title, category_id)

        init_status = "stopped" if body.start_paused else "active"
        init_pause_reason = "uploading_attachments" if body.start_paused else None
        init_started_at = None if body.start_paused else now

        conn.execute(
            "INSERT INTO projects (id, title, status, pause_reason, created_at, workdir, category_id, active_elapsed_ms, active_started_at, preferred_bootstrap_worker, task_mode) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)",
            (pid, body.title, init_status, init_pause_reason, now, workdir, category_id, init_started_at, body.preferred_bootstrap_worker, body.task_mode),
        )
        conn.execute(
            "INSERT INTO facts (id, project_id, description) VALUES (?, ?, ?)",
            ("origin", pid, body.origin),
        )
        conn.execute(
            "INSERT INTO facts (id, project_id, description) VALUES (?, ?, ?)",
            ("goal", pid, body.goal),
        )

        hints = []
        if body.hints:
            for h in body.hints:
                hid = next_hint_id(conn, pid)
                conn.execute(
                    "INSERT INTO hints (id, project_id, content, creator, created_at) VALUES (?, ?, ?, ?, ?)",
                    (hid, pid, h.content, h.creator, now),
                )
                hints.append(Hint(id=hid, content=h.content, creator=h.creator, created_at=now))

        return ProjectDetail(
            project=ProjectMeta(
                id=pid,
                title=body.title,
                status=init_status,
                pause_reason=init_pause_reason,
                created_at=now,
                reason=None,
                workdir=workdir,
                category_id=category_id,
                active_elapsed_ms=0,
                active_started_at=init_started_at,
                preferred_bootstrap_worker=body.preferred_bootstrap_worker,
                task_mode=body.task_mode,
            ),
            facts=[
                Fact(id="origin", description=body.origin),
                Fact(id="goal", description=body.goal),
            ],
            intents=[],
            hints=hints,
        )


@router.get("/projects/{project_id}", response_model=ProjectDetail)
def get_project(project_id: str):
    with get_conn() as conn:
        expire_workers(conn, project_id)
        expire_reason_leases(conn, project_id)
        row = get_project_or_404(conn, project_id)

        facts = conn.execute(
            "SELECT * FROM facts WHERE project_id = ?", (project_id,)
        ).fetchall()
        hints = conn.execute(
            "SELECT * FROM hints WHERE project_id = ? ORDER BY created_at",
            (project_id,),
        ).fetchall()

        return ProjectDetail(
            project=project_meta_from_row(row),
            facts=[Fact(**dict(f)) for f in facts],
            intents=build_intents(conn, project_id),
            hints=[Hint(**dict(h)) for h in hints],
        )


@router.delete("/projects/{project_id}", status_code=204)
def delete_project(project_id: str, cleanup_empty_workdir: bool = False):
    with get_conn() as conn:
        row = get_project_or_404(conn, project_id)
        workdir = row["workdir"]
        conn.execute("DELETE FROM projects WHERE id = ?", (project_id,))
    if cleanup_empty_workdir and workdir:
        root_raw = get_default_workdir_root()
        if root_raw:
            try:
                root_path = Path(root_raw).expanduser().resolve()
                wd_path = Path(workdir).resolve()
                if wd_path.is_dir() and wd_path != root_path and wd_path.is_relative_to(root_path):
                    wd_path.rmdir()  # Only removes if strictly empty
            except OSError:
                pass


@router.put("/projects/{project_id}/title", response_model=ProjectMeta)
def update_project_title(project_id: str, body: UpdateProjectTitleRequest):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        conn.execute(
            "UPDATE projects SET title = ? WHERE id = ?",
            (body.title, project_id),
        )
        updated = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
        return project_meta_from_row(updated)


@router.put("/projects/{project_id}/category", response_model=ProjectMeta)
def update_project_category(project_id: str, body: UpdateProjectCategoryRequest):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        category_id = validate_project_category(conn, body.category_id)
        conn.execute(
            "UPDATE projects SET category_id = ? WHERE id = ?",
            (category_id, project_id),
        )
        updated = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
        return project_meta_from_row(updated)


@router.put("/projects/{project_id}/status", response_model=ProjectMeta)
def update_project_status(project_id: str, body: UpdateProjectStatusRequest):
    with get_conn() as conn:
        expire_reason_leases(conn, project_id)
        row = get_project_or_404(conn, project_id)
        current_status = row["status"]
        if current_status == "completed":
            raise HTTPException(409, "Completed projects cannot change status")
        next_pause_reason = (
            body.pause_reason.strip()[:300]
            if body.status == "stopped" and body.pause_reason and body.pause_reason.strip()
            else None
        )
        if current_status == body.status:
            if body.status == "stopped" and next_pause_reason and row["pause_reason"] != next_pause_reason:
                conn.execute(
                    "UPDATE projects SET pause_reason = ? WHERE id = ?",
                    (next_pause_reason, project_id),
                )
                updated = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
                return project_meta_from_row(updated)
            return project_meta_from_row(row)

        next_elapsed_ms, next_started_at = compute_next_timer_fields(row, body.status, utcnow())
        if body.status == "active":
            conn.execute(
                "UPDATE projects SET status = ?, pause_reason = NULL, active_elapsed_ms = ?, active_started_at = ? WHERE id = ?",
                (body.status, next_elapsed_ms, next_started_at, project_id),
            )
        else:
            conn.execute(
                "UPDATE projects SET status = ?, pause_reason = ?, active_elapsed_ms = ?, active_started_at = ? WHERE id = ?",
                (body.status, next_pause_reason, next_elapsed_ms, next_started_at, project_id),
            )
        if body.status == "stopped":
            conn.execute(
                "UPDATE intents SET worker = NULL WHERE project_id = ? AND concluded_at IS NULL AND cancelled_at IS NULL",
                (project_id,),
            )
            clear_project_reason(conn, project_id)
        updated = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
        return project_meta_from_row(updated)


def _parse_iso_dt(raw: str | None):
    if not raw or not isinstance(raw, str):
        return None
    from datetime import datetime, timezone
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


@router.post("/projects/{project_id}/block-infra", response_model=ProjectMeta)
def block_project_infra(project_id: str, body: BlockInfraRequest):
    raw_reason = body.reason.strip()
    if not raw_reason:
        raise HTTPException(422, "block-infra reason must not be empty")
    pause_reason = raw_reason[:300] if raw_reason.lower().startswith("infra_blocked") else f"infra_blocked: {raw_reason}"[:300]
    with get_conn() as conn:
        expire_reason_leases(conn, project_id)
        row = check_project_active(conn, project_id)

        fact_rows = conn.execute(
            "SELECT concluded_at FROM intents WHERE project_id = ? AND concluded_at IS NOT NULL AND to_fact_id IS NOT NULL",
            (project_id,),
        ).fetchall()
        concluded_dts = [dt for r in fact_rows if (dt := _parse_iso_dt(r["concluded_at"])) is not None]
        last_fact_dt = max(concluded_dts) if concluded_dts else _parse_iso_dt(row["created_at"])

        hint_rows = conn.execute(
            "SELECT id, content, created_at FROM hints WHERE project_id = ? ORDER BY rowid",
            (project_id,),
        ).fetchall()
        pending_hints = []
        for h in hint_rows:
            content = str(h["content"] or "")
            if content.startswith("[FLAG_GUARD]") or "[FLAG_GUARD]" in content[:40]:
                continue
            hdt = _parse_iso_dt(h["created_at"])
            if hdt is None:
                continue
            if not concluded_dts or last_fact_dt is None or hdt > last_fact_dt:
                pending_hints.append(h["id"])
        if pending_hints:
            joined = ", ".join(pending_hints)
            raise HTTPException(
                422,
                f"[INFRA_BLOCKED_REJECTED_PENDING_HINT] 存在晚于最新 Fact 的未消费人工 Hint ({joined})，禁止跳过验证直接停机",
            )

        now = utcnow()
        next_elapsed_ms, next_started_at = compute_next_timer_fields(row, "stopped", now)
        conn.execute(
            f"UPDATE projects SET status = 'stopped', pause_reason = ?, active_elapsed_ms = ?, active_started_at = ? WHERE id = ?",
            (pause_reason, next_elapsed_ms, next_started_at, project_id),
        )
        conn.execute(
            "UPDATE intents SET worker = NULL WHERE project_id = ? AND concluded_at IS NULL AND cancelled_at IS NULL",
            (project_id,),
        )
        clear_project_reason(conn, project_id)
        updated = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
        return project_meta_from_row(updated)


@router.post("/projects/{project_id}/reason/claim", response_model=ProjectMeta)
def claim_project_reason(project_id: str, body: ReasonClaimRequest):
    with get_conn() as conn:
        check_project_active(conn, project_id)
        expire_reason_leases(conn, project_id)
        row = get_project_or_404(conn, project_id)
        current_worker = row["reason_worker"]
        if current_worker is not None and current_worker != body.worker:
            raise HTTPException(409, f"Project reason is currently claimed by {current_worker}")
        if current_worker == body.worker:
            return project_meta_from_row(row)

        now = utcnow()
        conn.execute(
            """
            UPDATE projects
            SET reason_worker = ?,
                reason_trigger = ?,
                reason_started_at = ?,
                reason_last_heartbeat_at = ?
            WHERE id = ?
            """,
            (body.worker, body.trigger, now, now, project_id),
        )
        updated = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
        return project_meta_from_row(updated)


@router.post("/projects/{project_id}/reason/heartbeat", response_model=ProjectMeta)
def heartbeat_project_reason(project_id: str, body: HeartbeatRequest):
    with get_conn() as conn:
        check_project_active(conn, project_id)
        expire_reason_leases(conn, project_id)
        row = get_project_or_404(conn, project_id)
        current_worker = row["reason_worker"]
        if current_worker is None:
            raise HTTPException(409, "Project reason is not currently claimed")
        if current_worker != body.worker:
            raise HTTPException(409, f"Project reason is currently claimed by {current_worker}")

        now = utcnow()
        conn.execute(
            "UPDATE projects SET reason_last_heartbeat_at = ? WHERE id = ?",
            (now, project_id),
        )
        updated = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
        return project_meta_from_row(updated)


@router.post("/projects/{project_id}/reason/release", response_model=ProjectMeta)
def release_project_reason(project_id: str, body: HeartbeatRequest):
    with get_conn() as conn:
        check_project_active(conn, project_id)
        expire_reason_leases(conn, project_id)
        row = get_project_or_404(conn, project_id)
        current_worker = row["reason_worker"]
        if current_worker is None:
            return project_meta_from_row(row)
        if current_worker != body.worker:
            raise HTTPException(409, f"Project reason is currently claimed by {current_worker}")

        clear_project_reason(conn, project_id)
        updated = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
        return project_meta_from_row(updated)


@router.post("/projects/{project_id}/complete", response_model=Intent)
def complete_project(project_id: str, body: CompleteRequest):
    with get_conn() as conn:
        check_project_active(conn, project_id)
        expire_reason_leases(conn, project_id)
        validate_facts_exist(conn, project_id, body.from_)
        validate_goal_not_in_sources(body.from_)
        proj_row = get_project_or_404(conn, project_id)

        referenced_facts = ""
        if body.from_:
            placeholders = ",".join("?" for _ in body.from_)
            fact_rows = conn.execute(
                f"SELECT description FROM facts WHERE project_id = ? AND id IN ({placeholders})",
                (project_id, *body.from_),
            ).fetchall()
            referenced_facts = "\n".join(row["description"] for row in fact_rows if row["description"])
        proj_task_mode = proj_row["task_mode"] if "task_mode" in proj_row.keys() else "ctf_flag"
        flag_ok, flag_reason = check_complete_payload(
            referenced_facts,
            body.description,
            workdir=str(resolve_project_workdir(project_id, proj_row["workdir"])),
            mode="normal",
            provenance_mode="auto",
            task_mode=proj_task_mode,
        )
        if not flag_ok:
            raise HTTPException(422, f"[FLAG_GUARD_REJECTED] {flag_reason}")

        now = utcnow()
        iid = next_intent_id(conn, project_id)

        conn.execute(
            "INSERT INTO intents (id, project_id, to_fact_id, description, creator, worker, last_heartbeat_at, created_at, concluded_at) VALUES (?, ?, 'goal', ?, ?, ?, ?, ?, ?)",
            (iid, project_id, body.description, body.worker, body.worker, now, now, now),
        )
        for fid in body.from_:
            conn.execute(
                "INSERT INTO intent_sources (intent_id, project_id, fact_id) VALUES (?, ?, ?)",
                (iid, project_id, fid),
            )
        next_elapsed_ms, next_started_at = compute_next_timer_fields(proj_row, "completed", now)
        conn.execute(
            """
            UPDATE projects
            SET status = 'completed',
                active_elapsed_ms = ?,
                active_started_at = ?,
                reason_worker = NULL,
                reason_trigger = NULL,
                reason_started_at = NULL,
                reason_last_heartbeat_at = NULL
            WHERE id = ?
            """,
            (next_elapsed_ms, next_started_at, project_id),
        )

        return Intent(
            id=iid,
            **{"from": body.from_},
            to="goal",
            description=body.description,
            creator=body.worker,
            worker=body.worker,
            last_heartbeat_at=now,
            created_at=now,
            concluded_at=now,
        )


@router.post("/projects/{project_id}/reopen", response_model=ReopenResponse)
def reopen_project(project_id: str, body: ReopenRequest):
    with get_conn() as conn:
        expire_reason_leases(conn, project_id)
        check_project_completed(conn, project_id)
        completion = get_completion_intent_or_409(conn, project_id)

        source_rows = conn.execute(
            "SELECT fact_id FROM intent_sources WHERE intent_id = ? AND project_id = ? ORDER BY rowid",
            (completion["id"], project_id),
        ).fetchall()
        source_ids = [row["fact_id"] for row in source_rows]
        if not source_ids:
            raise HTTPException(409, "Completion intent is missing its source facts")

        now = utcnow()
        fact_id = next_fact_id(conn, project_id)
        intent_id = next_intent_id(conn, project_id)
        description = body.description
        creator = body.creator

        conn.execute(
            "DELETE FROM intents WHERE id = ? AND project_id = ?",
            (completion["id"], project_id),
        )
        conn.execute(
            "INSERT INTO facts (id, project_id, description) VALUES (?, ?, ?)",
            (fact_id, project_id, description),
        )
        conn.execute(
            "INSERT INTO intents (id, project_id, to_fact_id, description, creator, worker, last_heartbeat_at, created_at, concluded_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (intent_id, project_id, fact_id, "external_feedback", creator, creator, now, now, now),
        )
        for source_id in source_ids:
            conn.execute(
                "INSERT INTO intent_sources (intent_id, project_id, fact_id) VALUES (?, ?, ?)",
                (intent_id, project_id, source_id),
            )
        clear_project_reason(conn, project_id)
        proj_row = get_project_or_404(conn, project_id)
        next_elapsed_ms, next_started_at = compute_next_timer_fields(proj_row, "active", now)
        conn.execute(
            "UPDATE projects SET status = 'active', active_elapsed_ms = ?, active_started_at = ? WHERE id = ?",
            (next_elapsed_ms, next_started_at, project_id),
        )

        updated_project = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
        updated_intent = conn.execute(
            "SELECT * FROM intents WHERE id = ? AND project_id = ?",
            (intent_id, project_id),
        ).fetchone()
        assert updated_project is not None
        assert updated_intent is not None
        return ReopenResponse(
            project=project_meta_from_row(updated_project),
            fact=Fact(id=fact_id, description=description),
            intent=intent_to_model(conn, updated_intent, project_id),
        )


def _insert_system_hint(conn, project_id: str, content: str, creator: str = "system_attachments") -> str:
    hid = next_hint_id(conn, project_id)
    conn.execute(
        "INSERT INTO hints (id, project_id, content, creator, created_at) VALUES (?, ?, ?, ?, ?)",
        (hid, project_id, content, creator, utcnow()),
    )
    return hid


@router.post("/projects/{project_id}/attachments", response_model=AttachmentUploadResponse)
async def upload_project_attachment(
    project_id: str,
    request: Request,
    filename: str = Query(..., min_length=1),
    relpath: str | None = None,
    auto_extract: bool = False,
    notify_agent: bool = False,
):
    with get_conn() as conn:
        target_dir = resolve_project_attachment_dir(conn, project_id)
    res = await save_streamed_attachment(
        target_dir=target_dir,
        filename=filename,
        relpath=relpath,
        chunks=request.stream(),
        auto_extract=auto_extract,
    )
    if notify_agent:
        with get_conn() as conn:
            msg = f"[NEW ATTACHMENT] {res.summary}"
            if res.extracted_files:
                preview = ", ".join(res.extracted_files[:15])
                msg += f"\nExtracted: {preview}"
            _insert_system_hint(conn, project_id, msg, creator="human")
    return res


@router.post("/projects/{project_id}/attachments/fetch-url", response_model=AttachmentUploadResponse)
def fetch_project_attachment_url(project_id: str, body: FetchAttachmentUrlRequest):
    with get_conn() as conn:
        target_dir = resolve_project_attachment_dir(conn, project_id)
    res = fetch_url_to_attachment(
        target_dir=target_dir,
        url=body.url,
        filename=body.filename,
        headers=body.headers,
        auto_extract=body.auto_extract,
    )
    if body.notify_agent:
        with get_conn() as conn:
            msg = f"[NEW ATTACHMENT] {res.summary}"
            if res.extracted_files:
                preview = ", ".join(res.extracted_files[:15])
                msg += f"\nExtracted: {preview}"
            _insert_system_hint(conn, project_id, msg, creator="human")
    return res


@router.post("/projects/{project_id}/attachments/finalize")
def finalize_project_attachments(project_id: str):
    with get_conn() as conn:
        target_dir = resolve_project_attachment_dir(conn, project_id)
        summary = build_attachment_inventory_summary(target_dir)
        hint_id: str | None = None
        if summary:
            existing = conn.execute(
                "SELECT id FROM hints WHERE project_id = ? AND creator = 'system_attachments' LIMIT 1",
                (project_id,),
            ).fetchone()
            if existing:
                conn.execute(
                    "UPDATE hints SET content = ? WHERE id = ? AND project_id = ?",
                    (summary, existing["id"], project_id),
                )
                hint_id = existing["id"]
            else:
                hint_id = _insert_system_hint(conn, project_id, summary, creator="system_attachments")
        return {"hint_id": hint_id, "summary": summary}


@router.get("/projects/{project_id}/files", response_model=WorkspaceFileListResponse)
def list_project_workspace_files(project_id: str, subpath: str = "", max_entries: int = 500):
    with get_conn() as conn:
        row = get_project_or_404(conn, project_id)
        workdir = row["workdir"]
        if not workdir:
            return WorkspaceFileListResponse(workdir=None, unc_path=None, entries=[], truncated=False)
        target_dir = Path(workdir).expanduser()
        if not target_dir.exists() or not target_dir.is_dir():
            return WorkspaceFileListResponse(
                workdir=workdir,
                unc_path=posix_to_wsl_unc(workdir),
                entries=[],
                truncated=False,
            )
        entries, truncated = list_workspace_files(target_dir, subpath=subpath, max_entries=max(1, min(max_entries, 2000)))
        return WorkspaceFileListResponse(
            workdir=workdir,
            unc_path=posix_to_wsl_unc(workdir),
            entries=entries,
            truncated=truncated,
        )


@router.get("/projects/{project_id}/files/download")
def download_project_workspace_file(project_id: str, relpath: str = Query(..., min_length=1), inline: bool = False):
    with get_conn() as conn:
        row = get_project_or_404(conn, project_id)
        workdir = row["workdir"]
        if not workdir:
            raise HTTPException(404, "project has no workdir")
        target_dir = Path(workdir).expanduser()
        if not target_dir.exists():
            raise HTTPException(404, "workdir does not exist")
    safe_rel = resolve_safe_relpath(relpath, relpath)
    dest = resolve_dest_path(target_dir, safe_rel)
    if not dest.exists() or not dest.is_file():
        raise HTTPException(404, "file not found")
    if inline:
        size = dest.stat().st_size
        if size > 1024 * 1024:
            raise HTTPException(413, "file too large for inline preview (>1MB)")
        try:
            text = dest.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            text = dest.read_text(encoding="utf-8", errors="replace")
        return PlainTextResponse(text)
    return FileResponse(path=str(dest), filename=dest.name)


@router.put("/projects/{project_id}/budget", response_model=ProjectMeta)
def update_project_budget(project_id: str, body: BudgetRequest):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        conn.execute(
            "UPDATE projects SET max_sessions = ? WHERE id = ?",
            (body.max_sessions, project_id),
        )
        updated = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
        return project_meta_from_row(updated)


@router.put("/projects/{project_id}/escalate", response_model=ProjectMeta)
def update_project_escalate(project_id: str, body: EscalateRequest):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        conn.execute(
            "UPDATE projects SET escalated = ? WHERE id = ?",
            (1 if body.escalated else 0, project_id),
        )
        updated = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
        return project_meta_from_row(updated)


@router.put("/projects/{project_id}/focus-mode", response_model=ProjectMeta)
def update_project_focus_mode(project_id: str, body: FocusModeRequest):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        conn.execute(
            "UPDATE projects SET focus_mode = ? WHERE id = ?",
            (1 if body.enabled else 0, project_id),
        )
        updated = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
        return project_meta_from_row(updated)


@router.post("/projects/{project_id}/reason/hold")
def hold_project_reason(project_id: str, body: ReasonHoldRequest):
    with get_conn() as conn:
        check_project_active(conn, project_id)
        rows = conn.execute(
            "SELECT id FROM intents WHERE project_id = ? AND to_fact_id IS NULL AND cancelled_at IS NULL ORDER BY id ASC",
            (project_id,),
        ).fetchall()
        open_ids = [row["id"] for row in rows]
        if not open_ids:
            raise HTTPException(
                409,
                "Cannot hold_and_wait: no active/open intents exist for this project.",
            )
        now = utcnow()
        conn.execute(
            "UPDATE projects SET reason_trigger = ?, reason_last_heartbeat_at = ? WHERE id = ?",
            ("hold_and_wait", now, project_id),
        )
        return {
            "status": "holding",
            "project_id": project_id,
            "open_intent_ids": open_ids,
            "reason": body.reason,
            "worker": body.worker,
            "ts": now,
        }
