from fastapi import APIRouter, HTTPException

from cairn.server.db import get_conn
from cairn.server.models import (
    CancelIntentRequest,
    ConcludeRequest,
    ConcludeResponse,
    CreateIntentRequest,
    Fact,
    HeartbeatRequest,
    Intent,
    ResolveApprovalRequest,
)
from cairn.server.services import (
    check_project_active,
    get_claimable_open_intent_or_404,
    get_intent_or_404,
    get_project_or_404,
    get_releasable_open_intent_or_404,
    intent_to_model,
    next_fact_id,
    next_intent_id,
    utcnow,
    validate_facts_exist,
    validate_intent_creator_worker,
    validate_goal_not_in_sources,
)

router = APIRouter(tags=["intents"])


@router.post(
    "/projects/{project_id}/intents",
    response_model=Intent,
    status_code=201,
)
def create_intent(project_id: str, body: CreateIntentRequest):
    with get_conn() as conn:
        proj_row = check_project_active(conn, project_id)
        validate_facts_exist(conn, project_id, body.from_)
        validate_goal_not_in_sources(body.from_)
        validate_intent_creator_worker(body.creator, body.worker)

        high_risk_gate = bool(proj_row["high_risk_gate"]) if "high_risk_gate" in proj_row.keys() else False
        needs_approval = high_risk_gate and body.description.lstrip().startswith("[HIGH_RISK_CONFIRM]")
        approval_status = "pending" if needs_approval else None
        effective_worker = None if needs_approval else body.worker

        now = utcnow()
        iid = next_intent_id(conn, project_id)
        claimed = effective_worker is not None
        conn.execute(
            "INSERT INTO intents (id, project_id, to_fact_id, description, creator, worker, last_heartbeat_at, created_at, concluded_at, approval_status) VALUES (?, ?, NULL, ?, ?, ?, ?, ?, NULL, ?)",
            (
                iid,
                project_id,
                body.description,
                body.creator,
                effective_worker,
                now if claimed else None,
                now,
                approval_status,
            ),
        )
        for fid in body.from_:
            conn.execute(
                "INSERT INTO intent_sources (intent_id, project_id, fact_id) VALUES (?, ?, ?)",
                (iid, project_id, fid),
            )

        return Intent(
            id=iid,
            **{"from": body.from_},
            to=None,
            description=body.description,
            creator=body.creator,
            worker=effective_worker,
            last_heartbeat_at=now if claimed else None,
            created_at=now,
            concluded_at=None,
            approval_status=approval_status,
        )


@router.post(
    "/projects/{project_id}/intents/{intent_id}/heartbeat",
    response_model=Intent,
)
def heartbeat(project_id: str, intent_id: str, body: HeartbeatRequest):
    with get_conn() as conn:
        check_project_active(conn, project_id)
        get_claimable_open_intent_or_404(conn, project_id, intent_id, body.worker)

        now = utcnow()
        conn.execute(
            "UPDATE intents SET worker = ?, last_heartbeat_at = ? WHERE id = ? AND project_id = ?",
            (body.worker, now, intent_id, project_id),
        )

        updated = conn.execute(
            "SELECT * FROM intents WHERE id = ? AND project_id = ?",
            (intent_id, project_id),
        ).fetchone()
        return intent_to_model(conn, updated, project_id)


@router.post(
    "/projects/{project_id}/intents/{intent_id}/release",
    response_model=Intent,
)
def release(project_id: str, intent_id: str, body: HeartbeatRequest):
    with get_conn() as conn:
        check_project_active(conn, project_id)
        row = get_releasable_open_intent_or_404(conn, project_id, intent_id, body.worker)

        if row["worker"] == body.worker:
            conn.execute(
                "UPDATE intents SET worker = NULL WHERE id = ? AND project_id = ?",
                (intent_id, project_id),
            )
            row = conn.execute(
                "SELECT * FROM intents WHERE id = ? AND project_id = ?",
                (intent_id, project_id),
            ).fetchone()

        return intent_to_model(conn, row, project_id)


@router.post(
    "/projects/{project_id}/intents/{intent_id}/conclude",
    response_model=ConcludeResponse,
)
def conclude(project_id: str, intent_id: str, body: ConcludeRequest):
    with get_conn() as conn:
        check_project_active(conn, project_id)
        get_claimable_open_intent_or_404(conn, project_id, intent_id, body.worker)

        now = utcnow()
        fid = next_fact_id(conn, project_id)

        conn.execute(
            "INSERT INTO facts (id, project_id, description) VALUES (?, ?, ?)",
            (fid, project_id, body.description),
        )
        conn.execute(
            "UPDATE intents SET to_fact_id = ?, worker = ?, last_heartbeat_at = ?, concluded_at = ? WHERE id = ? AND project_id = ?",
            (fid, body.worker, now, now, intent_id, project_id),
        )

        updated = conn.execute(
            "SELECT * FROM intents WHERE id = ? AND project_id = ?",
            (intent_id, project_id),
        ).fetchone()

        return ConcludeResponse(
            fact=Fact(id=fid, description=body.description),
            intent=intent_to_model(conn, updated, project_id),
        )


@router.post(
    "/projects/{project_id}/intents/{intent_id}/cancel",
    response_model=Intent,
)
def cancel_intent(project_id: str, intent_id: str, body: CancelIntentRequest):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        row = get_intent_or_404(conn, project_id, intent_id)
        if row["to_fact_id"] is not None:
            raise HTTPException(409, "Intent already concluded")
        if row["cancelled_at"] is not None:
            return intent_to_model(conn, row, project_id)

        now = utcnow()
        reason = (body.reason or "").strip()[:300] or None
        cancelled_by = (body.cancelled_by or "").strip()[:80] or "human"
        conn.execute(
            """
            UPDATE intents
            SET cancelled_at = ?, cancel_reason = ?, cancelled_by = ?, worker = NULL
            WHERE id = ? AND project_id = ?
            """,
            (now, reason, cancelled_by, intent_id, project_id),
        )
        conn.execute(
            """
            UPDATE intent_steers
            SET status = 'rejected', updated_at = ?
            WHERE project_id = ? AND intent_id = ? AND status IN ('queued', 'delivered')
            """,
            (now, project_id, intent_id),
        )
        conn.execute(
            """
            UPDATE intent_approvals
            SET status = 'expired', resolved_at = ?
            WHERE project_id = ? AND intent_id = ? AND status = 'pending'
            """,
            (now, project_id, intent_id),
        )
        updated = get_intent_or_404(conn, project_id, intent_id)
        return intent_to_model(conn, updated, project_id)


@router.post(
    "/projects/{project_id}/intents/{intent_id}/approve",
    response_model=Intent,
)
def approve_intent(project_id: str, intent_id: str, body: ResolveApprovalRequest):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        row = get_intent_or_404(conn, project_id, intent_id)
        if row["to_fact_id"] is not None:
            raise HTTPException(409, "Intent already concluded")
        if row["cancelled_at"] is not None:
            raise HTTPException(409, "Intent already cancelled")
        now = utcnow()
        if body.status == "approved":
            conn.execute(
                "UPDATE intents SET approval_status = 'approved' WHERE id = ? AND project_id = ?",
                (intent_id, project_id),
            )
        else:
            conn.execute(
                """
                UPDATE intents
                SET approval_status = 'rejected', cancelled_at = ?, cancel_reason = 'rejected_by_human', cancelled_by = 'human', worker = NULL
                WHERE id = ? AND project_id = ?
                """,
                (now, intent_id, project_id),
            )
        updated = get_intent_or_404(conn, project_id, intent_id)
        return intent_to_model(conn, updated, project_id)
