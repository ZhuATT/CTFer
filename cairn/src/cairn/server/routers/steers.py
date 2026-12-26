from __future__ import annotations

import uuid
from fastapi import APIRouter, HTTPException

from cairn.server.db import get_conn
from cairn.server.models import (
    CreateApprovalRequest,
    HighRiskGateRequest,
    IntentApprovalItem,
    IntentSteerItem,
    ProjectMeta,
    ResolveApprovalRequest,
    SteerAckRequest,
    SteerReconcileRequest,
    SteerRequest,
)
from cairn.server.services import (
    get_intent_or_404,
    get_project_or_404,
    next_hint_id,
    project_meta_from_row,
    utcnow,
)

router = APIRouter(tags=["steers"])


def _row_to_steer(row) -> IntentSteerItem:
    return IntentSteerItem(
        id=row["id"],
        project_id=row["project_id"],
        intent_id=row["intent_id"],
        session_id=row["session_id"],
        creator=row["creator"],
        content=row["content"],
        delivery_mode=row["delivery_mode"],
        status=row["status"],
        fallback_hint_id=row["fallback_hint_id"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


def _row_to_approval(row) -> IntentApprovalItem:
    return IntentApprovalItem(
        id=row["id"],
        project_id=row["project_id"],
        intent_id=row["intent_id"],
        session_id=row["session_id"],
        tool_name=row["tool_name"],
        command_preview=row["command_preview"],
        reason=row["reason"],
        status=row["status"],
        created_at=row["created_at"],
        resolved_at=row["resolved_at"],
    )


def _create_steer_fallback_hint(conn, project_id: str, intent_id: str, content: str, creator: str, prefix: str) -> str:
    hid = next_hint_id(conn, project_id)
    now = utcnow()
    conn.execute(
        "INSERT INTO hints (id, project_id, content, creator, created_at) VALUES (?, ?, ?, ?, ?)",
        (hid, project_id, f"[{prefix} {intent_id}] {content}", creator, now),
    )
    return hid


@router.post("/projects/{project_id}/intents/{intent_id}/steer")
def send_intent_steer(project_id: str, intent_id: str, body: SteerRequest):
    steer_id = (body.control_request_id or "").strip() or f"steer_{uuid.uuid4().hex[:16]}"
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        intent_row = get_intent_or_404(conn, project_id, intent_id)

        existing = conn.execute("SELECT * FROM intent_steers WHERE id = ?", (steer_id,)).fetchone()
        if existing is not None:
            item = _row_to_steer(existing)
            if item.fallback_hint_id:
                return {"routed_to": "hint", "hint_id": item.fallback_hint_id, "steer": item}
            return {"routed_to": "steer", "steer": item}

        is_running = (
            intent_row["to_fact_id"] is None
            and intent_row["cancelled_at"] is None
            and intent_row["worker"] is not None
        )
        now = utcnow()
        if is_running:
            conn.execute(
                """
                INSERT INTO intent_steers (id, project_id, intent_id, session_id, creator, content, delivery_mode, status, fallback_hint_id, created_at, updated_at)
                VALUES (?, ?, ?, NULL, ?, ?, ?, 'queued', NULL, ?, ?)
                """,
                (steer_id, project_id, intent_id, body.creator, body.content, body.delivery_mode, now, now),
            )
            row = conn.execute("SELECT * FROM intent_steers WHERE id = ?", (steer_id,)).fetchone()
            return {"routed_to": "steer", "steer": _row_to_steer(row)}

        if not body.fallback_to_hint:
            raise HTTPException(409, "Intent is not currently running")

        hid = _create_steer_fallback_hint(conn, project_id, intent_id, body.content, body.creator, "STEER→HINT")
        conn.execute(
            """
            INSERT INTO intent_steers (id, project_id, intent_id, session_id, creator, content, delivery_mode, status, fallback_hint_id, created_at, updated_at)
            VALUES (?, ?, ?, NULL, ?, ?, ?, 'dropped_after_exit', ?, ?, ?)
            """,
            (steer_id, project_id, intent_id, body.creator, body.content, body.delivery_mode, hid, now, now),
        )
        row = conn.execute("SELECT * FROM intent_steers WHERE id = ?", (steer_id,)).fetchone()
        return {"routed_to": "hint", "hint_id": hid, "steer": _row_to_steer(row)}


@router.get("/projects/{project_id}/steers", response_model=list[IntentSteerItem])
def list_project_steers(project_id: str, intent_id: str | None = None, limit: int = 50):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        cap = max(1, min(limit, 200))
        if intent_id:
            rows = conn.execute(
                "SELECT * FROM intent_steers WHERE project_id = ? AND intent_id = ? ORDER BY created_at ASC LIMIT ?",
                (project_id, intent_id, cap),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM intent_steers WHERE project_id = ? ORDER BY created_at DESC LIMIT ?",
                (project_id, cap),
            ).fetchall()
        return [_row_to_steer(r) for r in rows]


@router.get("/internal/steers/poll", response_model=list[IntentSteerItem])
def poll_queued_steers(project_id: str, intent_id: str, session_id: str | None = None):
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT * FROM intent_steers
            WHERE project_id = ? AND intent_id = ? AND status = 'queued'
            ORDER BY created_at ASC
            """,
            (project_id, intent_id),
        ).fetchall()
        if not rows:
            return []
        now = utcnow()
        ids = [r["id"] for r in rows]
        placeholders = ",".join("?" for _ in ids)
        conn.execute(
            f"UPDATE intent_steers SET status = 'delivered', session_id = ?, updated_at = ? WHERE id IN ({placeholders})",
            (session_id, now, *ids),
        )
        updated = conn.execute(
            f"SELECT * FROM intent_steers WHERE id IN ({placeholders}) ORDER BY created_at ASC",
            tuple(ids),
        ).fetchall()
        return [_row_to_steer(r) for r in updated]


@router.post("/internal/steers/{steer_id}/ack", response_model=IntentSteerItem)
def ack_steer(steer_id: str, body: SteerAckRequest):
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM intent_steers WHERE id = ?", (steer_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "Steer not found")
        now = utcnow()
        fallback_hint_id = row["fallback_hint_id"]
        if body.status == "dropped_after_exit" and fallback_hint_id is None:
            intent_row = conn.execute(
                "SELECT cancelled_at FROM intents WHERE id = ? AND project_id = ?",
                (row["intent_id"], row["project_id"]),
            ).fetchone()
            if intent_row is not None and intent_row["cancelled_at"] is None:
                fallback_hint_id = _create_steer_fallback_hint(
                    conn,
                    row["project_id"],
                    row["intent_id"],
                    row["content"],
                    row["creator"],
                    "STEER_FALLBACK",
                )
        conn.execute(
            """
            UPDATE intent_steers
            SET status = ?, session_id = COALESCE(?, session_id), fallback_hint_id = ?, updated_at = ?
            WHERE id = ?
            """,
            (body.status, body.session_id, fallback_hint_id, now, steer_id),
        )
        updated = conn.execute("SELECT * FROM intent_steers WHERE id = ?", (steer_id,)).fetchone()
        return _row_to_steer(updated)


@router.post("/internal/steers/reconcile")
def reconcile_steers(body: SteerReconcileRequest):
    with get_conn() as conn:
        intent_row = conn.execute(
            "SELECT to_fact_id, cancelled_at, worker FROM intents WHERE id = ? AND project_id = ?",
            (body.intent_id, body.project_id),
        ).fetchone()
        is_cancelled = intent_row is not None and intent_row["cancelled_at"] is not None
        is_ended_or_unclaimed = (
            intent_row is None
            or intent_row["to_fact_id"] is not None
            or intent_row["cancelled_at"] is not None
            or intent_row["worker"] is None
        )

        # 1. Reconcile delivered rows for this session_id
        if body.session_id:
            delivered_rows = conn.execute(
                """
                SELECT * FROM intent_steers
                WHERE project_id = ? AND intent_id = ? AND status = 'delivered' AND session_id = ?
                """,
                (body.project_id, body.intent_id, body.session_id),
            ).fetchall()
        else:
            delivered_rows = conn.execute(
                """
                SELECT * FROM intent_steers
                WHERE project_id = ? AND intent_id = ? AND status = 'delivered'
                """,
                (body.project_id, body.intent_id),
            ).fetchall()

        now = utcnow()
        reconciled_ids: list[str] = []
        for r in delivered_rows:
            hid = r["fallback_hint_id"]
            if hid is None and not is_cancelled:
                hid = _create_steer_fallback_hint(
                    conn, body.project_id, body.intent_id, r["content"], r["creator"], "STEER_FALLBACK"
                )
            conn.execute(
                "UPDATE intent_steers SET status = 'dropped_after_exit', fallback_hint_id = ?, updated_at = ? WHERE id = ?",
                (hid, now, r["id"]),
            )
            reconciled_ids.append(r["id"])

        # 2. Only if intent is ended/cancelled/unclaimed, also reconcile queued rows
        if is_ended_or_unclaimed:
            queued_rows = conn.execute(
                "SELECT * FROM intent_steers WHERE project_id = ? AND intent_id = ? AND status = 'queued'",
                (body.project_id, body.intent_id),
            ).fetchall()
            for r in queued_rows:
                hid = r["fallback_hint_id"]
                if hid is None and not is_cancelled:
                    hid = _create_steer_fallback_hint(
                        conn, body.project_id, body.intent_id, r["content"], r["creator"], "STEER_FALLBACK"
                    )
                conn.execute(
                    "UPDATE intent_steers SET status = 'dropped_after_exit', fallback_hint_id = ?, updated_at = ? WHERE id = ?",
                    (hid, now, r["id"]),
                )
                reconciled_ids.append(r["id"])

        return {"reconciled": len(reconciled_ids), "steer_ids": reconciled_ids}


@router.put("/projects/{project_id}/high-risk-gate", response_model=ProjectMeta)
def update_high_risk_gate(project_id: str, body: HighRiskGateRequest):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        conn.execute(
            "UPDATE projects SET high_risk_gate = ? WHERE id = ?",
            (1 if body.enabled else 0, project_id),
        )
        row = get_project_or_404(conn, project_id)
        return project_meta_from_row(row)


@router.post("/internal/approvals", response_model=IntentApprovalItem, status_code=201)
def create_approval(body: CreateApprovalRequest):
    aid = f"appr_{uuid.uuid4().hex[:14]}"
    now = utcnow()
    with get_conn() as conn:
        get_project_or_404(conn, body.project_id)
        conn.execute(
            """
            INSERT INTO intent_approvals (id, project_id, intent_id, session_id, tool_name, command_preview, reason, status, created_at, resolved_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, NULL)
            """,
            (aid, body.project_id, body.intent_id, body.session_id, body.tool_name, body.command_preview[:500], body.reason[:300], now),
        )
        row = conn.execute("SELECT * FROM intent_approvals WHERE id = ?", (aid,)).fetchone()
        return _row_to_approval(row)


@router.get("/internal/approvals/{approval_id}", response_model=IntentApprovalItem)
def get_approval(approval_id: str):
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM intent_approvals WHERE id = ?", (approval_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "Approval not found")
        return _row_to_approval(row)


@router.get("/projects/{project_id}/approvals", response_model=list[IntentApprovalItem])
def list_project_approvals(project_id: str, status: str | None = None):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        if status:
            rows = conn.execute(
                "SELECT * FROM intent_approvals WHERE project_id = ? AND status = ? ORDER BY created_at DESC LIMIT 50",
                (project_id, status),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM intent_approvals WHERE project_id = ? ORDER BY created_at DESC LIMIT 50",
                (project_id,),
            ).fetchall()
        return [_row_to_approval(r) for r in rows]


@router.post("/projects/{project_id}/approvals/{approval_id}/resolve", response_model=IntentApprovalItem)
def resolve_approval(project_id: str, approval_id: str, body: ResolveApprovalRequest):
    with get_conn() as conn:
        get_project_or_404(conn, project_id)
        row = conn.execute(
            "SELECT * FROM intent_approvals WHERE id = ? AND project_id = ?",
            (approval_id, project_id),
        ).fetchone()
        if row is None:
            raise HTTPException(404, "Approval not found")
        if row["status"] != "pending":
            return _row_to_approval(row)
        now = utcnow()
        conn.execute(
            "UPDATE intent_approvals SET status = ?, resolved_at = ? WHERE id = ?",
            (body.status, now, approval_id),
        )
        updated = conn.execute("SELECT * FROM intent_approvals WHERE id = ?", (approval_id,)).fetchone()
        return _row_to_approval(updated)
