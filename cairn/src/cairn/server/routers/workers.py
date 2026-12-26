from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter

from cairn.server import db
from cairn.server.models import (
    WorkerEnabledUpdate,
    WorkerStatusItem,
    WorkerStatusListResponse,
    WorkerStatusUpdate,
)
from cairn.server.services import utcnow

router = APIRouter()

MAX_ERROR_SUMMARY_CHARS = 400
ALLOWED_META_KEYS = frozenset(
    {
        "config_file",
        "provider",
        "model",
        "thinking",
        "task_types",
        "priority",
        "max_running",
        "provider_group",
        "enabled",
        "config_enabled",
        "probe_requested_at",
    }
)


def _sanitize_meta(meta: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in meta.items() if k in ALLOWED_META_KEYS}


def _parse_meta(raw: str | None) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        return {}


def _parse_iso_utc(raw: str | None) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _row_to_item(row: Any, *, expire_cooldown: bool = False) -> WorkerStatusItem:
    data = dict(row)
    raw_meta = data.pop("meta_json", "{}")
    if expire_cooldown:
        now_utc = datetime.now(timezone.utc)
        if (
            data.get("status") == "rejected"
            and data.get("phase") not in ("startup_healthcheck", "reload_healthcheck")
        ):
            cooldown_dt = _parse_iso_utc(data.get("cooldown_until"))
            if cooldown_dt is not None and cooldown_dt <= now_utc:
                data["status"] = "healthy"
                data["cooldown_until"] = None
                data["error_summary"] = ""
        elif (
            data.get("status") == "unhealthy"
            and data.get("phase") not in ("startup_healthcheck", "reload_healthcheck")
        ):
            cooldown_dt = _parse_iso_utc(data.get("cooldown_until"))
            if cooldown_dt is not None and cooldown_dt <= now_utc:
                data["cooldown_until"] = None
        elif data.get("status") == "failed" and not data.get("cooldown_until"):
            last_seen_dt = _parse_iso_utc(data.get("last_seen_at"))
            if last_seen_dt is not None and (now_utc - last_seen_dt).total_seconds() > 60:
                data["status"] = "healthy"
                data["cooldown_until"] = None
                data["error_summary"] = ""
    return WorkerStatusItem(**data, meta=_parse_meta(raw_meta))


@router.put("/workers/{worker}/status", response_model=WorkerStatusItem)
def upsert_worker_status(worker: str, body: WorkerStatusUpdate) -> WorkerStatusItem:
    now = utcnow()
    fields_set = body.model_fields_set

    with db.get_conn() as conn:
        existing = conn.execute(
            """
            SELECT worker, status, phase, error_summary, last_seen_at, cooldown_until, meta_json
            FROM worker_status WHERE worker = ?
            """,
            (worker,),
        ).fetchone()

        if body.status is None:
            effective_status = existing["status"] if existing is not None else "healthy"
            effective_phase = (
                body.phase
                if body.phase is not None
                else (existing["phase"] if existing is not None else "")
            )
            effective_summary = existing["error_summary"] if existing is not None else ""
            effective_cooldown = existing["cooldown_until"] if existing is not None else None
            effective_last_seen = existing["last_seen_at"] if existing is not None else now
        else:
            effective_status = body.status
            effective_phase = body.phase if body.phase is not None else ""
            if body.status == "healthy":
                effective_summary = ""
            elif body.error_summary is not None:
                effective_summary = body.error_summary.strip()[:MAX_ERROR_SUMMARY_CHARS]
            else:
                effective_summary = existing["error_summary"] if existing is not None else ""
            effective_cooldown = (
                body.cooldown_until
                if "cooldown_until" in fields_set
                else (None if body.status == "healthy" else (existing["cooldown_until"] if existing is not None else None))
            )
            effective_last_seen = now

        if body.meta is not None:
            sanitized = _sanitize_meta(body.meta)
            existing_meta = _parse_meta(existing["meta_json"]) if existing is not None else {}
            if existing is not None:
                old_cfg = existing_meta.get("config_enabled")
                new_cfg = sanitized.get("config_enabled")
                if old_cfg is not None and new_cfg is not None and old_cfg == new_cfg and "enabled" in existing_meta:
                    sanitized["enabled"] = bool(existing_meta["enabled"])
                elif "enabled" not in sanitized and new_cfg is not None:
                    sanitized["enabled"] = bool(new_cfg)
                if "probe_requested_at" not in sanitized and existing_meta.get("probe_requested_at"):
                    sanitized["probe_requested_at"] = existing_meta["probe_requested_at"]
            else:
                if "enabled" not in sanitized and "config_enabled" in sanitized:
                    sanitized["enabled"] = bool(sanitized["config_enabled"])
            if "probe_requested_at" in sanitized and not sanitized["probe_requested_at"]:
                sanitized.pop("probe_requested_at", None)
            effective_meta_json = json.dumps(sanitized, ensure_ascii=False)
        elif existing is not None:
            effective_meta_json = existing["meta_json"]
        else:
            effective_meta_json = "{}"

        conn.execute(
            """
            INSERT INTO worker_status (worker, status, phase, error_summary, last_seen_at, cooldown_until, meta_json)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(worker) DO UPDATE SET
                status = excluded.status,
                phase = excluded.phase,
                error_summary = excluded.error_summary,
                last_seen_at = excluded.last_seen_at,
                cooldown_until = excluded.cooldown_until,
                meta_json = excluded.meta_json
            """,
            (
                worker,
                effective_status,
                effective_phase,
                effective_summary,
                effective_last_seen,
                effective_cooldown,
                effective_meta_json,
            ),
        )
        row = conn.execute(
            """
            SELECT worker, status, phase, error_summary, last_seen_at, cooldown_until, meta_json
            FROM worker_status WHERE worker = ?
            """,
            (worker,),
        ).fetchone()
    assert row is not None
    return _row_to_item(row)


@router.get("/workers/status", response_model=WorkerStatusListResponse)
def list_worker_status() -> WorkerStatusListResponse:
    with db.get_conn() as conn:
        rows = conn.execute(
            """
            SELECT worker, status, phase, error_summary, last_seen_at, cooldown_until, meta_json
            FROM worker_status ORDER BY worker ASC
            """
        ).fetchall()
    return WorkerStatusListResponse(items=[_row_to_item(row, expire_cooldown=True) for row in rows])


@router.patch("/workers/{worker}/enabled", response_model=WorkerStatusItem)
def set_worker_enabled(worker: str, body: WorkerEnabledUpdate) -> WorkerStatusItem:
    now = utcnow()
    with db.get_conn() as conn:
        existing = conn.execute(
            """
            SELECT worker, status, phase, error_summary, last_seen_at, cooldown_until, meta_json
            FROM worker_status WHERE worker = ?
            """,
            (worker,),
        ).fetchone()
        if existing is None:
            meta = {"enabled": bool(body.enabled)}
            conn.execute(
                """
                INSERT INTO worker_status (worker, status, phase, error_summary, last_seen_at, cooldown_until, meta_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (worker, "healthy", "", "", now, None, json.dumps(meta, ensure_ascii=False)),
            )
        else:
            meta = _parse_meta(existing["meta_json"])
            meta["enabled"] = bool(body.enabled)
            conn.execute(
                "UPDATE worker_status SET meta_json = ? WHERE worker = ?",
                (json.dumps(meta, ensure_ascii=False), worker),
            )
        row = conn.execute(
            """
            SELECT worker, status, phase, error_summary, last_seen_at, cooldown_until, meta_json
            FROM worker_status WHERE worker = ?
            """,
            (worker,),
        ).fetchone()
    assert row is not None
    return _row_to_item(row, expire_cooldown=True)


@router.post("/workers/{worker}/reprobe", response_model=WorkerStatusItem)
def request_worker_reprobe(worker: str) -> WorkerStatusItem:
    now = utcnow()
    with db.get_conn() as conn:
        existing = conn.execute(
            """
            SELECT worker, status, phase, error_summary, last_seen_at, cooldown_until, meta_json
            FROM worker_status WHERE worker = ?
            """,
            (worker,),
        ).fetchone()
        if existing is None:
            meta = {"probe_requested_at": now}
            conn.execute(
                """
                INSERT INTO worker_status (worker, status, phase, error_summary, last_seen_at, cooldown_until, meta_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (worker, "healthy", "", "", now, None, json.dumps(meta, ensure_ascii=False)),
            )
        else:
            meta = _parse_meta(existing["meta_json"])
            meta["probe_requested_at"] = now
            conn.execute(
                "UPDATE worker_status SET meta_json = ? WHERE worker = ?",
                (json.dumps(meta, ensure_ascii=False), worker),
            )
        row = conn.execute(
            """
            SELECT worker, status, phase, error_summary, last_seen_at, cooldown_until, meta_json
            FROM worker_status WHERE worker = ?
            """,
            (worker,),
        ).fetchone()
    assert row is not None
    return _row_to_item(row, expire_cooldown=True)


@router.delete("/workers/{worker}/status", status_code=204)
def delete_worker_status(worker: str) -> None:
    with db.get_conn() as conn:
        conn.execute("DELETE FROM worker_status WHERE worker = ?", (worker,))
