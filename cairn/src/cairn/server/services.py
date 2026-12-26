from __future__ import annotations

import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from fastapi import HTTPException

from cairn.server.models import (
    Category,
    CreateExecutionRecordRequest,
    ExecutionRecordDetail,
    ExecutionRecordSummary,
    Intent,
    ProjectMeta,
    ProjectReason,
    WorkdirPreviewResponse,
)

def utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def next_project_id(conn: sqlite3.Connection) -> str:
    conn.execute("UPDATE counters SET value = value + 1 WHERE name = 'project'")
    row = conn.execute("SELECT value FROM counters WHERE name = 'project'").fetchone()
    return f"proj_{row['value']:03d}"


def next_category_id(conn: sqlite3.Connection) -> str:
    conn.execute("UPDATE counters SET value = value + 1 WHERE name = 'category'")
    row = conn.execute("SELECT value FROM counters WHERE name = 'category'").fetchone()
    return f"cat_{row['value']:03d}"


def _next_scoped_id(
    conn: sqlite3.Connection, kind: str, prefix: str, project_id: str
) -> str:
    conn.execute(
        "INSERT OR IGNORE INTO scoped_counters (project_id, kind, value) VALUES (?, ?, 0)",
        (project_id, kind),
    )
    conn.execute(
        "UPDATE scoped_counters SET value = value + 1 WHERE project_id = ? AND kind = ?",
        (project_id, kind),
    )
    row = conn.execute(
        "SELECT value FROM scoped_counters WHERE project_id = ? AND kind = ?",
        (project_id, kind),
    ).fetchone()
    assert row is not None
    return f"{prefix}{row['value']:03d}"


def next_fact_id(conn: sqlite3.Connection, project_id: str) -> str:
    return _next_scoped_id(conn, "fact", "f", project_id)


def next_intent_id(conn: sqlite3.Connection, project_id: str) -> str:
    return _next_scoped_id(conn, "intent", "i", project_id)


def next_hint_id(conn: sqlite3.Connection, project_id: str) -> str:
    return _next_scoped_id(conn, "hint", "h", project_id)


def next_execution_id(conn: sqlite3.Connection, project_id: str) -> str:
    conn.execute("INSERT OR IGNORE INTO counters (name, value) VALUES ('execution', 0)")
    existing_max = conn.execute(
        "SELECT COALESCE(MAX(CAST(SUBSTR(id, 6) AS INTEGER)), 0) AS m "
        "FROM execution_records WHERE id LIKE 'exec_%'"
    ).fetchone()["m"]
    conn.execute(
        "UPDATE counters SET value = MAX(value, ?) + 1 WHERE name = 'execution'",
        (existing_max,),
    )
    row = conn.execute("SELECT value FROM counters WHERE name = 'execution'").fetchone()
    return f"exec_{row['value']:03d}"


def get_project_or_404(conn: sqlite3.Connection, project_id: str) -> sqlite3.Row:
    row = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Project not found")
    return row


def category_from_row(row: sqlite3.Row) -> Category:
    return Category(
        id=row["id"],
        name=row["name"],
        created_at=row["created_at"],
    )


def get_category_or_404(conn: sqlite3.Connection, category_id: str) -> sqlite3.Row:
    row = conn.execute("SELECT * FROM categories WHERE id = ?", (category_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Category not found")
    return row


def validate_project_category(conn: sqlite3.Connection, category_id: str | None) -> str | None:
    if category_id is None:
        return None
    get_category_or_404(conn, category_id)
    return category_id


def check_project_active(conn: sqlite3.Connection, project_id: str) -> sqlite3.Row:
    row = get_project_or_404(conn, project_id)
    if row["status"] != "active":
        raise HTTPException(403, f"Project is {row['status']}")
    return row


def check_project_hint_writable(conn: sqlite3.Connection, project_id: str) -> sqlite3.Row:
    row = get_project_or_404(conn, project_id)
    if row["status"] not in ("active", "stopped", "completed"):
        raise HTTPException(403, f"Project is {row['status']}")
    return row


def check_project_completed(conn: sqlite3.Connection, project_id: str) -> sqlite3.Row:
    row = get_project_or_404(conn, project_id)
    if row["status"] != "completed":
        raise HTTPException(403, f"Project is {row['status']}")
    return row


def validate_facts_exist(
    conn: sqlite3.Connection, project_id: str, fact_ids: list[str]
) -> None:
    for fid in fact_ids:
        row = conn.execute(
            "SELECT 1 FROM facts WHERE id = ? AND project_id = ?", (fid, project_id)
        ).fetchone()
        if row is None:
            raise HTTPException(404, f"Fact {fid} not found")


def validate_goal_not_in_sources(fact_ids: list[str]) -> None:
    if "goal" in fact_ids:
        raise HTTPException(400, "goal cannot be used in from")


def validate_intent_creator_worker(creator: str, worker: str | None) -> None:
    if worker is not None and worker != creator:
        raise HTTPException(400, "worker must be null or equal to creator")


def get_intent_or_404(
    conn: sqlite3.Connection, project_id: str, intent_id: str
) -> sqlite3.Row:
    row = conn.execute(
        "SELECT * FROM intents WHERE id = ? AND project_id = ?",
        (intent_id, project_id),
    ).fetchone()
    if row is None:
        raise HTTPException(404, "Intent not found")
    return row


def get_claimable_open_intent_or_404(
    conn: sqlite3.Connection, project_id: str, intent_id: str, worker: str
) -> sqlite3.Row:
    expire_workers(conn, project_id)
    row = get_intent_or_404(conn, project_id, intent_id)
    if row["to_fact_id"] is not None:
        raise HTTPException(409, "Intent already concluded")
    if "cancelled_at" in row.keys() and row["cancelled_at"] is not None:
        raise HTTPException(409, "Intent already cancelled")
    if "approval_status" in row.keys() and row["approval_status"] == "pending":
        raise HTTPException(409, "Intent is awaiting approval")
    if row["worker"] is not None and row["worker"] != worker:
        raise HTTPException(409, f"Intent is currently claimed by {row['worker']}")
    return row


def get_releasable_open_intent_or_404(
    conn: sqlite3.Connection, project_id: str, intent_id: str, worker: str
) -> sqlite3.Row:
    expire_workers(conn, project_id)
    row = get_intent_or_404(conn, project_id, intent_id)
    if row["to_fact_id"] is not None:
        raise HTTPException(409, "Intent already concluded")
    if "cancelled_at" in row.keys() and row["cancelled_at"] is not None:
        raise HTTPException(409, "Intent already cancelled")
    if row["worker"] is None:
        return row
    if row["worker"] != worker:
        raise HTTPException(409, f"Intent is currently claimed by {row['worker']}")
    return row


def get_completion_intent_or_409(conn: sqlite3.Connection, project_id: str) -> sqlite3.Row:
    rows = conn.execute(
        "SELECT * FROM intents WHERE project_id = ? AND to_fact_id = 'goal'",
        (project_id,),
    ).fetchall()
    if not rows:
        raise HTTPException(409, "Completed project is missing its completion intent")
    if len(rows) != 1:
        raise HTTPException(409, "Completed project has multiple completion intents")
    return rows[0]


def intent_to_model(conn: sqlite3.Connection, row: sqlite3.Row, project_id: str) -> Intent:
    sources = conn.execute(
        "SELECT fact_id FROM intent_sources WHERE intent_id = ? AND project_id = ? ORDER BY rowid",
        (row["id"], project_id),
    ).fetchall()
    keys = row.keys()
    return Intent(
        id=row["id"],
        **{"from": [s["fact_id"] for s in sources]},
        to=row["to_fact_id"],
        description=row["description"],
        creator=row["creator"],
        worker=row["worker"],
        last_heartbeat_at=row["last_heartbeat_at"],
        created_at=row["created_at"],
        concluded_at=row["concluded_at"],
        cancelled_at=row["cancelled_at"] if "cancelled_at" in keys else None,
        cancel_reason=row["cancel_reason"] if "cancel_reason" in keys else None,
        cancelled_by=row["cancelled_by"] if "cancelled_by" in keys else None,
        approval_status=row["approval_status"] if "approval_status" in keys else None,
    )


def build_intents(conn: sqlite3.Connection, project_id: str) -> list[Intent]:
    rows = conn.execute(
        "SELECT * FROM intents WHERE project_id = ? ORDER BY created_at",
        (project_id,),
    ).fetchall()
    return [intent_to_model(conn, r, project_id) for r in rows]


def get_intent_timeout(conn: sqlite3.Connection) -> int:
    row = conn.execute("SELECT intent_timeout FROM settings WHERE rowid = 1").fetchone()
    return row["intent_timeout"]


def get_reason_timeout(conn: sqlite3.Connection) -> int:
    row = conn.execute("SELECT reason_timeout FROM settings WHERE rowid = 1").fetchone()
    return row["reason_timeout"]


def project_reason_from_row(row: sqlite3.Row) -> ProjectReason | None:
    if row["reason_worker"] is None:
        return None
    return ProjectReason(
        worker=row["reason_worker"],
        trigger=row["reason_trigger"],
        started_at=row["reason_started_at"],
        last_heartbeat_at=row["reason_last_heartbeat_at"],
    )


def project_meta_from_row(row: sqlite3.Row) -> ProjectMeta:
    return ProjectMeta(
        id=row["id"],
        title=row["title"],
        status=row["status"],
        created_at=row["created_at"],
        reason=project_reason_from_row(row),
        workdir=row["workdir"],
        category_id=row["category_id"],
        pause_reason=row["pause_reason"] if "pause_reason" in row.keys() else None,
        active_elapsed_ms=int(row["active_elapsed_ms"] or 0) if "active_elapsed_ms" in row.keys() else 0,
        active_started_at=row["active_started_at"] if "active_started_at" in row.keys() else None,
        high_risk_gate=bool(row["high_risk_gate"]) if "high_risk_gate" in row.keys() else False,
        max_sessions=int(row["max_sessions"]) if ("max_sessions" in row.keys() and row["max_sessions"] is not None) else None,
        escalated=bool(row["escalated"]) if "escalated" in row.keys() else False,
        focus_mode=bool(row["focus_mode"]) if "focus_mode" in row.keys() else False,
        preferred_bootstrap_worker=(
            row["preferred_bootstrap_worker"]
            if "preferred_bootstrap_worker" in row.keys()
            else None
        ),
        task_mode=(
            row["task_mode"]
            if ("task_mode" in row.keys() and row["task_mode"] in ("ctf_flag", "open_research"))
            else "ctf_flag"
        ),
    )


def _parse_iso_dt(value: str) -> datetime:
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def compute_next_timer_fields(
    row: sqlite3.Row,
    next_status: str,
    now_iso: str,
) -> tuple[int, str | None]:
    keys = row.keys()
    current_status = row["status"]
    elapsed_ms = int(row["active_elapsed_ms"] or 0) if "active_elapsed_ms" in keys else 0
    started_at = row["active_started_at"] if "active_started_at" in keys else None

    if current_status == next_status:
        return elapsed_ms, started_at

    if current_status == "active" and next_status in ("stopped", "completed"):
        if started_at:
            try:
                delta_ms = int((_parse_iso_dt(now_iso) - _parse_iso_dt(started_at)).total_seconds() * 1000)
                elapsed_ms += max(0, delta_ms)
            except Exception:
                pass
        return elapsed_ms, None

    if current_status in ("stopped", "completed") and next_status == "active":
        return elapsed_ms, now_iso

    return elapsed_ms, started_at


def build_execution_preview(text: str, limit: int = 1200) -> str:
    compact = " ".join(text.split())
    if len(compact) <= limit:
        return compact
    return compact[:limit].rstrip() + "..."


def execution_summary_from_row(row: sqlite3.Row) -> ExecutionRecordSummary:
    return ExecutionRecordSummary(
        id=row["id"],
        project_id=row["project_id"],
        intent_id=row["intent_id"],
        worker=row["worker"],
        phase=row["phase"],
        status=row["status"],
        output_visibility=row["output_visibility"],
        started_at=row["started_at"],
        finished_at=row["finished_at"],
        duration_ms=row["duration_ms"],
        returncode=row["returncode"],
        timed_out=bool(row["timed_out"]),
        cancelled=bool(row["cancelled"]),
        cancel_reason=row["cancel_reason"],
        session_id=row["session_id"],
        stdout_preview=row["stdout_preview"],
        stderr_preview=row["stderr_preview"],
    )


def execution_detail_from_row(row: sqlite3.Row) -> ExecutionRecordDetail:
    return ExecutionRecordDetail(
        **execution_summary_from_row(row).model_dump(),
        stdout=row["stdout"],
        stderr=row["stderr"],
    )


def get_execution_record_or_404(
    conn: sqlite3.Connection, project_id: str, execution_id: str
) -> sqlite3.Row:
    row = conn.execute(
        "SELECT * FROM execution_records WHERE project_id = ? AND id = ?",
        (project_id, execution_id),
    ).fetchone()
    if row is None:
        raise HTTPException(404, "Execution record not found")
    return row


def list_execution_records_rows(
    conn: sqlite3.Connection,
    project_id: str,
    *,
    limit: int = 50,
    phase: str | None = None,
    intent_id: str | None = None,
) -> list[sqlite3.Row]:
    safe_limit = max(1, min(limit, 200))
    query = """
        SELECT *
        FROM execution_records
        WHERE project_id = ?
    """
    params: list[object] = [project_id]
    if phase is not None:
        query += " AND phase = ?"
        params.append(phase)
    if intent_id is not None:
        query += " AND intent_id = ?"
        params.append(intent_id)
    query += " ORDER BY finished_at DESC, id DESC LIMIT ?"
    params.append(safe_limit)
    return conn.execute(query, tuple(params)).fetchall()


def create_execution_record_row(
    conn: sqlite3.Connection,
    project_id: str,
    body: CreateExecutionRecordRequest,
) -> sqlite3.Row:
    get_project_or_404(conn, project_id)
    execution_id = next_execution_id(conn, project_id)
    conn.execute(
        """
        INSERT INTO execution_records (
            id, project_id, intent_id, worker, phase, status, output_visibility,
            started_at, finished_at, duration_ms, returncode,
            timed_out, cancelled, cancel_reason, session_id,
            stdout_preview, stderr_preview, stdout, stderr
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            execution_id,
            project_id,
            body.intent_id,
            body.worker,
            body.phase,
            body.status,
            body.output_visibility,
            body.started_at,
            body.finished_at,
            body.duration_ms,
            body.returncode,
            int(body.timed_out),
            int(body.cancelled),
            body.cancel_reason,
            body.session_id,
            build_execution_preview(body.stdout),
            build_execution_preview(body.stderr),
            body.stdout,
            body.stderr,
        ),
    )
    return get_execution_record_or_404(conn, project_id, execution_id)


def validate_project_workdir(workdir: str) -> str:
    if not PurePosixPath(workdir).is_absolute():
        raise HTTPException(400, "workdir must be an absolute Linux path")
    path = Path(workdir)
    try:
        resolved = path.resolve(strict=True)
    except FileNotFoundError as exc:
        raise HTTPException(400, "workdir does not exist") from exc
    except OSError as exc:
        raise HTTPException(400, f"workdir is not accessible: {exc}") from exc
    if not resolved.is_dir():
        raise HTTPException(400, "workdir is not a directory")
    if not os.access(resolved, os.W_OK | os.X_OK):
        raise HTTPException(400, "workdir is not writable")
    try:
        with os.scandir(resolved) as entries:
            next(entries, None)
    except OSError as exc:
        raise HTTPException(400, f"workdir is not accessible: {exc}") from exc
    return workdir


_WIN_RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}
_ILLEGAL_SEGMENT_RE = re.compile(r'[\\/:*?"<>|\x00-\x1f\x7f]+')


def sanitize_workdir_segment(name: str, fallback: str = "item") -> str:
    text = (name or "").strip()
    text = _ILLEGAL_SEGMENT_RE.sub("_", text)
    text = re.sub(r"[\s_]+", "_", text)
    text = text.strip(" ._")
    if not text or text in (".", ".."):
        text = fallback
    if len(text) > 64:
        text = text[:64].rstrip(" ._") or fallback
    stem = text.split(".", 1)[0].upper()
    if stem in _WIN_RESERVED_NAMES:
        text = f"{text}_dir"
        if len(text) > 64:
            text = f"{text[:60]}_dir"
    return text


def get_default_workdir_root() -> str | None:
    raw = os.getenv("CAIRN_DEFAULT_WORKDIR_ROOT", "").strip()
    return raw or None


def is_workdir_grouped_by_category() -> bool:
    return os.getenv("CAIRN_WORKDIR_GROUP_BY_CATEGORY", "1").strip() != "0"


def get_wsl_distro() -> str:
    return os.getenv("CAIRN_WSL_DISTRO", "Ubuntu-22.04").strip() or "Ubuntu-22.04"


def get_max_upload_bytes() -> int:
    raw = os.getenv("CAIRN_MAX_UPLOAD_BYTES", "").strip()
    if not raw:
        return 2 * 1024 * 1024 * 1024
    try:
        val = int(raw)
        return val if val > 0 else 2 * 1024 * 1024 * 1024
    except ValueError:
        return 2 * 1024 * 1024 * 1024


def posix_to_wsl_unc(workdir: str | None) -> str | None:
    if not workdir:
        return None
    clean = workdir.strip()
    if not clean.startswith("/"):
        return None
    distro = get_wsl_distro()
    rest = clean.lstrip("/").replace("/", "\\")
    return f"\\\\wsl.localhost\\{distro}\\{rest}" if rest else f"\\\\wsl.localhost\\{distro}"


def _is_dir_non_empty(path: Path) -> bool:
    if path.is_symlink() or (path.exists() and not path.is_dir()):
        return True
    if not path.exists():
        return False
    try:
        with os.scandir(path) as entries:
            return next(entries, None) is not None
    except OSError:
        return True


def _plan_default_workdir(
    conn: sqlite3.Connection,
    title: str,
    category_id: str | None,
    fallback_id: str = "project",
) -> WorkdirPreviewResponse:
    root_raw = get_default_workdir_root()
    if not root_raw:
        return WorkdirPreviewResponse()
    root_path = Path(root_raw).expanduser().resolve()
    base = root_path
    if category_id and is_workdir_grouped_by_category():
        row = conn.execute("SELECT name FROM categories WHERE id = ?", (category_id,)).fetchone()
        cat_name = row["name"] if row else category_id
        cat_slug = sanitize_workdir_segment(cat_name, fallback=sanitize_workdir_segment(category_id, "uncategorized"))
        base = root_path / cat_slug

    title_slug = sanitize_workdir_segment(title, fallback=fallback_id)
    target = base / title_slug
    collision = False
    existing_path: str | None = None
    existing_non_empty = False

    if target.exists() or target.is_symlink():
        if _is_dir_non_empty(target):
            collision = True
            existing_path = str(target)
            existing_non_empty = True
            chosen: Path | None = None
            for idx in range(2, 1000):
                candidate = base / f"{title_slug}_{idx}"
                if not candidate.exists() and not candidate.is_symlink():
                    chosen = candidate
                    break
                if candidate.is_dir() and not candidate.is_symlink() and not _is_dir_non_empty(candidate):
                    chosen = candidate
                    break
            if chosen is None:
                chosen = base / f"{title_slug}_{fallback_id}"
            target = chosen

    return WorkdirPreviewResponse(
        resolved_path=str(target),
        base_path=str(base),
        collision=collision,
        existing_path=existing_path,
        existing_non_empty=existing_non_empty,
    )


def preview_default_workdir(
    conn: sqlite3.Connection,
    title: str,
    category_id: str | None = None,
) -> WorkdirPreviewResponse:
    return _plan_default_workdir(conn, title=title, category_id=category_id, fallback_id="project")


def resolve_or_create_default_workdir(
    conn: sqlite3.Connection,
    project_id: str,
    title: str,
    category_id: str | None = None,
) -> tuple[str | None, bool]:
    root_raw = get_default_workdir_root()
    if not root_raw:
        return None, False
    root_path = Path(root_raw).expanduser().resolve()
    plan = _plan_default_workdir(conn, title=title, category_id=category_id, fallback_id=project_id)
    if not plan.resolved_path:
        return None, False
    target = Path(plan.resolved_path)
    resolved_target = target.resolve(strict=False)
    if not resolved_target.is_relative_to(root_path):
        raise HTTPException(400, "resolved workdir escapes default root")
    existed_before = target.exists()
    target.mkdir(parents=True, exist_ok=True)
    validate_project_workdir(str(target))
    return str(target), (not existed_before)


def resolve_project_attachment_dir(conn: sqlite3.Connection, project_id: str) -> Path:
    row = conn.execute("SELECT workdir FROM projects WHERE id = ?", (project_id,)).fetchone()
    if not row:
        raise HTTPException(404, f"project not found: {project_id}")
    workdir = row["workdir"]
    if workdir:
        target = Path(workdir).expanduser()
        target.mkdir(parents=True, exist_ok=True)
        return target
    fallback_root = Path(os.getenv("CAIRN_WORKSPACE_ROOT", "~/.local/share/cairn/workspaces")).expanduser()
    target = fallback_root / f"cairn-local-{project_id}"
    target.mkdir(parents=True, exist_ok=True)
    return target


def clear_project_reason(conn: sqlite3.Connection, project_id: str) -> None:
    conn.execute(
        """
        UPDATE projects
        SET reason_worker = NULL,
            reason_trigger = NULL,
            reason_started_at = NULL,
            reason_last_heartbeat_at = NULL
        WHERE id = ?
        """,
        (project_id,),
    )


def expire_workers(conn: sqlite3.Connection, project_id: str | None = None) -> None:
    timeout = get_intent_timeout(conn)
    now = utcnow()
    query = """
        UPDATE intents
        SET worker = NULL
        WHERE to_fact_id IS NULL
          AND cancelled_at IS NULL
          AND worker IS NOT NULL
          AND last_heartbeat_at IS NOT NULL
          AND (julianday(?) - julianday(last_heartbeat_at)) * 86400 > ?
    """
    params: tuple = (now, timeout)
    if project_id is not None:
        query = query.replace("WHERE ", "WHERE project_id = ? AND ", 1)
        params = (project_id, now, timeout)
    conn.execute(query, params)


def expire_reason_leases(conn: sqlite3.Connection, project_id: str | None = None) -> None:
    timeout = get_reason_timeout(conn)
    now = utcnow()
    query = """
        UPDATE projects
        SET reason_worker = NULL,
            reason_trigger = NULL,
            reason_started_at = NULL,
            reason_last_heartbeat_at = NULL
        WHERE reason_worker IS NOT NULL
          AND reason_last_heartbeat_at IS NOT NULL
          AND (julianday(?) - julianday(reason_last_heartbeat_at)) * 86400 > ?
    """
    params: tuple = (now, timeout)
    if project_id is not None:
        query = query.replace("WHERE ", "WHERE id = ? AND ", 1)
        params = (project_id, now, timeout)
    conn.execute(query, params)
