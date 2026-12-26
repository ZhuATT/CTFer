from __future__ import annotations

from dataclasses import dataclass
from typing import Any
import logging
import threading

from pydantic import TypeAdapter
import requests
from requests.adapters import HTTPAdapter

from cairn.server.models import Intent, ProjectDetail, ProjectSummary, Settings

LOG = logging.getLogger(__name__)


class ProtocolError(RuntimeError):
    def __init__(self, message: str, status_code: int, response_text: str = ""):
        super().__init__(message)
        self.status_code = status_code
        self.response_text = response_text


@dataclass(slots=True)
class ApiResult:
    status_code: int
    data: Any | None = None
    text: str = ""

    @property
    def ok(self) -> bool:
        return 200 <= self.status_code < 300


class CairnClient:
    def __init__(self, base_url: str, timeout: float = 10.0):
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout
        self._summary_adapter = TypeAdapter(list[ProjectSummary])
        self._local = threading.local()
        self._sessions: dict[int, requests.Session] = {}
        self._sessions_lock = threading.Lock()

    def close(self) -> None:
        with self._sessions_lock:
            sessions = list(self._sessions.values())
            self._sessions.clear()
        for session in sessions:
            session.close()

    def list_projects(self) -> list[ProjectSummary]:
        response = self._session().get(self._url("/projects"), timeout=self._timeout)
        response.raise_for_status()
        return self._summary_adapter.validate_python(response.json())

    def get_project(self, project_id: str) -> ProjectDetail:
        response = self._session().get(self._url(f"/projects/{project_id}"), timeout=self._timeout)
        response.raise_for_status()
        return ProjectDetail.model_validate(response.json())

    def get_settings(self) -> Settings:
        response = self._session().get(self._url("/settings"), timeout=self._timeout)
        response.raise_for_status()
        return Settings.model_validate(response.json())

    def export_project(self, project_id: str) -> str:
        response = self._session().get(
            self._url(f"/projects/{project_id}/export"),
            params={"format": "yaml"},
            timeout=self._timeout,
        )
        response.raise_for_status()
        return response.text

    def heartbeat(self, project_id: str, intent_id: str, worker: str) -> ApiResult:
        return self._request_json(
            "POST",
            f"/projects/{project_id}/intents/{intent_id}/heartbeat",
            json={"worker": worker},
        )

    def claim_reason(self, project_id: str, worker: str, trigger: str) -> ApiResult:
        return self._request_json(
            "POST",
            f"/projects/{project_id}/reason/claim",
            json={"worker": worker, "trigger": trigger},
        )

    def reason_heartbeat(self, project_id: str, worker: str) -> ApiResult:
        return self._request_json(
            "POST",
            f"/projects/{project_id}/reason/heartbeat",
            json={"worker": worker},
        )

    def release_reason(self, project_id: str, worker: str) -> ApiResult:
        return self._request_json(
            "POST",
            f"/projects/{project_id}/reason/release",
            json={"worker": worker},
        )

    def release(self, project_id: str, intent_id: str, worker: str) -> ApiResult:
        return self._request_json(
            "POST",
            f"/projects/{project_id}/intents/{intent_id}/release",
            json={"worker": worker},
        )

    def conclude(self, project_id: str, intent_id: str, worker: str, description: str) -> ApiResult:
        return self._request_json(
            "POST",
            f"/projects/{project_id}/intents/{intent_id}/conclude",
            json={"worker": worker, "description": description},
        )

    def complete(self, project_id: str, from_ids: list[str], description: str, worker: str) -> ApiResult:
        return self._request_json(
            "POST",
            f"/projects/{project_id}/complete",
            json={"from": from_ids, "description": description, "worker": worker},
        )

    def create_intent(self, project_id: str, from_ids: list[str], description: str, creator: str) -> ApiResult:
        return self._request_json(
            "POST",
            f"/projects/{project_id}/intents",
            json={"from": from_ids, "description": description, "creator": creator, "worker": None},
        )

    def create_execution_record(self, project_id: str, payload: dict[str, Any]) -> ApiResult:
        return self._request_json(
            "POST",
            f"/projects/{project_id}/executions",
            json=payload,
        )

    def create_hint(self, project_id: str, content: str, creator: str = "flag_guard") -> ApiResult:
        return self._request_json(
            "POST",
            f"/projects/{project_id}/hints",
            json={"content": content, "creator": creator},
        )

    def cancel_intent(
        self,
        project_id: str,
        intent_id: str,
        *,
        reason: str | None = None,
        cancelled_by: str = "human",
    ) -> ApiResult:
        return self._request_json(
            "POST",
            f"/projects/{project_id}/intents/{intent_id}/cancel",
            json={"reason": reason, "cancelled_by": cancelled_by},
        )

    def reconcile_steers(
        self,
        project_id: str,
        intent_id: str,
        session_id: str | None = None,
    ) -> ApiResult:
        return self._request_json(
            "POST",
            "/internal/steers/reconcile",
            json={"project_id": project_id, "intent_id": intent_id, "session_id": session_id},
        )

    def report_worker_status(
        self,
        worker: str,
        status: str | None = None,
        *,
        phase: str | None = None,
        error_summary: str | None = None,
        cooldown_until: str | None = None,
        meta: dict[str, Any] | None = None,
    ) -> None:
        try:
            payload: dict[str, Any] = {}
            if status is not None:
                payload["status"] = status
                payload["phase"] = phase or ""
                payload["cooldown_until"] = cooldown_until
            elif phase is not None:
                payload["phase"] = phase
            if error_summary is not None:
                payload["error_summary"] = error_summary
            if meta is not None:
                payload["meta"] = meta
            self._request_json(
                "PUT",
                f"/workers/{worker}/status",
                json=payload,
            )
        except Exception:
            LOG.debug("best-effort report_worker_status failed worker=%s status=%s", worker, status, exc_info=True)

    def list_worker_status(self) -> list[dict[str, Any]]:
        response = self._session().get(self._url("/workers/status"), timeout=self._timeout)
        response.raise_for_status()
        payload = response.json()
        if isinstance(payload, dict) and isinstance(payload.get("items"), list):
            return payload["items"]
        return []

    def delete_worker_status(self, worker: str) -> None:
        try:
            self._session().delete(
                self._url(f"/workers/{worker}/status"),
                timeout=self._timeout,
            )
        except Exception:
            LOG.debug("best-effort delete_worker_status failed worker=%s", worker, exc_info=True)

    def stop_project(self, project_id: str, pause_reason: str | None = None) -> ApiResult:
        payload: dict[str, Any] = {"status": "stopped"}
        if pause_reason is not None and pause_reason.strip():
            payload["pause_reason"] = pause_reason.strip()[:300]
        return self._request_json("PUT", f"/projects/{project_id}/status", json=payload)

    def list_executions(self, project_id: str, limit: int = 200) -> list[dict[str, Any]]:
        res = self._request_json("GET", f"/projects/{project_id}/executions?limit={limit}", None)
        if res.ok and isinstance(res.data, dict) and isinstance(res.data.get("items"), list):
            return res.data["items"]
        if res.ok and isinstance(res.data, list):
            return res.data
        return []

    def set_project_escalated(self, project_id: str, escalated: bool) -> ApiResult:
        return self._request_json("PUT", f"/projects/{project_id}/escalate", json={"escalated": escalated})

    def _request_json(self, method: str, path: str, json: dict[str, Any] | None = None) -> ApiResult:
        try:
            response = self._session().request(
                method,
                self._url(path),
                json=json,
                timeout=self._timeout,
            )
        except requests.RequestException as exc:
            LOG.warning("request failed method=%s path=%s error=%s", method, path, exc)
            return ApiResult(status_code=0, text=str(exc))
        data: Any | None = None
        if response.headers.get("content-type", "").startswith("application/json"):
            data = response.json()
        return ApiResult(status_code=response.status_code, data=data, text=response.text)

    def _url(self, path: str) -> str:
        return f"{self._base_url}{path}"

    def _session(self) -> requests.Session:
        session = getattr(self._local, "session", None)
        if session is not None:
            return session

        session = requests.Session()
        session.trust_env = False
        adapter = HTTPAdapter(pool_connections=64, pool_maxsize=64, pool_block=False)
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        self._local.session = session
        with self._sessions_lock:
            self._sessions[threading.get_ident()] = session
        return session
