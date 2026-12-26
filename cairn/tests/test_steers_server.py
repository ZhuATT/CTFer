from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from cairn.server import db
from cairn.server.app import app


class SteersServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tempdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tempdir.name) / "cairn.db"
        db._db_path = None
        db.configure(self.db_path)
        self.client = TestClient(app)

    def tearDown(self) -> None:
        db._db_path = None
        self._tempdir.cleanup()

    def _create_running_intent(self) -> tuple[str, str]:
        p = self.client.post("/projects", json={"title": "steer_proj", "origin": "o", "goal": "g"})
        pid = p.json()["project"]["id"]
        i = self.client.post(
            f"/projects/{pid}/intents",
            json={"from": ["origin"], "description": "probe endpoint", "creator": "w1", "worker": "w1"},
        )
        return pid, i.json()["id"]

    def test_steer_idempotency_poll_ack_and_session_reconcile(self) -> None:
        pid, iid = self._create_running_intent()

        # Idempotent steer creation
        r1 = self.client.post(
            f"/projects/{pid}/intents/{iid}/steer",
            json={"content": "check /admin", "delivery_mode": "steer", "control_request_id": "req-1"},
        )
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r1.json()["routed_to"], "steer")
        r2 = self.client.post(
            f"/projects/{pid}/intents/{iid}/steer",
            json={"content": "check /admin", "delivery_mode": "steer", "control_request_id": "req-1"},
        )
        self.assertEqual(r2.status_code, 200)
        self.assertEqual(r2.json()["steer"]["id"], "req-1")

        # Poll transitions queued -> delivered with session_id
        polled = self.client.get("/internal/steers/poll", params={"project_id": pid, "intent_id": iid, "session_id": "sess_A"})
        self.assertEqual(polled.status_code, 200)
        self.assertEqual(len(polled.json()), 1)
        self.assertEqual(polled.json()[0]["status"], "delivered")

        # Ack consumed
        ack = self.client.post("/internal/steers/req-1/ack", json={"status": "consumed", "session_id": "sess_A"})
        self.assertEqual(ack.status_code, 200)
        self.assertEqual(ack.json()["status"], "consumed")

        # Second steer delivered to sess_B, then reconcile sess_A must NOT touch sess_B
        self.client.post(
            f"/projects/{pid}/intents/{iid}/steer",
            json={"content": "try jwt none", "delivery_mode": "followUp", "control_request_id": "req-2"},
        )
        self.client.get("/internal/steers/poll", params={"project_id": pid, "intent_id": iid, "session_id": "sess_B"})
        rec_a = self.client.post("/internal/steers/reconcile", json={"project_id": pid, "intent_id": iid, "session_id": "sess_A"})
        self.assertEqual(rec_a.json()["reconciled"], 0)

        # Reconcile sess_B transitions delivered -> dropped_after_exit and creates 1 fallback hint
        rec_b = self.client.post("/internal/steers/reconcile", json={"project_id": pid, "intent_id": iid, "session_id": "sess_B"})
        self.assertEqual(rec_b.json()["reconciled"], 1)
        proj = self.client.get(f"/projects/{pid}").json()
        self.assertEqual(len(proj["hints"]), 1)
        self.assertIn("[STEER_FALLBACK", proj["hints"][0]["content"])

    def test_steer_on_unclaimed_or_ended_intent_falls_back_to_hint(self) -> None:
        p = self.client.post("/projects", json={"title": "steer_fb", "origin": "o", "goal": "g"})
        pid = p.json()["project"]["id"]
        i = self.client.post(
            f"/projects/{pid}/intents",
            json={"from": ["origin"], "description": "unclaimed", "creator": "r1"},
        )
        iid = i.json()["id"]
        r = self.client.post(
            f"/projects/{pid}/intents/{iid}/steer",
            json={"content": "use cookie X", "control_request_id": "req-fb"},
        )
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["routed_to"], "hint")
        self.assertTrue(r.json()["hint_id"].startswith("h"))

    def test_high_risk_gate_default_off_and_approval_flow(self) -> None:
        p = self.client.post("/projects", json={"title": "hr_proj", "origin": "o", "goal": "g"})
        pid = p.json()["project"]["id"]
        self.assertFalse(p.json()["project"]["high_risk_gate"])

        # Enable high_risk_gate
        g = self.client.put(f"/projects/{pid}/high-risk-gate", json={"enabled": True})
        self.assertEqual(g.status_code, 200)
        self.assertTrue(g.json()["high_risk_gate"])

        # [HIGH_RISK_CONFIRM] intent awaits approval
        i = self.client.post(
            f"/projects/{pid}/intents",
            json={"from": ["origin"], "description": "[HIGH_RISK_CONFIRM] reset target", "creator": "r1"},
        )
        self.assertEqual(i.status_code, 201)
        iid = i.json()["id"]
        self.assertEqual(i.json()["approval_status"], "pending")

        # Claiming pending intent returns 409
        hb = self.client.post(f"/projects/{pid}/intents/{iid}/heartbeat", json={"worker": "w1"})
        self.assertEqual(hb.status_code, 409)

        # Approve intent -> can now claim
        ap = self.client.post(f"/projects/{pid}/intents/{iid}/approve", json={"status": "approved"})
        self.assertEqual(ap.status_code, 200)
        self.assertEqual(ap.json()["approval_status"], "approved")
        hb2 = self.client.post(f"/projects/{pid}/intents/{iid}/heartbeat", json={"worker": "w1"})
        self.assertEqual(hb2.status_code, 200)


def test_sanitize_reason_from_strips_hint_ids_and_falls_back():
    from cairn.dispatcher.tasks.reason import _sanitize_from_facts

    valid = {"origin", "f013", "f014"}
    assert _sanitize_from_facts(["f014", "f013", "h005", "f014"], valid, allow_origin_fallback=True) == ["f014", "f013"]
    assert _sanitize_from_facts(["h005", "goal"], valid, allow_origin_fallback=True) == ["origin"]


def test_quiet_steer_poll_access_filter():
    import logging
    from cairn.server.app import _QuietSteerPollAccessFilter

    flt = _QuietSteerPollAccessFilter()
    rec_200 = logging.LogRecord("uvicorn.access", logging.INFO, "", 0, '%s - "%s %s HTTP/%s" %d', ("127.0.0.1:1", "GET", "/internal/steers/poll?project_id=p1", "1.1", 200), None)
    rec_500 = logging.LogRecord("uvicorn.access", logging.INFO, "", 0, '%s - "%s %s HTTP/%s" %d', ("127.0.0.1:1", "GET", "/internal/steers/poll?project_id=p1", "1.1", 500), None)
    rec_other = logging.LogRecord("uvicorn.access", logging.INFO, "", 0, '%s - "%s %s HTTP/%s" %d', ("127.0.0.1:1", "POST", "/internal/steers/s1/ack", "1.1", 200), None)
    assert flt.filter(rec_200) is False
    assert flt.filter(rec_500) is True
    assert flt.filter(rec_other) is True
