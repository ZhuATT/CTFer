from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

from fastapi.testclient import TestClient

from cairn.dispatcher.contracts import extract_reason_cancel_intents, validate_reason_payload
from cairn.dispatcher.models import RunningTask
from cairn.dispatcher.runtime.cancellation import TaskCancellation
from cairn.dispatcher.scheduler.loop import DispatcherLoop, ReasonCheckpoint
from cairn.server import db
from cairn.server.app import app
from cairn.server.models import Fact, Hint, Intent, ProjectDetail, ProjectMeta, ProjectSummary


class IntentCancelTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tempdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tempdir.name) / "cairn.db"
        db._db_path = None
        db.configure(self.db_path)
        self.client = TestClient(app)

    def tearDown(self) -> None:
        db._db_path = None
        self._tempdir.cleanup()

    def test_cancel_intent_blocks_heartbeat_and_conclude(self) -> None:
        p = self.client.post("/projects", json={"title": "cancel_proj", "origin": "o", "goal": "g"})
        pid = p.json()["project"]["id"]
        i = self.client.post(
            f"/projects/{pid}/intents",
            json={"from": ["origin"], "description": "dead end", "creator": "w1", "worker": "w1"},
        )
        iid = i.json()["id"]

        c = self.client.post(
            f"/projects/{pid}/intents/{iid}/cancel",
            json={"reason": "dead route", "cancelled_by": "human"},
        )
        self.assertEqual(c.status_code, 200)
        self.assertIsNotNone(c.json()["cancelled_at"])
        self.assertEqual(c.json()["cancel_reason"], "dead route")
        self.assertIsNone(c.json()["worker"])

        # Idempotent
        c2 = self.client.post(f"/projects/{pid}/intents/{iid}/cancel", json={"reason": "again"})
        self.assertEqual(c2.status_code, 200)

        # Heartbeat and conclude both return 409
        hb = self.client.post(f"/projects/{pid}/intents/{iid}/heartbeat", json={"worker": "w1"})
        self.assertEqual(hb.status_code, 409)
        cc = self.client.post(f"/projects/{pid}/intents/{iid}/conclude", json={"worker": "w1", "description": "f"})
        self.assertEqual(cc.status_code, 409)

    def test_reason_contract_supports_cancel_intents(self) -> None:
        payload = {
            "accepted": True,
            "data": {
                "cancel_intents": [{"id": "i001", "reason": "human stopped"}],
                "intents": [{"from": ["origin"], "description": "new path"}],
            },
        }
        kind, data = validate_reason_payload(payload, open_intents_empty=False, max_intents=2)
        self.assertEqual(kind, "intents")
        self.assertEqual(len(data), 1)
        cancels = extract_reason_cancel_intents(payload)
        self.assertEqual(cancels, [{"id": "i001", "reason": "human stopped"}])

    def test_loop_targeted_cancel_and_new_hint_priority(self) -> None:
        loop = DispatcherLoop.__new__(DispatcherLoop)
        loop.client = MagicMock()
        loop.runtime_executor = MagicMock()
        loop.runtime_project_ids = set()
        loop._cleanup_pending = set()
        loop.config = MagicMock()
        loop.config.runtime.max_project_workers = 4
        loop.futures = {}
        loop.reason_checkpoints = {}
        loop._log_changed = MagicMock()

        # 1. Targeted cancel kills only cancelled intent, spares sibling
        cancel_i1 = TaskCancellation()
        cancel_i2 = TaskCancellation()
        f1, f2 = MagicMock(), MagicMock()
        loop.futures[f1] = RunningTask(project_id="proj_001", task_type="explore", worker_name="w1", intent_id="i001", cancellation=cancel_i1)
        loop.futures[f2] = RunningTask(project_id="proj_001", task_type="explore", worker_name="w2", intent_id="i002", cancellation=cancel_i2)

        meta = ProjectMeta(id="proj_001", title="t", status="active", created_at="2026-01-01T00:00:00Z")
        loop.client.get_project.return_value = ProjectDetail(
            project=meta,
            facts=[Fact(id="origin", description="o"), Fact(id="goal", description="g"), Fact(id="f001", description="f1")],
            intents=[
                Intent(id="i001", **{"from": ["origin"]}, description="d1", creator="r", worker="w1", created_at="2026-01-01T00:00:01Z", cancelled_at="2026-01-01T00:01:00Z"),
                Intent(id="i002", **{"from": ["origin"]}, description="d2", creator="r", worker="w2", created_at="2026-01-01T00:00:02Z"),
            ],
            hints=[],
        )
        summary = ProjectSummary(**meta.model_dump(), fact_count=3, intent_count=2, working_intent_count=1, unclaimed_intent_count=0, hint_count=0)
        loop._cancel_inactive_tasks([summary])
        self.assertTrue(cancel_i1.is_cancelled)
        self.assertFalse(cancel_i2.is_cancelled)

        # 2. New hint prioritizes reason over unclaimed_intents
        loop.futures.clear()
        loop.reason_checkpoints["proj_001"] = ReasonCheckpoint(fact_count=3, hint_count=0, open_intent_count=1)
        proj_with_hint = ProjectDetail(
            project=meta,
            facts=[Fact(id="origin", description="o"), Fact(id="goal", description="g"), Fact(id="f001", description="f1")],
            intents=[
                Intent(id="i003", **{"from": ["origin"]}, description="queued", creator="r", worker=None, created_at="2026-01-01T00:00:03Z"),
            ],
            hints=[Hint(id="h001", content="stop i003", creator="human", created_at="2026-01-01T00:02:00Z")],
        )
        loop.client.get_project.return_value = proj_with_hint
        loop.client.export_project.return_value = "project: {}"
        loop._dispatch_reason = MagicMock(return_value=True)
        loop._dispatch_explore = MagicMock(return_value=True)

        dispatched = loop._try_dispatch_project(summary)
        self.assertTrue(dispatched)
        loop._dispatch_reason.assert_called_once()
        loop._dispatch_explore.assert_not_called()

        # 3. Tick-2 anti-preemption: while reason is actively running for new hint, still do NOT dispatch unclaimed_intents
        from cairn.server.models import ProjectReason
        meta_running_reason = ProjectMeta(
            id="proj_001",
            title="t",
            status="active",
            created_at="2026-01-01T00:00:00Z",
            reason=ProjectReason(worker="pi-reason", trigger="hints:0->1", started_at="2026-01-01T00:02:01Z", last_heartbeat_at="2026-01-01T00:02:01Z"),
        )
        loop.client.get_project.return_value = ProjectDetail(
            project=meta_running_reason,
            facts=proj_with_hint.facts,
            intents=proj_with_hint.intents,
            hints=proj_with_hint.hints,
        )
        loop._dispatch_reason.reset_mock()
        loop._dispatch_explore.reset_mock()
        dispatched_tick2 = loop._try_dispatch_project(summary)
        self.assertFalse(dispatched_tick2)
        loop._dispatch_explore.assert_not_called()

    def test_build_steer_env_container_rewrites_localhost(self) -> None:
        from cairn.dispatcher.tasks.common import build_steer_env
        cfg = MagicMock()
        cfg.server = "http://127.0.0.1:8080"
        cfg.execution_mode = "container"
        meta = ProjectMeta(id="proj_009", title="t", status="active", created_at="2026-01-01T00:00:00Z", high_risk_gate=True)
        proj = ProjectDetail(project=meta, facts=[], intents=[], hints=[])
        env = build_steer_env(cfg, proj, "i009", "sess_9")
        self.assertEqual(env["CAIRN_SERVER_URL"], "http://host.docker.internal:8080")
        self.assertEqual(env["CAIRN_HIGH_RISK_GATE"], "1")
