from __future__ import annotations

import unittest
from types import SimpleNamespace


class ExecutionDispatcherTests(unittest.TestCase):
    def test_execution_output_visibility_hides_healthchecks(self) -> None:
        from cairn.dispatcher.tasks.common import execution_output_visibility_for_phase

        self.assertEqual(execution_output_visibility_for_phase("bootstrap_healthcheck"), "hidden")
        self.assertEqual(execution_output_visibility_for_phase("reason_healthcheck"), "hidden")
        self.assertEqual(execution_output_visibility_for_phase("explore_healthcheck"), "hidden")
        self.assertEqual(execution_output_visibility_for_phase("bootstrap"), "visible")
        self.assertEqual(execution_output_visibility_for_phase("explore_execute"), "visible")
        self.assertEqual(execution_output_visibility_for_phase("explore_conclude"), "visible")

    def test_normalize_execution_status_prefers_cancel_timeout_and_unhealthy(self) -> None:
        from cairn.dispatcher.tasks.common import normalize_execution_status

        self.assertEqual(
            normalize_execution_status(
                returncode=0,
                timed_out=False,
                cancelled=True,
                unhealthy=False,
                rejected=False,
            ),
            "cancelled",
        )
        self.assertEqual(
            normalize_execution_status(
                returncode=124,
                timed_out=True,
                cancelled=False,
                unhealthy=False,
                rejected=False,
            ),
            "timed_out",
        )
        self.assertEqual(
            normalize_execution_status(
                returncode=1,
                timed_out=False,
                cancelled=False,
                unhealthy=True,
                rejected=False,
            ),
            "unhealthy",
        )
        self.assertEqual(
            normalize_execution_status(
                returncode=0,
                timed_out=False,
                cancelled=False,
                unhealthy=False,
                rejected=True,
            ),
            "rejected",
        )
        self.assertEqual(
            normalize_execution_status(
                returncode=0,
                timed_out=False,
                cancelled=False,
                unhealthy=False,
                rejected=False,
            ),
            "success",
        )

    def test_post_execution_record_sends_output_visibility(self) -> None:
        from cairn.dispatcher.runtime.process import ProcessResult
        from cairn.dispatcher.tasks.common import post_execution_record

        calls: list[tuple[str, dict[str, object]]] = []
        client = SimpleNamespace(
            create_execution_record=lambda project_id, payload: calls.append((project_id, payload))
            or SimpleNamespace(ok=True, status_code=201, text="")
        )

        post_execution_record(
            client=client,
            project_id="demo/project",
            intent_id="intent-1",
            worker="mock-observer-1",
            phase="bootstrap_healthcheck",
            status="success",
            output_visibility="hidden",
            started_at="2026-05-16T10:44:02Z",
            finished_at="2026-05-16T10:44:26Z",
            duration_ms=23969,
            result=ProcessResult(returncode=1, timed_out=False, cancelled=False, cancel_reason=None, stdout="out", stderr="err"),
            session_id="sess-1",
        )

        self.assertEqual(calls[0][0], "demo/project")
        self.assertEqual(calls[0][1]["output_visibility"], "hidden")
        self.assertEqual(calls[0][1]["stdout"], "out")
        self.assertEqual(calls[0][1]["stderr"], "err")


if __name__ == "__main__":
    unittest.main()
