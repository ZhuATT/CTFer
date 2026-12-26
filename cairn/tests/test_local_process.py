from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest


class LocalProcessTests(unittest.TestCase):
    def test_communicate_returns_stdout_stderr_and_exit_code(self) -> None:
        from cairn.dispatcher.runtime.local_process import LocalProcess

        with tempfile.TemporaryDirectory() as tmpdir:
            process = LocalProcess(
                [
                    sys.executable,
                    "-c",
                    (
                        "import os, pathlib, sys; "
                        "print(os.environ['CAIRN_LOCAL_TEST']); "
                        "print(pathlib.Path.cwd()); "
                        "print('stderr-line', file=sys.stderr)"
                    ),
                ],
                {"CAIRN_LOCAL_TEST": "local-ok"},
                tmpdir,
            )

            process.start()
            result = process.communicate(timeout=5)

        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.splitlines()[0], "local-ok")
        self.assertEqual(Path(result.stdout.splitlines()[1]), Path(tmpdir))
        self.assertEqual(result.stderr.strip(), "stderr-line")
        self.assertFalse(result.timed_out)
        self.assertFalse(result.cancelled)
        self.assertIsNone(result.cancel_reason)

    def test_communicate_marks_timeout_and_terminates_process(self) -> None:
        from cairn.dispatcher.runtime.local_process import LocalProcess

        process = LocalProcess(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            {},
            ".",
            kill_after_seconds=1,
        )

        process.start()
        started = time.perf_counter()
        result = process.communicate(timeout=0.1)
        duration = time.perf_counter() - started

        self.assertTrue(result.timed_out)
        self.assertFalse(result.cancelled)
        self.assertNotEqual(result.returncode, 0)
        self.assertLess(duration, 3)

    def test_cancel_marks_result_with_reason(self) -> None:
        from cairn.dispatcher.runtime.local_process import LocalProcess

        process = LocalProcess(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            {},
            ".",
            kill_after_seconds=1,
        )

        process.start()
        timer = threading.Timer(0.1, lambda: process.cancel("project-stopped"))
        timer.start()
        try:
            result = process.communicate(timeout=5)
        finally:
            timer.cancel()

        self.assertFalse(result.timed_out)
        self.assertTrue(result.cancelled)
        self.assertEqual(result.cancel_reason, "project-stopped")
        self.assertNotEqual(result.returncode, 0)

    def test_communicate_preserves_non_zero_exit_code(self) -> None:
        from cairn.dispatcher.runtime.local_process import LocalProcess

        process = LocalProcess(
            [sys.executable, "-c", "import sys; print('boom', file=sys.stderr); raise SystemExit(7)"],
            {},
            ".",
        )

        process.start()
        result = process.communicate(timeout=5)

        self.assertEqual(result.returncode, 7)
        self.assertEqual(result.stderr.strip(), "boom")
        self.assertFalse(result.timed_out)
        self.assertFalse(result.cancelled)


if __name__ == "__main__":
    unittest.main()
