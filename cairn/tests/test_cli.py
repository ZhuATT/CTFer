from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from click.testing import CliRunner

from cairn.cli import main


class CliServeTests(unittest.TestCase):
    def test_serve_defaults_to_8080(self) -> None:
        runner = CliRunner()

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "cairn.db"
            with patch("uvicorn.run") as uvicorn_run:
                result = runner.invoke(main, ["serve", "--db-path", str(db_path), "--no-access-log"])

        self.assertEqual(result.exit_code, 0, msg=result.output)
        uvicorn_run.assert_called_once()
        self.assertEqual(uvicorn_run.call_args.kwargs["host"], "127.0.0.1")
        self.assertEqual(uvicorn_run.call_args.kwargs["port"], 8080)


if __name__ == "__main__":
    unittest.main()
