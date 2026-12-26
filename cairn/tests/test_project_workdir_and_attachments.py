from __future__ import annotations

import io
import os
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from cairn.dispatcher.tasks.common import get_unconsumed_human_hints
from cairn.server import db
from cairn.server.app import app
from cairn.server.models import Hint, ProjectDetail, ProjectMeta, Fact
from cairn.server.services import sanitize_workdir_segment


class ProjectWorkdirAndAttachmentsTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tempdir = tempfile.TemporaryDirectory()
        self.root = Path(self._tempdir.name)
        self.db_path = self.root / "cairn.db"
        db._db_path = None
        db.configure(self.db_path)
        self.client = TestClient(app)

    def tearDown(self) -> None:
        db._db_path = None
        self._tempdir.cleanup()

    def test_sanitize_workdir_segment_safety(self) -> None:
        self.assertEqual(sanitize_workdir_segment("QWB 2026: ezweb!"), "QWB_2026_ezweb!")
        self.assertEqual(sanitize_workdir_segment("中文题目."), "中文题目")
        self.assertEqual(sanitize_workdir_segment("CON"), "CON_dir")
        self.assertEqual(sanitize_workdir_segment("nul.txt"), "nul.txt_dir")
        self.assertEqual(sanitize_workdir_segment("..."), "item")

    def test_unconfigured_default_root_keeps_workdir_none(self) -> None:
        with patch.dict(os.environ, {"CAIRN_DEFAULT_WORKDIR_ROOT": ""}, clear=False):
            resp = self.client.post("/projects", json={"title": "Demo", "origin": "o", "goal": "g"})
            self.assertEqual(resp.status_code, 201)
            self.assertIsNone(resp.json()["project"]["workdir"])

    def test_auto_workdir_by_category_and_collision_avoidance(self) -> None:
        work_root = self.root / "ctfwork"
        work_root.mkdir()
        with patch.dict(
            os.environ,
            {
                "CAIRN_DEFAULT_WORKDIR_ROOT": str(work_root),
                "CAIRN_WORKDIR_GROUP_BY_CATEGORY": "1",
            },
            clear=False,
        ):
            cat_resp = self.client.post("/categories", json={"name": "Web"})
            self.assertEqual(cat_resp.status_code, 201)
            cat_id = cat_resp.json()["id"]

            # Create first project
            p1 = self.client.post(
                "/projects",
                json={"title": "ezweb", "origin": "o", "goal": "g", "category_id": cat_id},
            )
            self.assertEqual(p1.status_code, 201)
            wd1 = Path(p1.json()["project"]["workdir"])
            self.assertEqual(wd1, work_root / "Web" / "ezweb")
            self.assertTrue(wd1.is_dir())

            # Put a file in wd1 -> non-empty collision
            (wd1 / "exp.py").write_text("print(1)", encoding="utf-8")

            prev = self.client.get("/projects/workdir-preview", params={"title": "ezweb", "category_id": cat_id})
            self.assertEqual(prev.status_code, 200)
            pdata = prev.json()
            self.assertTrue(pdata["collision"])
            self.assertEqual(pdata["existing_path"], str(wd1))
            self.assertEqual(pdata["resolved_path"], str(work_root / "Web" / "ezweb_2"))

            # Second project avoids collision
            p2 = self.client.post(
                "/projects",
                json={"title": "ezweb", "origin": "o", "goal": "g", "category_id": cat_id},
            )
            self.assertEqual(p2.status_code, 201)
            self.assertEqual(Path(p2.json()["project"]["workdir"]), work_root / "Web" / "ezweb_2")

            # Explicit reuse of existing_path works
            p3 = self.client.post(
                "/projects",
                json={"title": "ezweb_reuse", "origin": "o", "goal": "g", "workdir": str(wd1)},
            )
            self.assertEqual(p3.status_code, 201)
            self.assertEqual(Path(p3.json()["project"]["workdir"]), wd1)

    def test_start_paused_prevents_timer_and_cleanup(self) -> None:
        work_root = self.root / "ctfwork"
        work_root.mkdir()
        with patch.dict(os.environ, {"CAIRN_DEFAULT_WORKDIR_ROOT": str(work_root)}, clear=False):
            p = self.client.post(
                "/projects",
                json={"title": "paused_chal", "origin": "o", "goal": "g", "start_paused": True},
            )
            self.assertEqual(p.status_code, 201)
            proj = p.json()["project"]
            self.assertEqual(proj["status"], "stopped")
            self.assertEqual(proj["pause_reason"], "uploading_attachments")
            self.assertIsNone(proj["active_started_at"])
            self.assertEqual(proj["active_elapsed_ms"], 0)

            # Activate clears pause_reason and starts timer
            act = self.client.put(f"/projects/{proj['id']}/status", json={"status": "active"})
            self.assertEqual(act.status_code, 200)
            act_proj = act.json()
            self.assertEqual(act_proj["status"], "active")
            self.assertIsNone(act_proj["pause_reason"])
            self.assertIsNotNone(act_proj["active_started_at"])

    def test_stream_upload_traversal_and_size_limit(self) -> None:
        work_root = self.root / "ctfwork"
        work_root.mkdir()
        with patch.dict(
            os.environ,
            {"CAIRN_DEFAULT_WORKDIR_ROOT": str(work_root), "CAIRN_MAX_UPLOAD_BYTES": "16"},
            clear=False,
        ):
            p = self.client.post("/projects", json={"title": "upload_test", "origin": "o", "goal": "g"})
            pid = p.json()["project"]["id"]
            wd = Path(p.json()["project"]["workdir"])

            # Valid upload with relpath
            ok = self.client.post(
                f"/projects/{pid}/attachments",
                params={"filename": "app.py", "relpath": "src/app.py"},
                content=b"print(1)",
            )
            self.assertEqual(ok.status_code, 200)
            self.assertTrue((wd / "src" / "app.py").is_file())

            # Traversal rejected
            bad = self.client.post(
                f"/projects/{pid}/attachments",
                params={"filename": "evil", "relpath": "../evil"},
                content=b"x",
            )
            self.assertEqual(bad.status_code, 400)

            bad_reserved = self.client.post(
                f"/projects/{pid}/attachments",
                params={"filename": "x", "relpath": "_attachments_raw/x"},
                content=b"x",
            )
            self.assertEqual(bad_reserved.status_code, 400)

            # Oversize rejected with 413 and no .tmp leftover
            big = self.client.post(
                f"/projects/{pid}/attachments",
                params={"filename": "big.bin"},
                content=b"A" * 32,
            )
            self.assertEqual(big.status_code, 413)
            self.assertEqual(list(wd.glob(".upload.*.tmp")), [])

    def test_safe_extract_gbk_zip_and_zipslip_and_finalize(self) -> None:
        work_root = self.root / "ctfwork"
        work_root.mkdir()
        with patch.dict(os.environ, {"CAIRN_DEFAULT_WORKDIR_ROOT": str(work_root)}, clear=False):
            p = self.client.post("/projects", json={"title": "zip_test", "origin": "o", "goal": "g"})
            pid = p.json()["project"]["id"]
            wd = Path(p.json()["project"]["workdir"])

            # Build zip with GBK filename (flag_bits=0, raw gb18030 bytes)
            class GbkZipInfo(zipfile.ZipInfo):
                def _encodeFilenameFlags(self):
                    return self.filename.encode("gb18030"), self.flag_bits

            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zi = GbkZipInfo("附件/题目.txt")
                zf.writestr(zi, b"hello ctf")
                zf.writestr("Dockerfile", b"FROM python:3.11\n")

            up = self.client.post(
                f"/projects/{pid}/attachments",
                params={"filename": "chal.zip", "auto_extract": "true"},
                content=buf.getvalue(),
            )
            self.assertEqual(up.status_code, 200)
            data = up.json()
            self.assertTrue(data["extracted"])
            self.assertTrue((wd / "附件" / "题目.txt").is_file())
            self.assertTrue((wd / "_attachments_raw" / "chal.zip").is_file())

            # Zip-Slip rejected safely
            slip_buf = io.BytesIO()
            with zipfile.ZipFile(slip_buf, "w") as zf:
                zf.writestr("../../outside.txt", b"pwned")
            slip_up = self.client.post(
                f"/projects/{pid}/attachments",
                params={"filename": "slip.zip", "auto_extract": "true"},
                content=slip_buf.getvalue(),
            )
            self.assertEqual(slip_up.status_code, 200)
            self.assertFalse(slip_up.json()["extracted"])
            self.assertFalse((work_root / "outside.txt").exists())

            # Tar symlink escape rejected safely
            tar_buf = io.BytesIO()
            with tarfile.open(fileobj=tar_buf, mode="w:gz") as tf:
                ti = tarfile.TarInfo("badlink")
                ti.type = tarfile.SYMTYPE
                ti.linkname = "/etc/passwd"
                tf.addfile(ti)
            tar_up = self.client.post(
                f"/projects/{pid}/attachments",
                params={"filename": "link.tar.gz", "auto_extract": "true"},
                content=tar_buf.getvalue(),
            )
            self.assertEqual(tar_up.status_code, 200)
            self.assertFalse(tar_up.json()["extracted"])

            # Finalize creates system_attachments hint that is NOT counted as unconsumed human hint
            fin = self.client.post(f"/projects/{pid}/attachments/finalize")
            self.assertEqual(fin.status_code, 200)
            self.assertIn("[WORKSPACE ATTACHMENTS]", fin.json()["summary"])

            detail_json = self.client.get(f"/projects/{pid}").json()
            detail = ProjectDetail.model_validate(detail_json)
            self.assertEqual(get_unconsumed_human_hints(detail), [])

    def test_workspace_files_and_download_inline(self) -> None:
        work_root = self.root / "ctfwork"
        work_root.mkdir()
        with patch.dict(os.environ, {"CAIRN_DEFAULT_WORKDIR_ROOT": str(work_root)}, clear=False):
            p = self.client.post("/projects", json={"title": "files_test", "origin": "o", "goal": "g"})
            pid = p.json()["project"]["id"]
            wd = Path(p.json()["project"]["workdir"])
            (wd / ".cairn-pi-sessions").mkdir()
            (wd / ".cairn-pi-sessions" / "secret.json").write_text("{}", encoding="utf-8")
            (wd / "exp.py").write_text("print('flag')\n", encoding="utf-8")

            fl = self.client.get(f"/projects/{pid}/files")
            self.assertEqual(fl.status_code, 200)
            names = [e["relpath"] for e in fl.json()["entries"]]
            self.assertIn("exp.py", names)
            self.assertNotIn(".cairn-pi-sessions", names)

            dl = self.client.get(f"/projects/{pid}/files/download", params={"relpath": "exp.py", "inline": "1"})
            self.assertEqual(dl.status_code, 200)
            self.assertIn("print('flag')", dl.text)

            bad = self.client.get(f"/projects/{pid}/files/download", params={"relpath": "../cairn.db"})
            self.assertEqual(bad.status_code, 400)
