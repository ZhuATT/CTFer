from __future__ import annotations

import os
import re
import shutil
import subprocess
import tarfile
import urllib.parse
import urllib.request
import uuid
import zipfile
from pathlib import Path, PurePosixPath
from typing import AsyncIterator

from fastapi import HTTPException

from cairn.server.models import AttachmentUploadResponse, WorkspaceFileEntry
from cairn.server.services import get_max_upload_bytes, utcnow

MAX_ARCHIVE_ENTRIES = 5000
MAX_ARCHIVE_BYTES = 2 * 1024 * 1024 * 1024
_RESERVED_PREFIXES = {"_attachments_raw", ".cairn-pi-sessions", ".cairn-outputs"}
_ARCHIVE_SUFFIXES = (".zip", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz", ".tar", ".7z")


def resolve_safe_relpath(filename: str, relpath: str | None = None) -> PurePosixPath:
    if relpath is not None and relpath.strip():
        raw = relpath.strip().replace("\\", "/")
        if raw.startswith("/"):
            raise HTTPException(400, "relpath must be relative")
        parts = raw.split("/")
        cleaned: list[str] = []
        for idx, part in enumerate(parts):
            if not part or part in (".", "..") or any(ord(ch) < 32 for ch in part):
                raise HTTPException(400, f"invalid relpath segment: {part!r}")
            if idx == 0 and part in _RESERVED_PREFIXES:
                raise HTTPException(400, f"reserved path prefix: {part}")
            cleaned.append(part)
        return PurePosixPath(*cleaned)

    base = Path(filename.strip().replace("\\", "/")).name
    if not base or base in (".", "..") or any(ord(ch) < 32 for ch in base):
        raise HTTPException(400, "invalid filename")
    if base in _RESERVED_PREFIXES:
        raise HTTPException(400, f"reserved filename: {base}")
    return PurePosixPath(base)


def resolve_dest_path(target_dir: Path, safe_rel: PurePosixPath) -> Path:
    root = target_dir.resolve()
    dest = (root / Path(*safe_rel.parts)).resolve(strict=False)
    if not dest.is_relative_to(root) or dest == root:
        raise HTTPException(400, "path escapes project workspace")
    return dest


def _is_archive(path: Path) -> bool:
    low = path.name.lower()
    return any(low.endswith(ext) for ext in _ARCHIVE_SUFFIXES)


def _decode_zip_filename(info: zipfile.ZipInfo) -> str:
    if info.flag_bits & 0x800:
        return info.filename
    try:
        raw = info.filename.encode("cp437")
    except UnicodeEncodeError:
        return info.filename
    for enc in ("utf-8", "gb18030", "gbk"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return info.filename


def _validate_archive_member_rel(raw_name: str, target_root: Path) -> PurePosixPath | None:
    cleaned = raw_name.replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    if not cleaned or cleaned.endswith("/"):
        return None
    if cleaned.startswith("/") or ":" in cleaned.split("/")[0]:
        raise ValueError(f"unsafe archive member path: {raw_name}")
    parts = [p for p in cleaned.split("/") if p]
    if not parts or any(p in (".", "..") or any(ord(c) < 32 for c in p) for p in parts):
        raise ValueError(f"unsafe archive member path: {raw_name}")
    if parts[0] in ("__MACOSX", "_attachments_raw"):
        return None
    dest = (target_root / Path(*parts)).resolve(strict=False)
    if not dest.is_relative_to(target_root):
        raise ValueError(f"archive member escapes workspace: {raw_name}")
    return PurePosixPath(*parts)


def _cleanup_created_files(created: list[Path], target_root: Path) -> None:
    for p in reversed(created):
        try:
            if p.is_file() or p.is_symlink():
                p.unlink(missing_ok=True)
        except OSError:
            pass
    for p in reversed(created):
        parent = p.parent
        while parent != target_root and parent.is_relative_to(target_root):
            try:
                parent.rmdir()
            except OSError:
                break
            parent = parent.parent


def _extract_zip(archive_path: Path, target_dir: Path) -> list[str]:
    root = target_dir.resolve()
    created: list[Path] = []
    extracted: list[str] = []
    total_bytes = 0
    try:
        with zipfile.ZipFile(archive_path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ARCHIVE_ENTRIES:
                raise ValueError(f"archive exceeds max entries ({MAX_ARCHIVE_ENTRIES})")
            for info in infos:
                if info.is_dir():
                    continue
                # Reject symlinks (unix mode 0120000 in upper 16 bits)
                unix_mode = (info.external_attr >> 16) & 0o170000
                if unix_mode == 0o120000:
                    raise ValueError(f"symlinks not allowed in archive: {info.filename}")
                decoded = _decode_zip_filename(info)
                rel = _validate_archive_member_rel(decoded, root)
                if rel is None:
                    continue
                dest = root / Path(*rel.parts)
                dest.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, "r") as src, open(dest, "wb") as dst:
                    while True:
                        buf = src.read(65536)
                        if not buf:
                            break
                        total_bytes += len(buf)
                        if total_bytes > MAX_ARCHIVE_BYTES:
                            raise ValueError("archive exceeds max extracted size (2GB)")
                        dst.write(buf)
                created.append(dest)
                extracted.append(rel.as_posix())
    except Exception:
        _cleanup_created_files(created, root)
        raise
    return extracted


def _extract_tar(archive_path: Path, target_dir: Path) -> list[str]:
    root = target_dir.resolve()
    created: list[Path] = []
    extracted: list[str] = []
    total_bytes = 0
    entry_count = 0
    try:
        with tarfile.open(archive_path, "r:*") as tf:
            for member in tf:
                entry_count += 1
                if entry_count > MAX_ARCHIVE_ENTRIES:
                    raise ValueError(f"archive exceeds max entries ({MAX_ARCHIVE_ENTRIES})")
                if member.isdir():
                    continue
                if member.issym() or member.islnk() or member.ischr() or member.isblk() or member.isfifo() or member.isdev():
                    raise ValueError(f"unsafe tar entry type: {member.name}")
                if not member.isreg():
                    continue
                rel = _validate_archive_member_rel(member.name, root)
                if rel is None:
                    continue
                dest = root / Path(*rel.parts)
                dest.parent.mkdir(parents=True, exist_ok=True)
                src = tf.extractfile(member)
                if src is None:
                    continue
                with src, open(dest, "wb") as dst:
                    while True:
                        buf = src.read(65536)
                        if not buf:
                            break
                        total_bytes += len(buf)
                        if total_bytes > MAX_ARCHIVE_BYTES:
                            raise ValueError("archive exceeds max extracted size (2GB)")
                        dst.write(buf)
                created.append(dest)
                extracted.append(rel.as_posix())
    except Exception:
        _cleanup_created_files(created, root)
        raise
    return extracted


def _move_raw_archive(archive_path: Path, target_dir: Path) -> str:
    raw_dir = target_dir / "_attachments_raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    dest = raw_dir / archive_path.name
    if dest.exists():
        stem = archive_path.stem
        suffix = archive_path.suffix
        dest = raw_dir / f"{stem}_{uuid.uuid4().hex[:6]}{suffix}"
    shutil.move(str(archive_path), str(dest))
    return dest.relative_to(target_dir).as_posix()


def safe_extract_archive(archive_path: Path, target_dir: Path) -> tuple[bool, list[str], str | None, str]:
    low = archive_path.name.lower()
    if not _is_archive(archive_path):
        return False, [], None, ""

    extracted: list[str] = []
    try:
        if low.endswith(".zip"):
            extracted = _extract_zip(archive_path, target_dir)
        elif low.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz", ".tar")):
            extracted = _extract_tar(archive_path, target_dir)
        elif low.endswith(".7z"):
            seven_z = shutil.which("7z")
            if not seven_z:
                return False, [], None, "skipped .7z extraction (7z binary not installed)"
            # Inspect list first to guard against traversal & bombs
            listed = subprocess.run([seven_z, "l", "-slt", str(archive_path)], capture_output=True, text=True, timeout=10)
            if listed.returncode != 0:
                return False, [], None, f"7z inspect failed: {listed.stderr.strip()[:120]}"
            paths = [line[7:].strip() for line in listed.stdout.splitlines() if line.startswith("Path = ")][1:]
            if len(paths) > MAX_ARCHIVE_ENTRIES:
                return False, [], None, f"archive exceeds max entries ({MAX_ARCHIVE_ENTRIES})"
            root = target_dir.resolve()
            for p in paths:
                _validate_archive_member_rel(p, root)
            res = subprocess.run([seven_z, "x", "-y", f"-o{root}", str(archive_path)], capture_output=True, text=True, timeout=60)
            if res.returncode != 0:
                return False, [], None, f"7z extract failed: {res.stderr.strip()[:120]}"
            extracted = [p for p in paths if (root / p).is_file()]
    except Exception as exc:
        return False, [], None, f"archive extraction skipped ({exc})"

    raw_rel = _move_raw_archive(archive_path, target_dir)
    return True, extracted, raw_rel, f"extracted {len(extracted)} file(s); raw archive moved to {raw_rel}"


async def save_streamed_attachment(
    target_dir: Path,
    filename: str,
    relpath: str | None,
    chunks: AsyncIterator[bytes],
    auto_extract: bool = False,
) -> AttachmentUploadResponse:
    safe_rel = resolve_safe_relpath(filename, relpath)
    dest = resolve_dest_path(target_dir, safe_rel)
    dest.parent.mkdir(parents=True, exist_ok=True)
    max_bytes = get_max_upload_bytes()
    tmp_path = dest.parent / f".upload.{uuid.uuid4().hex}.tmp"
    size_bytes = 0
    try:
        with open(tmp_path, "wb") as fp:
            async for chunk in chunks:
                if not chunk:
                    continue
                size_bytes += len(chunk)
                if size_bytes > max_bytes:
                    raise HTTPException(413, f"attachment exceeds max size ({max_bytes} bytes)")
                fp.write(chunk)
        os.replace(tmp_path, dest)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise

    extracted = False
    extracted_files: list[str] = []
    raw_archive_path: str | None = None
    summary = f"saved {safe_rel.as_posix()} ({_human_size(size_bytes)})"
    if auto_extract and _is_archive(dest):
        extracted, extracted_files, raw_archive_path, ext_summary = safe_extract_archive(dest, target_dir)
        if ext_summary:
            summary = f"{summary}; {ext_summary}"

    return AttachmentUploadResponse(
        filename=dest.name,
        relpath=safe_rel.as_posix(),
        path=str(dest),
        size_bytes=size_bytes,
        extracted=extracted,
        extracted_files=extracted_files,
        raw_archive_path=raw_archive_path,
        summary=summary,
    )


def fetch_url_to_attachment(
    target_dir: Path,
    url: str,
    filename: str | None = None,
    headers: dict[str, str] | None = None,
    auto_extract: bool = True,
) -> AttachmentUploadResponse:
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise HTTPException(400, "url must be http:// or https://")

    req_headers = {"User-Agent": "Cairn-Attachment-Fetcher/1.0"}
    if headers:
        req_headers.update({str(k): str(v) for k, v in headers.items()})
    req = urllib.request.Request(url.strip(), headers=req_headers)
    max_bytes = get_max_upload_bytes()

    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            chosen_name = (filename or "").strip()
            if not chosen_name:
                cd = resp.headers.get("Content-Disposition", "")
                m = re.search(r'filename\*?=(?:UTF-8\'\')?"?([^";]+)"?', cd, re.IGNORECASE)
                if m:
                    chosen_name = urllib.parse.unquote(m.group(1).strip())
            if not chosen_name:
                chosen_name = Path(urllib.parse.unquote(parsed.path)).name or f"attachment_{uuid.uuid4().hex[:6]}.bin"

            safe_rel = resolve_safe_relpath(chosen_name, None)
            dest = resolve_dest_path(target_dir, safe_rel)
            dest.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = dest.parent / f".upload.{uuid.uuid4().hex}.tmp"
            size_bytes = 0
            try:
                with open(tmp_path, "wb") as fp:
                    while True:
                        buf = resp.read(65536)
                        if not buf:
                            break
                        size_bytes += len(buf)
                        if size_bytes > max_bytes:
                            raise HTTPException(413, f"attachment exceeds max size ({max_bytes} bytes)")
                        fp.write(buf)
                os.replace(tmp_path, dest)
            except BaseException:
                tmp_path.unlink(missing_ok=True)
                raise
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(502, f"failed to fetch attachment url: {exc}") from exc

    extracted = False
    extracted_files: list[str] = []
    raw_archive_path: str | None = None
    summary = f"fetched {safe_rel.as_posix()} ({_human_size(size_bytes)})"
    if auto_extract and _is_archive(dest):
        extracted, extracted_files, raw_archive_path, ext_summary = safe_extract_archive(dest, target_dir)
        if ext_summary:
            summary = f"{summary}; {ext_summary}"

    return AttachmentUploadResponse(
        filename=dest.name,
        relpath=safe_rel.as_posix(),
        path=str(dest),
        size_bytes=size_bytes,
        extracted=extracted,
        extracted_files=extracted_files,
        raw_archive_path=raw_archive_path,
        summary=summary,
    )


def _human_size(num: int) -> str:
    val = float(num)
    for unit in ("B", "KB", "MB", "GB"):
        if val < 1024 or unit == "GB":
            return f"{int(val)} B" if unit == "B" else f"{val:.1f} {unit}"
        val /= 1024
    return f"{num} B"


def _detect_file_types(root: Path, relpaths: list[str]) -> dict[str, str]:
    if not relpaths:
        return {}
    file_bin = shutil.which("file")
    if not file_bin:
        return {}
    try:
        res = subprocess.run(
            [file_bin, "-b", "--", *relpaths],
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=3,
        )
        if res.returncode != 0:
            return {}
        lines = res.stdout.splitlines()
        return {rel: lines[idx].strip()[:80] for idx, rel in enumerate(relpaths) if idx < len(lines) and lines[idx].strip()}
    except Exception:
        return {}


def build_attachment_inventory_summary(target_dir: Path, max_files: int = 40) -> str:
    root = target_dir.resolve()
    if not root.exists():
        return ""
    files: list[tuple[str, int]] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in _RESERVED_PREFIXES and d != "__MACOSX" and not d.startswith(".cairn-")
        )
        for name in sorted(filenames):
            if name == ".DS_Store" or name.startswith(".upload."):
                continue
            full = Path(dirpath) / name
            rel = full.relative_to(root).as_posix()
            try:
                sz = full.stat().st_size
            except OSError:
                sz = 0
            files.append((rel, sz))
            if len(files) >= max_files:
                break
        if len(files) >= max_files:
            break

    if not files:
        return ""

    types = _detect_file_types(root, [rel for rel, _ in files])
    lines = [f"[WORKSPACE ATTACHMENTS] {root}"]
    for rel, sz in files:
        desc = types.get(rel, "")
        if desc:
            lines.append(f"- {rel} ({_human_size(sz)}, {desc})")
        else:
            lines.append(f"- {rel} ({_human_size(sz)})")
    raw_dir = root / "_attachments_raw"
    if raw_dir.is_dir():
        raw_names = sorted(p.name for p in raw_dir.iterdir() if p.is_file())
        if raw_names:
            lines.append(f"(raw archive(s) kept in _attachments_raw/: {', '.join(raw_names[:10])})")
    return "\n".join(lines)


def list_workspace_files(target_dir: Path, subpath: str = "", max_entries: int = 500) -> tuple[list[WorkspaceFileEntry], bool]:
    root = target_dir.resolve()
    base = root
    if subpath.strip():
        safe = resolve_safe_relpath(subpath, subpath)
        base = resolve_dest_path(root, safe)
    if not base.exists() or not base.is_dir():
        return [], False

    entries: list[WorkspaceFileEntry] = []
    truncated = False
    _HIGHLIGHT = {"SOLVE_EVIDENCE.md", "exp.py"}

    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in (".cairn-pi-sessions", ".cairn-outputs", "__pycache__", ".git")
        )
        rel_dir = Path(dirpath).relative_to(root)
        for d in dirnames:
            full = Path(dirpath) / d
            rel = (rel_dir / d).as_posix() if rel_dir != Path(".") else d
            try:
                st = full.stat()
                mtime = _fmt_mtime(st.st_mtime)
            except OSError:
                mtime = ""
            entries.append(WorkspaceFileEntry(name=d, relpath=rel, is_dir=True, size_bytes=0, mtime=mtime))
            if len(entries) >= max_entries:
                truncated = True
                break
        if truncated:
            break
        for f in sorted(filenames):
            if f.startswith(".upload."):
                continue
            full = Path(dirpath) / f
            rel = (rel_dir / f).as_posix() if rel_dir != Path(".") else f
            try:
                st = full.stat()
                sz = st.st_size
                mtime = _fmt_mtime(st.st_mtime)
            except OSError:
                sz = 0
                mtime = ""
            entries.append(
                WorkspaceFileEntry(
                    name=f,
                    relpath=rel,
                    is_dir=False,
                    size_bytes=sz,
                    mtime=mtime,
                    highlighted=(f in _HIGHLIGHT),
                )
            )
            if len(entries) >= max_entries:
                truncated = True
                break
        if truncated:
            break

    entries.sort(key=lambda e: (not e.highlighted, not e.is_dir, e.relpath.lower()))
    return entries, truncated


def _fmt_mtime(ts: float) -> str:
    from datetime import datetime, timezone
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
