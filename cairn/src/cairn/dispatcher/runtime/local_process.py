from __future__ import annotations

import codecs
import logging
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid

from cairn.dispatcher.runtime.process import ProcessProtocol, ProcessResult

LOG = logging.getLogger(__name__)
LOCAL_KILL_JOIN_TIMEOUT_SECONDS = 5.0
_READ_CHUNK_BYTES = 8192
_CLEANUP_POLL_INTERVAL_SECONDS = 0.05


def _build_subprocess_env(base_env: dict[str, str] | os._Environ[str], extra_env: dict[str, str]) -> dict[str, str]:
    merged = {**dict(base_env), **extra_env}
    ctf_venv = merged.get("CTF_VENV", "").strip()
    if not ctf_venv:
        default_ctf_venv = Path.home() / "sapper-ctf" / ".venv"
        if default_ctf_venv.is_dir():
            ctf_venv = str(default_ctf_venv)
    if ctf_venv:
        ctf_bin_path = Path(ctf_venv) / "bin"
        if ctf_bin_path.is_dir():
            ctf_bin = str(ctf_bin_path)
            cairn_bins: set[str] = set()
            if sys.prefix != sys.base_prefix:
                cairn_bins.add(str(Path(sys.prefix) / "bin"))
            exec_bin = str(Path(sys.executable).parent)
            if "cairn" in exec_bin.lower() and ".venv" in exec_bin.lower():
                cairn_bins.add(exec_bin)
            cairn_bins.discard(ctf_bin)
            raw_parts = [part for part in merged.get("PATH", "").split(os.pathsep) if part]
            front: list[str] = [ctf_bin]
            tail: list[str] = []
            for part in raw_parts:
                if part == ctf_bin:
                    continue
                if part in cairn_bins:
                    tail.append(part)
                    continue
                front.append(part)
            merged["PATH"] = os.pathsep.join(front + tail)
            merged["VIRTUAL_ENV"] = ctf_venv
    return merged


def _maybe_wrap_bwrap(command: list[str], workdir: str | Path, merged_env: dict[str, str]) -> list[str]:
    if os.name != "posix":
        return command
    if merged_env.get("CAIRN_SANDBOX_BWRAP", "1").strip().lower() in ("0", "false", "off"):
        return command
    raw_roots = merged_env.get("CAIRN_ISOLATE_ROOTS", "").strip()
    if not raw_roots or shutil.which("bwrap") is None:
        return command
    try:
        resolved_wd = Path(workdir).resolve()
    except Exception:
        return command
    if not resolved_wd.is_dir():
        return command
    roots: list[Path] = []
    for item in raw_roots.split(os.pathsep):
        item = item.strip()
        if not item:
            continue
        try:
            r = Path(item).resolve()
        except Exception:
            continue
        if r.is_dir() and r != resolved_wd and r not in roots:
            roots.append(r)
    mask_mnt = merged_env.get("CAIRN_SANDBOX_MASK_MNT", "1").strip().lower() not in ("0", "false", "off")
    mnt_root: Path | None = None
    if mask_mnt:
        try:
            mnt_root = Path("/mnt").resolve()
        except Exception:
            mnt_root = None
        if mnt_root is not None and mnt_root.is_dir() and mnt_root != resolved_wd and mnt_root not in roots:
            roots.append(mnt_root)
    if not roots:
        return command
    roots.sort(key=lambda p: len(p.parts))
    bwrap_cmd = ["bwrap", "--die-with-parent", "--dev-bind", "/", "/"]
    for r in roots:
        bwrap_cmd.extend(["--tmpfs", str(r)])
        if mask_mnt and mnt_root is not None and r == mnt_root:
            try:
                mnt_wsl = Path("/mnt/wsl").resolve()
            except Exception:
                mnt_wsl = None
            if mnt_wsl is not None and mnt_wsl.is_dir() and mnt_wsl != resolved_wd:
                bwrap_cmd.extend(["--ro-bind", str(mnt_wsl), str(mnt_wsl)])
        if resolved_wd.is_relative_to(r):
            bwrap_cmd.extend(["--bind", str(resolved_wd), str(resolved_wd)])
    bwrap_cmd.extend(["--chdir", str(resolved_wd), "--", *command])
    return bwrap_cmd


def _read_proc_stat_info(pid: int) -> tuple[str, int, int] | None:
    """Return (state, pgid, starttime) from /proc/<pid>/stat on Linux."""
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="ascii", errors="replace")
    except OSError:
        return None
    rparen = raw.rfind(")")
    if rparen == -1:
        return None
    fields = raw[rparen + 2 :].split()
    if len(fields) < 20:
        return None
    try:
        state = fields[0]
        pgid = int(fields[2])
        starttime = int(fields[19])
    except (ValueError, IndexError):
        return None
    return state, pgid, starttime


def _proc_has_run_id(pid: int, run_id: str) -> bool:
    needle = f"CAIRN_RUN_ID={run_id}".encode("utf-8")
    try:
        raw = Path(f"/proc/{pid}/environ").read_bytes()
    except OSError:
        return False
    return needle in raw.split(b"\x00")


def _find_owned_pids(
    *,
    uid: int | None,
    leader_pid: int | None,
    leader_starttime: int | None,
    run_id: str,
) -> dict[int, tuple[int, int]]:
    """Return {pid: (pgid, starttime)} for live non-zombie processes owned by this execution."""
    if os.name != "posix" or not os.path.isdir("/proc"):
        return {}
    self_pid = os.getpid()
    owned: dict[int, tuple[int, int]] = {}
    try:
        entries = os.listdir("/proc")
    except OSError:
        return owned
    for name in entries:
        if not name.isdigit():
            continue
        pid = int(name)
        if pid == self_pid:
            continue
        if uid is not None:
            try:
                if os.stat(f"/proc/{pid}").st_uid != uid:
                    continue
            except OSError:
                continue
        stat_info = _read_proc_stat_info(pid)
        if stat_info is None:
            continue
        state, pgid, starttime = stat_info
        if state == "Z":
            continue
        if leader_pid is not None and pid == leader_pid:
            if leader_starttime is None or starttime == leader_starttime:
                owned[pid] = (pgid, starttime)
                continue
        if (
            leader_pid is not None
            and pgid == leader_pid
            and leader_starttime is not None
            and starttime >= leader_starttime
        ):
            owned[pid] = (pgid, starttime)
            continue
        if run_id and _proc_has_run_id(pid, run_id):
            owned[pid] = (pgid, starttime)
    return owned


class LocalProcess(ProcessProtocol):
    def __init__(
        self,
        command: list[str],
        env: dict[str, str],
        workdir: str | Path,
        *,
        timeout_seconds: int | None = None,
        kill_after_seconds: int = 5,
        stdin_input: str | None = None,
    ) -> None:
        self.command = list(command)
        self.env = dict(env)
        self.workdir = str(workdir)
        self.timeout_seconds = timeout_seconds
        self.kill_after_seconds = kill_after_seconds
        self.stdin_input = stdin_input
        self.run_id = self.env.get("CAIRN_RUN_ID", "").strip() or f"run-{uuid.uuid4().hex}"
        self._process: subprocess.Popen[bytes] | None = None
        self._uid: int | None = os.getuid() if hasattr(os, "getuid") else None
        self._leader_pid: int | None = None
        self._leader_starttime: int | None = None
        self._stdout_thread: threading.Thread | None = None
        self._stderr_thread: threading.Thread | None = None
        self._stdin_thread: threading.Thread | None = None
        self._wait_thread: threading.Thread | None = None
        self._stdout_chunks: list[str] = []
        self._stderr_chunks: list[str] = []
        self._stdout_eof = threading.Event()
        self._stderr_eof = threading.Event()
        self._leader_done = threading.Event()
        self._stop_capture = threading.Event()
        self._output_file_path: Path | None = None
        self._output_rel_path: str | None = None
        self._output_fp = None
        self._leader_returncode: int | None = None
        self._returncode: int | None = None
        self._timed_out = False
        self._cancel_reason: str | None = None
        self._done = threading.Event()
        self._lock = threading.Lock()
        self._io_lock = threading.Lock()

    def _open_output_file(self) -> None:
        try:
            wd = Path(self.workdir).expanduser().resolve()
            if not wd.is_dir():
                return
            out_dir = wd / ".cairn-outputs"
            out_dir.mkdir(parents=True, exist_ok=True)
            rel = f".cairn-outputs/proc-{self.run_id}.log"
            target = wd / rel
            self._output_fp = target.open("w", encoding="utf-8", errors="replace")
            self._output_file_path = target
            self._output_rel_path = rel
        except OSError:
            self._output_fp = None
            self._output_file_path = None
            self._output_rel_path = None

    def _close_output_file(self) -> None:
        with self._io_lock:
            fp = self._output_fp
            self._output_fp = None
            if fp is not None:
                try:
                    fp.flush()
                    fp.close()
                except OSError:
                    pass

    def _record_stream_text(self, stream_name: str, text: str) -> None:
        if not text:
            return
        with self._io_lock:
            if self._stop_capture.is_set():
                return
            if stream_name == "stdout":
                self._stdout_chunks.append(text)
            else:
                self._stderr_chunks.append(text)
            if self._output_fp is not None:
                try:
                    self._output_fp.write(f"[{stream_name}] {text}")
                    if not text.endswith("\n"):
                        self._output_fp.write("\n")
                    self._output_fp.flush()
                except OSError:
                    pass

    def start(self) -> None:
        if self._process is not None:
            raise RuntimeError("process already started")
        env_with_run_id = dict(self.env)
        env_with_run_id["CAIRN_RUN_ID"] = self.run_id
        merged_env = _build_subprocess_env(os.environ, env_with_run_id)
        launch_cmd = _maybe_wrap_bwrap(self.command, self.workdir, merged_env)
        self._open_output_file()
        self._process = subprocess.Popen(
            launch_cmd,
            stdin=subprocess.PIPE if self.stdin_input is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=False,
            cwd=self.workdir,
            env=merged_env,
            start_new_session=True,
        )
        self._leader_pid = self._process.pid
        stat_info = _read_proc_stat_info(self._leader_pid)
        if stat_info is not None:
            self._leader_starttime = stat_info[2]

        if self.stdin_input is not None and self._process.stdin is not None:
            self._stdin_thread = threading.Thread(
                target=self._write_stdin,
                args=(self._process.stdin, self.stdin_input),
                daemon=True,
            )
            self._stdin_thread.start()

        self._stdout_thread = threading.Thread(
            target=self._drain_pipe,
            args=(self._process.stdout, "stdout", self._stdout_eof),
            daemon=True,
        )
        self._stderr_thread = threading.Thread(
            target=self._drain_pipe,
            args=(self._process.stderr, "stderr", self._stderr_eof),
            daemon=True,
        )
        self._wait_thread = threading.Thread(target=self._wait_leader, daemon=True)
        self._stdout_thread.start()
        self._stderr_thread.start()
        self._wait_thread.start()

    def _write_stdin(self, pipe, payload: str) -> None:
        try:
            data = payload.encode("utf-8")
            view = memoryview(data)
            written = 0
            while written < len(view):
                n = pipe.write(view[written : written + 65536])
                if n is None or n <= 0:
                    break
                written += n
            pipe.flush()
        except (BrokenPipeError, OSError, ValueError):
            pass
        finally:
            try:
                pipe.close()
            except OSError:
                pass

    def _drain_pipe(self, pipe, stream_name: str, eof_event: threading.Event) -> None:
        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        try:
            if pipe is None:
                return
            fd = pipe.fileno()
            while True:
                try:
                    chunk = os.read(fd, _READ_CHUNK_BYTES)
                except OSError:
                    break
                if not chunk:
                    tail = decoder.decode(b"", final=True)
                    if tail:
                        self._record_stream_text(stream_name, tail)
                    break
                decoded = decoder.decode(chunk, final=False)
                if decoded:
                    self._record_stream_text(stream_name, decoded)
        finally:
            try:
                if pipe is not None:
                    pipe.close()
            except OSError:
                pass
            eof_event.set()

    def _wait_leader(self) -> None:
        assert self._process is not None
        try:
            rc = self._process.wait()
            with self._lock:
                self._leader_returncode = rc
        finally:
            self._leader_done.set()

    def _wait_all_io(self, timeout: float | None) -> bool:
        deadline = None if timeout is None else time.monotonic() + max(0.0, timeout)
        for ev in (self._leader_done, self._stdout_eof, self._stderr_eof):
            if deadline is None:
                ev.wait()
            else:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    if not ev.is_set():
                        return False
                elif not ev.wait(timeout=remaining):
                    return False
        return True

    def _signal_owned(self, sig: int) -> list[int]:
        process = self._process
        if process is None:
            return []
        if os.name != "posix":
            if process.poll() is None:
                try:
                    if sig == signal.SIGTERM:
                        process.terminate()
                    else:
                        process.kill()
                except OSError:
                    pass
                return [process.pid]
            return []

        owned = _find_owned_pids(
            uid=self._uid,
            leader_pid=self._leader_pid,
            leader_starttime=self._leader_starttime,
            run_id=self.run_id,
        )
        if not owned:
            return []

        # Signal process groups when all members or leader_pid belong to us, plus individual PIDs
        signaled_pgids: set[int] = set()
        if self._leader_pid is not None and any(pgid == self._leader_pid for pgid, _ in owned.values()):
            try:
                os.killpg(self._leader_pid, sig)
                signaled_pgids.add(self._leader_pid)
            except ProcessLookupError:
                pass
            except OSError as exc:
                LOG.warning("failed to signal leader pgid=%s sig=%s error=%s", self._leader_pid, sig, exc)

        for pid, (pgid, _starttime) in list(owned.items()):
            # Verify PID identity before signaling to guard against rapid PID reuse
            current = _read_proc_stat_info(pid)
            if current is None or current[0] == "Z" or current[2] != _starttime:
                continue
            if pgid not in signaled_pgids and pgid == pid:
                try:
                    os.killpg(pgid, sig)
                    signaled_pgids.add(pgid)
                    continue
                except ProcessLookupError:
                    continue
                except OSError:
                    pass
            try:
                os.kill(pid, sig)
            except ProcessLookupError:
                continue
            except OSError as exc:
                LOG.warning("failed to signal owned pid=%s sig=%s error=%s", pid, sig, exc)
        return sorted(owned.keys())

    def _cleanup_owned_processes(self) -> tuple[bool, str | None]:
        """Bounded TERM -> grace -> KILL cleanup across leader PGID and CAIRN_RUN_ID descendants."""
        if os.name != "posix":
            process = self._process
            if process is not None and process.poll() is None:
                try:
                    process.terminate()
                    process.wait(timeout=max(0.1, float(self.kill_after_seconds)))
                except Exception:
                    try:
                        process.kill()
                        process.wait(timeout=LOCAL_KILL_JOIN_TIMEOUT_SECONDS)
                    except Exception:
                        return False, "failed to terminate non-posix process"
            return True, None

        owned = _find_owned_pids(
            uid=self._uid,
            leader_pid=self._leader_pid,
            leader_starttime=self._leader_starttime,
            run_id=self.run_id,
        )
        if not owned:
            # Brief re-check guards against a child in mid-execve having transient empty /proc/<pid>/environ
            time.sleep(_CLEANUP_POLL_INTERVAL_SECONDS)
            owned = _find_owned_pids(
                uid=self._uid,
                leader_pid=self._leader_pid,
                leader_starttime=self._leader_starttime,
                run_id=self.run_id,
            )
            if not owned:
                return True, None

        known_owned: dict[int, int] = {pid: st for pid, (_pgid, st) in owned.items()}

        def _refresh_alive() -> dict[int, tuple[int, int]]:
            current_owned = _find_owned_pids(
                uid=self._uid,
                leader_pid=self._leader_pid,
                leader_starttime=self._leader_starttime,
                run_id=self.run_id,
            )
            for pid, (_pgid, st) in current_owned.items():
                known_owned.setdefault(pid, st)
            # Also keep tracking already-confirmed PIDs (e.g. in transient D-state during SIGKILL teardown
            # when /proc/<pid>/environ becomes unreadable).
            for pid, st in list(known_owned.items()):
                if pid in current_owned:
                    continue
                info = _read_proc_stat_info(pid)
                if info is not None and info[0] != "Z" and info[2] == st:
                    current_owned[pid] = (info[1], info[2])
            return current_owned

        self._signal_owned(signal.SIGTERM)
        grace_deadline = time.monotonic() + max(0.05, float(self.kill_after_seconds))
        while time.monotonic() < grace_deadline:
            owned = _refresh_alive()
            if not owned:
                return True, None
            time.sleep(_CLEANUP_POLL_INTERVAL_SECONDS)

        self._signal_owned(signal.SIGKILL)
        kill_deadline = time.monotonic() + min(LOCAL_KILL_JOIN_TIMEOUT_SECONDS, 2.0)
        while time.monotonic() < kill_deadline:
            owned = _refresh_alive()
            if not owned:
                return True, None
            time.sleep(_CLEANUP_POLL_INTERVAL_SECONDS)

        remaining = sorted(owned.keys())
        diag = f"unreclaimed_pids={remaining} run_id={self.run_id}"
        LOG.warning("process cleanup incomplete: %s", diag)
        return False, diag

    def communicate(self, timeout: float | None) -> ProcessResult:
        assert self._process is not None
        finished_in_time = self._wait_all_io(timeout)
        if not finished_in_time:
            with self._lock:
                if self._cancel_reason is None:
                    self._timed_out = True

        # Always run bounded cleanup across all exit paths (normal, non-zero, timeout, cancel)
        cleanup_complete, cleanup_diagnostics = self._cleanup_owned_processes()

        # Allow drained pipes a brief moment to flush after descendants exit
        self._wait_all_io(timeout=0.5)

        # Freeze capture before returning so result is immutable after return
        with self._io_lock:
            self._stop_capture.set()
            stdout_text = "".join(self._stdout_chunks)
            stderr_text = "".join(self._stderr_chunks)

        output_complete = self._stdout_eof.is_set() and self._stderr_eof.is_set()
        if not output_complete:
            for pipe in (self._process.stdout, self._process.stderr):
                if pipe is not None:
                    try:
                        pipe.close()
                    except OSError:
                        pass

        self._close_output_file()

        with self._lock:
            leader_rc = self._leader_returncode
            if leader_rc is None and self._process.poll() is not None:
                leader_rc = self._process.returncode
                self._leader_returncode = leader_rc
            if self._cancel_reason is not None:
                rc = leader_rc if (leader_rc is not None and leader_rc != 0) else 130
            elif self._timed_out:
                rc = 137 if (leader_rc is None or leader_rc == 0) else leader_rc
            elif leader_rc is not None:
                rc = leader_rc
            else:
                rc = 137
            self._returncode = rc
        self._done.set()

        if not output_complete:
            extra = "output_incomplete=true"
            cleanup_diagnostics = f"{cleanup_diagnostics}; {extra}" if cleanup_diagnostics else extra

        return ProcessResult(
            returncode=rc,
            stdout=stdout_text,
            stderr=stderr_text,
            timed_out=self._timed_out,
            cancelled=self._cancel_reason is not None,
            cancel_reason=self._cancel_reason,
            run_id=self.run_id,
            output_path=self._output_rel_path,
            output_complete=output_complete,
            cleanup_complete=cleanup_complete,
            cleanup_diagnostics=cleanup_diagnostics,
            leader_returncode=leader_rc,
        )

    def kill(self) -> None:
        self._signal_owned(signal.SIGKILL)

    def cancel(self, reason: str) -> None:
        with self._lock:
            if self._cancel_reason is None:
                self._cancel_reason = reason
        self._signal_owned(signal.SIGTERM)
