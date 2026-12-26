from __future__ import annotations

from typing import Literal

import base64
import json
import os
import re
from pathlib import Path

_FLAG_PLACEHOLDER = ("...", "unknown", "flag{...}", "your_flag", "todo", "xxxx", "example")
_DECOY_BODY_MARKERS = (
    "test_flag",
    "testflag",
    "for_development",
    "development",
    "placeholder",
    "sample",
    "dummy",
    "changeme",
    "change_me",
    "redacted",
    "notreal",
    "not_real",
    "fake_flag",
    "fakeflag",
    "replace_me",
    "replaceme",
    "your_flag_here",
    "verify_me",
    "verifyme",
    "welcome",
    "hello_world",
    "helloworld",
    "demo_flag",
    "not_the_flag",
    "notthflag",
    "decoy",
    "example_flag",
    "d3c0y",
    "d3coy",
    "f4ke",
    "f4k3",
    "fak3",
    "t3st",
    "te5t",
    "dumm1",
    "s4mple",
    "n0tr3al",
    "n0t_real",
    "b4it",
    "bait",
    "honeypot",
    "trap_flag",
    "示例",
    "沙箱",
    "诱饵",
    "假的",
    "测试flag",
    "占位",
    "样例",
    "陷阱",
)

DEFAULT_FLAG_REGEX = r"\b([A-Za-z0-9_-]{2,20}\{[^}\r\n\s]{3,160}\})"
_REPEAT_CHAR_RE = re.compile(r"(.)\1{5,}")

_PROVIDER_CONFIG_ERROR_MARKERS = (
    "model unavailable",
    "service info not found",
    "当前模型不可用",
    "unsupported_model",
    "model_not_found",
    "invalid_api_key",
    "authentication_error",
    "401 unauthorized",
)

_PROVIDER_BLOCKED_MARKERS = (
    "rate_limit",
    "usage_limit",
    "http 429",
    "status 429",
    "error 429",
    "429 too many",
    "too many requests",
    "insufficient_quota",
    "quota exceeded",
    "oauth",
    "token expired",
    "invalid_request_error",
    "no_account",
    "账号不可用",
    "当前都不可用",
    "账号额度不足",
    "余额不足",
    "model_concurrency",
)

_PROVIDER_5XX_MARKERS = (
    "500 internal server",
    "502 bad gateway",
    "bad gateway",
    "503 service unavailable",
    "504 gateway timeout",
    "overloaded_error",
    "overloaded",
    "api_error",
    "connection reset",
    "econnreset",
    "etimedout",
    "socket hang up",
    "upstream connect error",
    "other side closed",
    "und_err_socket",
    "fetch failed",
    "503:",
    "502:",
    "504:",
    "server_error",
    "finish_reason: abort",
    "all hosts are at capacity",
)

_OUTPUT_LIMIT_MARKERS = (
    "reached its output token limit",
    "response was truncated",
    "stop_reason: length",
)

_POLICY_REFUSAL_MARKERS = (
    "cyber_policy",
    "flagged for possible cybersecurity risk",
    "usage policy",
    "content_filter",
    "policy_refusal",
    "safety refusal",
    "cannot fulfill your request",
    "can't help with that request",
    "cannot assist with",
    "i'm sorry, i can't",
    "sorry, i cannot",
)


_RESERVED_CODE_PREFIXES = frozenset(
    {
        "if", "else", "try", "catch", "finally", "while", "for", "switch",
        "return", "function", "class", "const", "let", "var", "do", "with",
        "async", "await", "struct", "enum",
        "type", "tags", "tag", "fields", "field", "params", "attrs", "opts",
        "cfg", "config", "header", "headers", "meta", "fmt", "schema",
        "union", "map", "set", "list", "dict",
    }
)
_SINGLE_CSS_DECL_RE = re.compile(
    r"^[a-z-]{2,24}:(?:#[0-9a-fA-F]{3,8}|[0-9.]+(?:px|em|rem|vh|vw|%|s|ms)?|none|auto|flex|grid|block|inline|hidden|center|inherit|initial|unset|relative|absolute|fixed|sticky|bold|normal|solid|dashed|transparent)$"
)


def is_structural_noise_flag(candidate: str) -> bool:
    if "{" not in candidate or "}" not in candidate:
        return True
    prefix, rest = candidate.split("{", 1)
    body = rest.rsplit("}", 1)[0]
    if not prefix or prefix[0].isdigit() or not any(ch.isalpha() for ch in prefix):
        return True
    if prefix.lower() in _RESERVED_CODE_PREFIXES:
        return True
    if re.match(r"^x[0-9a-fA-F]{2}$", prefix):
        return True
    if re.match(r"^[^,=]+=[^,=]+(,[^,=]+=[^,=]+)+$", body):
        return True
    # 9.0.1: brace comma-enumeration / shell path expansion e.g. ProxyPool{Sources,Discover,Health,Check} or scan/{active,route,shiro}
    if re.match(r"^[A-Za-z0-9_./*-]+(,[A-Za-z0-9_./*-]+)+$", body):
        return True
    if '"' in body and re.search(r'"[^"]+"\s*:', body):
        return True
    if ":" in body and ";" in body:
        return True
    if _SINGLE_CSS_DECL_RE.match(body):
        return True
    if (
        "===" in body
        or "!==" in body
        or "=>" in body
        or "();" in body
        or body.endswith(";")
        or body.count(";") >= 2
    ):
        return True
    return False


def _is_decoy_flag(candidate: str) -> bool:
    lowered = candidate.lower()
    if "{" not in candidate or "}" not in candidate:
        return True
    body = candidate.split("{", 1)[1].rsplit("}", 1)[0]
    body_lower = body.lower()
    if any(marker in lowered for marker in _FLAG_PLACEHOLDER):
        return True
    if any(marker in body_lower for marker in _DECOY_BODY_MARKERS):
        return True
    if len(set(body)) <= 3:
        return True
    if _REPEAT_CHAR_RE.search(body):
        return True
    return False


def _candidate_forms(candidate: str) -> list[str]:
    raw = candidate.encode("utf-8")
    forms = [candidate, raw.hex()]
    for pad in (b"", b"X", b"XX"):
        enc = base64.b64encode(pad + raw).decode("ascii")
        offset = 0 if not pad else (2 if len(pad) == 1 else 4)
        core = enc[offset:].rstrip("=")
        if core:
            forms.append(core)
        if len(core) > 4:
            forms.append(core[:-1])
    return forms


def _extract_tool_result_text(entry: dict) -> str:
    msg = entry.get("message") if isinstance(entry.get("message"), dict) else entry
    if msg.get("role") != "toolResult":
        return ""
    content = msg.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(
            item.get("text", "")
            for item in content
            if isinstance(item, dict) and isinstance(item.get("text"), str)
        )
    return ""


def _is_flag_proven(candidate: str, workdir: str | None, provenance_mode: str | None) -> tuple[bool, bool]:
    eff = (provenance_mode or os.getenv("CAIRN_FLAG_PROVENANCE", "auto")).strip().lower()
    if eff == "off":
        return True, False
    if not workdir:
        return (eff != "strict"), False
    wd = Path(workdir)
    ledger = wd / ".cairn-outputs" / "observed-flags.jsonl"
    sessions = sorted((wd / ".cairn-pi-sessions").glob("*.jsonl")) if (wd / ".cairn-pi-sessions").is_dir() else []
    logs = sorted((wd / ".cairn-outputs").glob("*.log")) if (wd / ".cairn-outputs").is_dir() else []
    has_sources = ledger.is_file() or bool(sessions) or bool(logs)
    if not has_sources:
        return (eff != "strict"), False

    if ledger.is_file():
        for line in ledger.read_text(encoding="utf-8", errors="ignore").splitlines():
            try:
                if json.loads(line).get("flag") == candidate:
                    return True, True
            except Exception:
                continue

    forms = _candidate_forms(candidate)
    hex_form = forms[1]
    ignored_read_re = re.compile(r"(SOLVE_EVIDENCE\.md|\.cairn-outputs[\/]|\.cairn-pi-sessions[\/])")
    for sess in sessions:
        call_map: dict[str, tuple[str, dict]] = {}
        written_paths: set[str] = set()
        entries: list[dict] = []
        for line in sess.read_text(encoding="utf-8", errors="ignore").splitlines():
            try:
                entry = json.loads(line)
            except Exception:
                continue
            if not isinstance(entry, dict):
                continue
            entries.append(entry)
            msg = entry.get("message") if isinstance(entry.get("message"), dict) else entry
            if msg.get("role") == "assistant" and isinstance(msg.get("content"), list):
                for blk in msg["content"]:
                    if isinstance(blk, dict) and blk.get("type") == "toolCall":
                        cid = blk.get("id")
                        tname = blk.get("name")
                        args = blk.get("arguments") if isinstance(blk.get("arguments"), dict) else {}
                        if isinstance(cid, str) and isinstance(tname, str):
                            call_map[cid] = (tname, args)
                        if tname in ("write", "edit") and isinstance(args.get("path"), str):
                            written_paths.add(str((wd / args["path"]).resolve()))
        for entry in entries:
            msg = entry.get("message") if isinstance(entry.get("message"), dict) else entry
            if msg.get("role") != "toolResult":
                continue
            cid = msg.get("toolCallId")
            mapped_name, args = call_map.get(cid, (None, {})) if isinstance(cid, str) else (None, {})
            tname = msg.get("toolName") or mapped_name
            if tname and tname not in ("bash", "read"):
                continue
            if tname == "bash":
                cmd = args.get("command", "") if isinstance(args.get("command"), str) else ""
                if cmd and (any(f in cmd for f in forms) or hex_form in cmd.lower()):
                    continue
            if tname == "read":
                rpath = args.get("path", "") if isinstance(args.get("path"), str) else ""
                if rpath and (ignored_read_re.search(rpath) or str((wd / rpath).resolve()) in written_paths):
                    continue
            txt = _extract_tool_result_text(entry)
            if not txt:
                continue
            if any(f in txt for f in forms) or hex_form in txt.lower():
                return True, True

    for log in logs:
        txt = log.read_text(encoding="utf-8", errors="ignore")
        if any(f in txt for f in forms) or hex_form in txt.lower():
            return True, True

    return False, True


def check_complete_payload(
    fact_text: str,
    complete_text: str,
    raw_stdout: str = "",
    *,
    mode: str | None = None,
    workdir: str | None = None,
    provenance_mode: str | None = None,
    task_mode: str | None = None,
) -> tuple[bool, str]:
    del raw_stdout
    pattern = os.getenv("CAIRN_FLAG_REGEX") or DEFAULT_FLAG_REGEX
    flag_re = re.compile(pattern)
    combined = f"{fact_text}\n{complete_text}"
    matches = [m.group(0) for m in flag_re.finditer(combined) if not is_structural_noise_flag(m.group(0))]

    if matches:
        non_decoys = [c for c in matches if not _is_decoy_flag(c)]
        if not non_decoys:
            return False, f"decoy/placeholder flag rejected: {matches[0]}"
        for candidate in non_decoys:
            proven, _ = _is_flag_proven(candidate, workdir, provenance_mode)
            if proven:
                return True, "ok"
        return (
            False,
            f"unverified flag (not found in real toolResult/observed-flags; must come from real exploit/decryption script, never hardcoded): {non_decoys[0]}",
        )

    eff_task_mode = (task_mode or "").strip().lower()
    if eff_task_mode == "open_research":
        effective_mode = "normal"
    else:
        effective_mode = (mode or os.getenv("CAIRN_FLAG_GUARD", "normal")).strip().lower()
    if effective_mode == "strict":
        return False, "strict mode: no flag pattern found in completion payload"
    return True, "no_flag_pattern_allowed"


def classify_provider_error(stdout: str, stderr: str) -> tuple[str | None, str]:
    blob = f"{stderr}\n{stdout}".lower()
    if not blob.strip():
        return None, ""
    if any(marker in blob for marker in _PROVIDER_CONFIG_ERROR_MARKERS):
        return "unhealthy", "PROVIDER_CONFIG_ERROR: 模型配置无效或鉴权失败（需修改配置）"
    if any(marker in blob for marker in _PROVIDER_BLOCKED_MARKERS):
        return "unhealthy", "PROVIDER_BLOCKED: 额度耗尽/限流/账号池不可用"
    if any(marker in blob for marker in _OUTPUT_LIMIT_MARKERS):
        return "unhealthy", "OUTPUT_LIMIT: 模型思考耗尽输出上限被截断，已触发冷却并切备胎"
    if any(marker in blob for marker in _PROVIDER_5XX_MARKERS):
        return "unhealthy", "PROVIDER_5XX: 上游服务端/网关报错(502/503/过载)"
    if any(marker in blob for marker in _POLICY_REFUSAL_MARKERS):
        return "rejected", "POLICY_REFUSAL: 触发模型安全策略拦截"
    return None, ""


def classify_unhealthy_kind(tag_or_summary: str) -> Literal["config_error", "provider_blocked", "transient"]:
    text = (tag_or_summary or "").strip()
    if text.startswith("PROVIDER_CONFIG_ERROR:") or text.startswith("[PROVIDER_CONFIG_ERROR]"):
        return "config_error"
    if text.startswith("PROVIDER_BLOCKED:") or text.startswith("[PROVIDER_BLOCKED]"):
        return "provider_blocked"
    return "transient"


def classify_parse_failure(stdout: str, stderr: str) -> tuple[str, str]:
    outcome, tag = classify_provider_error(stdout, stderr)
    if outcome in ("unhealthy", "rejected"):
        return outcome, tag
    if not stdout.strip():
        return "unhealthy", "EMPTY_RESPONSE: 模型返回空文本(exit 0)，已自动冷却并切备胎"
    return "failed", ""


_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_-]{6,80}$")


def inspect_session_terminal_error(workdir: str | None, session_id: str | None) -> str:
    """Fallback reader for pi session JSONL when stderr/stdout lacks explicit error text."""
    if not workdir or not session_id or not _SESSION_ID_RE.match(session_id):
        return ""
    sess_dir = Path(workdir) / os.getenv("PI_SESSION_DIR", ".cairn-pi-sessions")
    if not sess_dir.is_dir():
        return ""
    candidates = sorted(sess_dir.glob(f"*_{session_id}.jsonl"))
    if not candidates:
        exact = sess_dir / f"{session_id}.jsonl"
        if exact.is_file():
            candidates = [exact]
    if not candidates:
        return ""
    last_assistant: dict | None = None
    for line in candidates[-1].read_text(encoding="utf-8", errors="ignore").splitlines():
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except Exception:
            continue
        if not isinstance(entry, dict):
            continue
        msg = entry.get("message") if isinstance(entry.get("message"), dict) else entry
        if msg.get("role") == "assistant":
            last_assistant = msg
    if not last_assistant:
        return ""
    stop_reason = str(last_assistant.get("stopReason") or "").strip().lower()
    if stop_reason == "length":
        return "reached its output token limit"
    if stop_reason == "error":
        err_msg = last_assistant.get("errorMessage")
        if isinstance(err_msg, str) and err_msg.strip():
            return err_msg.strip()
    return ""
