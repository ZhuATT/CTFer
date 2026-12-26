from __future__ import annotations

import copy
import json
import os
import re
import shlex
from pathlib import Path
from typing import Any

from cairn.dispatcher.config import WorkerConfig
from cairn.dispatcher.workers.base import DriverResult, SeedSessionDriver


DEFAULT_TOOLS = ("read", "write", "edit", "bash", "grep", "find", "ls")
WEB_ACCESS_TOOLS = ("web_search", "fetch_content", "get_search_content")
SEARCH_BLOCKED_TOOLS = frozenset({"web_search", "fetch_content", "get_search_content", "source_check"})


def _parse_bool(value: str | None, default: bool) -> bool:
    if value is None or not value.strip():
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_int(value: str | None, default: int) -> int:
    if value is None or not value.strip():
        return default
    return int(value.strip())


def _safe_worker_dir_name(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "_", name).strip("._")
    return cleaned or "worker"


class PiDriver(SeedSessionDriver):
    type_name = "pi"

    def _pi_bin(self, worker: WorkerConfig) -> str:
        return worker.env.get("PI_BIN", "").strip() or "pi"

    def _model_args(self, worker: WorkerConfig) -> list[str]:
        provider = worker.env.get("PI_PROVIDER", "").strip()
        model = worker.env.get("PI_MODEL", "").strip()
        base_url = worker.env.get("PI_BASE_URL", "").strip()
        if provider and not model:
            raise ValueError("PI_PROVIDER requires PI_MODEL to be set")
        args: list[str] = []
        if provider and model:
            args.extend(["--provider", provider, "--model", model])
        elif model:
            if base_url:
                args.extend(["--provider", worker.name, "--model", model])
            else:
                args.extend(["--model", model])
        return args

    def _thinking_args(self, worker: WorkerConfig) -> list[str]:
        thinking = worker.env.get("PI_THINKING", "").strip()
        if not thinking:
            return []
        return ["--thinking", thinking]

    def _session_dir(self, worker: WorkerConfig) -> str:
        return worker.env.get("PI_SESSION_DIR", "").strip() or ".cairn-pi-sessions"

    def _ensure_agent_dir_args(self, worker: WorkerConfig) -> list[str]:
        env = worker.env
        base_url = env.get("PI_BASE_URL", "").strip()
        api_key = env.get("PI_API_KEY", "").strip()
        context_window = _parse_int(env.get("PI_CONTEXT_WINDOW"), 800000)
        compaction_enabled = _parse_bool(env.get("PI_COMPACTION_ENABLED"), True)
        reserve_tokens = _parse_int(env.get("PI_COMPACTION_RESERVE_TOKENS"), 16384)
        keep_recent_tokens = _parse_int(env.get("PI_COMPACTION_KEEP_RECENT"), 20000)
        retry_enabled = _parse_bool(env.get("PI_RETRY_ENABLED"), True)
        retry_max_retries = _parse_int(env.get("PI_RETRY_MAX_RETRIES"), 2)
        retry_base_delay_ms = _parse_int(env.get("PI_RETRY_BASE_DELAY_MS"), 3000)
        retry_max_agent_delay_ms = _parse_int(env.get("PI_RETRY_MAX_AGENT_DELAY_MS"), 8000)
        retry_provider_max_delay_ms = _parse_int(env.get("PI_RETRY_PROVIDER_MAX_DELAY_MS"), 15000)

        agent_dir = Path.home() / ".local" / "share" / "cairn" / "pi-agents" / _safe_worker_dir_name(worker.name)
        agent_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(agent_dir, 0o700)

        # 1. settings.json
        settings_payload = {
            "compaction": {
                "enabled": compaction_enabled,
                "reserveTokens": reserve_tokens,
                "keepRecentTokens": keep_recent_tokens,
            },
            "retry": {
                "enabled": retry_enabled,
                "maxRetries": retry_max_retries,
                "baseDelayMs": retry_base_delay_ms,
                "maxAgentDelayMs": retry_max_agent_delay_ms,
                "provider": {
                    "maxRetryDelayMs": retry_provider_max_delay_ms,
                },
            },
        }
        (agent_dir / "settings.json").write_text(
            json.dumps(settings_payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

        # 2. models.json
        provider_name = env.get("PI_PROVIDER", "").strip() or worker.name
        model_id = env.get("PI_MODEL", "").strip()
        api_type = env.get("PI_API", "").strip() or "openai-completions"
        max_tokens = _parse_int(env.get("PI_MAX_TOKENS"), 0)
        thinking = env.get("PI_THINKING", "").strip().lower()
        pi_reasoning = _parse_bool(env.get("PI_REASONING"), False)

        if base_url:
            models_list: list[dict[str, Any]] = []
            if model_id:
                entry: dict[str, Any] = {"id": model_id, "contextWindow": context_window}
                if max_tokens > 0:
                    entry["maxTokens"] = max_tokens
                if pi_reasoning:
                    entry["reasoning"] = True
                if thinking and thinking != "off" and not entry.get("reasoning"):
                    raise ValueError(
                        f"PI_THINKING={thinking} requires model '{provider_name}/{model_id}' to declare reasoning=true (set PI_REASONING=true)"
                    )
                models_list.append(entry)
            models_payload: dict[str, Any] = {
                "providers": {
                    provider_name: {
                        "baseUrl": base_url,
                        "api": api_type,
                        "apiKey": "$PI_API_KEY",
                        "models": models_list,
                    }
                }
            }
            (agent_dir / "models.json").write_text(
                json.dumps(models_payload, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
        else:
            host_models_path = Path.home() / ".pi" / "agent" / "models.json"
            models_payload = {"providers": {}}
            if host_models_path.is_file():
                try:
                    loaded = json.loads(host_models_path.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict):
                        models_payload = copy.deepcopy(loaded)
                except (OSError, json.JSONDecodeError):
                    models_payload = {"providers": {}}

            providers = models_payload.setdefault("providers", {})
            if isinstance(providers, dict) and model_id:
                target_provider = env.get("PI_PROVIDER", "").strip()
                if target_provider and target_provider in providers and isinstance(providers[target_provider], dict):
                    p_entry = providers[target_provider]
                    p_models = p_entry.get("models")
                    has_reasoning = pi_reasoning
                    if isinstance(p_models, list):
                        matched = False
                        for item in p_models:
                            if isinstance(item, dict) and item.get("id") == model_id:
                                item["contextWindow"] = context_window
                                if max_tokens > 0:
                                    item["maxTokens"] = max_tokens
                                if item.get("reasoning") is True:
                                    has_reasoning = True
                                matched = True
                        if not matched:
                            if thinking and thinking != "off" and not pi_reasoning:
                                raise ValueError(
                                    f"PI_THINKING={thinking} requires model '{target_provider}/{model_id}' to exist with reasoning=true in models.json"
                                )
                            new_item: dict[str, Any] = {"id": model_id, "contextWindow": context_window}
                            if max_tokens > 0:
                                new_item["maxTokens"] = max_tokens
                            if pi_reasoning:
                                new_item["reasoning"] = True
                            p_models.append(new_item)
                        elif thinking and thinking != "off" and not has_reasoning:
                            raise ValueError(
                                f"PI_THINKING={thinking} requires model '{target_provider}/{model_id}' to declare reasoning=true in models.json"
                            )
                    else:
                        if thinking and thinking != "off" and not pi_reasoning:
                            raise ValueError(
                                f"PI_THINKING={thinking} requires model '{target_provider}/{model_id}' to declare reasoning=true in models.json"
                            )
                        overrides = p_entry.setdefault("modelOverrides", {})
                        if isinstance(overrides, dict):
                            ov: dict[str, Any] = {"contextWindow": context_window}
                            if max_tokens > 0:
                                ov["maxTokens"] = max_tokens
                            overrides[model_id] = ov
                elif target_provider:
                    if thinking and thinking != "off" and not pi_reasoning:
                        raise ValueError(
                            f"PI_THINKING={thinking} requires model '{target_provider}/{model_id}' to declare reasoning=true in models.json"
                        )
                    ov2: dict[str, Any] = {"contextWindow": context_window}
                    if max_tokens > 0:
                        ov2["maxTokens"] = max_tokens
                    providers[target_provider] = {
                        "modelOverrides": {
                            model_id: ov2,
                        }
                    }
            (agent_dir / "models.json").write_text(
                json.dumps(models_payload, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )

        # 3. Symlink auth.json and web-search.json from host ~/.pi/agent if present
        host_agent_dir = Path.home() / ".pi" / "agent"
        for filename in ("auth.json", "web-search.json"):
            src = host_agent_dir / filename
            dst = agent_dir / filename
            if src.exists() and not dst.exists() and not dst.is_symlink():
                try:
                    dst.symlink_to(src)
                except OSError:
                    pass

        args = ["--agent-dir", str(agent_dir)]
        if not base_url and api_key:
            args.extend(["--api-key", api_key])
        return args

    def _base_isolation_args(self, worker: WorkerConfig) -> list[str]:
        args = [
            "--no-context-files",
            "--no-approve",
            "--no-mcp",
            "--no-skills",
            "--no-prompt-templates",
            "--no-themes",
            "--offline",
            "--no-extensions",
        ]
        ext_raw = worker.env.get("PI_EXTENSION", "").strip()
        if ext_raw:
            for ext_path in [p.strip() for p in ext_raw.split(",") if p.strip()]:
                args.extend(["-e", ext_path])

        search_disabled = (worker.env.get("CTF_SEARCH_DISABLED") or os.getenv("CTF_SEARCH_DISABLED", "")) == "1"
        web_ext = worker.env.get("PI_WEB_ACCESS_EXT", "").strip()
        tools_raw = worker.env.get("PI_TOOLS", ",".join(DEFAULT_TOOLS))
        tools_list = [t.strip() for t in tools_raw.split(",") if t.strip()]

        if web_ext and not search_disabled:
            args.extend(["-e", web_ext])
            for wt in WEB_ACCESS_TOOLS:
                if wt not in tools_list:
                    tools_list.append(wt)
        elif search_disabled:
            tools_list = [t for t in tools_list if t not in SEARCH_BLOCKED_TOOLS]

        if "cairn-graph" in ext_raw:
            if "explore" in worker.task_types:
                if "conclude_intent" not in tools_list:
                    tools_list.append("conclude_intent")
            if "bootstrap" in worker.task_types:
                for gt in ("conclude_bootstrap", "complete_project"):
                    if gt not in tools_list:
                        tools_list.append(gt)
            if "reason" in worker.task_types:
                for gt in ("create_intent", "cancel_intent", "complete_project", "block_infra", "hold_and_wait"):
                    if gt not in tools_list:
                        tools_list.append(gt)

        if tools_list:
            args.extend(["--tools", ",".join(tools_list)])
        else:
            args.append("--no-tools")
        return args

    def _build_model_healthcheck(self, worker: WorkerConfig) -> list[str]:
        pi_bin = self._pi_bin(worker)
        agent_dir_args = self._ensure_agent_dir_args(worker)
        model_args = self._model_args(worker)
        return [
            pi_bin,
            *agent_dir_args,
            "--no-session",
            "--no-tools",
            "--no-context-files",
            "--no-approve",
            "--no-mcp",
            "--no-extensions",
            "--offline",
            *model_args,
            "-p",
            "--",
            "reply ok",
        ]

    def build_healthcheck(self, worker: WorkerConfig) -> list[str]:
        self._ensure_agent_dir_args(worker)
        pi_bin = self._pi_bin(worker)
        if (worker.env.get("PI_HEALTHCHECK_MODEL") or os.getenv("PI_HEALTHCHECK_MODEL", "0")).strip() == "1":
            return self._build_model_healthcheck(worker)
        return [pi_bin, "--version"]

    def build_startup_healthcheck(self, worker: WorkerConfig) -> list[str]:
        self._ensure_agent_dir_args(worker)
        startup_flag = (
            worker.env.get("PI_STARTUP_HEALTHCHECK_MODEL")
            or os.getenv("PI_STARTUP_HEALTHCHECK_MODEL", "0")
        ).strip()
        if startup_flag == "1":
            return self._build_model_healthcheck(worker)
        return self.build_healthcheck(worker)

    def describe_startup_healthcheck(self, worker: WorkerConfig) -> str:
        argv = list(self.build_startup_healthcheck(worker))
        masked: list[str] = []
        skip_next = False
        for token in argv:
            if skip_next:
                masked.append("***")
                skip_next = False
                continue
            masked.append(token)
            if token == "--api-key":
                skip_next = True
        return shlex.join(masked)

    def build_execute(self, worker: WorkerConfig, prompt: str, session: str | None) -> DriverResult:
        assert session is not None
        pi_bin = self._pi_bin(worker)
        agent_dir_args = self._ensure_agent_dir_args(worker)
        model_args = self._model_args(worker)
        thinking_args = self._thinking_args(worker)
        isolation_args = self._base_isolation_args(worker)
        session_dir = self._session_dir(worker)
        argv = [
            pi_bin,
            *agent_dir_args,
            "--session-dir",
            session_dir,
            "--session-id",
            session,
            *model_args,
            *thinking_args,
            *isolation_args,
            "-p",
        ]
        return DriverResult(argv=argv, session=session, stdin=prompt)

    def build_conclude(self, worker: WorkerConfig, prompt: str, session: str) -> list[str]:
        pi_bin = self._pi_bin(worker)
        agent_dir_args = self._ensure_agent_dir_args(worker)
        model_args = self._model_args(worker)
        thinking_args = self._thinking_args(worker)
        session_dir = self._session_dir(worker)
        return [
            pi_bin,
            *agent_dir_args,
            "--session-dir",
            session_dir,
            "--session-id",
            session,
            *model_args,
            *thinking_args,
            "--no-context-files",
            "--no-approve",
            "--no-mcp",
            "--no-skills",
            "--no-prompt-templates",
            "--no-themes",
            "--no-extensions",
            "--offline",
            "--no-tools",
            "-p",
            "--",
            prompt,
        ]

    def build_conclude_command(self, worker: WorkerConfig, prompt: str, session: str) -> DriverResult:
        pi_bin = self._pi_bin(worker)
        agent_dir_args = self._ensure_agent_dir_args(worker)
        model_args = self._model_args(worker)
        thinking_args = self._thinking_args(worker)
        session_dir = self._session_dir(worker)
        argv = [
            pi_bin,
            *agent_dir_args,
            "--session-dir",
            session_dir,
            "--session-id",
            session,
            *model_args,
            *thinking_args,
            "--no-context-files",
            "--no-approve",
            "--no-mcp",
            "--no-skills",
            "--no-prompt-templates",
            "--no-themes",
            "--no-extensions",
            "--offline",
            "--no-tools",
            "-p",
        ]
        return DriverResult(argv=argv, session=session, stdin=prompt)
