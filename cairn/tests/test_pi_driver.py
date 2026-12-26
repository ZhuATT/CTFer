from __future__ import annotations

import json
import uuid
from pathlib import Path

import pytest

from cairn.dispatcher.config import DispatchConfig, WorkerConfig
from cairn.dispatcher.workers.adapters.pi import PiDriver
from cairn.dispatcher.workers.registry import get_driver


def _base_config_dict() -> dict:
    return {
        "server": "http://127.0.0.1:8080",
        "execution_mode": "local",
        "workspace_root": "/tmp/cairn-workspaces",
        "runtime": {
            "interval": 3,
            "max_workers": 2,
            "max_running_projects": 1,
            "max_project_workers": 1,
            "healthcheck_timeout": 20,
            "prompt_group": "default",
        },
        "tasks": {
            "bootstrap": {"timeout": 120, "conclude_timeout": 30},
            "reason": {"timeout": 120, "max_intents": 2},
            "explore": {"timeout": 120, "conclude_timeout": 30},
        },
        "workers": [
            {
                "name": "pi-worker",
                "type": "pi",
                "task_types": ["bootstrap", "reason", "explore"],
                "max_running": 1,
                "priority": 0,
                "env": {},
            }
        ],
    }


def _make_worker(name: str, task_types: list[str], env: dict[str, str]) -> WorkerConfig:
    return WorkerConfig(
        name=name,
        type="pi",
        task_types=task_types,
        max_running=1,
        priority=0,
        env=env,
    )


def test_dispatch_config_accepts_pi_with_empty_env() -> None:
    cfg = DispatchConfig.model_validate(_base_config_dict())
    assert len(cfg.workers) == 1
    assert cfg.workers[0].type == "pi"
    assert cfg.workers[0].env == {}


def test_get_driver_pi_and_prepare_session() -> None:
    driver = get_driver("pi")
    assert isinstance(driver, PiDriver)
    session = driver.prepare_session()
    assert session is not None
    parsed = uuid.UUID(session)
    assert str(parsed) == session


def test_build_execute_isolation_and_session_flags(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    driver = PiDriver()
    worker = _make_worker(
        "pi-exec",
        ["explore"],
        {"PI_MODEL": "claude-sonnet-4-5"},
    )
    session = driver.prepare_session()
    result = driver.build_execute(worker, "find the flag", session)
    argv = result.argv

    for flag in (
        "--no-context-files",
        "--no-approve",
        "--no-mcp",
        "--offline",
        "--session-dir",
        "-p",
    ):
        assert flag in argv
    assert "--" not in argv
    assert "find the flag" not in argv
    assert result.stdin == "find the flag"
    sid_idx = argv.index("--session-id")
    assert argv[sid_idx + 1] == session
    assert argv[-1] == "-p"


def test_build_conclude_includes_no_tools_and_reuses_session(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    driver = PiDriver()
    worker = _make_worker(
        "pi-conclude",
        ["bootstrap"],
        {"PI_MODEL": "claude-sonnet-4-5"},
    )
    session = driver.prepare_session()
    assert session is not None
    exec_res = driver.build_execute(worker, "work", session)
    conclude_argv = driver.build_conclude(worker, "summarize", session)

    assert "--no-tools" in conclude_argv
    assert conclude_argv[conclude_argv.index("--session-id") + 1] == exec_res.session
    assert conclude_argv[-1] == "summarize"


def test_provider_without_model_raises_value_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    driver = PiDriver()
    worker = _make_worker(
        "pi-bad",
        ["reason"],
        {"PI_PROVIDER": "anthropic"},
    )
    with pytest.raises(ValueError, match="PI_MODEL"):
        driver.build_execute(worker, "hello", "11111111-1111-4111-8111-111111111111")


def test_healthcheck_switches_between_version_and_model(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.delenv("PI_HEALTHCHECK_MODEL", raising=False)
    driver = PiDriver()

    default_worker = _make_worker("pi-default-hc", ["explore"], {})
    assert driver.build_healthcheck(default_worker) == ["pi", "--version"]

    monkeypatch.setenv("PI_HEALTHCHECK_MODEL", "1")
    env_override_argv = driver.build_healthcheck(default_worker)
    assert "-p" in env_override_argv
    assert env_override_argv[-2:] == ["--", "reply ok"]
    monkeypatch.delenv("PI_HEALTHCHECK_MODEL", raising=False)

    model_worker = _make_worker(
        "pi-model-hc",
        ["explore"],
        {
            "PI_HEALTHCHECK_MODEL": "1",
            "PI_PROVIDER": "openai",
            "PI_MODEL": "gpt-4.1",
        },
    )
    hc_argv = driver.build_healthcheck(model_worker)
    assert "-p" in hc_argv
    assert hc_argv[-2:] == ["--", "reply ok"]


def test_isolated_agent_dir_with_base_url_context_window_and_compaction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    host_agent = tmp_path / ".pi" / "agent"
    host_agent.mkdir(parents=True)
    (host_agent / "auth.json").write_text('{"anthropic": {}}\n', encoding="utf-8")
    (host_agent / "web-search.json").write_text('{"exaApiKey": "x"}\n', encoding="utf-8")

    driver = PiDriver()
    secret = "sk-super-secret-plaintext-ak-9999"
    worker = _make_worker(
        "pi-custom",
        ["explore"],
        {
            "PI_PROVIDER": "custom-fast",
            "PI_MODEL": "deepseek-v4-pro",
            "PI_BASE_URL": "https://relay.example.com/v1",
            "PI_API": "openai-completions",
            "PI_API_KEY": secret,
            "PI_CONTEXT_WINDOW": "800000",
            "PI_COMPACTION_ENABLED": "true",
        },
    )
    res = driver.build_execute(worker, "ping", "22222222-2222-4222-8222-222222222222")
    assert "--agent-dir" in res.argv
    agent_dir = Path(res.argv[res.argv.index("--agent-dir") + 1])

    models_data = json.loads((agent_dir / "models.json").read_text(encoding="utf-8"))
    provider_cfg = models_data["providers"]["custom-fast"]
    assert provider_cfg["apiKey"] == "$PI_API_KEY"
    assert secret not in (agent_dir / "models.json").read_text(encoding="utf-8")
    assert provider_cfg["models"][0]["contextWindow"] == 800000

    settings_data = json.loads((agent_dir / "settings.json").read_text(encoding="utf-8"))
    assert settings_data["compaction"]["enabled"] is True

    assert (agent_dir / "auth.json").is_symlink()
    assert (agent_dir / "web-search.json").is_symlink()


def test_describe_startup_healthcheck_masks_api_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    driver = PiDriver()
    secret = "sk-plaintext-key-must-be-masked"
    worker = _make_worker(
        "pi-masked",
        ["reason"],
        {
            "PI_HEALTHCHECK_MODEL": "1",
            "PI_PROVIDER": "anthropic",
            "PI_MODEL": "claude-sonnet-4-5",
            "PI_API_KEY": secret,
        },
    )
    desc = driver.describe_startup_healthcheck(worker)
    assert secret not in desc
    assert "***" in desc


def test_web_access_extension_and_search_disabled_toggle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.delenv("CTF_SEARCH_DISABLED", raising=False)
    driver = PiDriver()
    ext_path = "/home/user/.pi/agent/npm/node_modules/pi-web-access/dist"

    enabled_worker = _make_worker(
        "pi-web-on",
        ["explore"],
        {"PI_WEB_ACCESS_EXT": ext_path},
    )
    on_argv = driver.build_execute(enabled_worker, "test", "33333333-3333-4333-8333-333333333333").argv
    assert "-e" in on_argv
    assert ext_path in on_argv
    on_tools = on_argv[on_argv.index("--tools") + 1]
    assert "web_search" in on_tools
    assert "fetch_content" in on_tools
    assert "get_search_content" in on_tools

    disabled_worker = _make_worker(
        "pi-web-off",
        ["explore"],
        {
            "PI_WEB_ACCESS_EXT": ext_path,
            "CTF_SEARCH_DISABLED": "1",
        },
    )
    off_argv = driver.build_execute(disabled_worker, "test", "44444444-4444-4444-8444-444444444444").argv
    assert ext_path not in off_argv
    off_tools = off_argv[off_argv.index("--tools") + 1]
    assert "web_search" not in off_tools
    assert "fetch_content" not in off_tools
    assert "get_search_content" not in off_tools
def test_pi_startup_healthcheck_model_env_does_not_force_per_task_model_probe(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.delenv("PI_HEALTHCHECK_MODEL", raising=False)
    monkeypatch.setenv("PI_STARTUP_HEALTHCHECK_MODEL", "1")
    driver = PiDriver()
    worker = _make_worker("pi-reason-strong", ["reason"], {"PI_PROVIDER": "callai", "PI_MODEL": "gpt-6.1-sol"})

    startup_argv = driver.build_startup_healthcheck(worker)
    task_argv = driver.build_healthcheck(worker)

    assert "reply ok" in startup_argv
    assert "--model" in startup_argv
    assert task_argv == ["pi", "--version"]


def test_isolated_agent_dir_writes_retry_settings_and_env_overrides(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    driver = PiDriver()
    worker_default = WorkerConfig(
        name="pi-default-retry",
        type="pi",
        env={"PI_MODEL": "glm-5"},
        task_types=("reason",),
        max_running=1,
        priority=0,
    )
    args = driver._ensure_agent_dir_args(worker_default)
    agent_dir = Path(args[args.index("--agent-dir") + 1])
    settings = json.loads((agent_dir / "settings.json").read_text(encoding="utf-8"))
    assert settings["retry"] == {
        "enabled": True,
        "maxRetries": 2,
        "baseDelayMs": 3000,
        "maxAgentDelayMs": 8000,
        "provider": {"maxRetryDelayMs": 15000},
    }

    worker_override = WorkerConfig(
        name="pi-custom-retry",
        type="pi",
        env={
            "PI_MODEL": "glm-5",
            "PI_RETRY_ENABLED": "false",
            "PI_RETRY_MAX_RETRIES": "9",
            "PI_RETRY_BASE_DELAY_MS": "5000",
            "PI_RETRY_MAX_AGENT_DELAY_MS": "45000",
            "PI_RETRY_PROVIDER_MAX_DELAY_MS": "90000",
        },
        task_types=("reason",),
        max_running=1,
        priority=0,
    )
    args2 = driver._ensure_agent_dir_args(worker_override)
    agent_dir2 = Path(args2[args2.index("--agent-dir") + 1])
    settings2 = json.loads((agent_dir2 / "settings.json").read_text(encoding="utf-8"))
    assert settings2["retry"] == {
        "enabled": False,
        "maxRetries": 9,
        "baseDelayMs": 5000,
        "maxAgentDelayMs": 45000,
        "provider": {"maxRetryDelayMs": 90000},
    }


def test_max_tokens_50000_override_for_four_glm_workers_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    host_agent = tmp_path / ".pi" / "agent"
    host_agent.mkdir(parents=True)
    host_models = {
        "providers": {
            "cc-switch-zhipu-glm": {
                "baseUrl": "https://example.invalid/v1",
                "api": "openai-completions",
                "models": [
                    {"id": "glm-5.4", "contextWindow": 200000, "maxTokens": 17000, "reasoning": True},
                    {"id": "glm-other", "contextWindow": 128000, "maxTokens": 16000, "reasoning": True},
                ],
            },
            "workbuddy": {
                "baseUrl": "https://example.invalid/v2",
                "api": "openai-completions",
                "models": [
                    {"id": "minimax-m4", "contextWindow": 200000, "maxTokens": 16384, "reasoning": True},
                ],
            },
        }
    }
    (host_agent / "models.json").write_text(json.dumps(host_models), encoding="utf-8")

    w = WorkerConfig(
        name="w-override",
        type="pi",
        env={
            "PI_PROVIDER": "cc-switch-zhipu-glm",
            "PI_MODEL": "glm-5.4",
            "PI_MAX_TOKENS": "50000",
        },
        task_types=("explore",),
        max_running=1,
        priority=0,
    )
    reason_w = WorkerConfig(
        name="w-default",
        type="pi",
        env={
            "PI_PROVIDER": "workbuddy",
            "PI_MODEL": "minimax-m4",
        },
        task_types=("reason",),
        max_running=1,
        priority=0,
    )
    driver = PiDriver()

    # Cover all driver entrypoints that write/refresh models.json
    for fn in (
        lambda wk=w: driver.build_execute(wk, "p", "55555555-5555-4555-8555-555555555555"),
        lambda wk=w: driver.build_conclude(wk, "p", "55555555-5555-4555-8555-555555555555"),
        lambda wk=w: driver.build_conclude_command(wk, "p", "55555555-5555-4555-8555-555555555555"),
        lambda wk=w: driver.build_healthcheck(wk),
        lambda wk=w: driver.build_startup_healthcheck(wk),
    ):
        fn()
        agent_dir = tmp_path / ".local" / "share" / "cairn" / "pi-agents" / w.name
        data = json.loads((agent_dir / "models.json").read_text(encoding="utf-8"))
        glm_models = {m["id"]: m for m in data["providers"]["cc-switch-zhipu-glm"]["models"]}
        assert glm_models["glm-5.4"]["maxTokens"] == 50000
        assert glm_models["glm-other"]["maxTokens"] == 16000
        mm_models = {m["id"]: m for m in data["providers"]["workbuddy"]["models"]}
        assert mm_models["minimax-m4"]["maxTokens"] == 16384

    driver.build_execute(reason_w, "p", "66666666-6666-4666-8666-666666666666")
    reason_dir = tmp_path / ".local" / "share" / "cairn" / "pi-agents" / "w-default"
    reason_data = json.loads((reason_dir / "models.json").read_text(encoding="utf-8"))
    reason_mm = {m["id"]: m for m in reason_data["providers"]["workbuddy"]["models"]}
    assert reason_mm["minimax-m4"]["maxTokens"] == 16384


def _extract_tools_arg(argv: list[str]) -> set[str]:
    idx = argv.index("--tools")
    return {t.strip() for t in argv[idx + 1].split(",") if t.strip()}


def test_cairn_graph_tools_whitelist_for_explore_vs_bootstrap() -> None:
    driver = PiDriver()
    explore_worker = WorkerConfig(
        name="pi-explore",
        type="pi",
        env={"PI_EXTENSION": "/opt/cairn/pi-ext/cairn-graph.ts"},
        task_types=("explore",),
        max_running=1,
        priority=0,
    )
    explore_tools = _extract_tools_arg(
        driver.build_execute(explore_worker, "p", "77777777-7777-4777-8777-777777777777").argv
    )
    assert "conclude_intent" in explore_tools
    assert "conclude_bootstrap" not in explore_tools
    assert "complete_project" not in explore_tools

    boot_worker = WorkerConfig(
        name="pi-boot",
        type="pi",
        env={"PI_EXTENSION": "/opt/cairn/pi-ext/cairn-graph.ts"},
        task_types=("bootstrap", "explore"),
        max_running=1,
        priority=0,
    )
    boot_tools = _extract_tools_arg(
        driver.build_execute(boot_worker, "p", "88888888-8888-4888-8888-888888888888").argv
    )
    assert {"conclude_intent", "conclude_bootstrap", "complete_project"}.issubset(boot_tools)


def test_cairn_graph_registered_tools_all_whitelisted_in_pi_driver() -> None:
    import re

    repo_root = Path(__file__).resolve().parents[2]
    graph_ts = (repo_root / "pi-ext" / "cairn-graph.ts").read_text(encoding="utf-8")
    registered_tools = set(
        re.findall(r'pi\.registerTool\(\s*\{\s*name:\s*"([a-zA-Z0-9_]+)"', graph_ts)
    )
    assert registered_tools, "Expected at least one pi.registerTool in pi-ext/cairn-graph.ts"

    driver = PiDriver()
    all_roles_worker = WorkerConfig(
        name="pi-all",
        type="pi",
        env={"PI_EXTENSION": "/opt/cairn/pi-ext/cairn-graph.ts"},
        task_types=("explore", "bootstrap", "reason"),
        max_running=1,
        priority=0,
    )
    whitelisted = _extract_tools_arg(
        driver.build_execute(all_roles_worker, "p", "99999999-9999-4999-8999-999999999999").argv
    )
    missing = registered_tools - whitelisted
    assert not missing, f"Tools registered in cairn-graph.ts but missing from pi.py whitelist: {sorted(missing)}"
