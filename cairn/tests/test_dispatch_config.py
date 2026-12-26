from __future__ import annotations

import unittest

from pydantic import ValidationError

from cairn.dispatcher.config import DispatchConfig


def make_config(**overrides):
    config = {
        "server": "http://127.0.0.1:8080",
        "runtime": {
            "interval": 3,
            "max_workers": 4,
            "max_running_projects": 2,
            "max_project_workers": 4,
            "healthcheck_timeout": 2,
            "prompt_group": "mock",
        },
        "tasks": {
            "bootstrap": {"timeout": 9, "conclude_timeout": 5},
            "reason": {"timeout": 5, "max_intents": 3},
            "explore": {"timeout": 9, "conclude_timeout": 5},
        },
        "container": {
            "image": "ghcr.io/oritera/cairn-worker-container:latest",
            "network_mode": "host",
            "completed_action": "stop",
            "cap_add": [],
        },
        "common_env": {},
        "workers": [
            {
                "name": "mock-observer-1",
                "type": "mock",
                "task_types": ["reason", "explore", "bootstrap"],
                "max_running": 1,
                "priority": 0,
                "env": {},
            }
        ],
    }
    config.update(overrides)
    return config


class DispatchConfigValidationTests(unittest.TestCase):
    def test_execution_mode_is_required(self) -> None:
        with self.assertRaises(ValidationError) as ctx:
            DispatchConfig.model_validate(make_config())
        self.assertIn("execution_mode", str(ctx.exception))

    def test_container_mode_requires_container_config(self) -> None:
        with self.assertRaises(ValidationError) as ctx:
            DispatchConfig.model_validate(
                make_config(
                    execution_mode="container",
                    container=None,
                )
            )
        self.assertIn("container", str(ctx.exception))

    def test_local_mode_requires_workspace_root(self) -> None:
        with self.assertRaises(ValidationError) as ctx:
            DispatchConfig.model_validate(
                make_config(
                    execution_mode="local",
                    container=None,
                )
            )
        self.assertIn("workspace_root", str(ctx.exception))

    def test_local_mode_allows_missing_container_when_workspace_root_present(self) -> None:
        config = DispatchConfig.model_validate(
            make_config(
                execution_mode="local",
                workspace_root="/tmp/cairn-workspace",
                container=None,
            )
        )
        self.assertEqual(config.execution_mode, "local")
        self.assertEqual(config.workspace_root, "/tmp/cairn-workspace")
        self.assertIsNone(config.container)


if __name__ == "__main__":
    unittest.main()
