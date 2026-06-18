"""Shell command allowlist helpers."""

from __future__ import annotations

from typing import Any


def shell_policy_config(config: dict[str, Any] | None) -> dict[str, Any] | None:
    policy = (config or {}).get("policy") or ((config or {}).get("resolver") or {}).get("policy") or {}
    if not isinstance(policy, dict):
        return None
    shell = policy.get("shell")
    return shell if isinstance(shell, dict) else None


def extract_shell_command(
    operation: str,
    payload: dict[str, Any] | None,
    params: dict[str, Any] | None,
) -> str | None:
    if operation != "shell.run":
        return None
    payload = payload or {}
    params = params or {}
    command = str(params.get("command") or payload.get("command") or "").strip()
    return command or None


def deny_result(operation: str, command: str, message: str) -> dict[str, Any]:
    return {
        "ok": False,
        "type": "policy_shell_denied",
        "operation": operation,
        "command": command,
        "error": message,
    }


__all__ = ["deny_result", "extract_shell_command", "shell_policy_config"]
