"""Shell command allowlist / deny policy."""

from __future__ import annotations

from typing import Any

from .allowlist import shell_policy_config
from .shell_rules import ShellPolicy, violations_to_result


def check_shell_policy(
    operation: str,
    payload: dict[str, Any] | None,
    params: dict[str, Any] | None,
    config: dict[str, Any] | None,
) -> dict[str, Any] | None:
    """Enforce optional ``policy.shell.allowlist`` / ``deny`` before ``shell.run``."""
    if operation != "shell.run":
        return None
    shell = shell_policy_config(config)
    if shell is None:
        return None
    violations = ShellPolicy(shell, config=config or {}).check(operation, payload, params)
    return violations_to_result(operation, payload, params, violations)


def check_shell_policy_violations(
    operation: str,
    payload: dict[str, Any] | None,
    params: dict[str, Any] | None,
    config: dict[str, Any] | None,
):
    from .violations import PolicyViolation

    if operation != "shell.run":
        return []
    shell = shell_policy_config(config)
    if shell is None:
        return []
    return ShellPolicy(shell, config=config or {}).check(operation, payload, params)


__all__ = ["check_shell_policy", "check_shell_policy_violations"]
