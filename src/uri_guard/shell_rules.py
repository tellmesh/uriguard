"""Shell policy rules — one check per security concern."""

from __future__ import annotations

import re
from typing import Any, Protocol

from .allowlist import deny_result
from .violations import PolicyViolation


class ShellPolicyRule(Protocol):
    code: str

    def check(
        self,
        operation: str,
        payload: dict[str, Any],
        params: dict[str, Any],
        shell: dict[str, Any],
        *,
        config: dict[str, Any] | None = None,
    ) -> list[PolicyViolation]:
        ...


class SH001NonShellOperation:
    code = "SH001"

    def check(self, operation, payload, params, shell, *, config=None) -> list[PolicyViolation]:
        return []


class SH002CommandDenied:
    code = "SH002"

    def check(self, operation, payload, params, shell, *, config=None) -> list[PolicyViolation]:
        if operation != "shell.run":
            return []
        command = str(params.get("command") or payload.get("command") or "").strip()
        if not command:
            return []
        deny = [str(c) for c in (shell.get("deny") or [])]
        if command in deny:
            return [
                PolicyViolation(
                    code=self.code,
                    message=f"shell command {command!r} is denied by policy.shell.deny",
                    field="command",
                )
            ]
        return []


class SH003CommandNotAllowlisted:
    code = "SH003"

    def check(self, operation, payload, params, shell, *, config=None) -> list[PolicyViolation]:
        if operation != "shell.run":
            return []
        command = str(params.get("command") or payload.get("command") or "").strip()
        if not command:
            return []
        allowlist = [str(c) for c in (shell.get("allowlist") or [])]
        if allowlist and command not in allowlist:
            return [
                PolicyViolation(
                    code=self.code,
                    message=f"shell command {command!r} not in policy.shell.allowlist",
                    field="command",
                )
            ]
        return []


class SH004CwdNotAllowed:
    code = "SH004"

    def check(self, operation, payload, params, shell, *, config=None) -> list[PolicyViolation]:
        if operation != "shell.run":
            return []
        allowed = [str(p) for p in (shell.get("allowed_cwd") or shell.get("cwd_allowlist") or [])]
        if not allowed:
            return []
        cwd = str(params.get("cwd") or payload.get("cwd") or "").strip()
        if not cwd:
            return []
        if any(cwd == prefix or cwd.startswith(prefix.rstrip("/") + "/") for prefix in allowed):
            return []
        return [
            PolicyViolation(
                code=self.code,
                message=f"shell cwd {cwd!r} is outside policy.shell.allowed_cwd",
                field="cwd",
            )
        ]


class SH005EnvKeyNotAllowlisted:
    code = "SH005"

    def check(self, operation, payload, params, shell, *, config=None) -> list[PolicyViolation]:
        if operation != "shell.run":
            return []
        allowlist = {str(k) for k in (shell.get("env_allowlist") or [])}
        if not allowlist:
            return []
        env = params.get("env") or payload.get("env")
        if not isinstance(env, dict):
            return []
        unknown = sorted(str(k) for k in env if str(k) not in allowlist)
        if not unknown:
            return []
        return [
            PolicyViolation(
                code=self.code,
                message=f"shell env keys {unknown!r} not in policy.shell.env_allowlist",
                field="env",
            )
        ]


_METACHAR_RE = re.compile(r"[;|&$`<>()]")


class SH006DangerousMetacharacters:
    code = "SH006"

    def check(self, operation, payload, params, shell, *, config=None) -> list[PolicyViolation]:
        if operation != "shell.run":
            return []
        if shell.get("allow_metacharacters"):
            return []
        parts: list[str] = []
        command = str(params.get("command") or payload.get("command") or "").strip()
        if command:
            parts.append(command)
        for key in ("args", "argv"):
            value = params.get(key) if key in params else payload.get(key)
            if isinstance(value, list):
                parts.extend(str(a) for a in value)
        for part in parts:
            if _METACHAR_RE.search(part):
                return [
                    PolicyViolation(
                        code=self.code,
                        message="shell arguments contain metacharacters disallowed by policy.shell",
                        field="args",
                    )
                ]
        return []


class SH008DryRunRequired:
    code = "SH008"

    def check(self, operation, payload, params, shell, *, config=None) -> list[PolicyViolation]:
        if operation != "shell.run":
            return []
        config = config or {}
        require_always = bool(shell.get("require_dry_run"))
        envs = [
            str(e)
            for e in (shell.get("require_dry_run_in") or shell.get("require_dry_run_environments") or [])
        ]
        environment = str(config.get("environment") or shell.get("environment") or "")
        if not require_always and (not envs or environment not in envs):
            return []
        dry_run = params.get("dry_run", payload.get("dry_run", config.get("dry_run")))
        if dry_run:
            return []
        return [
            PolicyViolation(
                code=self.code,
                message="dry_run is required by policy.shell for this environment",
                field="dry_run",
            )
        ]


class SH010EmptyCommand:
    code = "SH010"

    def check(self, operation, payload, params, shell, *, config=None) -> list[PolicyViolation]:
        if operation != "shell.run":
            return []
        command = str(params.get("command") or payload.get("command") or "").strip()
        if command:
            return []
        return [
            PolicyViolation(
                code=self.code,
                message="shell.run requires a non-empty command",
                field="command",
            )
        ]


class SH007TimeoutExceeded:
    code = "SH007"

    def check(self, operation, payload, params, shell, *, config=None) -> list[PolicyViolation]:
        if operation != "shell.run":
            return []
        max_timeout = shell.get("timeout_ms")
        if max_timeout is None:
            return []
        try:
            limit = int(max_timeout)
        except (TypeError, ValueError):
            return []
        requested = params.get("timeout_ms", payload.get("timeout_ms"))
        if requested is None:
            return []
        try:
            value = int(requested)
        except (TypeError, ValueError):
            return []
        if value > limit:
            return [
                PolicyViolation(
                    code=self.code,
                    message=f"shell timeout_ms={value} exceeds policy.shell.timeout_ms={limit}",
                    field="timeout_ms",
                )
            ]
        return []


DEFAULT_SHELL_RULES: tuple[ShellPolicyRule, ...] = (
    SH001NonShellOperation(),
    SH010EmptyCommand(),
    SH002CommandDenied(),
    SH003CommandNotAllowlisted(),
    SH004CwdNotAllowed(),
    SH005EnvKeyNotAllowlisted(),
    SH006DangerousMetacharacters(),
    SH007TimeoutExceeded(),
    SH008DryRunRequired(),
)


class ShellPolicy:
    def __init__(
        self,
        shell: dict[str, Any],
        *,
        config: dict[str, Any] | None = None,
        rules: tuple[ShellPolicyRule, ...] = DEFAULT_SHELL_RULES,
    ):
        self._shell = shell
        self._config = config or {}
        self._rules = rules

    def check(
        self,
        operation: str,
        payload: dict[str, Any] | None,
        params: dict[str, Any] | None,
    ) -> list[PolicyViolation]:
        payload = payload or {}
        params = params or {}
        issues: list[PolicyViolation] = []
        for rule in self._rules:
            issues.extend(rule.check(operation, payload, params, self._shell, config=self._config))
        return issues


def violations_to_result(
    operation: str,
    payload: dict[str, Any] | None,
    params: dict[str, Any] | None,
    violations: list[PolicyViolation],
) -> dict[str, Any] | None:
    if not violations:
        return None
    command = str((params or {}).get("command") or (payload or {}).get("command") or "").strip()
    first = violations[0]
    return deny_result(operation, command, first.message)


__all__ = [
    "DEFAULT_SHELL_RULES",
    "SH002CommandDenied",
    "SH003CommandNotAllowlisted",
    "SH004CwdNotAllowed",
    "SH005EnvKeyNotAllowlisted",
    "SH006DangerousMetacharacters",
    "SH007TimeoutExceeded",
    "SH008DryRunRequired",
    "SH010EmptyCommand",
    "ShellPolicy",
    "ShellPolicyRule",
    "violations_to_result",
]
