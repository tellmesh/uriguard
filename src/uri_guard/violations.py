"""Policy violation model for resolver preflight checks."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

ViolationSeverity = Literal["error", "warning"]


@dataclass(frozen=True)
class PolicyViolation:
    code: str
    message: str
    field: str | None = None
    severity: ViolationSeverity = "error"


__all__ = ["PolicyViolation", "ViolationSeverity"]
