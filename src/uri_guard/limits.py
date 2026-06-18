"""Declarative operation payload limits."""

from __future__ import annotations

from typing import Any


def _operation_rule(config: dict[str, Any], operation: str) -> dict[str, Any]:
    policy = config.get("policy") or (config.get("resolver") or {}).get("policy") or {}
    operations = policy.get("operations") if isinstance(policy, dict) else None
    operations = operations or {}
    specific = operations.get(operation) if isinstance(operations, dict) else None
    default = operations.get("*") if isinstance(operations, dict) else None

    rule: dict[str, dict[str, Any]] = {"max": {}, "min": {}}
    for source in (default, specific):
        if not isinstance(source, dict):
            continue
        for bound in ("max", "min"):
            limits = source.get(bound)
            if isinstance(limits, dict):
                rule[bound].update(limits)
    return rule


def _as_number(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def check_operation_limits(
    operation: str, payload: dict[str, Any] | None, config: dict[str, Any] | None
) -> dict[str, Any] | None:
    """Return a violation dict when *payload* breaches ``policy.operations`` limits."""
    config = config or {}
    payload = payload or {}
    rule = _operation_rule(config, operation)

    for field, limit in rule["max"].items():
        val = _as_number(payload.get(field))
        lim = _as_number(limit)
        if val is not None and lim is not None and val > lim:
            return _violation(operation, field, payload.get(field), "max", limit)

    for field, limit in rule["min"].items():
        val = _as_number(payload.get(field))
        lim = _as_number(limit)
        if val is not None and lim is not None and val < lim:
            return _violation(operation, field, payload.get(field), "min", limit)

    return None


def _violation(operation: str, field: str, value: Any, bound: str, limit: Any) -> dict[str, Any]:
    relation = "exceeds" if bound == "max" else "is below"
    return {
        "ok": False,
        "type": "policy_limit_exceeded",
        "operation": operation,
        "field": field,
        "bound": bound,
        "limit": limit,
        "value": value,
        "error": f"{field}={value} {relation} policy.operations[{operation!r}].{bound}.{field}={limit}",
    }


__all__ = ["check_operation_limits"]
