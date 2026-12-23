"""Fail-closed Hyperlink Mesh control-plane primitives.

This module validates manifests and resolves metadata-only capability routes.
It deliberately does not invoke remote endpoints or execute repository code.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Mapping, Sequence

from jsonschema import Draft202012Validator, FormatChecker


class MeshContractError(ValueError):
    """Raised when a mesh contract is malformed or invalid."""


def load_json(path: str | Path) -> dict[str, Any]:
    with Path(path).open("r", encoding="utf-8") as stream:
        value = json.load(stream)
    if not isinstance(value, dict):
        raise MeshContractError("top-level JSON value must be an object")
    return value


def validate_manifest(
    manifest: Mapping[str, Any], schema: Mapping[str, Any]
) -> None:
    """Validate both the schema and a node manifest using Draft 2020-12."""
    Draft202012Validator.check_schema(dict(schema))
    validator = Draft202012Validator(dict(schema), format_checker=FormatChecker())
    errors = sorted(validator.iter_errors(dict(manifest)), key=lambda e: list(e.path))
    if errors:
        details = "; ".join(
            f"{'.'.join(map(str, error.path)) or '<root>'}: {error.message}"
            for error in errors
        )
        raise MeshContractError(details)


_ADMISSION_GATES = (
    "authorization",
    "capacity",
    "verification",
    "boundary",
    "provenance_privacy",
)


def evaluate_admission(evidence: Mapping[str, Any]) -> dict[str, Any]:
    """ADAM admission: all five independently supplied gates must be true."""
    failed = [
        gate for gate in _ADMISSION_GATES
        if evidence.get(gate) is not True
    ]
    return {
        "decision": "ADMIT" if not failed else "DENY",
        "admitted": not failed,
        "failedGates": failed,
        "policy": "ADAM-5-GATE/1",
    }


def resolve_capability_route(
    registry: Mapping[str, Any],
    *,
    node_id: str,
    capability_id: str,
    principal_scopes: Sequence[str],
    node_healthy: bool,
) -> dict[str, Any]:
    """Resolve a route only when identity, status, health, and scopes pass.

    The return value is a route description, not an invocation instruction.
    No network calls, arbitrary code execution, or automatic trust are performed.
    """
    nodes = registry.get("nodes", [])
    node = next(
        (item for item in nodes if item.get("nodeId") == node_id), None
    )
    if node is None:
        return {"decision": "DENY", "reason": "unknown-node"}

    if node.get("lifecycle") != "registered":
        return {"decision": "DENY", "reason": "node-not-registered"}

    verification = node.get("verification", {})
    if verification.get("status") not in {
        "integration-tested", "production-verified"
    }:
        return {"decision": "DENY", "reason": "node-not-integration-verified"}

    if node_healthy is not True:
        return {"decision": "DENY", "reason": "node-unhealthy"}

    capability = next(
        (
            item for item in node.get("capabilities", [])
            if item.get("capabilityId") == capability_id
        ),
        None,
    )
    if capability is None:
        return {"decision": "DENY", "reason": "unknown-capability"}

    if capability.get("status") != "verified":
        return {"decision": "DENY", "reason": "capability-not-verified"}

    required = set(capability.get("permissionScopes", []))
    granted = set(principal_scopes)
    if not required.issubset(granted):
        return {
            "decision": "DENY",
            "reason": "insufficient-scope",
            "missingScopes": sorted(required - granted),
        }

    allowed_auth = {"oauth2", "signed-token", "mTLS", "owner-scoped-github-token"}
    endpoint = next(
        (
            item for item in node.get("endpoints", [])
            if item.get("status") == "verified"
            and item.get("authentication") in allowed_auth
        ),
        None,
    )
    if endpoint is None:
        return {"decision": "DENY", "reason": "no-verified-authenticated-endpoint"}

    return {
        "decision": "ROUTE_RESOLVED",
        "nodeId": node_id,
        "capabilityId": capability_id,
        "endpointId": endpoint["endpointId"],
        "transport": endpoint["transport"],
        "authentication": endpoint["authentication"],
        "requiredScopes": sorted(required),
        "execution": "not-invoked",
    }


def event_idempotency_key(envelope: Mapping[str, Any]) -> str:
    """Return a stable SHA-256 key for a JSON event envelope."""
    try:
        canonical = json.dumps(
            dict(envelope),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise MeshContractError(f"event is not canonical JSON: {exc}") from exc
    return "sha256:" + hashlib.sha256(canonical).hexdigest()
