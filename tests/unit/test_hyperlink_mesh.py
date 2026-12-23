import json
import unittest
from pathlib import Path

from src.hyperlink_mesh import (
    MeshContractError,
    evaluate_admission,
    event_idempotency_key,
    resolve_capability_route,
    validate_manifest,
)

ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = ROOT / "schemas" / "hyperlink-mesh-node-manifest-v1.schema.json"


def manifest_schema():
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def valid_manifest():
    return {
        "schemaVersion": "hyperlink-mesh-node/1",
        "nodeId": "cryptic.core",
        "nodeType": "repository",
        "repository": "Azazeleous/CRYPTIC",
        "owner": "Azazeleous",
        "moduleVersion": "1.0.0",
        "apiVersion": "v1",
        "capabilities": [],
        "lifecycle": "registered",
        "verification": {"status": "integration-tested", "evidence": []},
    }


def route_registry():
    return {
        "nodes": [{
            "nodeId": "cryptic.core",
            "lifecycle": "registered",
            "verification": {"status": "integration-tested"},
            "capabilities": [{
                "capabilityId": "ledger.append",
                "status": "verified",
                "permissionScopes": ["ledger:append"],
            }],
            "endpoints": [{
                "endpointId": "ledger-api",
                "uri": "https://example.invalid/ledger",
                "transport": "https",
                "authentication": "mTLS",
                "status": "verified",
            }],
        }]
    }


class HyperlinkMeshTests(unittest.TestCase):
    def test_manifest_schema_is_valid_and_accepts_manifest(self):
        schema = manifest_schema()
        validate_manifest(valid_manifest(), schema)

    def test_manifest_rejects_unknown_properties(self):
        manifest = valid_manifest()
        manifest["secret"] = "must-not-be-here"
        with self.assertRaises(MeshContractError):
            validate_manifest(manifest, manifest_schema())

    def test_manifest_rejects_invalid_semver(self):
        manifest = valid_manifest()
        manifest["moduleVersion"] = "version-latest"
        with self.assertRaises(MeshContractError):
            validate_manifest(manifest, manifest_schema())

    def test_adam_gate_is_default_deny(self):
        gates = {
            "authorization": True,
            "capacity": True,
            "verification": True,
            "boundary": True,
            "provenance_privacy": True,
        }
        self.assertEqual(evaluate_admission(gates)["decision"], "ADMIT")
        gates["verification"] = False
        result = evaluate_admission(gates)
        self.assertEqual(result["decision"], "DENY")
        self.assertEqual(result["failedGates"], ["verification"])

    def test_route_requires_scope_and_verified_health(self):
        registry = route_registry()
        denied = resolve_capability_route(
            registry, node_id="cryptic.core", capability_id="ledger.append",
            principal_scopes=[], node_healthy=True,
        )
        self.assertEqual(denied["reason"], "insufficient-scope")
        allowed = resolve_capability_route(
            registry, node_id="cryptic.core", capability_id="ledger.append",
            principal_scopes=["ledger:append"], node_healthy=True,
        )
        self.assertEqual(allowed["decision"], "ROUTE_RESOLVED")
        self.assertEqual(allowed["execution"], "not-invoked")

    def test_route_denies_unknown_or_unhealthy_node(self):
        registry = route_registry()
        unknown = resolve_capability_route(
            registry, node_id="missing.node", capability_id="ledger.append",
            principal_scopes=["ledger:append"], node_healthy=True,
        )
        self.assertEqual(unknown["reason"], "unknown-node")
        unhealthy = resolve_capability_route(
            registry, node_id="cryptic.core", capability_id="ledger.append",
            principal_scopes=["ledger:append"], node_healthy=False,
        )
        self.assertEqual(unhealthy["reason"], "node-unhealthy")

    def test_idempotency_key_is_order_independent_and_sensitive_to_change(self):
        first = {"event": "mesh.update", "data": {"b": 2, "a": 1}}
        reordered = {"data": {"a": 1, "b": 2}, "event": "mesh.update"}
        changed = {"event": "mesh.update", "data": {"a": 1, "b": 3}}
        self.assertEqual(event_idempotency_key(first), event_idempotency_key(reordered))
        self.assertNotEqual(event_idempotency_key(first), event_idempotency_key(changed))

    def test_idempotency_rejects_non_json_values(self):
        with self.assertRaises(MeshContractError):
            event_idempotency_key({"bad": object()})


if __name__ == "__main__":
    unittest.main()
