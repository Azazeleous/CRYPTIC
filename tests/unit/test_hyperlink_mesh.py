import unittest

from src.hyperlink_mesh import (
    MeshContractError,
    evaluate_admission,
    event_idempotency_key,
    resolve_capability_route,
    validate_manifest,
)


SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "additionalProperties": False,
    "required": ["schemaVersion", "nodeId", "nodeType", "repository", "owner",
                 "moduleVersion", "apiVersion", "capabilities", "lifecycle",
                 "verification"],
    "properties": {
        "schemaVersion": {"const": "hyperlink-mesh-node/1"},
        "nodeId": {"type": "string", "pattern": "^[a-z0-9][a-z0-9._:-]{2,127}$"},
        "nodeType": {"enum": ["repository", "module", "service", "device", "capability"]},
        "repository": {"type": "string", "pattern": "^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$"},
        "owner": {"type": "string", "minLength": 1},
        "moduleVersion": {"type": "string"},
        "apiVersion": {"type": "string"},
        "capabilities": {"type": "array"},
        "lifecycle": {"enum": ["discovered", "manifest-pending", "registered",
                               "degraded", "unavailable", "revoked", "retired"]},
        "verification": {"type": "object"},
    },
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
    def test_manifest_schema_accepts_valid_manifest(self):
        manifest = {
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
        validate_manifest(manifest, SCHEMA)

    def test_manifest_rejects_unknown_properties(self):
        manifest = {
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
            "secret": "must-not-be-here",
        }
        with self.assertRaises(MeshContractError):
            validate_manifest(manifest, SCHEMA)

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
