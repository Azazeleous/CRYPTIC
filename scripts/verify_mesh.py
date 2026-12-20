#!/usr/bin/env python3
"""NEXUS V104 mesh manifest verifier — standard library only.

Usage:
  python verify_mesh.py PATH/TO/mesh-manifest.json --contract PATH/TO/contract.json
"""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path

REQUIRED = (
    "repository", "component_id", "role", "contract", "dependencies",
    "required_capabilities", "external_dependencies", "fault_policy",
    "promotion_gates",
)

def fail(message: str) -> None:
    print(f"FAIL: {message}", file=sys.stderr)
    raise SystemExit(1)

def load_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        fail(f"file not found: {path}")
    except json.JSONDecodeError as exc:
        fail(f"invalid JSON in {path}: {exc}")

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--contract", required=True, type=Path)
    args = parser.parse_args()
    manifest = load_json(args.manifest)
    contract = load_json(args.contract)

    missing = [key for key in REQUIRED if key not in manifest]
    if missing:
        fail("manifest missing required fields: " + ", ".join(missing))

    if contract.get("contract_id") != "nexus.mesh.contract":
        fail("unrecognized contract_id")
    if manifest["contract"].get("id") != contract["contract_id"]:
        fail("manifest contract id does not match authoritative contract")
    if manifest["contract"].get("version") != contract.get("contract_version"):
        fail("contract version mismatch")
    if manifest["contract"].get("handshake") != contract.get("handshake", {}).get("id"):
        fail("handshake version mismatch")

    if not isinstance(manifest["dependencies"], list):
        fail("dependencies must be an array")
    if not isinstance(manifest["external_dependencies"], list):
        fail("external_dependencies must be an array")
    if not isinstance(manifest["required_capabilities"], list):
        fail("required_capabilities must be an array")

    available = set(manifest["required_capabilities"])
    if not available:
        fail("at least one required capability must be declared")

    for index, dependency in enumerate(manifest["external_dependencies"]):
        if not isinstance(dependency, dict):
            fail(f"external_dependencies[{index}] must be an object")
        for field in ("name", "version", "adapter", "nexus_handshake_required"):
            if field not in dependency:
                fail(f"external_dependencies[{index}] missing {field}")
        if dependency["nexus_handshake_required"] is not True:
            fail(f"external dependency {dependency.get('name')} bypasses NEXUS handshake")
        if dependency["version"] in ("*", "latest", "floating", ""):
            fail(f"external dependency {dependency.get('name')} is not pinned")

    policy = manifest["fault_policy"]
    for field in ("isolate_unhealthy_dependency", "preserve_last_known_good",
                  "circuit_breaker", "exponential_backoff", "jitter",
                  "no_silent_fallback"):
        if policy.get(field) is not True:
            fail(f"fault_policy.{field} must be true")

    gates = manifest["promotion_gates"]
    expected = contract.get("promotion_gates", [])
    if gates != expected:
        fail("promotion gates must exactly match the authoritative sequence")

    if manifest["contract"].get("repository") != "Azazeleous/CRYPTIC":
        fail("contract source must be the NEXUS-owned CRYPTIC repository")
    if not manifest.get("mesh_required", False):
        fail("mesh_required must be true")
    if manifest.get("adapter_entrypoint") is None:
        fail("adapter_entrypoint must be declared")

    print("PASS: NEXUS V104 mesh manifest conforms")
    print(f"repository={manifest['repository']}")
    print(f"component={manifest['component_id']}")
    print(f"contract={contract['contract_version']}")
    print(f"dependencies={len(manifest['dependencies'])}")
    print(f"external_dependencies={len(manifest['external_dependencies'])}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
