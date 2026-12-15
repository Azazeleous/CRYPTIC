# GAIA Lattice Mesh Contract v1

Status: IMPLEMENTED IN NEXUS MESH EVENT PROTOCOL V2; END-TO-END EXECUTION REQUIRES A LIVE DISPATCH AND RECEIPT.

## Purpose

Provide a deterministic four-dimensional address space for locating mesh events and computation traces. The lattice is a routing and visualization coordinate system; it does not impose a runtime dependency between repositories and is not an authentication mechanism.

## Canonical finite lattice

\[
\mathcal V_5=\{(X,Y,Z,T)\mid X,Y,Z,T\in\{-2,-1,0,1,2\}\}
\]

- Dimensions: 4
- Nodes: \(5^4=625\)
- Nearest-neighbor undirected edges: \(4(5-1)5^3=2000\)
- Coordinates: integer tuple \((X,Y,Z,T)\)
- Node IDs: integers 0 through 624
- Origin: node 312 at (0,0,0,0)

Node addressing:

\[
I(X,Y,Z,T)=125(X+2)+25(Y+2)+5(Z+2)+(T+2)
\]

Nearest-neighbor relation:

\[
u\sim v\iff\sum_{i=1}^{4}|u_i-v_i|=1
\]

## Event placement

Protocol `nexus-mesh/2` computes a route digest from the canonical base event (protocol, source metadata, observed_at, and beat), then maps the first 32 bits modulo 625:

```text
route_digest = SHA256(canonical_base_event)
node_id = uint32(route_digest[0:8]) mod 625
coordinates = decode(node_id)
```

This assignment is deterministic and reproducible. It is a routing/visualization bucket only: it does not claim physical location, semantic affinity, priority, or exclusive ownership. Multiple events may map to the same node. Event IDs and source commit/run metadata remain the unique provenance identifiers.

## Event integrity

The event SHA-256 covers the canonical event body including the lattice descriptor. FNV-1a-32 is retained only as a non-cryptographic diagnostic fingerprint. Neither digest authenticates the sender. Dispatch authorization comes from the scoped GitHub credential; do not place credentials in payloads or source files.

## Interoperability

- Receivers accept legacy `nexus-mesh/1` events and validate v2 lattice coordinates when present.
- Each receiver writes a receipt artifact only.
- No source code is copied, merged, or modified by receipt handling.
- Each repository remains independently buildable and operable.
- A failed target does not prevent attempts to other targets.
- Event delivery acceptance, receiver execution, and receipt publication are distinct states.

## Extensions

Larger lattices, adaptive refinement, graph metrics, four-lane traces, and field interpolation must be introduced as separately versioned schemas. Do not silently reinterpret existing node IDs.
