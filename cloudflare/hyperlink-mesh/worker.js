const VERSION = "1.0.0";
const SERVICE = "gaia-nexus-hyperlink-mesh";
const REGISTRY = {
  schemaVersion: "hyperlink-mesh-registry/1",
  networkId: "gaia-nexus",
  version: VERSION,
  controlPlane: {
    repository: "Azazeleous/CRYPTIC",
    branch: "main",
    commit: "63e0e083073a7beb41bd03024e0a48370d842607",
    status: "merged-ci-verified",
    runtime: "cloudflare-worker",
    executionPolicy: "read-only-registry-and-upstream-health",
    remoteCodeExecution: false
  },
  nodes: [
    {nodeId:"hnm.edge",kind:"runtime-service",provider:"cloudflare-workers",state:"deployed-pending-smoke-verification",capabilities:["registry.read","upstream.health"]},
    {nodeId:"cryptic.capability-gateway",kind:"runtime-service",provider:"cloudflare-workers",state:"existing-deployment",capabilities:[],serviceBinding:"CAPABILITY_GATEWAY"},
    {nodeId:"cryptic.message-bus",kind:"runtime-service",provider:"cloudflare-workers",state:"existing-deployment",capabilities:[],serviceBinding:"MESSAGE_BUS"},
    {nodeId:"cryptic.sos-mesh",kind:"runtime-service",provider:"cloudflare-workers",state:"existing-deployment",capabilities:[],serviceBinding:"SOS_MESH"},
    {nodeId:"cryptic.sequence-anchor",kind:"runtime-service",provider:"cloudflare-workers",state:"dormant-no-public-route",capabilities:[]},
    {nodeId:"cryptic.core",kind:"repository",repository:"Azazeleous/CRYPTIC",state:"main-merged-ci-verified",capabilities:[]},
    {nodeId:"nexus.core",kind:"repository",repository:"machackabook/NEXUS",state:"registration-pr-open-ci-failed",pullRequest:"https://github.com/machackabook/NEXUS/pull/19",capabilities:[]},
    {nodeId:"nexus.protocol",kind:"repository",repository:"NexusCryptic/NEXUS_Protocol",state:"registration-pr-open-no-checks",pullRequest:"https://github.com/NexusCryptic/NEXUS_Protocol/pull/4",capabilities:[]},
    {nodeId:"nexus.ledger",kind:"repository",repository:"NexusCryptic/The-Ledger",state:"registration-pr-open-no-checks",pullRequest:"https://github.com/NexusCryptic/The-Ledger/pull/12",capabilities:[]},
    {nodeId:"cryptic.core-computation",kind:"repository",repository:"Azazeleous/Cryptic-Core-Computation",state:"registration-pr-open-no-checks",pullRequest:"https://github.com/Azazeleous/Cryptic-Core-Computation/pull/1",capabilities:[]},
    {nodeId:"quantum.framework",kind:"repository",repository:"IAMCrypticNexus/QuantumFramework",state:"registration-pr-open-no-checks",pullRequest:"https://github.com/IAMCrypticNexus/QuantumFramework/pull/1",capabilities:[]},
    {nodeId:"gaia.nexus-generation",kind:"repository",repository:"IAMCrypticNexus/Gaia_The_Nexus_Generation",state:"registration-pr-open-no-checks",pullRequest:"https://github.com/IAMCrypticNexus/Gaia_The_Nexus_Generation/pull/1",capabilities:[]}
  ],
  edges: [
    {from:"hnm.edge",to:"cryptic.capability-gateway",type:"cloudflare-service-binding",state:"configured"},
    {from:"hnm.edge",to:"cryptic.message-bus",type:"cloudflare-service-binding",state:"configured"},
    {from:"hnm.edge",to:"cryptic.sos-mesh",type:"cloudflare-service-binding",state:"configured"},
    {from:"cryptic.core",to:"nexus.core",type:"nexus-mesh/2",state:"receipt-only"},
    {from:"cryptic.core",to:"nexus.protocol",type:"nexus-mesh/2",state:"receipt-only"},
    {from:"cryptic.core",to:"nexus.ledger",type:"nexus-mesh/2",state:"receipt-only"},
    {from:"cryptic.core",to:"cryptic.core-computation",type:"manifest-registration",state:"proposed"},
    {from:"cryptic.core",to:"quantum.framework",type:"manifest-registration",state:"proposed"},
    {from:"cryptic.core",to:"gaia.nexus-generation",type:"manifest-registration",state:"proposed"}
  ],
  security: {
    publicRoutesReadOnly: true,
    remoteExecution: false,
    secretMaterialExposed: false,
    routePromotion: "ADAM-gated",
    nodeActivation: "owner-approval-required"
  }
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
      "access-control-allow-origin": "*",
      "access-control-allow-methods": "GET, HEAD, OPTIONS",
      "access-control-allow-headers": "content-type"
    }
  });
}

async function probe(binding, path) {
  try {
    const response = await binding.fetch(new Request("https://internal" + path, {
      method: "GET",
      headers: { "accept": "application/json" }
    }));
    const text = await response.text();
    let safeStatus;
    try {
      const value = JSON.parse(text);
      if (typeof value.status === "string") safeStatus = value.status;
      else if (typeof value.ok === "boolean") safeStatus = value.ok ? "ok" : "not-ok";
      else if (typeof value.state === "string") safeStatus = value.state;
    } catch {}
    return {
      reachable: response.status < 500,
      httpStatus: response.status,
      applicationStatus: safeStatus || "not-exposed"
    };
  } catch {
    return { reachable: false, httpStatus: null, applicationStatus: "unreachable" };
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: {
        "access-control-allow-origin": "*",
        "access-control-allow-methods": "GET, HEAD, OPTIONS",
        "access-control-allow-headers": "content-type",
        "cache-control": "no-store"
      }});
    }
    if (request.method !== "GET" && request.method !== "HEAD") {
      return json({ error: "method_not_allowed", allowed: ["GET", "HEAD", "OPTIONS"] }, 405);
    }
    if (url.pathname === "/health" || url.pathname === "/") {
      return json({ status: "ok", service: SERVICE, version: VERSION, readOnly: true, timestamp: new Date().toISOString() });
    }
    if (url.pathname === "/v1/registry" || url.pathname === "/v1/graph") {
      return json(REGISTRY);
    }
    if (url.pathname === "/v1/nodes") {
      return json({ schemaVersion: REGISTRY.schemaVersion, nodes: REGISTRY.nodes });
    }
    if (url.pathname === "/v1/upstream/status") {
      const [gateway, bus, sos] = await Promise.all([
        probe(env.CAPABILITY_GATEWAY, "/v1/status"),
        probe(env.MESSAGE_BUS, "/v1/status"),
        probe(env.SOS_MESH, "/health")
      ]);
      return json({
        observedAt: new Date().toISOString(),
        service: SERVICE,
        upstreams: {
          capabilityGateway: gateway,
          messageBus: bus,
          sosMesh: sos
        },
        policy: "health-only-no-remote-execution"
      });
    }
    return json({ error: "not_found", service: SERVICE }, 404);
  }
};