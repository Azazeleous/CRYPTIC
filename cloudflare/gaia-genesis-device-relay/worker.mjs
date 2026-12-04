const MAX_EVENT_BYTES = 256 * 1024;
const EVENT_TYPE = /^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$/;

export function validateEtherEvent(event) {
  if (!event || typeof event !== "object" || Array.isArray(event)) return false;
  if (event.protocol !== "ntoether/1") return false;
  if (typeof event.id !== "string" || event.id.length < 8 || event.id.length > 128) return false;
  if (typeof event.type !== "string" || !EVENT_TYPE.test(event.type)) return false;
  if (typeof event.source !== "string" || !EVENT_TYPE.test(event.source)) return false;
  if (typeof event.target !== "string" || !(event.target === "*" || EVENT_TYPE.test(event.target))) return false;
  if (typeof event.timestamp !== "string" || !Number.isFinite(Date.parse(event.timestamp))) return false;
  if (typeof event.correlation_id !== "string" || !EVENT_TYPE.test(event.correlation_id)) return false;
  if (!Number.isInteger(event.ttl) || event.ttl < 0 || event.ttl > 16) return false;
  if (event.payload !== undefined && (!event.payload || typeof event.payload !== "object" || Array.isArray(event.payload))) return false;
  try {
    if (new TextEncoder().encode(JSON.stringify(event)).byteLength > MAX_EVENT_BYTES) return false;
  } catch {
    return false;
  }
  return true;
}

function safeSend(socket, frame) {
  try {
    if (socket?.readyState === 1) socket.send(JSON.stringify(frame));
    return true;
  } catch {
    return false;
  }
}

export class GaiaRelay {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
    this.pending = new Map();
    this.seen = new Map();
  }

  authorized(request, token) {
    const supplied = request.headers.get("authorization") || "";
    const expected = "Bearer " + (token || "");
    if (!token || supplied.length !== expected.length) return false;
    let difference = 0;
    for (let index = 0; index < supplied.length; index++) {
      difference |= supplied.charCodeAt(index) ^ expected.charCodeAt(index);
    }
    return difference === 0;
  }

  sockets() {
    return this.ctx.getWebSockets("device");
  }

  async fetch(request) {
    const url = new URL(request.url);

    if (url.pathname === "/health") {
      return Response.json({
        ok: true,
        service: "gaia-genesis-device-relay",
        protocol: "ntoether/1",
        deviceCount: this.sockets().filter(socket => socket.readyState === 1).length
      });
    }

    if (url.pathname === "/device") {
      if (!this.authorized(request, this.env.DEVICE_TOKEN)) {
        return new Response("Unauthorized", { status: 401 });
      }
      if (request.headers.get("Upgrade") !== "websocket") {
        return new Response("WebSocket required", { status: 426 });
      }

      const nodeId = request.headers.get("X-Nexus-Node") || "unidentified-node";
      if (!EVENT_TYPE.test(nodeId)) return new Response("Invalid node identity", { status: 400 });

      const pair = new WebSocketPair();
      const client = pair[0];
      const server = pair[1];
      this.ctx.acceptWebSocket(server, ["device"]);
      server.serializeAttachment({ nodeId, connectedAt: new Date().toISOString() });

      return new Response(null, { status: 101, webSocket: client });
    }

    if (url.pathname !== "/mcp") return new Response("Not found", { status: 404 });
    if (!this.authorized(request, this.env.CHATGPT_TOKEN)) {
      return new Response("Unauthorized", { status: 401 });
    }
    if (request.method !== "POST") {
      return new Response("POST required", { status: 405, headers: { Allow: "POST" } });
    }

    const socket = this.sockets().find(item => item.readyState === 1);
    if (!socket) return Response.json({ error: "GAIA device is not connected" }, { status: 503 });

    const body = await request.text();
    if (new TextEncoder().encode(body).byteLength > 1_000_000) {
      return new Response("Request too large", { status: 413 });
    }

    const id = crypto.randomUUID();
    const headers = {};
    for (const name of ["content-type", "accept", "mcp-protocol-version", "mcp-session-id"]) {
      const value = request.headers.get(name);
      if (value) headers[name] = value;
    }

    return new Promise(resolve => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        resolve(Response.json({ error: "GAIA device response timed out" }, { status: 504 }));
      }, 120000);

      this.pending.set(id, response => {
        clearTimeout(timer);
        this.pending.delete(id);
        const responseHeaders = new Headers(response.headers || {});
        responseHeaders.set("cache-control", "no-store");
        resolve(new Response(response.body || "", {
          status: response.status || 200,
          headers: responseHeaders
        }));
      });

      if (!safeSend(socket, { type: "request", id, body, headers })) {
        clearTimeout(timer);
        this.pending.delete(id);
        resolve(new Response("Device connection failed", { status: 502 }));
      }
    });
  }

  async webSocketMessage(socket, message) {
    let frame;
    try {
      const raw = typeof message === "string" ? message : new TextDecoder().decode(message);
      frame = JSON.parse(raw);
    } catch {
      return;
    }

    // Preserve the existing MCP request/response relay contract.
    if (frame.type === "response" && typeof frame.id === "string") {
      this.pending.get(frame.id)?.(frame);
      return;
    }

    if (frame.type !== "ether.event") return;
    const event = frame.event;

    if (!validateEtherEvent(event) || event.ttl <= 0) {
      safeSend(socket, {
        type: "ether.receipt",
        event_id: event?.id || null,
        accepted: false,
        status: "INVALID_OR_EXPIRED"
      });
      return;
    }

    if (this.seen.has(event.id)) {
      safeSend(socket, {
        type: "ether.receipt",
        event_id: event.id,
        accepted: false,
        status: "DUPLICATE"
      });
      return;
    }

    this.seen.set(event.id, Date.now());
    if (this.seen.size > 10000) this.seen.delete(this.seen.keys().next().value);

    const senderNode = socket.deserializeAttachment?.()?.nodeId;
    const forwarded = { ...event, ttl: event.ttl - 1 };
    let delivered = 0;

    for (const peer of this.sockets()) {
      if (peer === socket || peer.readyState !== 1) continue;
      const peerNode = peer.deserializeAttachment?.()?.nodeId;
      if (event.target !== "*" && event.target !== peerNode) continue;
      if (safeSend(peer, { type: "ether.event", event: forwarded })) delivered++;
    }

    safeSend(socket, {
      type: "ether.receipt",
      event_id: event.id,
      accepted: true,
      status: "ACCEPTED",
      relay: "gaia-genesis-device-relay",
      sender: senderNode || null,
      delivered,
      received_at: new Date().toISOString()
    });
  }

  webSocketClose() {}
  webSocketError() {}
}

export default {
  async fetch(request, env) {
    const id = env.GAIA_RELAY.idFromName("gaia-genesis-primary");
    return env.GAIA_RELAY.get(id).fetch(request);
  }
};
