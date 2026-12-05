const MAX_EVENT_BYTES = 256 * 1024;
const MAX_BODY_BYTES = 1_000_000;
const MAX_CLOCK_SKEW_MS = 5 * 60 * 1000;
const DEDUPE_TTL_MS = 10 * 60 * 1000;
const DEDUPE_CLEANUP_MS = 60 * 1000;
const DEDUPE_PREFIX = "ntoether:seen:";
const EVENT_TYPE = /^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$/;
const EVENT_ID = /^[a-zA-Z0-9][a-zA-Z0-9._:-]{7,127}$/;

export function validateEtherEvent(event, nowMs = Date.now()) {
  if (!event || typeof event !== "object" || Array.isArray(event)) return false;
  if (event.protocol !== "ntoether/1") return false;
  if (typeof event.id !== "string" || !EVENT_ID.test(event.id)) return false;
  if (typeof event.type !== "string" || !EVENT_TYPE.test(event.type)) return false;
  if (typeof event.source !== "string" || !EVENT_TYPE.test(event.source)) return false;
  if (typeof event.target !== "string" || !(event.target === "*" || EVENT_TYPE.test(event.target))) return false;
  if (typeof event.timestamp !== "string") return false;
  const timestampMs = Date.parse(event.timestamp);
  if (!Number.isFinite(timestampMs) || Math.abs(nowMs - timestampMs) > MAX_CLOCK_SKEW_MS) return false;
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

// This binds the event's claimed source label to the label attached to its socket.
// X-Nexus-Node is not a cryptographic device identity; device-level identity still
// requires a separately provisioned per-device credential or certificate.
export function eventMatchesNode(event, nodeId) {
  return typeof nodeId === "string" && EVENT_TYPE.test(nodeId) && event?.source === nodeId;
}

async function readBoundedText(request, maxBytes) {
  const declared = request.headers.get("content-length");
  if (declared !== null && (!/^\d+$/.test(declared) || Number(declared) > maxBytes)) return null;
  if (!request.body) return "";
  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const part = await reader.read();
      if (part.done) break;
      total += part.value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        return null;
      }
      chunks.push(part.value);
    }
  } catch {
    return null;
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(bytes);
}

function safeSend(socket, frame) {
  try {
    if (socket?.readyState !== 1) return false;
    socket.send(JSON.stringify(frame));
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

  async claimEvent(eventId, nowMs = Date.now()) {
    const key = DEDUPE_PREFIX + eventId;
    const claimed = await this.ctx.storage.transaction(async transaction => {
      const expiresAt = await transaction.get(key);
      if (typeof expiresAt === "number" && expiresAt > nowMs) return false;
      await transaction.put(key, nowMs + DEDUPE_TTL_MS);
      return true;
    });

    const alarm = await this.ctx.storage.getAlarm();
    if (alarm === null) await this.ctx.storage.setAlarm(nowMs + DEDUPE_CLEANUP_MS);
    return claimed;
  }

  async alarm() {
    const nowMs = Date.now();
    const entries = await this.ctx.storage.list({ prefix: DEDUPE_PREFIX, limit: 1000 });
    for (const [key, expiresAt] of entries) {
      if (typeof expiresAt !== "number" || expiresAt <= nowMs) {
        await this.ctx.storage.delete(key);
      }
    }
    const remaining = await this.ctx.storage.list({ prefix: DEDUPE_PREFIX, limit: 1 });
    if (remaining.size > 0) {
      await this.ctx.storage.setAlarm(nowMs + DEDUPE_CLEANUP_MS);
    }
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

      const nodeId = request.headers.get("X-Nexus-Node") || "";
      if (!EVENT_TYPE.test(nodeId)) return new Response("Valid X-Nexus-Node required", { status: 400 });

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

    const body = await readBoundedText(request, MAX_BODY_BYTES);
    if (body === null) return new Response("Request too large or unreadable", { status: 413 });

    const id = crypto.randomUUID();
    const headers = {};
    for (const name of ["content-type", "accept", "mcp-protocol-version", "mcp-session-id"]) {
      const value = request.headers.get(name);
      if (value) headers[name] = value;
    }

    return new Promise(resolve => {
      const finish = response => {
        clearTimeout(timer);
        this.pending.delete(id);
        const responseHeaders = new Headers();
        for (const name of ["content-type", "mcp-session-id", "mcp-protocol-version"]) {
          const value = response.headers?.[name];
          if (typeof value === "string") responseHeaders.set(name, value);
        }
        responseHeaders.set("cache-control", "no-store");
        resolve(new Response(response.body || "", {
          status: response.status || 200,
          headers: responseHeaders
        }));
      };

      const timer = setTimeout(() => {
        finish({ status: 504, body: JSON.stringify({ error: "GAIA device response timed out" }) });
      }, 120000);

      this.pending.set(id, { socket, finish });
      if (!safeSend(socket, { type: "request", id, body, headers })) {
        finish({ status: 502, body: "Device connection failed" });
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
    if (!frame || typeof frame !== "object" || Array.isArray(frame)) return;

    // A response may complete only the request sent to this exact socket.
    if (frame.type === "response" && typeof frame.id === "string") {
      const pending = this.pending.get(frame.id);
      if (pending?.socket === socket) pending.finish(frame);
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

    const senderNode = socket.deserializeAttachment?.()?.nodeId;
    if (!eventMatchesNode(event, senderNode)) {
      safeSend(socket, {
        type: "ether.receipt",
        event_id: event.id,
        accepted: false,
        status: "SOURCE_MISMATCH"
      });
      return;
    }

    if (!await this.claimEvent(event.id)) {
      safeSend(socket, {
        type: "ether.receipt",
        event_id: event.id,
        accepted: false,
        status: "DUPLICATE"
      });
      return;
    }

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
      sender: senderNode,
      delivered,
      received_at: new Date().toISOString()
    });
  }

  webSocketClose(socket) {
    for (const [id, pending] of this.pending) {
      if (pending.socket === socket) {
        pending.finish({ status: 502, body: "Device connection closed" });
      }
    }
  }

  webSocketError(socket) {
    this.webSocketClose(socket);
  }
}

export default {
  async fetch(request, env) {
    const id = env.GAIA_RELAY.idFromName("gaia-genesis-primary");
    return env.GAIA_RELAY.get(id).fetch(request);
  }
};
