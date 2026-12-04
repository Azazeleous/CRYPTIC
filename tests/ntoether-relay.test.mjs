import test from "node:test";
import assert from "node:assert/strict";
import {
  GaiaRelay,
  eventMatchesNode,
  validateEtherEvent
} from "../cloudflare/gaia-genesis-device-relay/worker.mjs";

function sampleEvent(overrides = {}) {
  return {
    protocol: "ntoether/1",
    id: "event-12345678",
    type: "gaia.probe",
    source: "GAIA-TERMUX",
    target: "*",
    timestamp: new Date().toISOString(),
    correlation_id: "corr-12345678",
    ttl: 8,
    payload: { state: "ready" },
    ...overrides
  };
}

function fakeSocket(nodeId) {
  const frames = [];
  return {
    readyState: 1,
    frames,
    send(raw) { frames.push(JSON.parse(raw)); },
    deserializeAttachment() { return { nodeId }; }
  };
}

function fakeContext() {
  const values = new Map();
  const sockets = [];
  let alarmAt = null;
  const storage = {
    async transaction(callback) {
      return callback({
        get: async key => values.get(key),
        put: async (key, value) => values.set(key, value),
        delete: async key => values.delete(key)
      });
    },
    async getAlarm() { return alarmAt; },
    async setAlarm(value) { alarmAt = value; },
    async list({ prefix, limit }) {
      return new Map([...values.entries()]
        .filter(([key]) => key.startsWith(prefix))
        .slice(0, limit));
    },
    async delete(key) { values.delete(key); }
  };
  return {
    ctx: { storage, getWebSockets: () => sockets },
    values,
    sockets
  };
}

test("accepts a valid NtoEther/1 event envelope", () => {
  assert.equal(validateEtherEvent(sampleEvent()), true);
});

test("rejects unsupported protocol, malformed identity, and invalid TTL", () => {
  assert.equal(validateEtherEvent(sampleEvent({ protocol: "other/1" })), false);
  assert.equal(validateEtherEvent(sampleEvent({ source: "bad source" })), false);
  assert.equal(validateEtherEvent(sampleEvent({ target: "" })), false);
  assert.equal(validateEtherEvent(sampleEvent({ id: "short" })), false);
  assert.equal(validateEtherEvent(sampleEvent({ ttl: 17 })), false);
  assert.equal(validateEtherEvent(sampleEvent({ ttl: -1 })), false);
});

test("rejects stale and future-dated events", () => {
  const now = Date.now();
  assert.equal(validateEtherEvent(sampleEvent({ timestamp: new Date(now - 6 * 60 * 1000).toISOString() }), now), false);
  assert.equal(validateEtherEvent(sampleEvent({ timestamp: new Date(now + 6 * 60 * 1000).toISOString() }), now), false);
});

test("rejects oversized and non-object payloads", () => {
  assert.equal(validateEtherEvent(sampleEvent({ payload: { text: "x".repeat(270000) } })), false);
  assert.equal(validateEtherEvent(sampleEvent({ payload: ["not", "an", "object"] })), false);
});

test("rejects malformed timestamps and correlation identifiers", () => {
  assert.equal(validateEtherEvent(sampleEvent({ timestamp: "not-a-time" })), false);
  assert.equal(validateEtherEvent(sampleEvent({ correlation_id: "" })), false);
});

test("binds the event source label to the connected socket label", () => {
  assert.equal(eventMatchesNode(sampleEvent({ source: "GAIA-A" }), "GAIA-A"), true);
  assert.equal(eventMatchesNode(sampleEvent({ source: "GAIA-B" }), "GAIA-A"), false);
  assert.equal(eventMatchesNode(sampleEvent(), ""), false);
});

test("durable event claim suppresses duplicates until expiry", async () => {
  const { ctx } = fakeContext();
  const relay = new GaiaRelay(ctx, {});
  assert.equal(await relay.claimEvent("event-12345678", 1000), true);
  assert.equal(await relay.claimEvent("event-12345678", 2000), false);
  assert.equal(await relay.claimEvent("event-12345678", 1000 + 10 * 60 * 1000 + 1), true);
});

test("rejects source spoofing and forwards valid events with decremented TTL", async () => {
  const { ctx, sockets } = fakeContext();
  const sender = fakeSocket("GAIA-A");
  const peer = fakeSocket("GAIA-B");
  sockets.push(sender, peer);
  const relay = new GaiaRelay(ctx, {});

  await relay.webSocketMessage(sender, JSON.stringify({
    type: "ether.event",
    event: sampleEvent({ id: "spoof-12345678", source: "GAIA-B" })
  }));
  assert.equal(sender.frames.at(-1).status, "SOURCE_MISMATCH");
  assert.equal(peer.frames.length, 0);

  const event = sampleEvent({ id: "valid-12345678", source: "GAIA-A", ttl: 8 });
  await relay.webSocketMessage(sender, JSON.stringify({ type: "ether.event", event }));
  assert.equal(peer.frames.length, 1);
  assert.equal(peer.frames[0].event.ttl, 7);
  assert.equal(sender.frames.at(-1).status, "ACCEPTED");

  await relay.webSocketMessage(sender, JSON.stringify({ type: "ether.event", event }));
  assert.equal(sender.frames.at(-1).status, "DUPLICATE");
  assert.equal(peer.frames.length, 1);
});

test("MCP responses can only complete requests sent to the same socket", async () => {
  const { ctx } = fakeContext();
  const relay = new GaiaRelay(ctx, {});
  const trusted = fakeSocket("GAIA-A");
  const attacker = fakeSocket("GAIA-B");
  let completed;
  relay.pending.set("request-1", {
    socket: trusted,
    finish: response => { completed = response; }
  });

  await relay.webSocketMessage(attacker, JSON.stringify({
    type: "response", id: "request-1", status: 200, body: "forged"
  }));
  assert.equal(completed, undefined);

  await relay.webSocketMessage(trusted, JSON.stringify({
    type: "response", id: "request-1", status: 200, body: "valid"
  }));
  assert.equal(completed.body, "valid");
});
