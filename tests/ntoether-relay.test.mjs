import test from "node:test";
import assert from "node:assert/strict";
import { GaiaRelay, validateEtherEvent } from "../cloudflare/gaia-genesis-device-relay/worker.mjs";

function fakeSocket(nodeId) {
  return {
    readyState: 1,
    frames: [],
    send(raw) { this.frames.push(JSON.parse(raw)); },
    deserializeAttachment() { return { nodeId }; }
  };
}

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

test("accepts the NtoEther/1 event envelope", () => {
  assert.equal(validateEtherEvent(sampleEvent()), true);
});

test("rejects invalid protocol, oversized TTL, and oversized payload", () => {
  assert.equal(validateEtherEvent(sampleEvent({ protocol: "other/1" })), false);
  assert.equal(validateEtherEvent(sampleEvent({ ttl: 17 })), false);
  assert.equal(validateEtherEvent(sampleEvent({ payload: { text: "x".repeat(270000) } })), false);
});

test("broadcasts to peers with TTL decrement and returns a receipt", async () => {
  const sender = fakeSocket("GAIA-A15");
  const peer = fakeSocket("GAIAWINDOW");
  const ctx = { getWebSockets: () => [sender, peer] };
  const relay = new GaiaRelay(ctx, {});
  const event = sampleEvent();

  await relay.webSocketMessage(sender, JSON.stringify({ type: "ether.event", event }));

  assert.equal(peer.frames.length, 1);
  assert.equal(peer.frames[0].type, "ether.event");
  assert.equal(peer.frames[0].event.ttl, 7);
  assert.equal(sender.frames.at(-1).type, "ether.receipt");
  assert.equal(sender.frames.at(-1).accepted, true);
  assert.equal(sender.frames.at(-1).delivered, 1);
});

test("deduplicates event IDs and does not rebroadcast duplicates", async () => {
  const sender = fakeSocket("GAIA-A15");
  const peer = fakeSocket("GAIAWINDOW");
  const relay = new GaiaRelay({ getWebSockets: () => [sender, peer] }, {});
  const frame = JSON.stringify({ type: "ether.event", event: sampleEvent() });

  await relay.webSocketMessage(sender, frame);
  await relay.webSocketMessage(sender, frame);

  assert.equal(peer.frames.length, 1);
  assert.equal(sender.frames.at(-1).status, "DUPLICATE");
});

test("respects a node-specific target", async () => {
  const sender = fakeSocket("GAIA-A15");
  const peerA = fakeSocket("GAIAWINDOW");
  const peerB = fakeSocket("OPTIPLEX");
  const relay = new GaiaRelay({ getWebSockets: () => [sender, peerA, peerB] }, {});

  await relay.webSocketMessage(sender, JSON.stringify({
    type: "ether.event",
    event: sampleEvent({ target: "OPTIPLEX" })
  }));

  assert.equal(peerA.frames.length, 0);
  assert.equal(peerB.frames.length, 1);
});
