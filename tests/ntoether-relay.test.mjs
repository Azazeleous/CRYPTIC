import test from "node:test";
import assert from "node:assert/strict";
import { validateEtherEvent } from "../cloudflare/gaia-genesis-device-relay/worker.mjs";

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

test("accepts a valid NtoEther/1 event envelope", () => {
  assert.equal(validateEtherEvent(sampleEvent()), true);
});

test("rejects unsupported protocol, invalid identity, and invalid TTL", () => {
  assert.equal(validateEtherEvent(sampleEvent({ protocol: "other/1" })), false);
  assert.equal(validateEtherEvent(sampleEvent({ source: "bad source" })), false);
  assert.equal(validateEtherEvent(sampleEvent({ target: "" })), false);
  assert.equal(validateEtherEvent(sampleEvent({ ttl: 17 })), false);
  assert.equal(validateEtherEvent(sampleEvent({ ttl: -1 })), false);
});

test("rejects oversized and non-object payloads", () => {
  assert.equal(validateEtherEvent(sampleEvent({ payload: { text: "x".repeat(270000) } })), false);
  assert.equal(validateEtherEvent(sampleEvent({ payload: ["not", "an", "object"] })), false);
});

test("rejects malformed timestamps and correlation identifiers", () => {
  assert.equal(validateEtherEvent(sampleEvent({ timestamp: "not-a-time" })), false);
  assert.equal(validateEtherEvent(sampleEvent({ correlation_id: "" })), false);
});
