import test from "node:test";
import assert from "node:assert/strict";
import { providerConfig, validateCompletionInput } from "./provider.mjs";

const original = {};
for (const key of [
  "CRYPTIC_PROVIDER_BASE_URL", "CRYPTIC_PROVIDER_ALLOW_REMOTE",
  "CRYPTIC_PROVIDER_API_KEY", "CRYPTIC_MODEL", "CRYPTIC_PROVIDER_TIMEOUT_MS"
]) original[key] = process.env[key];

function localConfig() {
  process.env.CRYPTIC_PROVIDER_BASE_URL = "http://127.0.0.1:11434/v1";
  delete process.env.CRYPTIC_PROVIDER_ALLOW_REMOTE;
  delete process.env.CRYPTIC_PROVIDER_API_KEY;
  delete process.env.CRYPTIC_MODEL;
  delete process.env.CRYPTIC_PROVIDER_TIMEOUT_MS;
}

function restore() {
  for (const [key, value] of Object.entries(original)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
}

test("default provider remains local Ollama with bounded timeout", () => {
  localConfig();
  const config = providerConfig();
  assert.equal(config.base_url, "http://127.0.0.1:11434/v1");
  assert.equal(config.remote, false);
  assert.equal(config.model, "llama3.2:1b");
  assert.equal(config.timeout_ms, 120000);
});

test("remote provider requires HTTPS, explicit opt-in, and API key", () => {
  localConfig();
  process.env.CRYPTIC_PROVIDER_BASE_URL = "http://api.example.test/v1";
  assert.throws(() => providerConfig(), /Remote providers require HTTPS/);
  process.env.CRYPTIC_PROVIDER_BASE_URL = "https://api.example.test/v1";
  assert.throws(() => providerConfig(), /Remote providers require HTTPS/);
  process.env.CRYPTIC_PROVIDER_ALLOW_REMOTE = "1";
  assert.throws(() => providerConfig(), /Remote providers require HTTPS/);
  process.env.CRYPTIC_PROVIDER_API_KEY = "test-key";
  assert.equal(providerConfig().remote, true);
});

test("provider URL and API key reject credentials and header injection", () => {
  localConfig();
  process.env.CRYPTIC_PROVIDER_BASE_URL = "https://user:pass@api.example.test/v1";
  process.env.CRYPTIC_PROVIDER_ALLOW_REMOTE = "1";
  process.env.CRYPTIC_PROVIDER_API_KEY = "test-key";
  assert.throws(() => providerConfig(), /must not contain credentials/);
  process.env.CRYPTIC_PROVIDER_BASE_URL = "http://127.0.0.1:11434/v1";
  process.env.CRYPTIC_PROVIDER_API_KEY = "bad\r\nInjected: yes";
  assert.throws(() => providerConfig(), /header characters/);
});

test("timeout and model settings are bounded", () => {
  localConfig();
  process.env.CRYPTIC_PROVIDER_TIMEOUT_MS = "Infinity";
  assert.throws(() => providerConfig(), /must be an integer/);
  delete process.env.CRYPTIC_PROVIDER_TIMEOUT_MS;
  process.env.CRYPTIC_MODEL = "x".repeat(201);
  assert.throws(() => providerConfig(), /CRYPTIC_MODEL/);
});

test("completion input validates messages and generation limits before network use", () => {
  localConfig();
  const body = validateCompletionInput({
    messages: [{ role: "user", content: "hello" }],
    temperature: 0.2,
    top_p: 0.9,
    max_tokens: 512,
    stream: false,
    tool_choice: "auto"
  });
  assert.equal(body.messages[0].content, "hello");
  assert.equal(body.max_tokens, 512);
  assert.equal(body.tool_choice, "auto");
  assert.throws(() => validateCompletionInput({ messages: [{ role: "root", content: "x" }] }), /role is invalid/);
  assert.throws(() => validateCompletionInput({ messages: [{ role: "user", content: ["not", "text"] }] }), /content/);
  assert.throws(() => validateCompletionInput({ messages: [{ role: "user", content: "x" }], max_tokens: 9000 }), /max_tokens/);
  assert.throws(() => validateCompletionInput({ messages: [{ role: "user", content: "x" }], temperature: true }), /temperature/);
  assert.throws(() => validateCompletionInput({ messages: [{ role: "user", content: "x" }], stream: true }), /Streaming/);
});

test.after(restore);
