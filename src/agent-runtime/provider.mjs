// CRYPTIC Agent Runtime — bounded OpenAI-compatible provider adapter.
// Default target is local Ollama. Remote HTTPS providers require explicit opt-in
// and a configured API key. Redirects are disabled to prevent credential leakage.

const MAX_REQUEST_BYTES = 1_048_576;
const MAX_MESSAGE_BYTES = 262_144;
const MAX_RESPONSE_ERROR_CHARS = 2_000;

function boundedInteger(name, fallback, minimum, maximum) {
  const raw = process.env[name];
  const value = raw === undefined || raw === "" ? fallback : Number(raw);
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    throw new Error(name + " must be an integer from " + minimum + " through " + maximum);
  }
  return value;
}

function plainObject(value, field) {
  if (!value || typeof value !== "object" || Array.isArray(value)
      || (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null)) {
    throw new TypeError(field + " must be a plain object");
  }
  return value;
}

function boundedString(value, field, maximum, allowEmpty = false) {
  if (typeof value !== "string" || value.length > maximum || (!allowEmpty && !value.trim())
      || /[\u0000-\u001f\u007f]/.test(value)) {
    throw new TypeError(field + " must be a valid string of at most " + maximum + " characters");
  }
  return value;
}

function providerUrl() {
  const raw = process.env.CRYPTIC_PROVIDER_BASE_URL || "http://127.0.0.1:11434/v1";
  let url;
  try { url = new URL(raw); }
  catch { throw new Error("CRYPTIC_PROVIDER_BASE_URL must be a valid absolute URL"); }
  if (!["http:", "https:"].includes(url.protocol) || url.username || url.password || url.search || url.hash) {
    throw new Error("Provider URL must use HTTP(S) and must not contain credentials, query, or fragment");
  }
  const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname.toLowerCase());
  const apiKey = process.env.CRYPTIC_PROVIDER_API_KEY || "";
  if (!loopback && (url.protocol !== "https:" || process.env.CRYPTIC_PROVIDER_ALLOW_REMOTE !== "1" || !apiKey)) {
    throw new Error("Remote providers require HTTPS, CRYPTIC_PROVIDER_ALLOW_REMOTE=1, and an API key");
  }
  if (apiKey.length > 4096 || /[\r\n]/.test(apiKey)) {
    throw new Error("Provider API key has invalid length or header characters");
  }
  return { url: url.toString().replace(/\/+$/, ""), apiKey, remote: !loopback };
}

export function providerConfig() {
  const endpoint = providerUrl();
  const model = boundedString(process.env.CRYPTIC_MODEL || "llama3.2:1b", "CRYPTIC_MODEL", 200);
  return {
    base_url: endpoint.url,
    model,
    remote: endpoint.remote,
    api_key_configured: Boolean(endpoint.apiKey),
    timeout_ms: boundedInteger("CRYPTIC_PROVIDER_TIMEOUT_MS", 120000, 1000, 120000),
    max_response_bytes: boundedInteger("CRYPTIC_PROVIDER_MAX_RESPONSE_BYTES", 2097152, 1024, 8388608)
  };
}

function validateMessages(messages) {
  if (!Array.isArray(messages) || messages.length < 1 || messages.length > 128) {
    throw new TypeError("messages must contain between 1 and 128 items");
  }
  let totalBytes = 0;
  const allowedRoles = new Set(["system", "developer", "user", "assistant", "tool"]);
  return messages.map((message, index) => {
    plainObject(message, "messages[" + index + "]");
    if (!allowedRoles.has(message.role)) throw new TypeError("messages[" + index + "].role is invalid");
    const content = boundedString(message.content, "messages[" + index + "].content", MAX_MESSAGE_BYTES, true);
    totalBytes += Buffer.byteLength(content, "utf8");
    if (totalBytes > MAX_REQUEST_BYTES) throw new Error("Message content exceeds request size limit");
    const normalized = { role: message.role, content };
    if (message.name !== undefined) normalized.name = boundedString(message.name, "message.name", 128);
    if (message.tool_call_id !== undefined) normalized.tool_call_id = boundedString(message.tool_call_id, "tool_call_id", 256);
    if (message.tool_calls !== undefined) {
      if (!Array.isArray(message.tool_calls) || message.tool_calls.length > 32) {
        throw new TypeError("tool_calls must be an array of at most 32 entries");
      }
      normalized.tool_calls = message.tool_calls;
    }
    return normalized;
  });
}

function validateJsonOption(value, field, maximumBytes, allowString = false) {
  if (allowString && typeof value === "string") return boundedString(value, field, 128);
  plainObject(value, field);
  let serialized;
  try { serialized = JSON.stringify(value); }
  catch { throw new TypeError(field + " must be JSON serializable"); }
  if (Buffer.byteLength(serialized, "utf8") > maximumBytes) throw new Error(field + " exceeds size limit");
  return value;
}

export function validateCompletionInput(input) {
  plainObject(input, "input");
  if (input.stream !== undefined && input.stream !== false) {
    throw new Error("Streaming is not implemented; stream must be false or omitted");
  }
  const cfg = providerConfig();
  const body = {
    model: boundedString(input.model === undefined ? cfg.model : input.model, "model", 200),
    messages: validateMessages(input.messages),
    stream: false
  };

  if (input.temperature !== undefined) {
    if (typeof input.temperature !== "number" || !Number.isFinite(input.temperature)
        || input.temperature < 0 || input.temperature > 2) throw new TypeError("temperature must be finite and in [0, 2]");
    body.temperature = input.temperature;
  }
  if (input.top_p !== undefined) {
    if (typeof input.top_p !== "number" || !Number.isFinite(input.top_p)
        || input.top_p < 0 || input.top_p > 1) throw new TypeError("top_p must be finite and in [0, 1]");
    body.top_p = input.top_p;
  }
  if (input.max_tokens !== undefined) {
    if (!Number.isSafeInteger(input.max_tokens) || input.max_tokens < 1 || input.max_tokens > 8192) {
      throw new TypeError("max_tokens must be an integer in [1, 8192]");
    }
    body.max_tokens = input.max_tokens;
  }
  if (input.stop !== undefined) {
    const stop = Array.isArray(input.stop) ? input.stop : [input.stop];
    if (stop.length > 16 || stop.some(item => typeof item !== "string" || item.length > 256)) {
      throw new TypeError("stop must be a string or up to 16 strings of at most 256 characters");
    }
    body.stop = input.stop;
  }
  if (input.tools !== undefined) {
    if (!Array.isArray(input.tools) || input.tools.length > 64) throw new TypeError("tools must be an array of at most 64 entries");
    body.tools = input.tools;
  }
  if (input.tool_choice !== undefined) {
    body.tool_choice = validateJsonOption(input.tool_choice, "tool_choice", 16384, true);
  }
  if (input.response_format !== undefined) {
    body.response_format = validateJsonOption(input.response_format, "response_format", 16384);
  }

  const serialized = JSON.stringify(body);
  if (Buffer.byteLength(serialized, "utf8") > MAX_REQUEST_BYTES) throw new Error("Provider request exceeds size limit");
  return body;
}

async function readBoundedText(response, maximumBytes) {
  const contentLength = Number(response.headers.get("content-length"));
  if (Number.isFinite(contentLength) && contentLength > maximumBytes) {
    throw new Error("Provider response exceeds configured size limit");
  }
  if (!response.body) return "";
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  while (true) {
    const item = await reader.read();
    if (item.done) break;
    total += item.value.byteLength;
    if (total > maximumBytes) {
      await reader.cancel();
      throw new Error("Provider response exceeds configured size limit");
    }
    chunks.push(Buffer.from(item.value));
  }
  return new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks, total));
}

async function readJson(response, maximumBytes) {
  const text = await readBoundedText(response, maximumBytes);
  if (!text) return {};
  try { return JSON.parse(text); }
  catch { throw new Error("Provider returned invalid JSON"); }
}

function authHeaders(apiKey, contentType = false) {
  const headers = {};
  if (contentType) headers["Content-Type"] = "application/json";
  if (apiKey) headers.Authorization = "Bearer " + apiKey;
  return headers;
}

export async function listModels() {
  const cfg = providerConfig();
  const endpoint = cfg.base_url + "/models";
  const response = await fetch(endpoint, {
    method: "GET",
    headers: authHeaders(providerUrl().apiKey),
    signal: AbortSignal.timeout(cfg.timeout_ms),
    redirect: "error"
  });
  const payload = await readJson(response, cfg.max_response_bytes);
  if (!response.ok) {
    throw new Error("Provider models request failed (" + response.status + "): "
      + JSON.stringify(payload).slice(0, MAX_RESPONSE_ERROR_CHARS));
  }
  return payload;
}

export async function createChatCompletion(input) {
  const cfg = providerConfig();
  const body = validateCompletionInput(input);
  const apiKey = providerUrl().apiKey;
  const response = await fetch(cfg.base_url + "/chat/completions", {
    method: "POST",
    headers: authHeaders(apiKey, true),
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(cfg.timeout_ms),
    redirect: "error"
  });
  const payload = await readJson(response, cfg.max_response_bytes);
  if (!response.ok) {
    throw new Error("Provider chat request failed (" + response.status + "): "
      + JSON.stringify(payload).slice(0, MAX_RESPONSE_ERROR_CHARS));
  }
  return payload;
}
