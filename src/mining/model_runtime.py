"""Pinned local model runtimes and tenant-scoped inference orchestration.

The first concrete provider is Ollama's native HTTP API. The adapter verifies
the exact model digest before and after inference; mutable tags are never treated
as immutable model revisions. No provider credential is accepted from tenants.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import time
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .tenant_qos import Workload


class ModelRuntimeError(ValueError):
    """A model binding or inference operation failed closed."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class ModelResponse:
    text: str
    provider: str
    model_revision: str
    input_tokens: int
    output_tokens: int
    latency_ms: int
    bytes_in: int
    bytes_out: int


class ModelRuntimeAdapter(Protocol):
    def verify_revision(self, *, timeout_seconds: float | None = None) -> str: ...
    def infer(
        self, prompt: str, *, max_output_tokens: int, temperature: float,
        timeout_seconds: float | None = None,
    ) -> ModelResponse: ...


@dataclass(frozen=True)
class _ModelBinding:
    model_id: str
    revision: str
    adapter: ModelRuntimeAdapter


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class OllamaRuntimeAdapter:
    """Digest-pinned Ollama adapter with bounded HTTP and response handling."""

    def __init__(
        self,
        *,
        base_url: str,
        model_name: str,
        expected_revision: str,
        allowed_hosts: tuple[str, ...] = ("127.0.0.1", "localhost", "::1"),
        timeout_seconds: float = 120.0,
        max_response_bytes: int = 8 * 1024 * 1024,
    ) -> None:
        parsed = urlsplit(base_url)
        host = (parsed.hostname or "").lower()
        if parsed.scheme not in {"http", "https"} or not host:
            raise ModelRuntimeError("ollama_base_url_invalid")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ModelRuntimeError("ollama_base_url_invalid")
        allowed = {item.lower() for item in allowed_hosts}
        if host not in allowed:
            raise ModelRuntimeError("ollama_host_not_allowlisted")
        is_loopback = host == "localhost"
        try:
            is_loopback = is_loopback or ipaddress.ip_address(host).is_loopback
        except ValueError:
            pass
        if not is_loopback and parsed.scheme != "https":
            raise ModelRuntimeError("remote_ollama_requires_https")
        if (
            not isinstance(model_name, str) or not model_name or len(model_name) > 256
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in model_name)
        ):
            raise ModelRuntimeError("ollama_model_name_invalid")
        if not isinstance(expected_revision, str) or len(expected_revision) != 64 or any(
            ch not in "0123456789abcdef" for ch in expected_revision.lower()
        ):
            raise ModelRuntimeError("ollama_model_revision_invalid")
        if not isinstance(timeout_seconds, (int, float)) or not 1 <= timeout_seconds <= 600:
            raise ModelRuntimeError("ollama_timeout_invalid")
        if isinstance(max_response_bytes, bool) or not isinstance(max_response_bytes, int) or not 1024 <= max_response_bytes <= 32 * 1024 * 1024:
            raise ModelRuntimeError("ollama_response_limit_invalid")

        self.base_url = base_url.rstrip("/")
        self.model_name = model_name
        self.expected_revision = expected_revision.lower()
        self.timeout_seconds = float(timeout_seconds)
        self.max_response_bytes = max_response_bytes
        self._opener = build_opener(_NoRedirect())

    @staticmethod
    def _decode_json(raw: bytes) -> dict[str, Any]:
        def unique_object(pairs):
            value = {}
            for key, item in pairs:
                if key in value:
                    raise ModelRuntimeError("ollama_response_duplicate_key")
                value[key] = item
            return value

        def reject_constant(_value):
            raise ModelRuntimeError("ollama_response_non_finite_number")

        try:
            result = json.loads(
                raw.decode("utf-8"),
                object_pairs_hook=unique_object,
                parse_constant=reject_constant,
            )
        except ModelRuntimeError:
            raise
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ModelRuntimeError("ollama_response_invalid_json") from exc
        if not isinstance(result, dict):
            raise ModelRuntimeError("ollama_response_root_invalid")
        return result

    def _request(
        self, method: str, path: str, payload: Mapping[str, Any] | None = None,
        *, timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        body = None if payload is None else json.dumps(
            payload, separators=(",", ":"), ensure_ascii=True, allow_nan=False,
        ).encode("utf-8")
        request = Request(
            self.base_url + path,
            data=body,
            method=method,
            headers={
                "Accept": "application/json",
                "Content-Type": "application/json",
                "Cache-Control": "no-store",
            },
        )
        timeout = self.timeout_seconds if timeout_seconds is None else float(timeout_seconds)
        if not 0.1 <= timeout <= 600:
            raise ModelRuntimeError("ollama_timeout_invalid")
        try:
            with self._opener.open(request, timeout=timeout) as response:
                raw = response.read(self.max_response_bytes + 1)
                if len(raw) > self.max_response_bytes:
                    raise ModelRuntimeError("ollama_response_too_large")
                if response.status < 200 or response.status >= 300:
                    raise ModelRuntimeError("ollama_http_status_invalid")
        except HTTPError as exc:
            raise ModelRuntimeError("ollama_http_" + str(exc.code)) from exc
        except URLError as exc:
            reason = getattr(exc, "reason", None)
            if isinstance(reason, TimeoutError):
                raise ModelRuntimeError("ollama_timeout") from exc
            raise ModelRuntimeError("ollama_connection_failed") from exc
        except TimeoutError as exc:
            raise ModelRuntimeError("ollama_timeout") from exc
        return self._decode_json(raw)

    def verify_revision(self, *, timeout_seconds: float | None = None) -> str:
        response = self._request("GET", "/api/tags", timeout_seconds=timeout_seconds)
        models = response.get("models")
        if not isinstance(models, list):
            raise ModelRuntimeError("ollama_model_catalog_invalid")
        matches = [
            item for item in models
            if isinstance(item, dict)
            and (item.get("name") == self.model_name or item.get("model") == self.model_name)
        ]
        if len(matches) != 1:
            raise ModelRuntimeError("ollama_model_not_found_or_ambiguous")
        digest = matches[0].get("digest")
        if not isinstance(digest, str) or len(digest) != 64 or any(
            ch not in "0123456789abcdef" for ch in digest.lower()
        ):
            raise ModelRuntimeError("ollama_model_digest_invalid")
        digest = digest.lower()
        if digest != self.expected_revision:
            raise ModelRuntimeError("model_revision_mismatch")
        return digest

    def infer(
        self, prompt: str, *, max_output_tokens: int = 512,
        temperature: float = 0.2, timeout_seconds: float | None = None,
    ) -> ModelResponse:
        if not isinstance(prompt, str) or not prompt.strip():
            raise ModelRuntimeError("prompt_invalid")
        prompt_bytes = prompt.encode("utf-8")
        if len(prompt_bytes) > 262_144:
            raise ModelRuntimeError("prompt_too_large")
        if isinstance(max_output_tokens, bool) or not isinstance(max_output_tokens, int) or not 1 <= max_output_tokens <= 8192:
            raise ModelRuntimeError("max_output_tokens_invalid")
        if isinstance(temperature, bool) or not isinstance(temperature, (int, float)) or not math.isfinite(float(temperature)) or not 0 <= float(temperature) <= 2:
            raise ModelRuntimeError("temperature_invalid")

        budget = self.timeout_seconds if timeout_seconds is None else float(timeout_seconds)
        if not 0.1 <= budget <= 600:
            raise ModelRuntimeError("ollama_timeout_invalid")
        deadline = time.monotonic() + budget

        def remaining() -> float:
            value = deadline - time.monotonic()
            if value <= 0.1:
                raise ModelRuntimeError("ollama_timeout")
            return min(600.0, value)

        before = self.verify_revision(timeout_seconds=remaining())
        started = time.perf_counter()
        result = self._request("POST", "/api/chat", {
            "model": self.model_name,
            "messages": [{"role": "user", "content": prompt}],
            "stream": False,
            "options": {
                "num_predict": max_output_tokens,
                "temperature": float(temperature),
            },
        }, timeout_seconds=remaining())
        wall_ms = max(0, int((time.perf_counter() - started) * 1000))
        after = self.verify_revision(timeout_seconds=remaining())
        if time.monotonic() > deadline:
            raise ModelRuntimeError("ollama_timeout")
        if before != after or after != self.expected_revision:
            raise ModelRuntimeError("model_revision_changed_during_inference")

        message = result.get("message")
        if not isinstance(message, dict) or not isinstance(message.get("content"), str):
            raise ModelRuntimeError("ollama_model_response_invalid")
        if result.get("done") is not True:
            raise ModelRuntimeError("ollama_inference_not_complete")
        if result.get("model") not in {None, self.model_name}:
            raise ModelRuntimeError("ollama_model_identity_mismatch")

        def count(name: str) -> int:
            value = result.get(name, 0)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ModelRuntimeError("ollama_usage_invalid")
            return value

        total_ns = result.get("total_duration")
        latency_ms = wall_ms
        if isinstance(total_ns, int) and not isinstance(total_ns, bool) and total_ns >= 0:
            latency_ms = max(0, total_ns // 1_000_000)
        text = message["content"]
        return ModelResponse(
            text=text,
            provider="ollama",
            model_revision=self.expected_revision,
            input_tokens=count("prompt_eval_count"),
            output_tokens=count("eval_count"),
            latency_ms=latency_ms,
            bytes_in=len(prompt_bytes),
            bytes_out=len(text.encode("utf-8")),
        )


class ModelRuntimeRegistry:
    """Admin-configured model bindings; tenants cannot select provider endpoints."""

    def __init__(self) -> None:
        self._bindings: dict[str, _ModelBinding] = {}

    def register(
        self, model_id: str, revision: str, adapter: ModelRuntimeAdapter,
        *, verify: bool = True,
    ) -> None:
        if (
            not isinstance(model_id, str) or not model_id or len(model_id) > 256
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in model_id)
        ):
            raise ModelRuntimeError("model_id_invalid")
        if (
            not isinstance(revision, str) or not revision or len(revision) > 256
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in revision)
        ):
            raise ModelRuntimeError("model_revision_invalid")
        if not callable(getattr(adapter, "infer", None)) or not callable(
            getattr(adapter, "verify_revision", None)
        ):
            raise ModelRuntimeError("model_adapter_invalid")
        if verify and adapter.verify_revision() != revision:
            raise ModelRuntimeError("model_revision_mismatch")
        existing = self._bindings.get(model_id)
        if existing is not None and existing.revision != revision:
            raise ModelRuntimeError("model_binding_revision_conflict")
        self._bindings[model_id] = _ModelBinding(model_id, revision, adapter)

    def register_ollama(
        self, model_id: str, model_name: str, revision: str, *,
        base_url: str, allowed_hosts: tuple[str, ...] = ("127.0.0.1", "localhost", "::1"),
        timeout_seconds: float = 120.0,
    ) -> None:
        adapter = OllamaRuntimeAdapter(
            base_url=base_url, model_name=model_name, expected_revision=revision,
            allowed_hosts=allowed_hosts, timeout_seconds=timeout_seconds,
        )
        self.register(model_id, revision, adapter, verify=True)

    def model_revision(self, model_id: str) -> str:
        binding = self._bindings.get(model_id)
        if binding is None:
            raise ModelRuntimeError("model_not_registered")
        return binding.revision

    def infer(
        self, model_id: str, revision: str, prompt: str, *,
        max_output_tokens: int, temperature: float,
        timeout_seconds: float | None = None,
    ) -> ModelResponse:
        binding = self._bindings.get(model_id)
        if binding is None:
            raise ModelRuntimeError("model_not_registered")
        if binding.revision != revision:
            raise ModelRuntimeError("model_revision_mismatch")
        return binding.adapter.infer(
            prompt, max_output_tokens=max_output_tokens, temperature=temperature,
            timeout_seconds=timeout_seconds,
        )


class TenantModelService:
    """Admission -> pinned inference -> durable usage receipt -> release."""

    def __init__(
        self,
        authority: Any,
        registry: ModelRuntimeRegistry,
        *,
        clock: Callable[[], float] = time.time,
        default_deadline_seconds: int = 120,
    ) -> None:
        if not callable(clock):
            raise ModelRuntimeError("clock_invalid")
        if isinstance(default_deadline_seconds, bool) or not isinstance(default_deadline_seconds, int) or not 1 <= default_deadline_seconds <= 600:
            raise ModelRuntimeError("default_deadline_invalid")
        self.authority = authority
        self.registry = registry
        self.clock = clock
        self.default_deadline_seconds = default_deadline_seconds

    def infer(
        self, tenant_id: str, request_id: str, model_id: str, prompt: str, *,
        max_output_tokens: int = 512, temperature: float = 0.2,
        deadline_at: int | None = None,
    ) -> dict[str, Any]:
        for field, value in (("tenant_id", tenant_id), ("request_id", request_id), ("model_id", model_id)):
            if (
                not isinstance(value, str) or not value or len(value.encode("utf-8")) > 256
                or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)
            ):
                raise ModelRuntimeError(field + "_invalid")
        if not isinstance(prompt, str) or not prompt.strip():
            raise ModelRuntimeError("prompt_invalid")
        prompt_bytes = prompt.encode("utf-8")
        if len(prompt_bytes) > 262_144:
            raise ModelRuntimeError("prompt_too_large")
        if isinstance(max_output_tokens, bool) or not isinstance(max_output_tokens, int) or not 1 <= max_output_tokens <= 8192:
            raise ModelRuntimeError("max_output_tokens_invalid")
        if isinstance(temperature, bool) or not isinstance(temperature, (int, float)) or not math.isfinite(float(temperature)) or not 0 <= float(temperature) <= 2:
            raise ModelRuntimeError("temperature_invalid")
        now = int(self.clock())
        if now < 0:
            raise ModelRuntimeError("clock_invalid")

        contract = self.authority.resolve_contract(tenant_id, model_id, now=now)
        lease = contract["lease"]
        revision = lease["model_revision"]
        if self.registry.model_revision(model_id) != revision:
            raise ModelRuntimeError("model_revision_mismatch")
        if deadline_at is None:
            deadline_at = min(lease["expires_at"], now + self.default_deadline_seconds)
        if isinstance(deadline_at, bool) or not isinstance(deadline_at, int) or deadline_at <= now or deadline_at > lease["expires_at"]:
            raise ModelRuntimeError("deadline_invalid")

        request_deadline = time.monotonic() + float(deadline_at - now)
        workload = Workload(
            request_id=request_id,
            tenant_id=tenant_id,
            model_id=model_id,
            operation="inference",
            resource_units=1,
            submitted_at=now,
            deadline_at=deadline_at,
        )
        self.authority.claim_request(
            request_id=request_id,
            contract_id=contract["contract_id"],
            tenant_id=tenant_id,
            model_id=model_id,
            model_revision=revision,
        )
        try:
            admission = self.authority.admit(workload)
        except Exception as exc:
            error_code = exc.code if isinstance(exc, ModelRuntimeError) else "admission_rejected"
            self.authority.finish_request(request_id, tenant_id=tenant_id, status="REJECTED", error_code=error_code)
            raise
        started = time.perf_counter()
        response: ModelResponse | None = None
        runtime_error: Exception | None = None
        try:
            remaining = request_deadline - time.monotonic()
            if remaining <= 0.1:
                raise ModelRuntimeError("deadline_exceeded")
            response = self.registry.infer(
                model_id, revision, prompt,
                max_output_tokens=max_output_tokens,
                temperature=temperature,
                timeout_seconds=min(600.0, remaining),
            )
            if time.monotonic() > request_deadline:
                raise ModelRuntimeError("deadline_exceeded")
            if not isinstance(response, ModelResponse) or response.model_revision != revision:
                raise ModelRuntimeError("model_response_revision_invalid")
            if not isinstance(response.text, str) or any(
                isinstance(value, bool) or not isinstance(value, int) or value < 0
                for value in (
                    response.input_tokens, response.output_tokens,
                    response.latency_ms, response.bytes_in, response.bytes_out,
                )
            ):
                raise ModelRuntimeError("model_response_usage_invalid")
        except Exception as exc:
            runtime_error = exc
            response = None
        latency_ms = max(0, int((time.perf_counter() - started) * 1000))
        status = "succeeded" if response is not None else "failed"
        error_code = None if runtime_error is None else (
            runtime_error.code if isinstance(runtime_error, ModelRuntimeError) else "model_runtime_error"
        )
        try:
            usage = self.authority.record_usage(
                contract_id=contract["contract_id"],
                request_id=request_id,
                tenant_id=tenant_id,
                model_id=model_id,
                model_revision=revision,
                input_tokens=0 if response is None else response.input_tokens,
                output_tokens=0 if response is None else response.output_tokens,
                latency_ms=latency_ms,
                bytes_in=len(prompt_bytes),
                bytes_out=0 if response is None else len(response.text.encode("utf-8")),
                status=status,
                prompt_sha256=hashlib.sha256(prompt_bytes).hexdigest(),
                error_code=error_code,
            )
        finally:
            released = self.authority.release(request_id)
        if runtime_error is not None:
            raise ModelRuntimeError("model_inference_failed") from runtime_error
        if response is None:
            raise ModelRuntimeError("model_response_missing")
        return {
            "request_id": request_id,
            "tenant_id": tenant_id,
            "model_id": model_id,
            "model_revision": revision,
            "text": response.text,
            "admission": {
                "qos_class": admission.qos_class,
                "route": admission.route,
                "resource_units": admission.resource_units,
                "policy_digest": admission.policy_digest,
            },
            "usage": {
                "usage_id": usage["usage_id"],
                "input_tokens": response.input_tokens,
                "output_tokens": response.output_tokens,
                "latency_ms": latency_ms,
                "bytes_in": len(prompt_bytes),
                "bytes_out": len(response.text.encode("utf-8")),
                "provider": response.provider,
                "status": "succeeded",
            },
            "released": bool(released.get("released")),
        }
