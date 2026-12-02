"""Tenant-scoped WSGI API authenticated by a verified mTLS client certificate.

The TLS terminator must verify client certificates and overwrite/strip all
client-supplied SSL_CLIENT_* headers before forwarding to this application.
Tenant identity is derived only from the certificate SHA-256 fingerprint.
"""
from __future__ import annotations

import hashlib
import json
import re
import ssl
from typing import Any, Mapping
from urllib.parse import parse_qs

from .model_runtime import ModelRuntimeError, TenantModelService
from .tenant_contracts import TenantContractAuthority, TenantContractError
from .tenant_qos import TenantQoSError


class TenantAuthError(ValueError):
    pass


class TenantAPIError(ValueError):
    pass


class MTLSTenantAuthenticator:
    """Maps verified client-certificate fingerprints to tenant IDs."""

    def __init__(self, fingerprint_to_tenant: Mapping[str, str]) -> None:
        if not isinstance(fingerprint_to_tenant, Mapping) or not fingerprint_to_tenant:
            raise TenantAuthError("tenant_certificate_allowlist_required")
        self._tenants: dict[str, str] = {}
        for fingerprint, tenant_id in fingerprint_to_tenant.items():
            normalized = str(fingerprint).lower().replace(":", "")
            if len(normalized) != 64 or any(ch not in "0123456789abcdef" for ch in normalized):
                raise TenantAuthError("tenant_certificate_fingerprint_invalid")
            if (
                not isinstance(tenant_id, str) or not tenant_id or len(tenant_id.encode("utf-8")) > 128
                or any(ord(ch) < 32 or ord(ch) == 127 for ch in tenant_id)
            ):
                raise TenantAuthError("tenant_identity_invalid")
            if normalized in self._tenants:
                raise TenantAuthError("tenant_certificate_fingerprint_duplicate")
            self._tenants[normalized] = tenant_id

    def authenticate(self, environ: Mapping[str, Any]) -> str:
        if environ.get("SSL_CLIENT_VERIFY") != "SUCCESS":
            raise TenantAuthError("verified_client_certificate_required")
        pem = environ.get("SSL_CLIENT_CERT")
        if not isinstance(pem, str) or "BEGIN CERTIFICATE" not in pem:
            raise TenantAuthError("client_certificate_missing")
        try:
            der = ssl.PEM_cert_to_DER_cert(pem)
        except (ValueError, TypeError, ssl.SSLError) as exc:
            raise TenantAuthError("client_certificate_invalid") from exc
        fingerprint = hashlib.sha256(der).hexdigest()
        tenant_id = self._tenants.get(fingerprint)
        if tenant_id is None:
            raise TenantAuthError("tenant_certificate_unrecognized")
        return tenant_id


class TenantWSGI:
    """Authenticated tenant inference, contract metadata, and usage endpoints."""

    MAX_BODY_BYTES = 262_144

    def __init__(
        self,
        authenticator: MTLSTenantAuthenticator,
        authority: TenantContractAuthority,
        model_service: TenantModelService,
    ) -> None:
        self.authenticator = authenticator
        self.authority = authority
        self.model_service = model_service

    @staticmethod
    def _json_body(raw: bytes) -> dict[str, Any]:
        def unique_object(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise TenantAPIError("duplicate_json_key")
                result[key] = value
            return result

        def reject_constant(_value):
            raise TenantAPIError("non_finite_json_number")

        try:
            value = json.loads(
                raw.decode("utf-8"),
                object_pairs_hook=unique_object,
                parse_constant=reject_constant,
            )
        except TenantAPIError:
            raise
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise TenantAPIError("invalid_json_body") from exc
        if not isinstance(value, dict):
            raise TenantAPIError("json_object_required")
        return value

    def _read_body(self, environ: Mapping[str, Any]) -> dict[str, Any]:
        content_type = str(environ.get("CONTENT_TYPE", "")).split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            raise TenantAPIError("application_json_required")
        raw_length = environ.get("CONTENT_LENGTH", "")
        try:
            length = int(raw_length)
        except (TypeError, ValueError) as exc:
            raise TenantAPIError("content_length_invalid") from exc
        if length <= 0:
            raise TenantAPIError("request_body_required")
        if length > self.MAX_BODY_BYTES:
            raise TenantAPIError("request_body_too_large")
        stream = environ.get("wsgi.input")
        if stream is None:
            raise TenantAPIError("request_body_stream_missing")
        raw = stream.read(length)
        if not isinstance(raw, bytes) or len(raw) != length:
            raise TenantAPIError("request_body_truncated")
        return self._json_body(raw)

    @staticmethod
    def _status_for_error(exc: Exception) -> tuple[str, str]:
        if isinstance(exc, TenantAuthError):
            return "401 Unauthorized", str(exc)
        if isinstance(exc, TenantAPIError):
            code = str(exc)
            if code == "route_not_found":
                return "404 Not Found", code
            return ("413 Payload Too Large" if code == "request_body_too_large" else "400 Bad Request", code)
        if isinstance(exc, TenantContractError):
            code = str(exc)
            if "recovery_required" in code:
                return "503 Service Unavailable", code
            if any(word in code for word in ("replayed", "conflict", "ambiguous", "already_")):
                return "409 Conflict", code
            if any(word in code for word in ("not_found", "scope", "not_active", "unrecognized")):
                return "403 Forbidden", code
            return "400 Bad Request", code
        if isinstance(exc, TenantQoSError):
            code = str(exc)
            if any(word in code for word in ("capacity", "concurrency", "exhausted", "burst")):
                return "429 Too Many Requests", code
            return "409 Conflict", code
        if isinstance(exc, ModelRuntimeError):
            code = exc.code
            if code.endswith("_invalid") or code in {
                "prompt_too_large", "deadline_invalid", "max_output_tokens_invalid",
                "temperature_invalid", "model_id_invalid", "request_id_invalid",
            }:
                return "400 Bad Request", code
            if code in {"model_not_registered", "model_revision_mismatch"}:
                return "503 Service Unavailable", code
            return "502 Bad Gateway", code
        return "500 Internal Server Error", "tenant_api_internal_error"

    @staticmethod
    def _respond(start_response, status: str, payload: Mapping[str, Any]):
        body = json.dumps(
            payload, separators=(",", ":"), ensure_ascii=True, allow_nan=False,
        ).encode("utf-8")
        start_response(status, [
            ("Content-Type", "application/json; charset=utf-8"),
            ("Content-Length", str(len(body))),
            ("Cache-Control", "no-store"),
            ("Pragma", "no-cache"),
            ("X-Content-Type-Options", "nosniff"),
        ])
        return [body]

    def __call__(self, environ, start_response):
        try:
            tenant_id = self.authenticator.authenticate(environ)
            method = str(environ.get("REQUEST_METHOD", "GET")).upper()
            path = str(environ.get("PATH_INFO", "/"))
            if method == "GET" and path == "/v1/tenant/contracts":
                return self._respond(start_response, "200 OK", {
                    "ok": True, "tenant_id": tenant_id,
                    "contracts": self.authority.list_contracts(tenant_id=tenant_id),
                })
            if method == "GET" and path == "/v1/tenant/usage":
                query = parse_qs(str(environ.get("QUERY_STRING", "")), keep_blank_values=True)
                raw_limit = query.get("limit", ["100"])[0]
                try:
                    limit = int(raw_limit)
                except (TypeError, ValueError) as exc:
                    raise TenantAPIError("usage_limit_invalid") from exc
                return self._respond(start_response, "200 OK", {
                    "ok": True, "tenant_id": tenant_id,
                    "usage": self.authority.usage_records(tenant_id, limit=limit),
                })
            if method == "POST" and path == "/v1/tenant/infer":
                body = self._read_body(environ)
                allowed = {
                    "request_id", "model_id", "prompt", "max_output_tokens",
                    "temperature", "deadline_at",
                }
                if "tenant_id" in body or not set(body).issubset(allowed):
                    raise TenantAPIError("request_fields_invalid")
                required = {"request_id", "model_id", "prompt"}
                if not required.issubset(body):
                    raise TenantAPIError("required_request_field_missing")
                result = self.model_service.infer(
                    tenant_id,
                    body["request_id"],
                    body["model_id"],
                    body["prompt"],
                    max_output_tokens=body.get("max_output_tokens", 512),
                    temperature=body.get("temperature", 0.2),
                    deadline_at=body.get("deadline_at"),
                )
                return self._respond(start_response, "200 OK", {"ok": True, **result})
            raise TenantAPIError("route_not_found")
        except Exception as exc:
            status, code = self._status_for_error(exc)
            return self._respond(start_response, status, {"ok": False, "error": code})
