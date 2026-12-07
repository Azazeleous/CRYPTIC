"""Offline, read-only OSMOSIS source lineage and insight-card engine."""
from __future__ import annotations
import hashlib
import json
import re
from typing import Any, Mapping, Sequence

SCHEMA_CARD = "cryptic.osmosis.insight-card.v1"
SCHEMA_BUNDLE = "cryptic.osmosis.bundle.v1"
MAX_SOURCES = 40
MAX_SOURCE_BYTES = 1_048_576
MAX_SNIPPET_CHARS = 32_000

_PRIVATE_KEY = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", re.I)
_SECRET = re.compile(r"""(?ix)(?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|password|secret)\s*[:=]\s*["'](?!your[_-]|example|placeholder|<|changeme|replace[_-])[A-Za-z0-9_./+=-]{16,}["']""")
_SYMBOLS = (
    re.compile(r"\b(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)"),
    re.compile(r"\b(?:export\s+)?class\s+([A-Za-z_$][\w$]*)"),
    re.compile(r"\b(?:export\s+)?(?:interface|type|const|let|var)\s+([A-Za-z_$][\w$]*)"),
    re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)", re.M),
    re.compile(r"^\s*class\s+([A-Za-z_]\w*)", re.M),
)
_SCHEMA = re.compile(r"\b(?:cryptic|ae|gaia)\.[a-z0-9_.-]+\.v\d+(?:\.\d+)?", re.I)
_ROUTE = re.compile(r"""["'](\/api\/[A-Za-z0-9_/:.-]+)["']""")
_FINDINGS = (
    (re.compile(r"\beval\s*\(|\bnew\s+Function\s*\(", re.I), "dynamic-code-execution", "Review dynamic code execution."),
    (re.compile(r"\binnerHTML\b|dangerouslySetInnerHTML", re.I), "html-injection-surface", "Review HTML insertion and escaping."),
    (re.compile(r"child_process|execSync|subprocess\.(run|Popen|call)", re.I), "shell-execution-surface", "Review process invocation and isolation."),
    (re.compile(r"\bfetch\s*\(|axios\.|requests\.(get|post|put|delete)", re.I), "network-egress-surface", "Review destination allowlists and data minimization."),
)

class OsmosisError(ValueError):
    """Invalid source or bundle; sensitive source material is never echoed."""

def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")

def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def _text(value: Any, field: str, limit: int = 2048) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise OsmosisError(field + "_must_be_text")
    value = value.strip()
    if len(value) > limit:
        raise OsmosisError(field + "_too_long")
    return value

def _language(path: str) -> str:
    ext = path.rsplit(".", 1)[-1].lower() if "." in path else ""
    return {"py":"python","pyi":"python","ts":"typescript","tsx":"tsx","js":"javascript","jsx":"jsx","mjs":"javascript","go":"go","rs":"rust","c":"c","h":"c","cpp":"cpp","hpp":"cpp","java":"java","json":"json","yaml":"yaml","yml":"yaml","toml":"toml","sql":"sql","html":"html","css":"css","md":"markdown","txt":"text"}.get(ext, "text")

def _extract(content: str, patterns: tuple[re.Pattern[str], ...]) -> list[str]:
    values: set[str] = set()
    for pattern in patterns:
        for match in pattern.finditer(content):
            values.add(match.group(1) if match.lastindex else match.group(0))
    return sorted(values)[:500]

def build_bundle(sources: Sequence[Mapping[str, Any]], *, created_at: str = "unspecified") -> dict[str, Any]:
    """Build an integrity-checkable bundle from explicitly supplied source text."""
    if not isinstance(sources, Sequence) or isinstance(sources, (str, bytes)) or not 1 <= len(sources) <= MAX_SOURCES:
        raise OsmosisError("source_count_out_of_bounds")
    created_at = _text(created_at, "created_at", 128) or "unspecified"
    source_rows: list[dict[str, Any]] = []
    cards: list[dict[str, Any]] = []
    for source in sources:
        if not isinstance(source, Mapping):
            raise OsmosisError("source_must_be_an_object")
        path = _text(source.get("path"), "path")
        if not path:
            raise OsmosisError("path_required")
        content = source.get("content")
        if not isinstance(content, str):
            raise OsmosisError("content_must_be_text")
        raw = content.encode("utf-8")
        if not raw or len(raw) > MAX_SOURCE_BYTES:
            raise OsmosisError("source_size_out_of_bounds")
        if _PRIVATE_KEY.search(content) or _SECRET.search(content):
            raise OsmosisError("sensitive_content_rejected")
        repository = _text(source.get("repository"), "repository", 256)
        ref = _text(source.get("ref"), "ref", 256)
        source_url = _text(source.get("source_url"), "source_url", 2048)
        digest = _sha(raw)
        source_id = _text(source.get("source_id"), "source_id", 256) or _sha((repository + "|" + ref + "|" + path + "|" + digest).encode())[:24]
        source_row = {
            "source_id": source_id, "repository": repository, "ref": ref,
            "path": path, "source_url": source_url,
            "retrieved_at": _text(source.get("retrieved_at"), "retrieved_at", 128) or created_at,
            "content_sha256": digest, "evidence_status": "observed",
        }
        source_rows.append(source_row)
        language = _language(path)
        symbols = _extract(content, _SYMBOLS)
        schemas = _extract(content, (_SCHEMA,))
        routes = _extract(content, (_ROUTE,))
        findings = [{"code": code, "severity": "review", "note": note} for pattern, code, note in _FINDINGS if pattern.search(content)]
        card_id = _sha(_canonical({"schema": SCHEMA_CARD, "source_id": source_id, "path": path, "content_sha256": digest}))
        cards.append({
            "schema": SCHEMA_CARD, "card_id": card_id, "title": path.rsplit("/", 1)[-1],
            "kind": "document" if language in ("text", "markdown", "json", "yaml", "toml") else "code",
            "language": language, "status": "observed", "verification_status": "not_verified",
            "execution_policy": "disabled_until_reviewed", "source": source_row,
            "content_sha256": digest, "symbols": symbols, "schema_refs": schemas,
            "api_routes": routes, "snippet": content[:MAX_SNIPPET_CHARS],
            "snippet_truncated": len(content) > MAX_SNIPPET_CHARS, "findings": findings,
            "optimization_context": [
                "Preserve the source implementation; propose additive changes only.",
                "Cite the exact evidence path and digest for every recommendation.",
                "Do not execute this snippet or treat observation as verification.",
            ],
        })
    groups: dict[tuple[str, str], set[str]] = {}
    for card in cards:
        for relation, values in (("symbol", card["symbols"]), ("schema", card["schema_refs"]), ("api_route", card["api_routes"])):
            for value in values:
                groups.setdefault((relation, value), set()).add(card["card_id"])
    edges = []
    for (relation, value), ids in sorted(groups.items()):
        if len(ids) < 2:
            continue
        ordered = sorted(ids)
        material = {"schema":"cryptic.osmosis.commonality-edge.v1","relation":relation,"value":value,"card_ids":ordered}
        edges.append({**material, "edge_id":_sha(_canonical(material)), "status":"candidate_relationship"})
    bundle = {
        "schema": SCHEMA_BUNDLE, "version":"0.1.0-beta.1", "created_at":created_at,
        "source_count":len(source_rows), "card_count":len(cards), "edge_count":len(edges),
        "sources":source_rows, "cards":cards, "edges":edges,
        "policy":{"read_only_ingestion":True,"snippet_execution":False,"external_payment_actions":False,"verification_required_before_promotion":True},
    }
    bundle["bundle_sha256"] = _sha(_canonical(bundle))
    return bundle

def cards_from_discovery_batch(batch: Mapping[str, Any], *, created_at: str = "unspecified") -> dict[str, Any]:
    """Bridge content-bearing UniversalMiningEngine observations into OSMOSIS."""
    if not isinstance(batch, Mapping) or not isinstance(batch.get("records"), list):
        raise OsmosisError("discovery_batch_invalid")
    sources = []
    for record in batch["records"]:
        if not isinstance(record, Mapping) or not isinstance(record.get("payload"), Mapping):
            continue
        payload = record["payload"]
        if not isinstance(payload.get("content"), str):
            continue
        sources.append({
            "source_id":record.get("observation_id",""),
            "repository":payload.get("repository_full_name",""), "ref":payload.get("ref",""),
            "path":payload.get("path",payload.get("name","discovery-source.txt")),
            "source_url":payload.get("source_url",""), "retrieved_at":str(record.get("observed_at","")),
            "content":payload["content"],
        })
    if not sources:
        raise OsmosisError("discovery_batch_contains_no_source_content")
    return build_bundle(sources, created_at=created_at)

def verify_bundle(bundle: Mapping[str, Any]) -> bool:
    """Check bundle integrity; a digest is not a signature or issuer identity."""
    if not isinstance(bundle, Mapping) or bundle.get("schema") != SCHEMA_BUNDLE:
        return False
    supplied = bundle.get("bundle_sha256")
    if not isinstance(supplied, str) or not re.fullmatch(r"[0-9a-f]{64}", supplied):
        return False
    unsigned = dict(bundle)
    unsigned.pop("bundle_sha256", None)
    try:
        return _sha(_canonical(unsigned)) == supplied
    except (TypeError, ValueError):
        return False
