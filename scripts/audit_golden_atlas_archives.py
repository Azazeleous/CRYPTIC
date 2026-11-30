#!/usr/bin/env python3
"""Inventory Golden Atlas ZIPs without extracting or executing their contents."""
from __future__ import annotations
import argparse, hashlib, json, lzma, math, os, re, stat, sys, unicodedata, zipfile, zlib
from collections import defaultdict
from pathlib import Path, PurePosixPath
from typing import Iterable

MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_ENTRIES_PER_ARCHIVE = 10_000
MAX_ENTRY_BYTES = 128 * 1024 * 1024
MAX_TOTAL_UNCOMPRESSED_BYTES = 1024 * 1024 * 1024
MAX_COMPRESSION_RATIO = 1000.0
MAX_PATH_LENGTH = 1024
CHUNK_BYTES = 1024 * 1024
SENSITIVE_NAME = re.compile(r"(^|/)\.env($|\.)|(^|/)(secrets?|credentials?|private)(/|$)|(^|/)id_rsa($|\.)|\.pem$|\.p12$|\.pfx$|\.key$|password|token", re.I)


class ArchiveAuditError(ValueError):
    pass


def validate_member_path(name: str) -> str:
    if not isinstance(name, str) or not name or len(name) > MAX_PATH_LENGTH:
        raise ArchiveAuditError("member path is empty, invalid, or too long")
    if "\x00" in name or "\\" in name or name.startswith("/"):
        raise ArchiveAuditError("absolute, NUL, or backslash path rejected: " + repr(name))
    path = PurePosixPath(name)
    if path.is_absolute() or any(part in ("", ".", "..") for part in path.parts):
        raise ArchiveAuditError("non-canonical or traversal path rejected: " + repr(name))
    if path.parts and re.match(r"^[A-Za-z]:", path.parts[0]):
        raise ArchiveAuditError("Windows drive path rejected: " + repr(name))
    normalized = unicodedata.normalize("NFC", path.as_posix())
    if normalized != name:
        raise ArchiveAuditError("non-NFC path rejected: " + repr(name))
    return normalized


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(CHUNK_BYTES), b""):
            digest.update(chunk)
    return digest.hexdigest()


def inspect_archive(path: Path) -> dict:
    if not path.is_file():
        raise ArchiveAuditError("archive does not exist: " + str(path))
    archive_bytes = path.stat().st_size
    if archive_bytes > MAX_ARCHIVE_BYTES:
        raise ArchiveAuditError("archive exceeds configured compressed-size limit: " + str(path))
    archive_sha = sha256_file(path)
    entries = []
    seen_paths = set()
    seen_casefold = set()
    total_uncompressed = 0
    sensitive_paths = []
    try:
        with zipfile.ZipFile(path, "r") as archive:
            infos = archive.infolist()
            if len(infos) > MAX_ENTRIES_PER_ARCHIVE:
                raise ArchiveAuditError("archive contains too many entries: " + str(path))
            for info in infos:
                raw_name = info.filename
                check_name = raw_name[:-1] if info.is_dir() and raw_name.endswith("/") else raw_name
                member_path = validate_member_path(check_name)
                mode = (info.external_attr >> 16) & 0xFFFF
                if stat.S_ISLNK(mode):
                    raise ArchiveAuditError("symbolic-link member rejected: " + member_path)
                if info.is_dir():
                    continue
                folded = member_path.casefold()
                if member_path in seen_paths or folded in seen_casefold:
                    raise ArchiveAuditError("duplicate or case-colliding path: " + member_path)
                seen_paths.add(member_path)
                seen_casefold.add(folded)
                if info.flag_bits & 0x1:
                    raise ArchiveAuditError("encrypted member rejected: " + member_path)
                if info.file_size < 0 or info.file_size > MAX_ENTRY_BYTES:
                    raise ArchiveAuditError("member exceeds configured size limit: " + member_path)
                total_uncompressed += info.file_size
                if total_uncompressed > MAX_TOTAL_UNCOMPRESSED_BYTES:
                    raise ArchiveAuditError("archive exceeds total uncompressed-size limit: " + str(path))
                ratio = (info.file_size / info.compress_size) if info.compress_size else (math.inf if info.file_size else 1.0)
                if ratio > MAX_COMPRESSION_RATIO:
                    raise ArchiveAuditError("member compression ratio exceeds limit: " + member_path)
                digest = hashlib.sha256()
                actual_size = 0
                with archive.open(info, "r") as member:
                    while True:
                        chunk = member.read(CHUNK_BYTES)
                        if not chunk:
                            break
                        actual_size += len(chunk)
                        if actual_size > MAX_ENTRY_BYTES:
                            raise ArchiveAuditError("streamed member exceeds configured size limit: " + member_path)
                        digest.update(chunk)
                if actual_size != info.file_size:
                    raise ArchiveAuditError("member size mismatch: " + member_path)
                entry_sha = digest.hexdigest()
                sensitive = bool(SENSITIVE_NAME.search(member_path))
                if sensitive:
                    sensitive_paths.append(member_path)
                entries.append({
                    "path": member_path, "bytes": actual_size,
                    "compressed_bytes": info.compress_size, "crc32": f"{info.CRC:08x}",
                    "sha256": entry_sha, "extension": PurePosixPath(member_path).suffix.lower(),
                    "sensitive_name_review": sensitive,
                })
    except (zipfile.BadZipFile, zipfile.LargeZipFile, RuntimeError, OSError, EOFError, NotImplementedError, zlib.error, lzma.LZMAError) as exc:
        raise ArchiveAuditError("invalid or unreadable ZIP " + str(path) + ": " + str(exc)) from exc
    entries.sort(key=lambda item: item["path"])
    content_manifest = [
        {"path": entry["path"], "bytes": entry["bytes"], "sha256": entry["sha256"]}
        for entry in entries
    ]
    content_manifest_canonical = json.dumps(
        content_manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return {
        "archive": path.name, "archive_bytes": archive_bytes, "archive_sha256": archive_sha,
        "content_manifest_sha256": hashlib.sha256(content_manifest_canonical).hexdigest(),
        "entry_count": len(entries), "total_uncompressed_bytes": total_uncompressed,
        "sensitive_name_paths": sensitive_paths, "entries": entries,
    }


def audit_archives(paths: Iterable[Path]) -> dict:
    archives = [inspect_archive(Path(path)) for path in paths]
    if not archives:
        raise ArchiveAuditError("no archives supplied")
    content_locations = defaultdict(list)
    path_locations = defaultdict(list)
    archive_hash_locations = defaultdict(list)
    content_manifest_locations = defaultdict(list)
    total_files = 0
    total_bytes = 0
    for archive in archives:
        archive_hash_locations[archive["archive_sha256"]].append(archive["archive"])
        content_manifest_locations[archive["content_manifest_sha256"]].append(archive["archive"])
        total_files += archive["entry_count"]
        total_bytes += archive["total_uncompressed_bytes"]
        for entry in archive["entries"]:
            content_locations[entry["sha256"]].append({
                "archive": archive["archive"], "path": entry["path"], "bytes": entry["bytes"]
            })
            path_locations[entry["path"].casefold()].append({
                "archive": archive["archive"], "path": entry["path"], "sha256": entry["sha256"]
            })
    duplicate_content = [
        {"sha256": digest, "locations": locations}
        for digest, locations in sorted(content_locations.items()) if len(locations) > 1
    ]
    duplicate_archives = [
        {"sha256": digest, "archives": sorted(names)}
        for digest, names in sorted(archive_hash_locations.items()) if len(names) > 1
    ]
    repeated_paths = [
        {"normalized_path": folded, "locations": locations}
        for folded, locations in sorted(path_locations.items()) if len(locations) > 1
    ]
    conflicting_paths = [
        item for item in repeated_paths
        if len({location["sha256"] for location in item["locations"]}) > 1
    ]
    identical_content_manifests = [
        {"content_manifest_sha256": digest, "archives": sorted(names)}
        for digest, names in sorted(content_manifest_locations.items()) if len(names) > 1
    ]
    payload = {
        "schema": "CRYPTIC-GOLDEN-ATLAS-ARCHIVE-MANIFEST/1",
        "archives": archives,
        "summary": {
            "archive_count": len(archives), "file_entry_count": total_files,
            "total_uncompressed_bytes": total_bytes,
            "unique_content_hash_count": len(content_locations),
            "redundant_content_entry_count": total_files - len(content_locations),
            "duplicate_content_group_count": len(duplicate_content),
            "duplicate_archive_group_count": len(duplicate_archives),
            "identical_content_manifest_group_count": len(identical_content_manifests),
            "repeated_path_group_count": len(repeated_paths),
            "conflicting_path_group_count": len(conflicting_paths),
            "sensitive_name_entry_count": sum(len(a["sensitive_name_paths"]) for a in archives),
        },
        "duplicate_content_groups": duplicate_content,
        "duplicate_archive_groups": duplicate_archives,
        "identical_content_manifest_groups": identical_content_manifests,
        "repeated_paths_across_archives": repeated_paths,
        "conflicting_path_groups": conflicting_paths,
        "execution_policy": "metadata-and-hash-only; no extraction; no code execution",
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    payload["manifest_sha256"] = hashlib.sha256(canonical).hexdigest()
    return payload


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archives", nargs="+", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        report = audit_archives(args.archives)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        temporary = args.output.with_suffix(args.output.suffix + ".tmp")
        temporary.write_text(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(temporary, args.output)
        print(json.dumps(report["summary"], sort_keys=True))
        print("manifest_sha256=" + report["manifest_sha256"])
        if report["summary"]["sensitive_name_entry_count"]:
            print("WARNING: sensitive-looking paths require operator review", file=sys.stderr)
        return 0
    except (ArchiveAuditError, OSError, ValueError) as exc:
        print("ARCHIVE_AUDIT_FAILED: " + str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
