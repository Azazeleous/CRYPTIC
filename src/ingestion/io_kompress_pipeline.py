"""Bounded, chunk-authenticated I/O-KOMPRESS stream receiver.

Frame v1 uses independently compressed zlib chunks. Every chunk carries its
uncompressed length and SHA-256, followed by a whole-stream SHA-256 footer.
The frame is corruption-detecting, not an authenticated transport: use the
repository's signed provenance/capability boundary for hostile networks.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import struct
import sys
import time
import zlib
from dataclasses import asdict, dataclass
from typing import BinaryIO

MAGIC = b"IKC2"
END_MAGIC = b"IKE1"
VERSION = 1
CODEC_DEFLATE = 1
FRAME_HEADER = struct.Struct(">4sBBI")
CHUNK_HEADER = struct.Struct(">II32s")
FOOTER_SIZE = 4 + 32
DEFAULT_CHUNK_BYTES = 8 * 1024 * 1024
MAX_CHUNK_BYTES = 8 * 1024 * 1024
DEFAULT_MAX_OUTPUT_BYTES = 1024 * 1024 * 1024
DEFAULT_MAX_COMPRESSED_CHUNK = MAX_CHUNK_BYTES + 65536


class IOKompressError(ValueError):
    """Malformed, oversized, or integrity-invalid I/O-KOMPRESS frame."""


def validate_digest_format(value: str) -> dict[str, object]:
    """Classify MD5 (32 hex) and SHA-256 (64 hex) strings by format only."""
    if not isinstance(value, str):
        value = ""
    is_md5 = len(value) == 32 and all(c in "0123456789abcdefABCDEF" for c in value)
    is_sha256 = len(value) == 64 and all(c in "0123456789abcdefABCDEF" for c in value)
    kind = "MD5" if is_md5 else "SHA256" if is_sha256 else "UNKNOWN_INVALID"
    return {
        "digest": value,
        "length": len(value),
        "is_md5_compliant": is_md5,
        "is_sha256_compliant": is_sha256,
        "format_valid": is_md5 or is_sha256,
        "type": kind,
        "security_role": "legacy_identifier_only" if is_md5 else (
            "content_integrity_digest" if is_sha256 else "none"
        ),
    }


def _new_md5():
    try:
        return hashlib.md5(usedforsecurity=False)
    except TypeError:
        return hashlib.md5()


def _read_exact(stream: BinaryIO, length: int, label: str) -> bytes:
    parts = bytearray()
    while len(parts) < length:
        block = stream.read(length - len(parts))
        if not block:
            raise IOKompressError(f"truncated_{label}")
        parts.extend(block)
    return bytes(parts)


def _write_all(sink: BinaryIO | None, payload: bytes) -> None:
    if sink is not None and payload:
        written = sink.write(payload)
        if written is not None and written != len(payload):
            raise IOKompressError("short_output_write")


@dataclass(frozen=True)
class ChunkReceipt:
    index: int
    uncompressed_bytes: int
    compressed_bytes: int
    sha256: str


def receive_frame(
    source: BinaryIO,
    sink: BinaryIO | None = None,
    *,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
    max_chunk_bytes: int = MAX_CHUNK_BYTES,
    max_compressed_chunk_bytes: int = DEFAULT_MAX_COMPRESSED_CHUNK,
    expected_sha256: str | None = None,
) -> dict[str, object]:
    """Read and verify one bounded I/O-KOMPRESS frame from a binary stream."""
    for name, value in (
        ("max_output_bytes", max_output_bytes),
        ("max_chunk_bytes", max_chunk_bytes),
        ("max_compressed_chunk_bytes", max_compressed_chunk_bytes),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise IOKompressError(f"{name}_must_be_positive_integer")
    if max_chunk_bytes > MAX_CHUNK_BYTES:
        raise IOKompressError("max_chunk_bytes_exceeds_protocol_limit")
    if expected_sha256 is not None:
        if not validate_digest_format(expected_sha256)["is_sha256_compliant"]:
            raise IOKompressError("expected_sha256_format_invalid")
        expected_sha256 = expected_sha256.lower()

    started = time.perf_counter()
    header = _read_exact(source, FRAME_HEADER.size, "frame_header")
    magic, version, codec, declared_chunk_bytes = FRAME_HEADER.unpack(header)
    if magic != MAGIC:
        raise IOKompressError("frame_magic_invalid")
    if version != VERSION:
        raise IOKompressError("frame_version_unsupported")
    if codec != CODEC_DEFLATE:
        raise IOKompressError("frame_codec_unsupported")
    if not 1 <= declared_chunk_bytes <= max_chunk_bytes:
        raise IOKompressError("frame_chunk_size_out_of_bounds")

    overall_sha = hashlib.sha256()
    overall_md5 = _new_md5()
    chunks: list[ChunkReceipt] = []
    total_uncompressed = 0
    total_compressed = FRAME_HEADER.size

    while True:
        record = _read_exact(source, CHUNK_HEADER.size, "chunk_header")
        uncompressed_len, compressed_len, expected_chunk_sha = CHUNK_HEADER.unpack(record)
        total_compressed += CHUNK_HEADER.size

        if uncompressed_len == 0 and compressed_len == 0:
            if expected_chunk_sha != b"\x00" * 32:
                raise IOKompressError("terminator_digest_must_be_zero")
            break
        if uncompressed_len == 0 or compressed_len == 0:
            raise IOKompressError("chunk_lengths_must_both_be_nonzero")
        if uncompressed_len > declared_chunk_bytes:
            raise IOKompressError("chunk_uncompressed_length_exceeds_frame_limit")
        if compressed_len > max_compressed_chunk_bytes:
            raise IOKompressError("chunk_compressed_length_exceeds_limit")
        if total_uncompressed + uncompressed_len > max_output_bytes:
            raise IOKompressError("frame_output_limit_exceeded")

        compressed = _read_exact(source, compressed_len, "chunk_payload")
        total_compressed += compressed_len
        decoder = zlib.decompressobj(wbits=zlib.MAX_WBITS)
        try:
            output = decoder.decompress(compressed, uncompressed_len + 1)
            if decoder.unconsumed_tail:
                raise IOKompressError("chunk_decompression_exceeds_declared_length")
            tail = decoder.flush()
            output += tail
        except zlib.error as exc:
            raise IOKompressError("chunk_deflate_invalid") from exc

        if not decoder.eof:
            raise IOKompressError("chunk_deflate_truncated")
        if decoder.unused_data:
            raise IOKompressError("chunk_deflate_trailing_data")
        if len(output) != uncompressed_len:
            raise IOKompressError("chunk_uncompressed_length_mismatch")

        actual_chunk_sha = hashlib.sha256(output).digest()
        if not hmac.compare_digest(actual_chunk_sha, expected_chunk_sha):
            raise IOKompressError("chunk_sha256_mismatch")

        overall_sha.update(output)
        overall_md5.update(output)
        _write_all(sink, output)
        total_uncompressed += len(output)
        chunks.append(
            ChunkReceipt(
                index=len(chunks),
                uncompressed_bytes=len(output),
                compressed_bytes=compressed_len,
                sha256=actual_chunk_sha.hex(),
            )
        )

    footer = _read_exact(source, FOOTER_SIZE, "stream_footer")
    footer_magic, expected_stream_sha = footer[:4], footer[4:]
    if footer_magic != END_MAGIC:
        raise IOKompressError("stream_footer_magic_invalid")
    actual_stream_sha = overall_sha.digest()
    if not hmac.compare_digest(actual_stream_sha, expected_stream_sha):
        raise IOKompressError("stream_sha256_mismatch")
    if expected_sha256 is not None and not hmac.compare_digest(
        actual_stream_sha.hex(), expected_sha256
    ):
        raise IOKompressError("external_expected_sha256_mismatch")
    if source.read(1):
        raise IOKompressError("trailing_frame_bytes")

    elapsed = max(time.perf_counter() - started, 1e-12)
    sha_hex = actual_stream_sha.hex()
    md5_hex = overall_md5.hexdigest()
    compressed_payload_bytes = sum(x.compressed_bytes for x in chunks)
    ratio = compressed_payload_bytes / total_uncompressed if total_uncompressed else None
    stable_receipt = {
        "schema": "CRYPTIC-IO-KOMPRESS-RECEIPT/1",
        "codec": "zlib-deflate",
        "chunk_bytes": declared_chunk_bytes,
        "compressed_payload_bytes": compressed_payload_bytes,
        "uncompressed_bytes": total_uncompressed,
        "sha256": sha_hex,
        "md5_legacy_identifier": md5_hex,
        "chunk_count": len(chunks),
        "sha256_digest_operations": len(chunks) + 1,
        "md5_digest_operations": 1,
        "chunks": [asdict(x) for x in chunks],
        "integrity_verified": True,
        "integrity_basis": "per_chunk_sha256_plus_stream_footer_sha256",
        "transport_authentication": "not_provided_by_frame",
    }
    receipt_sha = hashlib.sha256(
        json.dumps(stable_receipt, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    ).hexdigest()
    return {
        **stable_receipt,
        "receipt_sha256": receipt_sha,
        "digest_format": {
            "sha256": validate_digest_format(sha_hex),
            "md5": validate_digest_format(md5_hex),
        },
        "compression_ratio_payload": ratio,
        "elapsed_ms": elapsed * 1000.0,
        "uncompressed_bytes_per_second": total_uncompressed / elapsed,
        "sha256_digest_operations_per_second": (len(chunks) + 1) / elapsed,
        "compressed_frame_bytes": total_compressed + FOOTER_SIZE,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Bounded CRYPTIC I/O-KOMPRESS frame receiver")
    parser.add_argument("--max-output-bytes", type=int, default=DEFAULT_MAX_OUTPUT_BYTES)
    parser.add_argument("--expected-sha256")
    args = parser.parse_args(argv)
    try:
        receipt = receive_frame(
            sys.stdin.buffer,
            None,
            max_output_bytes=args.max_output_bytes,
            expected_sha256=args.expected_sha256,
        )
        sys.stdout.write(json.dumps(receipt, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n")
        return 0
    except (IOKompressError, OSError, ValueError) as exc:
        sys.stderr.write(json.dumps({"status": "rejected", "reason": str(exc)}, sort_keys=True) + "\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())