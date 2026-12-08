"""SHA-256d end-of-block layout and input bit-flip diagnostic.

This audit is diagnostic only. It does not alter consensus bytes, invert SHA-256,
or prove resistance to hardware faults. It checks the expected SHA-256 padding
layout and measures output Hamming distances for every single-bit mutation of
one serialized 80-byte header.
"""
from __future__ import annotations

import hashlib

from src.mining.sha256d import (
    HEADER_SIZE,
    double_sha256,
    serialize_header_with_nonce,
)


def sha256_padding_layout(message_length_bytes: int) -> dict:
    if isinstance(message_length_bytes, bool) or not isinstance(message_length_bytes, int):
        raise TypeError("message_length_bytes must be an integer")
    if message_length_bytes < 0 or message_length_bytes > ((1 << 61) - 1):
        raise ValueError("message_length_bytes must fit the SHA-256 64-bit bit-length field")
    bit_length = message_length_bytes * 8
    zero_padding_bytes = (56 - ((message_length_bytes + 1) % 64)) % 64
    padded_length = message_length_bytes + 1 + zero_padding_bytes + 8
    if padded_length % 64:
        raise AssertionError("internal SHA-256 padding layout is not block aligned")
    return {
        "message_length_bytes": message_length_bytes,
        "message_bit_length": bit_length,
        "zero_padding_bytes": zero_padding_bytes,
        "padded_length_bytes": padded_length,
        "compression_blocks": padded_length // 64,
        "length_field_hex": bit_length.to_bytes(8, "big").hex(),
    }


def audit_sha256d_end_of_block_bitflips(header: bytes, nonce: int) -> dict:
    """Audit an 80-byte header plus nonce serialization using 640 bit flips."""
    message = serialize_header_with_nonce(header, nonce)
    if len(message) != HEADER_SIZE:
        raise AssertionError("serialized header length changed unexpectedly")

    first_pass = sha256_padding_layout(len(message))
    second_pass = sha256_padding_layout(32)
    padded_first = message + b"\x80" + bytes(first_pass["zero_padding_bytes"]) + (len(message) * 8).to_bytes(8, "big")
    inner_digest = hashlib.sha256(message).digest()
    padded_second = inner_digest + b"\x80" + bytes(second_pass["zero_padding_bytes"]) + (len(inner_digest) * 8).to_bytes(8, "big")
    padding_valid = (
        len(padded_first) == first_pass["padded_length_bytes"]
        and len(padded_first) % 64 == 0
        and padded_first[-8:].hex() == first_pass["length_field_hex"]
        and len(padded_second) == second_pass["padded_length_bytes"]
        and len(padded_second) % 64 == 0
        and padded_second[-8:].hex() == second_pass["length_field_hex"]
    )

    baseline = double_sha256(message)
    baseline_int = int.from_bytes(baseline, "big")
    distances: list[int] = []
    unchanged = 0
    for bit_index in range(len(message) * 8):
        mutated = bytearray(message)
        mutated[bit_index // 8] ^= 1 << (bit_index % 8)
        digest = double_sha256(bytes(mutated))
        if digest == baseline:
            unchanged += 1
        distances.append((int.from_bytes(digest, "big") ^ baseline_int).bit_count())

    return {
        "schema": "CRYPTIC-SHA256D-BITFLIP-AUDIT/1",
        "nonce": nonce,
        "serialized_header_bytes": len(message),
        "baseline_sha256d": baseline.hex(),
        "input_bits_tested": len(message) * 8,
        "changed_digest_count": len(distances) - unchanged,
        "unchanged_digest_count": unchanged,
        "output_hamming_distance_min": min(distances) if distances else 0,
        "output_hamming_distance_max": max(distances) if distances else 0,
        "output_hamming_distance_mean": (sum(distances) / len(distances)) if distances else 0.0,
        "first_sha256_pass": first_pass,
        "second_sha256_pass": second_pass,
        "total_compression_blocks": first_pass["compression_blocks"] + second_pass["compression_blocks"],
        "padding_layout_valid": padding_valid,
        "diagnostic_only": True,
    }
