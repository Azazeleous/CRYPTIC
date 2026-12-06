"""Bitcoin SHA-256d header receipts and historical Block 170 fixture.

Bitcoin proof bytes remain the canonical 80-byte block header. This module is
independent of the four-lane and HCCGN proof profiles.
"""
from __future__ import annotations

import hashlib
import json
import struct
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Iterable

HEADER_SIZE = 80
UINT32_MAX = (1 << 32) - 1
UINT256_MAX = (1 << 256) - 1


class BitcoinReceiptError(ValueError):
    pass


def double_sha256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(bytes(data)).digest()).digest()


def compact_to_target(bits: int, *, require_canonical: bool = True) -> int:
    if isinstance(bits, bool) or not isinstance(bits, int) or not 0 <= bits <= UINT32_MAX:
        raise BitcoinReceiptError("compact_bits_must_be_uint32")
    size = bits >> 24
    word = bits & 0x007fffff
    negative = word != 0 and bool(bits & 0x00800000)
    overflow = word != 0 and (size > 34 or (word > 0xff and size > 33) or (word > 0xffff and size > 32))
    if negative:
        raise BitcoinReceiptError("compact_target_negative")
    if overflow:
        raise BitcoinReceiptError("compact_target_overflow")
    if word == 0:
        raise BitcoinReceiptError("compact_target_zero")
    target = word >> (8 * (3 - size)) if size <= 3 else word << (8 * (size - 3))
    if target <= 0 or target > UINT256_MAX:
        raise BitcoinReceiptError("compact_target_out_of_range")
    if require_canonical and target_to_compact(target) != bits:
        raise BitcoinReceiptError("compact_target_noncanonical")
    return target


def target_to_compact(target: int) -> int:
    if isinstance(target, bool) or not isinstance(target, int) or not 0 < target <= UINT256_MAX:
        raise BitcoinReceiptError("target_out_of_range")
    size = (target.bit_length() + 7) // 8
    compact = target << (8 * (3 - size)) if size <= 3 else target >> (8 * (size - 3))
    compact &= 0x00ffffff
    if compact & 0x00800000:
        compact >>= 8
        size += 1
    return (size << 24) | compact


def serialize_header(version: int, previous_hash: str, merkle_root: str,
                     timestamp: int, bits: int, nonce: int) -> bytes:
    for name, value in (("version", version), ("timestamp", timestamp), ("nonce", nonce)):
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= UINT32_MAX:
            raise BitcoinReceiptError(f"{name}_must_be_uint32")
    def hash_field(name: str, value: str) -> bytes:
        if not isinstance(value, str) or len(value) != 64:
            raise BitcoinReceiptError(f"{name}_must_be_64_hex_chars")
        try:
            return bytes.fromhex(value)[::-1]
        except ValueError as exc:
            raise BitcoinReceiptError(f"{name}_invalid_hex") from exc
    if isinstance(bits, bool) or not isinstance(bits, int) or not 0 <= bits <= UINT32_MAX:
        raise BitcoinReceiptError("bits_must_be_uint32")
    header = (struct.pack("<I", version) + hash_field("previous_hash", previous_hash)
              + hash_field("merkle_root", merkle_root) + struct.pack("<III", timestamp, bits, nonce))
    if len(header) != HEADER_SIZE:
        raise BitcoinReceiptError("serialized_header_not_80_bytes")
    return header


def merkle_root(txids_display_order: Iterable[str]) -> str:
    txids = list(txids_display_order)
    if not txids:
        raise BitcoinReceiptError("merkle_tree_requires_transactions")
    level = []
    for txid in txids:
        if not isinstance(txid, str) or len(txid) != 64:
            raise BitcoinReceiptError("txid_must_be_64_hex_chars")
        try:
            level.append(bytes.fromhex(txid)[::-1])
        except ValueError as exc:
            raise BitcoinReceiptError("txid_invalid_hex") from exc
    while len(level) > 1:
        if len(level) & 1:
            level.append(level[-1])
        level = [double_sha256(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0][::-1].hex()


def parse_coinbase_extranonce(script_sig: bytes) -> bytes:
    """Return pushed bytes after the initial script-number pushes, if present.

    This generic parser returns the concatenated payload of data pushes; callers
    interpret coinbase-specific height/extraNonce conventions separately.
    """
    script = bytes(script_sig)
    out = bytearray()
    i = 0
    while i < len(script):
        opcode = script[i]
        i += 1
        if opcode == 0:
            continue
        if 1 <= opcode <= 75:
            size = opcode
        elif opcode == 76:
            if i >= len(script): raise BitcoinReceiptError("truncated_pushdata1")
            size = script[i]; i += 1
        elif opcode == 77:
            if i + 2 > len(script): raise BitcoinReceiptError("truncated_pushdata2")
            size = int.from_bytes(script[i:i+2], "little"); i += 2
        elif opcode == 78:
            if i + 4 > len(script): raise BitcoinReceiptError("truncated_pushdata4")
            size = int.from_bytes(script[i:i+4], "little"); i += 4
        else:
            continue
        if i + size > len(script):
            raise BitcoinReceiptError("pushdata_exceeds_script")
        out.extend(script[i:i+size])
        i += size
    return bytes(out)


@dataclass(frozen=True)
class BitcoinHeaderReceipt:
    schema: str
    observed_at_utc: str
    height: int
    previous_hash: str
    merkle_root: str
    version: int
    timestamp: int
    bits_hex: str
    nonce: int
    nonce_hex: str
    nonce_little_endian_hex: str
    header_hex: str
    header_sha256: str
    block_hash: str
    target_hex: str
    target_valid: bool
    expected_hash_match: bool | None
    verification: str

    def to_dict(self):
        return asdict(self)


def verify_header(header: bytes, *, expected_hash: str | None = None,
                  target: int | None = None) -> dict:
    header = bytes(header)
    if len(header) != HEADER_SIZE:
        raise BitcoinReceiptError("header_must_be_exactly_80_bytes")
    digest = double_sha256(header)
    display_hash = digest[::-1].hex()
    if target is not None and (isinstance(target, bool) or not isinstance(target, int) or not 0 < target <= UINT256_MAX):
        raise BitcoinReceiptError("target_out_of_range")
    target_valid = None if target is None else int.from_bytes(digest, "little") <= target
    expected_match = None if expected_hash is None else display_hash == expected_hash.lower()
    return {
        "header_hex": header.hex(), "header_sha256": digest.hex(),
        "block_hash": display_hash, "target_valid": target_valid,
        "expected_hash_match": expected_match,
        "valid": (target_valid is not False) and (expected_match is not False),
    }


def build_block_170_receipt() -> BitcoinHeaderReceipt:
    txids = (
        "b1fea52486ce0c62bb442b530a3f0132b826c74e473d1f2c220bfa78111c5082",
        "f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16",
    )
    root = merkle_root(txids)
    expected_hash = "00000000d1145790a8694403d4063f323d499e655c83426834d4ce2f8dd4a2ee"
    previous = "000000002a22cfee1f2c846adbd12b3e183d4f97683f85dad08a79780a84bd55"
    version, timestamp, bits, nonce = 1, 1231731025, 0x1d00ffff, 1889418792
    header = serialize_header(version, previous, root, timestamp, bits, nonce)
    target = compact_to_target(bits)
    result = verify_header(header, expected_hash=expected_hash, target=target)
    if not result["valid"] or result["block_hash"] != expected_hash:
        raise BitcoinReceiptError("block_170_fixture_verification_failed")
    return BitcoinHeaderReceipt(
        schema="CRYPTIC-BITCOIN-HEADER-RECEIPT/1",
        observed_at_utc=datetime.now(timezone.utc).isoformat(),
        height=170, previous_hash=previous, merkle_root=root, version=version,
        timestamp=timestamp, bits_hex=f"0x{bits:08x}", nonce=nonce,
        nonce_hex=f"{nonce:08x}", nonce_little_endian_hex=struct.pack("<I", nonce).hex(),
        header_hex=result["header_hex"], header_sha256=result["header_sha256"],
        block_hash=result["block_hash"], target_hex=f"{target:064x}",
        target_valid=bool(result["target_valid"]),
        expected_hash_match=bool(result["expected_hash_match"]),
        verification="local_sha256d_reconstruction_and_target_check; not_bitcoin_core_rpc",
    )


def format_receipt(receipt: BitcoinHeaderReceipt) -> str:
    data = receipt.to_dict()
    return "\n".join(f"{key}: {value}" for key, value in data.items())
