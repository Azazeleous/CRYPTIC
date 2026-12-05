from __future__ import annotations
import hashlib
from typing import Any
from .catalog import CoinPreset

class KernelError(ValueError):
    pass

def _header_with_nonce(preset: CoinPreset, header: bytes, nonce: int) -> bytes:
    if preset.header_bytes is None or preset.nonce_offset is None or preset.nonce_width is None:
        raise KernelError("coin_requires_external_header_adapter")
    raw = bytes(header)
    if len(raw) != preset.header_bytes:
        raise KernelError("header_size_invalid")
    maximum = 1 << (8 * preset.nonce_width)
    if isinstance(nonce, bool) or not isinstance(nonce, int) or not 0 <= nonce < maximum:
        raise KernelError("nonce_out_of_range")
    end = preset.nonce_offset + preset.nonce_width
    if end > len(raw):
        raise KernelError("nonce_field_out_of_header")
    return raw[:preset.nonce_offset] + nonce.to_bytes(preset.nonce_width, preset.nonce_byteorder or "little") + raw[end:]

def hash_header(preset: CoinPreset, header: bytes, nonce: int) -> bytes:
    work = _header_with_nonce(preset, header, nonce)
    if preset.algorithm == "sha256d":
        return hashlib.sha256(hashlib.sha256(work).digest()).digest()
    if preset.algorithm == "scrypt-1024-1-1":
        return hashlib.scrypt(work, salt=work, n=1024, r=1, p=1, maxmem=32 * 1024 * 1024, dklen=32)
    raise KernelError(f"kernel_unavailable:{preset.algorithm}")

def verify_pow(preset: CoinPreset, header: bytes, nonce: int, target: int) -> dict[str, Any]:
    if isinstance(target, bool) or not isinstance(target, int) or not 0 <= target < (1 << 256):
        raise KernelError("target_out_of_range")
    digest = hash_header(preset, header, nonce)
    value = int.from_bytes(digest, preset.digest_byteorder or "little")
    return {"coin": preset.coin, "algorithm": preset.algorithm, "nonce": nonce, "digest": digest.hex(), "target": target, "value": value, "accepted": value <= target}

def scan_nonce_range(preset: CoinPreset, header: bytes, target: int, start: int, stop: int) -> dict[str, Any]:
    if isinstance(start, bool) or isinstance(stop, bool) or not isinstance(start, int) or not isinstance(stop, int):
        raise KernelError("nonce_range_invalid")
    if start < 0 or stop < start or stop - start > 10_000_000:
        raise KernelError("nonce_range_out_of_bounds")
    attempts = 0
    for nonce in range(start, stop):
        attempts += 1
        result = verify_pow(preset, header, nonce, target)
        if result["accepted"]:
            return {"status": "candidate", "attempts": attempts, "candidate": result}
    return {"status": "exhausted", "attempts": attempts, "candidate": None}
