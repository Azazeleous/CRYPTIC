"""Reversible framing and ARX state transforms for CRYPTIC.

These transforms are for scheduling, framing, diagnostics, and state
reconstruction. They MUST NOT replace or modify a consensus proof-of-work
hash preimage or be described as a cryptographic hash.
"""
from __future__ import annotations

from typing import Sequence

ARX_WIDTH = 32
ARX_MASK = (1 << ARX_WIDTH) - 1
ARX_ROTATION_1 = 7
ARX_ROTATION_2 = 12
ARX_STATE_WORDS = 8
MAX_LANE_COUNT = 256
MAX_ARX_ROUNDS = 10_000


def _require_integer(value: int, name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(name + " must be an integer")


def _check_width(width: int) -> None:
    _require_integer(width, "width")
    if not 1 <= width <= 4096:
        raise ValueError("width must be in [1, 4096]")


def rotl(value: int, shift: int, width: int = 32) -> int:
    _check_width(width)
    _require_integer(value, "value")
    _require_integer(shift, "shift")
    if value < 0 or value >= (1 << width):
        raise ValueError("value must fit the selected unsigned width")
    shift %= width
    mask = (1 << width) - 1
    if shift == 0:
        return value
    return ((value << shift) | (value >> (width - shift))) & mask


def rotr(value: int, shift: int, width: int = 32) -> int:
    _require_integer(shift, "shift")
    _check_width(width)
    return rotl(value, -shift, width)


def rotate_bytes(data: bytes, shift: int) -> bytes:
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    _require_integer(shift, "shift")
    if not data:
        return data
    shift %= len(data)
    return data[shift:] + data[:shift]


def inverse_rotate_bytes(data: bytes, shift: int) -> bytes:
    _require_integer(shift, "shift")
    return rotate_bytes(data, -shift)


def interleave_lanes(data: bytes, lane_count: int = 4) -> tuple[bytes, ...]:
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    _require_integer(lane_count, "lane_count")
    if not 1 <= lane_count <= MAX_LANE_COUNT:
        raise ValueError("lane_count must be in [1, 256]")
    return tuple(data[i::lane_count] for i in range(lane_count))


def deinterleave_lanes(lanes: Sequence[bytes]) -> bytes:
    if not isinstance(lanes, (tuple, list)) or not lanes or any(not isinstance(lane, bytes) for lane in lanes):
        raise ValueError("lanes must be a non-empty sequence of bytes")
    lane_count = len(lanes)
    lengths = [len(lane) for lane in lanes]
    longest, shortest = max(lengths), min(lengths)
    if longest - shortest > 1:
        raise ValueError("lane_lengths_not_round_robin")
    shorter_seen = False
    for length in lengths:
        if length == shortest:
            shorter_seen = True
        elif shorter_seen:
            raise ValueError("lane_lengths_not_round_robin")
    out = bytearray()
    max_len = max(map(len, lanes), default=0)
    for column in range(max_len):
        for lane in range(lane_count):
            if column < len(lanes[lane]):
                out.append(lanes[lane][column])
    return bytes(out)


def roll_frame(
    data: bytes,
    *,
    bit_shift: int = 0,
    byte_shift: int = 0,
    lane_shift: int = 0,
    lane_count: int = 4,
) -> tuple[bytes, ...]:
    """Apply byte-wise bit rotation, byte rotation, then lane permutation."""
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    _require_integer(bit_shift, "bit_shift")
    _require_integer(byte_shift, "byte_shift")
    _require_integer(lane_shift, "lane_shift")
    _require_integer(lane_count, "lane_count")
    if lane_count < 1:
        raise ValueError("lane_count must be a positive integer")
    bit_shift %= 8
    bit_rolled = bytes(rotl(byte, bit_shift, 8) for byte in data)
    byte_rolled = rotate_bytes(bit_rolled, byte_shift)
    lanes = list(interleave_lanes(byte_rolled, lane_count))
    if lanes:
        lane_shift %= len(lanes)
        lanes = lanes[lane_shift:] + lanes[:lane_shift]
    return tuple(lanes)


def unroll_frame(
    lanes: Sequence[bytes],
    *,
    bit_shift: int,
    byte_shift: int,
    lane_shift: int,
) -> bytes:
    """Invert roll_frame; all transform metadata must be supplied explicitly."""
    _require_integer(bit_shift, "bit_shift")
    _require_integer(byte_shift, "byte_shift")
    _require_integer(lane_shift, "lane_shift")
    if not isinstance(lanes, (tuple, list)):
        raise TypeError("lanes must be a tuple or list")
    if not lanes:
        return b""
    lane_shift %= len(lanes)
    ordered = tuple(lanes[-lane_shift:] + lanes[:-lane_shift]) if lane_shift else tuple(lanes)
    byte_rolled = deinterleave_lanes(ordered)
    bit_rolled = inverse_rotate_bytes(byte_rolled, byte_shift)
    bit_shift %= 8
    return bytes(rotr(byte, bit_shift, 8) for byte in bit_rolled)


def _validate_arx_word(value: int, name: str) -> int:
    _require_integer(value, name)
    if not 0 <= value <= ARX_MASK:
        raise ValueError(name + " must fit uint32")
    return value


def arx_mix_pair(a: int, b: int) -> tuple[int, int]:
    """One invertible 32-bit ARX pair: add, XOR/ROTL7, add, XOR/ROTL12."""
    a = _validate_arx_word(a, "a")
    b = _validate_arx_word(b, "b")
    a1 = (a + b) & ARX_MASK
    b1 = rotl(b ^ a1, ARX_ROTATION_1, ARX_WIDTH)
    a2 = (a1 + b1) & ARX_MASK
    b2 = rotl(b1 ^ a2, ARX_ROTATION_2, ARX_WIDTH)
    return a2, b2


def arx_unmix_pair(a2: int, b2: int) -> tuple[int, int]:
    """Exact inverse of arx_mix_pair; no initialization vector is needed."""
    a2 = _validate_arx_word(a2, "a2")
    b2 = _validate_arx_word(b2, "b2")
    b1 = rotr(b2, ARX_ROTATION_2, ARX_WIDTH) ^ a2
    a1 = (a2 - b1) & ARX_MASK
    b = rotr(b1, ARX_ROTATION_1, ARX_WIDTH) ^ a1
    a = (a1 - b) & ARX_MASK
    return a, b


def _validate_arx_state(state: Sequence[int]) -> tuple[int, ...]:
    if not isinstance(state, (tuple, list)) or len(state) != ARX_STATE_WORDS:
        raise ValueError("ARX state must contain exactly eight uint32 words")
    return tuple(_validate_arx_word(word, "state_word") for word in state)


def _validate_rounds(rounds: int) -> int:
    _require_integer(rounds, "rounds")
    if not 0 <= rounds <= MAX_ARX_ROUNDS:
        raise ValueError("rounds must be in [0, 10000]")
    return rounds


def arx_state_round(state: Sequence[int]) -> tuple[int, ...]:
    """Mix four register pairs, then rotate the eight-register bank left once."""
    words = _validate_arx_state(state)
    mixed: list[int] = []
    for index in range(0, ARX_STATE_WORDS, 2):
        mixed.extend(arx_mix_pair(words[index], words[index + 1]))
    return tuple(mixed[1:] + mixed[:1])


def arx_state_round_inverse(state_out: Sequence[int]) -> tuple[int, ...]:
    """Undo the register-bank rotation, then invert each ARX pair."""
    shifted = _validate_arx_state(state_out)
    mixed = shifted[-1:] + shifted[:-1]
    recovered: list[int] = []
    for index in range(0, ARX_STATE_WORDS, 2):
        recovered.extend(arx_unmix_pair(mixed[index], mixed[index + 1]))
    return tuple(recovered)


def arx_mix_state(state: Sequence[int], rounds: int = 1) -> tuple[int, ...]:
    """Apply bounded reversible ARX/register-shift diffusion to eight uint32 words."""
    current = _validate_arx_state(state)
    for _ in range(_validate_rounds(rounds)):
        current = arx_state_round(current)
    return current


def arx_unmix_state(state_out: Sequence[int], rounds: int = 1) -> tuple[int, ...]:
    """Unfold arx_mix_state exactly by reversing rounds and register shifts."""
    current = _validate_arx_state(state_out)
    for _ in range(_validate_rounds(rounds)):
        current = arx_state_round_inverse(current)
    return current
