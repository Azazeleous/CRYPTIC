"""Deterministic, non-overlapping four-lane nonce scheduling."""
from __future__ import annotations

PROFILE_MODULUS = 97_152
PROFILE_MULTIPLIER = 3_037
PROFILE_INCREMENT = 1
LANE_COUNT = 4
MAX_NONCE = (1 << 64) - 1


def _require_integer(value: int, name: str, minimum: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}")


def traversal_index(position: int) -> int:
    """Full-period affine traversal index over the 97,152-slot profile."""
    _require_integer(position, "position", 0)
    return (PROFILE_MULTIPLIER * (position % PROFILE_MODULUS) + PROFILE_INCREMENT) % PROFILE_MODULUS


def nonce_for_ordinal(start_nonce: int, ordinal: int) -> int:
    """Map a global ordinal to a unique uint64 nonce using affine traversal."""
    _require_integer(start_nonce, "start_nonce", 0)
    _require_integer(ordinal, "ordinal", 0)
    if start_nonce > MAX_NONCE:
        raise ValueError("start_nonce must fit uint64")
    epoch, position = divmod(ordinal, PROFILE_MODULUS)
    nonce = start_nonce + epoch * PROFILE_MODULUS + traversal_index(position)
    if nonce > MAX_NONCE:
        raise ValueError("scheduled nonce exceeds uint64")
    return nonce


def max_scheduled_nonce(start_nonce: int, count: int) -> int:
    """Return the exact maximum nonce assigned to ordinals [0, count).

    The affine map permutes each complete profile epoch. For a partial final
    epoch, inspect at most PROFILE_MODULUS positions to find its exact maximum.
    This validates the entire job before worker threads are started.
    """
    _require_integer(start_nonce, "start_nonce", 0)
    _require_integer(count, "count", 0)
    if start_nonce > MAX_NONCE:
        raise ValueError("start_nonce must fit uint64")
    if count == 0:
        return start_nonce

    epoch, last_position = divmod(count - 1, PROFILE_MODULUS)
    partial_epoch_max = max(traversal_index(position) for position in range(last_position + 1))
    maximum = start_nonce + epoch * PROFILE_MODULUS + partial_epoch_max
    if maximum > MAX_NONCE:
        raise ValueError("scheduled nonce range exceeds uint64")
    return maximum


def lane_ordinals(lane_id: int, count: int, lane_count: int = LANE_COUNT, reverse: bool = False):
    """Yield a lane's disjoint ordinals, optionally in reverse order."""
    _require_integer(lane_count, "lane_count", 1)
    _require_integer(lane_id, "lane_id", 0)
    _require_integer(count, "count", 0)
    if lane_id >= lane_count:
        raise ValueError("lane_id must be within lane_count")
    if not isinstance(reverse, bool):
        raise ValueError("reverse must be a boolean")
    positions = range(lane_id, count, lane_count)
    return reversed(positions) if reverse else positions


def lane_nonces(start_nonce: int, lane_id: int, count: int, lane_count: int = LANE_COUNT):
    return (nonce_for_ordinal(start_nonce, ordinal) for ordinal in lane_ordinals(lane_id, count, lane_count))
