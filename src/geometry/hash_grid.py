"""Deterministic multi-resolution spatial hash grid.

This is a stable coordinate-indexing primitive, not a trained neural hash
encoding or an Instant-NGP implementation.
"""
from __future__ import annotations

import hashlib
import math
import struct
from dataclasses import dataclass
from typing import Sequence


class HashGridError(ValueError):
    """Invalid grid configuration or coordinate."""


@dataclass(frozen=True, slots=True)
class HashGridLevel:
    resolution: int
    cell: tuple[int, int, int]
    hash_hex: str


def _point(value: Sequence[float]) -> tuple[float, float, float]:
    if len(value) != 3:
        raise HashGridError("point_must_have_three_components")
    point = tuple(float(item) for item in value)
    if not all(math.isfinite(item) for item in point):
        raise HashGridError("point_must_be_finite")
    return point  # type: ignore[return-value]


def cell_coordinates(
    point: Sequence[float],
    resolution: int,
    *,
    bounds: tuple[float, float] = (-1.0, 1.0),
) -> tuple[int, int, int]:
    xyz = _point(point)
    if isinstance(resolution, bool) or not isinstance(resolution, int) or not 1 <= resolution <= 65536:
        raise HashGridError("resolution_out_of_bounds")
    lower, upper = float(bounds[0]), float(bounds[1])
    if not math.isfinite(lower) or not math.isfinite(upper) or lower >= upper:
        raise HashGridError("bounds_invalid")
    cells = tuple(math.floor((value - lower) * resolution / (upper - lower)) for value in xyz)
    if any(value < -(2**63) or value >= 2**63 for value in cells):
        raise HashGridError("cell_coordinate_out_of_bounds")
    return cells  # type: ignore[return-value]


def hash_cell(
    cell: tuple[int, int, int],
    resolution: int,
    *,
    seed: int = 73,
) -> str:
    if isinstance(seed, bool) or not isinstance(seed, int) or not 0 <= seed <= 0xFFFFFFFF:
        raise HashGridError("seed_out_of_bounds")
    if isinstance(resolution, bool) or not isinstance(resolution, int) or not 1 <= resolution <= 65536:
        raise HashGridError("resolution_out_of_bounds")
    if len(cell) != 3 or any(isinstance(value, bool) or not isinstance(value, int) for value in cell):
        raise HashGridError("cell_invalid")
    try:
        packed = struct.pack(">IIqqq", seed, resolution, *cell)
    except struct.error as exc:
        raise HashGridError("cell_coordinate_out_of_bounds") from exc
    return hashlib.blake2b(packed, digest_size=16, person=b"CRYPTIC-HASHGRID").hexdigest()


def multi_resolution_hash(
    point: Sequence[float],
    resolutions: Sequence[int] = (4, 8, 16, 32),
    *,
    seed: int = 73,
    bounds: tuple[float, float] = (-1.0, 1.0),
) -> tuple[HashGridLevel, ...]:
    levels = tuple(resolutions)
    if not levels or len(set(levels)) != len(levels):
        raise HashGridError("resolutions_must_be_unique_and_non_empty")
    output = []
    for resolution in levels:
        cell = cell_coordinates(point, resolution, bounds=bounds)
        output.append(HashGridLevel(
            resolution=resolution,
            cell=cell,
            hash_hex=hash_cell(cell, resolution, seed=seed),
        ))
    return tuple(output)
