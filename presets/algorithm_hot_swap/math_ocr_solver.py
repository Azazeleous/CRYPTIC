"""CRYPTIC preset solver cards: safe symbolic evaluation and forensic framing.

This module is deliberately data-driven: presets select allow-listed operations;
they never import or execute arbitrary uploaded Python code.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import binascii
import json
import math
import re
import struct
from dataclasses import asdict, dataclass
from itertools import product
from typing import Any, Iterable

ZWJ = bytes.fromhex("e2808d")
DEFAULT_MAGIC = 0xC71C
MAX_FRAME_PAYLOAD = 0xFFFF


class PresetError(ValueError):
    """Invalid preset, expression, coordinate, or frame."""


@dataclass(frozen=True)
class SolverPreset:
    preset_id: str
    algorithm: str
    layout: str
    lane_count: int = 64
    quadrants: int = 4
    coordinate_dimensions: int = 6
    expression_profile: str = "dhtx-set-v1"


PRESETS = {
    "dhtx-set-v1": SolverPreset(
        "dhtx-set-v1", "math-ocr-set-resolver", "vertical-64-lane"
    ),
    "tetris-sheet-v1": SolverPreset(
        "tetris-sheet-v1", "sheet-address-resolver", "tetris-8x8"
    ),
    "rubik-4x4x4-v1": SolverPreset(
        "rubik-4x4x4-v1", "spatial-address-resolver", "rubik-4x4x4"
    ),
    "wilson-closure-v1": SolverPreset(
        "wilson-closure-v1", "wilson-loop-closure", "trajectory"
    ),
}


class PresetRegistry:
    """Allow-listed in-process preset selection; no dynamic code loading."""

    def __init__(self, presets: dict[str, SolverPreset] | None = None):
        self._presets = dict(presets or PRESETS)
        self._active: str | None = None

    def list_cards(self) -> list[dict[str, Any]]:
        return [
            {"card_id": key, **asdict(value)}
            for key, value in sorted(self._presets.items())
        ]

    def select(self, preset_id: str) -> SolverPreset:
        try:
            selected = self._presets[preset_id]
        except KeyError as exc:
            raise PresetError("preset_not_allowlisted") from exc
        self._active = preset_id
        return selected

    @property
    def active(self) -> SolverPreset | None:
        return self._presets.get(self._active) if self._active else None


class MathOCRResolver:
    """OCR normalization plus restricted AST evaluation for D/H/T/X set algebra."""

    CHAR_MAP = {
        "入": "λ",
        "∪": "|",
        "∩": "&",
        "∧": "&",
        "×": "*",
        "·": "*",
        "₂": "_2",
    }

    # These are the supplied canonical states. State 5 is intentionally absent:
    # the source material supplied no equation 5, so this module does not invent it.
    CANONICAL_EQUATIONS = {
        1: {"fn": "D_a(y, y_a)", "left": "H_a & (T_2 * X)",
            "right": "D | (H | (X | T))", "args": "(y, y_a)", "lambda": 1},
        2: {"fn": "H(y, y_a)", "left": "D | (X | T)",
            "right": "H | (D | (T * X))", "args": "(y, y_a)", "lambda": 1},
        3: {"fn": "X_a(y, y_a)", "left": "T_a | (D_a & H_a)",
            "right": "X | (T | (H | D))", "args": "(y - y_a)", "lambda": -1},
        4: {"fn": "X(y * y)", "left": "T & (D | H)",
            "right": "X & (T_a & (D | H))", "args": "(y, y_a)", "lambda": -1},
        6: {"fn": "T(y * y_a)", "left": "X | (H & D)",
            "right": "T & (X & (H_a & D_a))", "args": "(y, y_a)", "lambda": -1},
        7: {"fn": "T_a(y, y_a)", "left": "X_a & (H_a & D_a)",
            "right": "D_a & (H & (T_a & X_a))", "args": "(y, y_a)", "lambda": -1},
        8: {"fn": "D(y, y)", "left": "H & (T | X)",
            "right": "(H & D) | (X_a & T_a)", "args": "(y >> y_a)", "lambda": 1},
        9: {"fn": "H_2(y, y_a)", "left": "D | (X & T_a)",
            "right": "T | (X | D)", "args": "(y_a,)", "lambda": 1},
    }

    def normalize_ocr_text(self, raw_text: str) -> str:
        text = raw_text
        for bad, good in self.CHAR_MAP.items():
            text = text.replace(bad, good)
        text = re.sub(r"0ya\)", "(y, y_a)", text)
        text = re.sub(r"\(yya\)", "(y, y_a)", text, flags=re.IGNORECASE)
        text = re.sub(r"\(yy\)", "(y, y)", text, flags=re.IGNORECASE)
        text = re.sub(r"\(xya\)", "(y, y_a)", text)
        text = re.sub(r"\b([DHTX])U\b", r"\1 | ", text)
        text = re.sub(r"\b([DHTX])n([DHTX])", r"\1 & \2", text)
        text = re.sub(r"\b([DHTX])([DHTX])\b", r"\1 & \2", text)
        text = re.sub(r"([DHTX])a\b", r"\1_a", text)
        text = re.sub(r"[2λ入]\s*=\s*(-?1)", r"λ = \1", text)
        return text

    def parse_and_reassemble(self, normalized_text: str = "") -> dict[int, dict[str, Any]]:
        # Keep the supplied canonical equation set stable; OCR text is retained
        # separately for provenance and later human reconciliation.
        return {key: dict(value) for key, value in self.CANONICAL_EQUATIONS.items()}

    @staticmethod
    def _set_eval(node: ast.AST, env: dict[str, set]) -> set:
        if isinstance(node, ast.Name):
            if node.id not in env:
                raise PresetError("unknown_set_symbol:" + node.id)
            return set(env[node.id])
        if isinstance(node, ast.Set):
            return {MathOCRResolver._literal_eval(item) for item in node.elts}
        if isinstance(node, ast.Constant) and type(node.value) in (str, int, float, bool):
            return {node.value}
        if isinstance(node, ast.BinOp):
            left = MathOCRResolver._set_eval(node.left, env)
            right = MathOCRResolver._set_eval(node.right, env)
            if isinstance(node.op, ast.BitOr):
                return left | right
            if isinstance(node.op, ast.BitAnd):
                return left & right
            if isinstance(node.op, ast.Mult):
                return set(product(left, right))
            if isinstance(node.op, ast.BitXor):
                return left ^ right
        raise PresetError("set_expression_node_not_allowed:" + type(node).__name__)

    @staticmethod
    def _literal_eval(node: ast.AST) -> Any:
        if isinstance(node, ast.Constant) and isinstance(node.value, (str, int, float, bool)):
            return node.value
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            value = MathOCRResolver._literal_eval(node.operand)
            if isinstance(value, (int, float)):
                return -value
        raise PresetError("set_literal_not_allowed")

    def evaluate_set_expression(self, expr: str, env: dict[str, Iterable[Any]]) -> set:
        try:
            tree = ast.parse(expr, mode="eval")
        except SyntaxError as exc:
            raise PresetError("set_expression_syntax_error") from exc
        safe_env = {key: set(value) for key, value in env.items()}
        return self._set_eval(tree.body, safe_env)

    @staticmethod
    def _coordinate_eval(node: ast.AST, values: dict[str, int]) -> Any:
        if isinstance(node, ast.Name):
            if node.id not in values:
                raise PresetError("unknown_coordinate:" + node.id)
            return values[node.id]
        if isinstance(node, ast.Constant) and type(node.value) is int:
            return node.value
        if isinstance(node, ast.Tuple):
            return tuple(MathOCRResolver._coordinate_eval(item, values) for item in node.elts)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
            value = MathOCRResolver._coordinate_eval(node.operand, values)
            return -value if isinstance(node.op, ast.USub) else value
        if isinstance(node, ast.BinOp):
            left = MathOCRResolver._coordinate_eval(node.left, values)
            right = MathOCRResolver._coordinate_eval(node.right, values)
            if not isinstance(left, int) or not isinstance(right, int):
                raise PresetError("coordinate_arithmetic_requires_integers")
            if isinstance(node.op, ast.Add): return left + right
            if isinstance(node.op, ast.Sub): return left - right
            if isinstance(node.op, ast.Mult): return left * right
            if isinstance(node.op, ast.FloorDiv) and right != 0: return left // right
            if isinstance(node.op, ast.Mod) and right != 0: return left % right
            if isinstance(node.op, ast.RShift) and 0 <= right <= 63: return left >> right
            if isinstance(node.op, ast.LShift) and 0 <= right <= 63: return left << right
        raise PresetError("coordinate_expression_node_not_allowed:" + type(node).__name__)

    def evaluate_coordinates(self, expression: str, y: int, y_a: int) -> Any:
        if any(isinstance(v, bool) or not isinstance(v, int) for v in (y, y_a)):
            raise PresetError("coordinates_must_be_integers")
        try:
            tree = ast.parse(expression, mode="eval")
        except SyntaxError as exc:
            raise PresetError("coordinate_expression_syntax_error") from exc
        return self._coordinate_eval(tree.body, {"y": y, "y_a": y_a})

    def run_pipeline(self, raw_ocr: str, variable_sets: dict, y: int, y_a: int) -> dict:
        normalized = self.normalize_ocr_text(raw_ocr)
        equations = self.parse_and_reassemble(normalized)
        results = {}
        for idx, eq in sorted(equations.items()):
            left_set = self.evaluate_set_expression(eq["left"], variable_sets)
            right_set = self.evaluate_set_expression(eq["right"], variable_sets)
            pairs = list(product(sorted(left_set, key=repr), sorted(right_set, key=repr)))
            results[idx] = {
                "label": eq["fn"],
                "lambda": eq["lambda"],
                "coordinate_input": self.evaluate_coordinates(eq["args"], y, y_a),
                "cartesian_product_count": len(pairs),
                "state_preview": pairs[:3],
            }
        return {
            "normalized_ocr": normalized,
            "equations": results,
            "missing_equation_numbers": [5],
            "status": "PARTIAL_SOURCE_EQUATION_SET",
        }


def quadrant_address(index: int, records_per_quadrant: int, quadrants: int = 4) -> tuple[int, int, int]:
    """Return (sheet, quadrant, offset) for a four-quadrant sheet binder."""
    if (isinstance(index, bool) or not isinstance(index, int) or index < 0
            or isinstance(records_per_quadrant, bool)
            or not isinstance(records_per_quadrant, int) or records_per_quadrant < 1
            or quadrants != 4):
        raise PresetError("invalid_quadrant_address")
    per_sheet = records_per_quadrant * quadrants
    sheet, within_sheet = divmod(index, per_sheet)
    quadrant, offset = divmod(within_sheet, records_per_quadrant)
    return sheet, quadrant, offset


def tetris_address(index: int, columns: int = 8) -> tuple[int, int]:
    """Map a linear record index into a row/column sheet coordinate."""
    if (isinstance(index, bool) or not isinstance(index, int) or index < 0
            or isinstance(columns, bool) or not isinstance(columns, int) or columns < 1):
        raise PresetError("invalid_tetris_address")
    return divmod(index, columns)


def rubik_address(index: int, edge: int = 4) -> tuple[int, int, int]:
    """Map a linear index into a deterministic cubic lattice coordinate."""
    if edge < 1 or index < 0 or index >= edge ** 3:
        raise PresetError("rubik_index_out_of_range")
    z, rem = divmod(index, edge * edge)
    y, x = divmod(rem, edge)
    return x, y, z


def rotate_cube_coordinate(
    coordinate: tuple[int, int, int], edge: int, axis: str = "z", turns: int = 1
) -> tuple[int, int, int]:
    """Rotate a lattice coordinate by quarter turns; this is an address view only."""
    if axis not in ("x", "y", "z"):
        raise PresetError("unsupported_cube_rotation_axis")
    if len(coordinate) != 3:
        raise PresetError("cube_coordinate_must_have_three_axes")
    x, y, z = coordinate
    if edge < 1 or any(not 0 <= v < edge for v in coordinate):
        raise PresetError("cube_coordinate_out_of_range")
    for _ in range(turns % 4):
        if axis == "z":
            x, y = edge - 1 - y, x
        elif axis == "x":
            y, z = edge - 1 - z, y
        elif axis == "y":
            x, z = z, edge - 1 - x
        else:
            raise PresetError("unsupported_cube_rotation_axis")
    return x, y, z


def wilson_closure_from_trace(trace_real: float) -> dict[str, Any]:
    """Compute the SU(2)-style trace angle; this alone does not prove gauge invariance."""
    if not math.isfinite(trace_real) or not -2.0 <= trace_real <= 2.0:
        raise PresetError("wilson_trace_out_of_range")
    angle = math.acos(max(-1.0, min(1.0, trace_real / 2.0)))
    return {
        "trace": trace_real,
        "geometric_phase_radians": angle,
        "closure_expression": "Tr(W(C)) = 2 cos(Delta_phi_geo)",
        "gauge_invariance": "NOT_ESTABLISHED_BY_TRACE_ALONE",
    }


def _latex_escape(value: Any) -> str:
    text = str(value)
    replacements = {
        "\\": r"\textbackslash{}", "{": r"\{", "}": r"\}",
        "_": r"\_", "%": r"\%", "&": r"\&", "#": r"\#",
        "$": r"\$", "^": r"\textasciicircum{}", "~": r"\textasciitilde{}",
    }
    return "".join(replacements.get(char, char) for char in text)


def render_dynamic_latex(
    holonomy: Any, stride_offsets: Iterable[int], s1_coordinates: Iterable[float]
) -> str:
    """Generate a report only from already-computed values; no TeX execution occurs."""
    offsets = list(stride_offsets)
    coords = list(s1_coordinates)
    if any(isinstance(v, bool) or not isinstance(v, int) or v < 0 for v in offsets):
        raise PresetError("stride_offsets_must_be_nonnegative_integers")
    if any(not math.isfinite(float(v)) for v in coords):
        raise PresetError("s1_coordinates_must_be_finite")
    offset_rows = ", ".join(str(v) for v in offsets)
    coord_rows = ", ".join(f"({i},{float(v):.8g})" for i, v in enumerate(coords))
    return (
        r"\documentclass{article}" "\n"
        r"\usepackage{tikz,pgfplots}" "\n"
        r"\pgfplotsset{compat=1.18}" "\n"
        r"\begin{document}" "\n"
        r"\section*{CRYPTIC Computed Solver Receipt}" "\n"
        r"Holonomy: \texttt{" + _latex_escape(holonomy) + "}\n"
        r"Stride offsets: \texttt{" + _latex_escape(offset_rows) + "}\n"
        r"\begin{tikzpicture}" "\n"
        r"\begin{axis}[xlabel={S¹ sample},ylabel={coordinate}]" "\n"
        r"\addplot+[only marks] coordinates {" + coord_rows + "};\n"
        r"\end{axis}" "\n"
        r"\end{tikzpicture}" "\n"
        r"\end{document}" "\n"
    )


def crc16_ccitt(data: bytes, initial: int = 0xFFFF) -> int:
    return binascii.crc_hqx(data, initial) & 0xFFFF


def encode_stride_frame(
    payload: bytes, stride: int | None = None, magic: int = DEFAULT_MAGIC
) -> bytes:
    """Frame: ZWJ | Magic(2B) | Stride(2B) | payload | Stride(2B) | CRC16(2B)."""
    if not isinstance(payload, bytes):
        raise PresetError("frame_payload_must_be_bytes")
    frame_stride = len(payload) if stride is None else stride
    if (isinstance(frame_stride, bool) or not isinstance(frame_stride, int)
            or not 0 <= frame_stride <= MAX_FRAME_PAYLOAD or len(payload) != frame_stride):
        raise PresetError("stride_must_equal_payload_length_and_fit_uint16")
    if isinstance(magic, bool) or not isinstance(magic, int) or not 0 <= magic <= 0xFFFF:
        raise PresetError("magic_out_of_range")
    prefix = struct.pack(">HH", magic, frame_stride)
    suffix = struct.pack(">HH", frame_stride, crc16_ccitt(payload))
    return ZWJ + prefix + payload + suffix


def decode_stride_frame(frame: bytes, magic: int = DEFAULT_MAGIC) -> dict[str, Any]:
    """Decode a complete frame or a prefix-only truncated frame."""
    minimum = len(ZWJ) + 4
    if len(frame) < minimum or not frame.startswith(ZWJ):
        raise PresetError("frame_marker_or_prefix_missing")
    found_magic, stride = struct.unpack(">HH", frame[len(ZWJ):len(ZWJ) + 4])
    if found_magic != magic:
        raise PresetError("frame_magic_mismatch")
    payload_start = len(ZWJ) + 4
    payload_end = payload_start + stride
    if len(frame) < payload_end:
        raise PresetError("frame_payload_truncated")
    payload = frame[payload_start:payload_end]
    if len(frame) == payload_end:
        return {"payload": payload, "stride": stride, "integrity": "RECOVERED_UNVERIFIED_MISSING_TAIL"}
    if len(frame) < payload_end + 4:
        return {"payload": payload, "stride": stride, "integrity": "RECOVERED_UNVERIFIED_PARTIAL_TAIL"}
    tail_stride, expected_crc = struct.unpack(">HH", frame[payload_end:payload_end + 4])
    if tail_stride != stride:
        raise PresetError("frame_head_tail_stride_mismatch")
    actual_crc = crc16_ccitt(payload)
    if actual_crc != expected_crc:
        raise PresetError("frame_crc16_mismatch")
    return {
        "payload": payload, "stride": stride, "crc16": expected_crc,
        "integrity": "VERIFIED_CRC16",
    }


def recover_suffix_only(payload_and_tail: bytes) -> dict[str, Any]:
    """Recover a frame whose prefix/marker was clipped, given its payload+tail.

    The caller must supply the candidate payload start. The final four bytes are
    [Stride:2B | CRC16:2B]; matching length and CRC validate this candidate.
    """
    if len(payload_and_tail) < 4:
        raise PresetError("suffix_too_short")
    stride, expected_crc = struct.unpack(">HH", payload_and_tail[-4:])
    payload = payload_and_tail[:-4]
    if len(payload) != stride:
        raise PresetError("suffix_stride_does_not_match_candidate_payload")
    actual_crc = crc16_ccitt(payload)
    if actual_crc != expected_crc:
        raise PresetError("suffix_crc16_mismatch")
    return {
        "payload": payload, "stride": stride, "crc16": expected_crc,
        "integrity": "VERIFIED_CRC16_PREFIX_MISSING",
    }


def build_solver_card(
    preset_id: str, input_fingerprint: str, result: dict[str, Any]
) -> dict[str, Any]:
    """Return a UI-neutral AI-card payload; rendering belongs to the operator UI."""
    if not re.fullmatch(r"[0-9a-fA-F]{16,128}", input_fingerprint):
        raise PresetError("input_fingerprint_must_be_hex_16_to_128_chars")
    if preset_id not in PRESETS:
        raise PresetError("preset_not_allowlisted")
    return {
        "schema": "CRYPTIC-SOLVER-CARD/1",
        "card_id": preset_id,
        "title": PRESETS[preset_id].algorithm,
        "input_fingerprint": input_fingerprint.lower(),
        "result": result,
        "execution_policy": "ALLOWLISTED_OPERATIONS_ONLY",
        "evidence_state": "COMPUTED_RESULT_REQUIRES_INDEPENDENT_VERIFICATION",
    }


def run_solver_preset(
    preset_id: str,
    *,
    index: int = 0,
    records_per_quadrant: int = 1024,
    y: int = 8,
    y_a: int = 2,
    trace: float = 2.0,
) -> dict[str, Any]:
    """Execute one allow-listed preset and return its AI-card result."""
    registry = PresetRegistry()
    registry.select(preset_id)
    parameters = {
        "preset_id": preset_id, "index": index,
        "records_per_quadrant": records_per_quadrant,
        "y": y, "y_a": y_a, "trace": trace,
    }
    if preset_id == "dhtx-set-v1":
        domain_sets = {
            "D": {1, 2}, "D_a": {2, 3},
            "H": {2, 4}, "H_a": {1, 4},
            "T": {1, 3}, "T_a": {3, 4}, "T_2": {1, 2, 3},
            "X": {3, 4}, "X_a": {1, 2},
        }
        result = MathOCRResolver().run_pipeline(
            "DHTX preset execution", domain_sets, y=y, y_a=y_a
        )
    elif preset_id == "tetris-sheet-v1":
        result = {
            "sheet_coordinate": tetris_address(index),
            "quadrant_address": quadrant_address(index, records_per_quadrant),
            "layout": "8-column sheet with four address quadrants",
        }
    elif preset_id == "rubik-4x4x4-v1":
        coordinate = rubik_address(index, edge=4)
        result = {
            "coordinate": coordinate,
            "views": {
                axis: rotate_cube_coordinate(coordinate, edge=4, axis=axis)
                for axis in ("x", "y", "z")
            },
            "layout": "4x4x4 address lattice",
        }
    elif preset_id == "wilson-closure-v1":
        result = wilson_closure_from_trace(trace)
    else:
        raise PresetError("preset_not_allowlisted")
    fingerprint = hashlib.sha256(
        json.dumps(parameters, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return build_solver_card(preset_id, fingerprint, result)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CRYPTIC allow-listed forensic solver cards")
    parser.add_argument("--preset", choices=sorted(PRESETS))
    parser.add_argument("--index", type=int, default=0)
    parser.add_argument("--records-per-quadrant", type=int, default=1024)
    parser.add_argument("--y", type=int, default=8)
    parser.add_argument("--y-a", type=int, default=2)
    parser.add_argument("--trace", type=float, default=2.0)
    args = parser.parse_args(argv)
    if args.preset is None:
        print(json.dumps({"solver_cards": PresetRegistry().list_cards()}, sort_keys=True))
        return 0
    try:
        card = run_solver_preset(
            args.preset, index=args.index,
            records_per_quadrant=args.records_per_quadrant,
            y=args.y, y_a=args.y_a, trace=args.trace,
        )
    except PresetError as exc:
        parser.error(str(exc))
    print(json.dumps(card, sort_keys=True, default=list))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
