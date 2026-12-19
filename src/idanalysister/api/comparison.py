"""Independent instruction and microcode results at one argument position."""

from __future__ import annotations

import math
import struct
from dataclasses import dataclass
from enum import StrEnum

from idanalysister.conventions.base import ArgSlot, SlotKind
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.values import Concrete, MemoryRef, Symbolic, Unknown, ValueKind, ValueLattice, unknown


class ComparisonStatus(StrEnum):
    AGREEMENT = "agreement"
    RAW_ONLY = "raw_only"
    HEXRAYS_ONLY = "hexrays_only"
    CONFLICT = "conflict"
    UNRESOLVED = "unresolved"


def check_mode(mode: str) -> str:
    if type(mode) is not str or mode not in ("raw", "fallback", "compare"):
        raise ValueError("engine_mode must be 'raw', 'fallback' or 'compare'")
    return mode


def _leaf(value: ValueLattice) -> ValueLattice | None:
    for _ in range(64):
        if type(value) is not MemoryRef:
            return value
        if type(value.addr) is not int or not 0 <= value.addr < 1 << 64:
            return None
        value = value.value
    return None


def _text(text: object) -> bool:
    if type(text) is not str:
        return False
    try:
        text.encode("utf-8")
        return True
    except UnicodeError:
        return False


def _fits(leaf: Concrete, slot: ArgSlot) -> bool:
    """A substitute must represent a complete value of the requested width."""
    width = slot.size
    if width is None:
        return not slot.floating
    if type(width) is not int or not 1 <= width <= 16:
        return False
    if slot.floating:
        if leaf.kind is not ValueKind.FLOAT or type(leaf.value) is not float or width not in (4, 8):
            return False
        try:
            return width == 8 or struct.unpack("<f", struct.pack("<f", leaf.value))[0] == leaf.value
        except OverflowError:
            return False
    if slot.kind is not SlotKind.COMPOSITE and width not in (1, 2, 4, 8, 16):
        return False
    return type(leaf.value) is int and -(1 << (width * 8 - 1)) <= leaf.value < (1 << (width * 8))


def backend_value(value: object, status: str, *, substitute_for: ArgSlot | None = None) -> ValueLattice:
    """Contain missing/invalid secondary results without losing other arguments."""
    if value is None:
        reason = UnknownReason.NO_DEFINITION_FOUND if status == "no result" else UnknownReason.ADAPTER_ERROR
        return unknown(reason, "Hex-Rays: " + status)
    leaf = _leaf(value)
    if type(leaf) is Unknown and type(leaf.reason) is UnknownReason and _text(leaf.detail):
        return value
    if type(leaf) is Symbolic and _text(leaf.expr) and not (substitute_for and substitute_for.floating):
        return value
    if type(leaf) is Concrete and type(leaf.kind) is ValueKind:
        if substitute_for is not None and type(leaf.value) in (int, float) and not _fits(leaf, substitute_for):
            return unknown(
                UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "Hex-Rays value incompatible with argument slot"
            )
        if type(leaf.value) is int:
            if leaf.kind is ValueKind.INT and leaf.value.bit_length() <= 128:
                return value
            if leaf.kind is ValueKind.POINTER and 0 <= leaf.value < 1 << 64:
                return value
        if type(leaf.value) is float and leaf.kind is ValueKind.FLOAT and math.isfinite(leaf.value):
            return value
    return unknown(UnknownReason.ADAPTER_ERROR, "invalid backend result")


def _agree(first: ValueLattice, second: ValueLattice) -> bool:
    """Compare contents without discarding the original read addresses."""
    a, b = _leaf(first), _leaf(second)
    if type(a) is type(b) is Symbolic:
        return type(a.expr) is type(b.expr) is str and a.expr == b.expr
    if type(a) is not Concrete or type(b) is not Concrete:
        return False
    if type(a.value) is type(b.value) is int:
        # Hex-Rays can attach a pointer annotation to a literal address.
        return all(item.kind in (ValueKind.INT, ValueKind.POINTER) for item in (a, b)) and a.value == b.value
    if type(a.value) is type(b.value) is float:
        return (
            a.kind is b.kind is ValueKind.FLOAT
            and math.isfinite(a.value)
            and struct.pack("!d", a.value) == struct.pack("!d", b.value)
        )
    return False


@dataclass(frozen=True)
class EngineComparison:
    """Independent inputs before post-processing. Agreement is not a correctness proof."""

    raw: ValueLattice
    hexrays: ValueLattice

    @property
    def status(self) -> ComparisonStatus:
        if self.raw.is_known:
            if not self.hexrays.is_known:
                return ComparisonStatus.RAW_ONLY
            return ComparisonStatus.AGREEMENT if _agree(self.raw, self.hexrays) else ComparisonStatus.CONFLICT
        return ComparisonStatus.HEXRAYS_ONLY if self.hexrays.is_known else ComparisonStatus.UNRESOLVED

    def select(self) -> tuple[ValueLattice, str]:
        status = self.status
        if status is ComparisonStatus.CONFLICT:
            return unknown(UnknownReason.ENGINE_CONFLICT, "raw and Hex-Rays disagree"), "conflict"
        if status is ComparisonStatus.HEXRAYS_ONLY:
            return self.hexrays, "hexrays"
        return self.raw, "raw"
