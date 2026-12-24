"""Immutable, context-free relations shared by summary construction and origin tracing."""

from __future__ import annotations

import math
from dataclasses import dataclass

from idanalysister.api.results import _JsonResult
from idanalysister.conventions.base import CallingConvention, EntrySlot
from idanalysister.core.bitslice import adjust_argument, computed, extend_argument, int_of, opaque, slice_value
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.values import (
    ArgumentValue,
    Concrete,
    MemoryRef,
    SplitRegister,
    Symbolic,
    Unknown,
    ValueKind,
    ValueLattice,
    unknown,
)

_WIDTHS = (1, 2, 4, 8)


def is_finite_float(value: ValueLattice) -> bool:
    return (
        type(value) is Concrete
        and value.kind is ValueKind.FLOAT
        and type(value.value) is float
        and math.isfinite(value.value)
    )


@dataclass(frozen=True)
class FunctionSpec:
    """One function's contract. Widths are bytes. Zero declares a void return."""

    convention: CallingConvention | None = None
    num_args: int | None = None
    return_size: int | None = None


@dataclass(frozen=True)
class Transform:
    """A width-aware operation. The operand is a bit position or signed addend."""

    operation: str
    size: int
    operand: int = 0


def _transform(value: ValueLattice, width: int, op: Transform) -> ValueLattice:
    size = op.size
    if type(size) is not int or size not in _WIDTHS or type(op.operand) is not int:
        return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "invalid transformation")
    if op.operation == "slice" and 0 <= op.operand <= (width - size) * 8:
        return slice_value(value, op.operand, size * 8)
    if op.operation == "add" and size == width:
        if isinstance(value, ArgumentValue):
            return adjust_argument(value, op.operand, size)
        data = int_of(value)
        if data is not None:
            return computed((data + op.operand) & ((1 << (8 * size)) - 1), ValueKind.INT, value)
    if op.operation in ("zext", "sext") and size >= width:
        if isinstance(value, ArgumentValue):
            return extend_argument(value, size, signed=op.operation == "sext")
        data = int_of(value)
        if data is not None:
            data &= (1 << (8 * width)) - 1
            if op.operation == "sext" and data & (1 << (8 * width - 1)):
                data -= 1 << (8 * width)
            return computed(data & ((1 << (8 * size)) - 1), ValueKind.INT, value)
    return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "incompatible scalar transformation")


def _apply(source: ValueLattice, width: int, ops: tuple[Transform, ...], size: int) -> ValueLattice:
    if isinstance(source, Unknown):
        return source
    if type(width) is not int or width not in _WIDTHS or type(size) is not int or size not in _WIDTHS:
        return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "unsupported scalar width")
    if len(ops) > 24:
        return unknown(UnknownReason.BUDGET_EXCEEDED, "summary expression depth limit")
    if isinstance(source, Symbolic):
        # A separate temporary identity lets us reuse the forward engine's
        # rendering and folding rules without parsing user-visible strings.
        value = ArgumentValue(source.expr, 0, width, width)
    elif isinstance(source, (Concrete, MemoryRef)) and type(int_of(source)) is int:
        value = slice_value(source, 0, width * 8)
    else:
        return opaque(source, "expected a scalar binding")
    for op in ops:
        value = _transform(value, width, op)
        if isinstance(value, Unknown):
            return value
        width = op.size
    if width != size:
        return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "inconsistent result width")
    return Symbolic(value.expr) if isinstance(value, ArgumentValue) else value


@dataclass(frozen=True)
class ValueRelation(_JsonResult):
    """Local value or dependence on one entry argument or earlier call result."""

    value: ValueLattice
    size: int
    arg_index: int | None = None
    return_call_ea: int | None = None
    transforms: tuple[Transform, ...] = ()
    source_size: int | None = None

    @property
    def is_forwarded(self) -> bool:
        return self.arg_index is not None and not self.transforms

    def apply(self, source: ValueLattice) -> ValueLattice:
        """Substitute the source in this relation, preserving fixed-width semantics."""
        if self.arg_index is None and self.return_call_ea is None:
            return self.value
        if self.arg_index is not None and self.return_call_ea is not None:
            return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "ambiguous source")
        width = self.size if self.source_size is None else self.source_size
        if self.is_forwarded and type(width) is type(self.size) is int and width == self.size:
            # Complete floating and wide split values have identity semantics
            # only. They never enter the integer transformation machinery.
            if width in (4, 8) and is_finite_float(source):
                return source
            if 1 <= width <= 16 and width not in _WIDTHS and type(int_of(source)) is int:
                return slice_value(source, 0, width * 8)
        return _apply(source, width, self.transforms, self.size)


def relation(value: ValueLattice, size: int, returns: dict[int, int] | None = None) -> ValueRelation:
    """Convert engine provenance into a public relation without synthetic tokens."""
    if type(size) is not int or size not in _WIDTHS or isinstance(value, SplitRegister):
        return ValueRelation(unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "invalid scalar view"), size)
    if isinstance(value, (Concrete, MemoryRef, ArgumentValue)):
        value = slice_value(value, 0, size * 8)
    if not isinstance(value, ArgumentValue):
        return ValueRelation(value, size)
    current = value
    ops = []
    while current.source is not None:
        if len(ops) >= 24:
            return ValueRelation(unknown(UnknownReason.BUDGET_EXCEEDED, "summary expression depth limit"), size)
        ops.append(Transform(current.operation, current.size, current.operand))
        current = current.source
    call_ea = returns.get(current.arg_index) if returns is not None else None
    index = current.arg_index if call_ea is None else None
    label = f"arg{index}" if call_ea is None else f"ret({call_ea:#x})"
    chain = tuple(reversed(ops))
    public = _apply(Symbolic(label), current.size, chain, size)
    if isinstance(public, Unknown):
        return ValueRelation(public, size)
    return ValueRelation(public, size, index, call_ea, chain, current.size)


@dataclass(frozen=True)
class CallRelation(_JsonResult):
    call_ea: int
    target_ea: int | None
    arguments: tuple[ValueRelation, ...]
    is_tail: bool = False
    failure: Unknown | None = None

    def argument(self, index: int) -> ValueRelation | None:
        return self.arguments[index] if type(index) is int and 0 <= index < len(self.arguments) else None

    @property
    def forwarding(self) -> tuple[tuple[int, int], ...]:
        """Pairs of source entry index and destination argument index, unmodified only."""
        return tuple((arg.arg_index, i) for i, arg in enumerate(self.arguments) if arg.is_forwarded)


@dataclass(frozen=True)
class FunctionSummary(_JsonResult):
    """Function-local facts. No bindings from the calling context are stored here."""

    func_ea: int
    entries: tuple[EntrySlot | None, ...]
    calls: tuple[CallRelation, ...]
    return_value: ValueRelation
    return_sites: tuple[int, ...] = ()
    modified_arguments: tuple[int, ...] = ()
    unknown_effects: bool = False
    wrapper_target: int | None = None
    failure: Unknown | None = None
    layout_failure: Unknown | None = None

    @property
    def is_wrapper(self) -> bool:
        return self.wrapper_target is not None and self.failure is None

    def call(self, call_ea: int) -> CallRelation | None:
        return next((site for site in self.calls if site.call_ea == call_ea), None)
