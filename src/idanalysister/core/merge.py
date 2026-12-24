"""Lattice join rules shared by the backward resolver and forward engine.

`join` implements the "never guess" contract at control-flow merge points:
two paths agreeing on a concrete value is safe to report; disagreeing paths
— even both being individually fully known — must not be silently resolved
to one of them or averaged, since a wrong concrete answer is worse than an
honest `Unknown` for a reverse engineer.
"""

from __future__ import annotations

import math
from typing import Iterable

from idanalysister.core.bitslice import computed, origin_of, read_argument_view
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.values import (
    ArgumentValue,
    Concrete,
    MemoryRef,
    MutatedRegion,
    SplitRegister,
    Symbolic,
    Unknown,
    ValueKind,
    ValueLattice,
    unknown,
)


def _number(value: object) -> bool:
    # Only format built-in numbers. Extensions can override formatting,
    # and conversion of a very large integer to decimal can itself fail.
    return type(value) is float or (type(value) is int and value.bit_length() <= 512)


def _symbolic_difference(a: str, b: str) -> Unknown:
    detail = f"{a!r} vs {b!r}" if type(a) is type(b) is str else "different symbolic expressions"
    return unknown(UnknownReason.DIVERGENT_SYMBOLIC, detail=detail)


def join(a: ValueLattice, b: ValueLattice) -> ValueLattice:
    if isinstance(a, Unknown):
        return a
    if isinstance(b, Unknown):
        return b
    if isinstance(a, Concrete) and isinstance(b, Concrete):
        if a.value == b.value:
            if type(a.value) is float or type(b.value) is float:
                # IEEE +0 and -0 compare equal in Python, but have distinct
                # bit patterns and remain separate argument candidates.
                if type(a.value) is not type(b.value) or math.copysign(1, a.value) != math.copysign(1, b.value):
                    return unknown(UnknownReason.DIVERGENT_PATHS, "different floating-point values")
            # `kind` is a formatting hint, not part of the value: `mov eax,
            # offset x` and `lea eax, x` agree. Keep the more telling one.
            kept, other = (b, a) if b.kind is ValueKind.POINTER else (a, b)
            if origin_of(other) is not None:
                return computed(kept.value, kept.kind, a, b)
            return kept
        detail = "different concrete values"
        if _number(a.value) and _number(b.value):
            detail = f"{a.value} vs {b.value}"
        return unknown(UnknownReason.DIVERGENT_PATHS, detail=detail)
    if isinstance(a, Symbolic) and isinstance(b, Symbolic):
        # Two argument views may have the same display text but refer to
        # different bits or widths. Never promote a plain Symbolic string
        # supplied by an extension into tracked argument provenance.
        if a == b:
            return a
        return _symbolic_difference(a.expr, b.expr)
    if isinstance(a, MemoryRef) and isinstance(b, MemoryRef):
        if a.addr == b.addr:
            return MemoryRef(addr=a.addr, value=join(a.value, b.value))
        detail = "different memory addresses"
        if type(a.addr) is type(b.addr) is int:
            detail = f"{a.addr:#x} vs {b.addr:#x}"
        return unknown(UnknownReason.DIVERGENT_PATHS, detail=detail)
    if isinstance(a, MutatedRegion) and isinstance(b, MutatedRegion):
        if a.base_expr == b.base_expr:
            return a
        return _symbolic_difference(a.base_expr, b.base_expr)
    # Different lattice shapes entirely (e.g. Concrete vs Symbolic) — no
    # sound way to reconcile without deeper reasoning.
    return unknown(UnknownReason.DIVERGENT_PATHS, detail="different kinds of values")


def join_all(values: Iterable[ValueLattice]) -> ValueLattice:
    values = list(values)
    if not values:
        return unknown(UnknownReason.NO_DEFINITION_FOUND)
    result = values[0]
    # A fan-in with many identical constants from different reads should
    # collect all origins once, rather than copying a growing tuple per arm.
    if type(result) is Concrete and type(result.value) is int and len(values) > 1 and all(
        type(v) is Concrete and type(v.value) is int and v.value == result.value for v in values
    ):
        kind = ValueKind.POINTER if any(v.kind is ValueKind.POINTER for v in values) else result.kind
        if result.kind is kind and not any(origin_of(v) is not None for v in values):
            return result
        return computed(result.value, kind, *values)
    for value in values[1:]:
        result = join(result, value)
    return result


def join_registers(values: Iterable[ValueLattice]) -> ValueLattice:
    """Keep a shared subregister even if its untracked upper bits differ.

    For example, a branch containing `mov ecx, ecx` makes the upper half
    of RCX zero. The other incoming path may only define the argument's
    low 32 bits. Both still agree on ECX.
    """
    incoming = list(values)
    if incoming and not isinstance(incoming[0], (Concrete, MemoryRef)) and all(v == incoming[0] for v in incoming[1:]):
        return incoming[0]
    if not incoming or not all(isinstance(v, (ArgumentValue, SplitRegister)) for v in incoming):
        return join_all(incoming)

    def shared(offset: int, bits: int) -> ArgumentValue | None:
        first = read_argument_view(incoming[0], offset, bits)
        if isinstance(first, ArgumentValue) and all(
            read_argument_view(v, offset, bits) == first for v in incoming[1:]
        ):
            return first.at(offset)
        return None

    for bits in (64, 32, 16):
        common = shared(0, bits)
        if common is not None:
            return common
    low, high = shared(0, 8), shared(8, 8)
    if low is not None and high is not None:
        return SplitRegister(low, high)
    return low or high or unknown(UnknownReason.DIVERGENT_SYMBOLIC, "argument register views differ")


def widen_register(previous: ValueLattice, current: ValueLattice, widened: Unknown) -> ValueLattice:
    """Forget a changing expression while preserving an invariant byte."""
    if previous == current:
        if isinstance(previous, (Concrete, MemoryRef)):
            return join(previous, current)
        return current
    if isinstance(previous, (ArgumentValue, SplitRegister)) and isinstance(current, (ArgumentValue, SplitRegister)):
        common = join_registers((previous, current))
        if isinstance(common, (ArgumentValue, SplitRegister)):
            return common
    return widened
