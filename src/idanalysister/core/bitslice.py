"""Width arithmetic on lattice values: reading part of a value, and
widening one.

A register or memory cell is often written at one width and read at another
(`mov eax, 1234h; movzx ecx, ah`, `mov [ebp-8], eax; movzx ecx, byte
[ebp-8]`, `mov rax, ...; mov ecx, eax`). Passing the full-width value
through unchanged reports a number the program never sees, so both engines
and the move locators go through the helpers here instead.
"""

from __future__ import annotations

from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.values import Concrete, MemoryRef, Symbolic, Unknown, ValueKind, ValueLattice, unknown

#: A symbolic value (`arg0`, `ret(...)`) keeps its plain name when at least
#: this many of its low bits are read. 64-bit code moves ordinary `int`
#: arguments through 32-bit registers constantly; labelling each of those
#: as a truncation would hide the one thing the name is there to say.
_SYMBOLIC_WIDTH_FLOOR = 32


def int_of(value: ValueLattice) -> int | None:
    """The integer `value` stands for, looking through one memory read."""
    if isinstance(value, MemoryRef):
        value = value.value
    if isinstance(value, Concrete) and isinstance(value.value, int):
        return value.value
    return None


def opaque(value: ValueLattice, detail: str = "") -> Unknown:
    """The result of computing with a `value` that has no integer form:
    the original reason if it was already `Unknown`, otherwise "this shape
    cannot be folded". Never the input itself — `ret(...) + 4` is not
    `ret(...)`."""
    if isinstance(value, MemoryRef):
        value = value.value
    if isinstance(value, Unknown):
        return value
    # The detail may leave the process in a JSON report. Never ask a
    # locator's opaque payload for its repr, even on the failure path.
    return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, detail=detail or "value has no integer representation")


def slice_value(value: ValueLattice, bit_offset: int, bit_size: int) -> ValueLattice:
    """Bits `[bit_offset, bit_offset + bit_size)` of `value`.

    Returns `value` itself when the slice changes nothing, so a pointer
    stays labelled a pointer."""
    if isinstance(value, Unknown):
        return value
    mask = (1 << bit_size) - 1
    if isinstance(value, Concrete):
        if not isinstance(value.value, int):
            return opaque(value)
        sliced = (value.value >> bit_offset) & mask
        return value if sliced == value.value else Concrete(sliced, ValueKind.INT)
    if isinstance(value, MemoryRef):
        inner = slice_value(value.value, bit_offset, bit_size)
        if bit_offset % 8:
            return inner
        if inner == value.value and not bit_offset:
            return value
        return MemoryRef(addr=value.addr + bit_offset // 8, value=inner)
    if isinstance(value, Symbolic):
        # (A mask that ends the text but doesn't enclose it belongs to an
        # operand: `sext16(arg0 & 0xffff)` is wider than 16 bits.)
        masked = value.expr.startswith("(") and value.expr.endswith(f" & {mask:#x})")
        if bit_offset == 0 and (bit_size >= _SYMBOLIC_WIDTH_FLOOR or masked):
            return value
        shifted = f"({value.expr} >> {bit_offset})" if bit_offset else value.expr
        return Symbolic(f"({shifted} & {mask:#x})")
    return opaque(value)


def sign_extend_value(value: ValueLattice, from_bits: int, to_bits: int) -> ValueLattice:
    """`value`, read as a signed `from_bits`-bit integer, as the unsigned
    bit pattern of a `to_bits`-bit register."""
    if isinstance(value, Unknown) or from_bits >= to_bits:
        return value
    if isinstance(value, Concrete) and isinstance(value.value, int):
        extended = value.value & ((1 << from_bits) - 1)
        if extended >> (from_bits - 1):
            extended = (extended - (1 << from_bits)) & ((1 << to_bits) - 1)
        return value if extended == value.value else Concrete(extended, ValueKind.INT)
    if isinstance(value, MemoryRef):
        return MemoryRef(addr=value.addr, value=sign_extend_value(value.value, from_bits, to_bits))
    if isinstance(value, Symbolic):
        if from_bits >= _SYMBOLIC_WIDTH_FLOOR:
            return value
        expr = value.expr if value.expr.startswith("(") else f"({value.expr})"
        return Symbolic(f"sext{from_bits}{expr}")
    return opaque(value)
