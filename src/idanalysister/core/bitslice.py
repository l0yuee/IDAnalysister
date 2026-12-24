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


def origin_of(value: ValueLattice) -> int | None:
    """The address that `value` was read from, or from whose content it was
    computed."""
    if isinstance(value, MemoryRef):
        return value.addr
    return value.from_memory if isinstance(value, Concrete) else None


def origins_of(value: ValueLattice) -> tuple[int, ...]:
    """All influencing addresses in first-use order, including address zero."""
    if isinstance(value, Concrete):
        if value.from_memory is None:
            return ()
        return (value.from_memory, *value.memory_origins)
    if not isinstance(value, MemoryRef):
        return ()
    addresses = {}
    seen = set()
    while isinstance(value, MemoryRef):
        if id(value) in seen:
            raise ValueError("cyclic memory reference")
        seen.add(id(value))
        addresses[value.addr] = None
        value = value.value
    addresses.update(dict.fromkeys(origins_of(value)))
    return tuple(addresses)


def _attach(result: Concrete, origins: tuple[int, ...]) -> Concrete:
    # Only called on a freshly created result. A frozen input may also be
    # present in another branch, a checkpoint or a query cache.
    if origins:
        object.__setattr__(result, "from_memory", origins[0])
        if len(origins) > 1:
            object.__setattr__(result, "memory_origins", origins[1:])
    return result


def with_origins(value: Concrete, origins: tuple[int, ...]) -> Concrete:
    """Copy a concrete payload with the given memory origins."""
    return _attach(Concrete(value.value, value.kind), tuple(dict.fromkeys(origins)))


def computed(value, kind: ValueKind = ValueKind.INT, *sources: ValueLattice) -> Concrete:
    """A read-only operand cannot cancel another operand's writable origin."""
    result = Concrete(value, kind)
    if not sources or all(origin_of(source) is None for source in sources):
        return result
    if len(sources) == 1:
        return _attach(result, origins_of(sources[0]))
    origins = dict.fromkeys(addr for source in sources for addr in origins_of(source))
    return _attach(result, tuple(origins))


def dependent_on(value: ValueLattice, source: ValueLattice) -> ValueLattice:
    """Keep the reads used to select an address alongside its loaded bits."""
    if origin_of(source) is None:
        return value
    if isinstance(value, Concrete):
        return computed(value.value, value.kind, value, source)
    if isinstance(value, MemoryRef) and isinstance(value.value, Concrete):
        inner = value.value
        return MemoryRef(value.addr, computed(inner.value, inner.kind, inner, source))
    return value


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


def extend_argument(value: ArgumentValue, size: int, *, signed: bool = False) -> ValueLattice:
    """Extend to a byte width, keeping a reversible link to the low part."""
    if size < value.size:
        return opaque(value, "extension would discard argument bits")
    if size == value.size:
        return value.at(0)
    # Successive zero extensions collapse, as does sign-extending an
    # already zero-extended number (the sign bit is necessarily clear).
    if value.operation == "zext" or (signed and value.operation == "sext"):
        return extend_argument(value.source, size, signed=value.operation == "sext")
    operation = "sext" if signed else "zext"
    return value.derive(operation, size, f"{operation}{value.size * 8}({value.expr})")


def _slice_argument(value: ArgumentValue, bit_offset: int, bit_size: int) -> ValueLattice:
    end = bit_offset + bit_size
    if bit_offset < 0 or bit_size <= 0 or bit_size % 8 or end > value.size * 8:
        return opaque(value, "read outside the known argument view")
    if bit_size == value.size * 8:
        return value.at(0)
    if value.operation == "slice":
        return _slice_argument(value.source, value.operand + bit_offset, bit_size)
    if value.operation in ("sext", "zext"):
        source = value.source
        if end <= source.size * 8:
            return _slice_argument(source, bit_offset, bit_size)
        if bit_offset == 0:
            return extend_argument(source, bit_size // 8, signed=value.operation == "sext")
        if value.operation == "zext" and bit_offset >= source.size * 8:
            return Concrete(0)
    shifted = f"({value.expr} >> {bit_offset})" if bit_offset else value.expr
    expr = f"({shifted} & {(1 << bit_size) - 1:#x})"
    return value.derive("slice", bit_size // 8, expr, bit_offset)


def read_argument_view(value: ArgumentValue | SplitRegister, offset: int, bits: int) -> ValueLattice:
    """Read a register view by absolute bit position in its parent."""
    if isinstance(value, SplitRegister):
        # Neither part on its own supplies a read of the combined register.
        value = value.low if offset < 8 else value.high
    return _slice_argument(value, offset - value.bit_offset, bits)


def adjust_argument(value: ArgumentValue, delta: int, size: int) -> ValueLattice:
    """A fixed displacement, modulo the instruction's destination width."""
    if not 0 < size <= 8 or size > value.size:
        return opaque(value, "unknown arithmetic width or missing upper bits")
    if size < value.size:
        low = _slice_argument(value, 0, size * 8)
        if not isinstance(low, ArgumentValue):
            return low
        value = low
    if value.operation == "add":
        delta += value.operand
        value = value.source
    modulus = 1 << (8 * size)
    delta %= modulus
    if not delta:
        return value.at(0)
    if delta >= modulus // 2:
        delta -= modulus
    sign = "+" if delta > 0 else "-"
    return value.derive("add", size, f"({value.expr} {sign} {abs(delta):#x})", delta)


def slice_value(value: ValueLattice, bit_offset: int, bit_size: int) -> ValueLattice:
    """Bits `[bit_offset, bit_offset + bit_size)` of `value`.

    Returns `value` itself when the slice changes nothing, so a pointer
    stays labelled a pointer."""
    if isinstance(value, Unknown):
        return value
    if isinstance(value, ArgumentValue):
        return _slice_argument(value, bit_offset, bit_size)
    mask = (1 << bit_size) - 1
    if isinstance(value, Concrete):
        if not isinstance(value.value, int):
            return opaque(value)
        sliced = (value.value >> bit_offset) & mask
        return value if sliced == value.value else computed(sliced, ValueKind.INT, value)
    if isinstance(value, MemoryRef):
        inner = slice_value(value.value, bit_offset, bit_size)
        if bit_offset % 8:
            return computed(inner.value, inner.kind, value) if isinstance(inner, Concrete) else inner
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
    if isinstance(value, ArgumentValue):
        if from_bits != value.size * 8 or to_bits % 8:
            return opaque(value, "inconsistent sign extension widths")
        return extend_argument(value, to_bits // 8, signed=True)
    if isinstance(value, Concrete) and isinstance(value.value, int):
        extended = value.value & ((1 << from_bits) - 1)
        if extended >> (from_bits - 1):
            extended = (extended - (1 << from_bits)) & ((1 << to_bits) - 1)
        return value if extended == value.value else computed(extended, ValueKind.INT, value)
    if isinstance(value, MemoryRef):
        return MemoryRef(addr=value.addr, value=sign_extend_value(value.value, from_bits, to_bits))
    if isinstance(value, Symbolic):
        if from_bits >= _SYMBOLIC_WIDTH_FLOOR:
            return value
        expr = value.expr if value.expr.startswith("(") else f"({value.expr})"
        return Symbolic(f"sext{from_bits}{expr}")
    return opaque(value)
