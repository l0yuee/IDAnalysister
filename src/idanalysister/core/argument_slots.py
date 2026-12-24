"""Assemble bounded little-endian call arguments and decode scalar IEEE values.

All fragments of a composite use a single backward query. In particular,
candidate replays share the same predecessor choices and a shared budget.
"""

from __future__ import annotations

import math
import struct
from typing import TYPE_CHECKING

from idanalysister.conventions.base import ArgSlot, SlotKind, split_size
from idanalysister.core.architecture import stack_return_size
from idanalysister.core.bitslice import computed, int_of, opaque
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.ida_types import ArgPart
from idanalysister.core.values import MemoryRef, Unknown, ValueKind, ValueLattice, unknown
from idanalysister.errors import ConventionError

if TYPE_CHECKING:
    from idanalysister.adapters.ida_port import IdaPort
    from idanalysister.core.engine_backward import BackwardResolver


def _invalid(message: str) -> Unknown:
    return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, message)


def _register(port: IdaPort, part: ArgPart) -> tuple[int, int, int, int] | None:
    """Return the register and the occupied parent bit range, excluding guessed widths."""
    reg = part.reg
    if part.reg_name is not None:
        reg = port.register_by_name(part.reg_name)
        size_by_name = getattr(port, "register_size_by_name", None)
        width = size_by_name(part.reg_name) if size_by_name is not None else None
        if width is not None and width < part.size:
            return None
    if type(reg) is not int or not 0 <= reg < 1 << 32:
        return None
    view = port.register_view(reg, part.size)
    if view is None or view.bit_size != part.size * 8:
        return None
    end = view.bit_offset + view.bit_size
    if view.bit_offset < 0 or end > view.parent_bit_size:
        return None
    return reg, view.parent, view.bit_offset, end


def _assemble(
    resolver: BackwardResolver,
    ea: int,
    parts: tuple[ArgPart, ...],
    tail: bool | None,
) -> ValueLattice:
    port = resolver.port
    word = port.pointer_size()
    result = 0
    sources = []
    seen = []
    for part in sorted(parts, key=lambda p: p.offset):
        if part.stack_offset is None:
            location = _register(port, part)
            if location is None:
                return _invalid("unavailable split register or unsupported width")
            reg, parent, low, high = location
        else:
            if tail is None:
                return unknown(UnknownReason.ADAPTER_ERROR, "cannot determine stack layout without call opcode")
            start = part.stack_offset + (word if tail else 0)
            if start + part.size > 1 << (word * 8):
                return _invalid("split stack location out of range")
            reg = port.stack_pointer_reg()
            if reg is None:
                return _invalid("no stack pointer register")
            parent, low, high = None, start * 8, (start + part.size) * 8
        if any(p == parent and a < high and low < b for p, a, b in seen):
            return _invalid("overlapping source locations for split argument")
        seen.append((parent, low, high))
        if resolver._trace:
            resolver._trace.record("fragment", ea, f"byte offset {part.offset}", width=part.size)
        if part.stack_offset is None:
            value = resolver._resolve_register_impl(reg, ea, part.size)
        elif part.size > word:
            value = resolve_wide_stack(resolver, ea, start, part.size)
        else:
            value = resolver._resolve_memory_impl(reg, start, ea, part.size, is_argument_slot=True)
        bits = int_of(value)
        if type(bits) is not int:
            return opaque(value, f"unresolved split argument at byte {part.offset}")
        result |= (bits & ((1 << (part.size * 8)) - 1)) << (part.offset * 8)
        sources.append(value)
    return computed(result, ValueKind.INT, *sources)


def resolve_wide_stack(resolver: BackwardResolver, ea: int, offset: int, size: int) -> ValueLattice:
    """Read adjacent word-sized pieces, including a double pushed in halves."""
    word = resolver.port.pointer_size()
    if (
        type(word) is not int
        or word not in (4, 8)
        or type(size) is not int
        or size not in (8, 16)
        or type(offset) is not int
        or offset < 0
    ):
        return _invalid("unsupported wide stack layout")
    parts = tuple(ArgPart(delta, word, stack_offset=offset + delta) for delta in range(0, size, word))
    return _assemble(resolver, ea, parts, False)


def _floating(value: ValueLattice, size: int) -> ValueLattice:
    if isinstance(value, MemoryRef):
        return MemoryRef(value.addr, _floating(value.value, size))
    bits = int_of(value)
    if type(bits) is not int:
        return opaque(value, "unavailable floating-point bits")
    raw = (bits & ((1 << (8 * size)) - 1)).to_bytes(size, "little")
    (number,) = struct.unpack("<f" if size == 4 else "<d", raw)
    if not math.isfinite(number):
        return _invalid("non-finite floating-point value")
    return computed(number, ValueKind.FLOAT, value)


def resolve_special_slot(
    resolver: BackwardResolver,
    call_ea: int,
    slot: ArgSlot,
    is_tail_call: bool | None,
) -> ValueLattice:
    """Resolve a split or floating-point slot, never guessing missing bits."""
    port = resolver.port
    size = slot.size
    word = port.pointer_size()
    if type(word) is not int or word not in (4, 8):
        return _invalid("unsupported pointer width")
    if type(size) is not int or type(slot.floating) is not bool or (slot.floating and size not in (4, 8)):
        return _invalid("unsupported scalar width")
    if slot.kind is SlotKind.COMPOSITE:
        try:
            if split_size(slot.parts) != size:
                return _invalid("incomplete split argument")
        except ConventionError:
            return _invalid("invalid split argument layout")
        resolver._begin_query()
        value = _assemble(resolver, call_ea, slot.parts, is_tail_call)
    elif not slot.floating:
        return _invalid("expected a split or floating argument")
    elif slot.kind is SlotKind.REGISTER:
        if (stack_return_size(port) == 0
                and slot.reg not in {port.register_by_name(f"{bank}{i}") for i in range(8) for bank in ("s", "d")}):
            return _invalid("unsupported AAPCS64 floating register")
        if _register(port, ArgPart(0, size, reg=slot.reg)) is None:
            return _invalid("unavailable floating register or unsupported width")
        value = resolver.resolve_register(slot.reg, call_ea, size)
    elif is_tail_call is None:
        return unknown(UnknownReason.ADAPTER_ERROR, "cannot determine stack layout without call opcode")
    elif slot.kind is SlotKind.STACK_PUSH:
        if type(slot.stack_push_position) is not int or slot.stack_push_position < 0 or size > word:
            return _invalid("unresolved push position")
        value = resolver.resolve_pushed_argument(slot.stack_push_position + is_tail_call, call_ea, size)
    elif slot.kind is SlotKind.STACK_OFFSET:
        if type(slot.stack_offset) is not int or slot.stack_offset < 0:
            return _invalid("invalid floating stack slot")
        offset = slot.stack_offset + (stack_return_size(port) if is_tail_call else 0)
        if offset + size > 1 << (word * 8):
            return _invalid("floating stack slot out of range")
        value = resolver.resolve_argument_slot(offset, call_ea, size, allow_padding=False)
    else:
        return _invalid("invalid argument layout")
    return _floating(value, size) if slot.floating else value
