"""Conservative transport of complete split and floating-point inputs.

Normal scalar entry seeds cannot encode a whole register pair or XMM lane.
Use the physical locations only for a verified, unmodified transfer. A
caller may independently materialize all bits with the existing slot reader.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from idanalysister.conventions.base import ArgSlot, SlotKind, split_size
from idanalysister.core.architecture import architecture_name, stack_return_size
from idanalysister.core.argument_slots import _register
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.ida_types import ArgPart
from idanalysister.core.insn_model import Instruction, OperandKind
from idanalysister.core.values import Concrete, Symbolic, unknown
from idanalysister.errors import ConventionError
from idanalysister.interproc.models import ValueRelation

if TYPE_CHECKING:
    from idanalysister.adapters.ida_port import IdaPort
    from idanalysister.conventions.base import EntrySlot
    from idanalysister.interproc.summary import _FunctionWalk

# Each tuple contains the logical byte offset, storage identity and physical
# bit interval. Stack locations have their own identity (-1).
type _Shape = tuple[tuple[int, int, int, int], ...]


def special(slot: ArgSlot) -> bool:
    return slot.floating or slot.kind is SlotKind.COMPOSITE


def _shape(port: IdaPort, slot: ArgSlot) -> _Shape:
    word = port.pointer_size()
    if (
        type(slot.floating) is not bool
        or type(slot.size) is not int
        or slot.floating
        and slot.size not in (4, 8)
    ):
        return ()
    if slot.kind is SlotKind.COMPOSITE:
        try:
            if split_size(slot.parts) != slot.size:
                return ()
        except ConventionError:
            return ()
        parts = slot.parts
    elif slot.kind is SlotKind.REGISTER:
        parts = (ArgPart(0, slot.size, reg=slot.reg),)
    else:
        offset = slot.stack_offset
        if slot.kind is SlotKind.STACK_PUSH:
            if type(slot.stack_push_position) is not int or slot.size > word:
                return ()
            offset = slot.stack_push_position * word
        if type(offset) is not int or offset < 0:
            return ()
        if slot.entry_stack_offset is not None and slot.entry_stack_offset != offset + stack_return_size(port):
            return ()
        parts = (ArgPart(0, slot.size, stack_offset=offset),)
    result = []
    for part in parts:
        if part.stack_offset is not None:
            start = stack_return_size(port) + part.stack_offset
            if start + part.size > 1 << (word * 8):
                return ()
            result.append((part.offset, -1, 8 * start, 8 * (start + part.size)))
        else:
            location = _register(port, part)
            if location is None:
                return ()
            _, parent, low, high = location
            result.append((part.offset, parent, low, high))
    return tuple(sorted(result))


def valid_specials(port: IdaPort, slots: list[ArgSlot], ranges: list[EntrySlot | None]) -> set[int]:
    """Unverified or aliased storage must never become a forwarding fact."""
    if not any(special(s) for s in slots):
        return set()
    if architecture_name(port) == "aarch64" and any(s.kind is SlotKind.COMPOSITE for s in slots):
        return set()
    indices = set()
    spans = []
    for slot, region in zip(slots, ranges):
        if special(slot):
            shape = _shape(port, slot)
            if not shape:
                return set()
            indices.add(slot.index)
            spans.extend(item[1:] for item in shape)
        elif region is None:
            # This can indicate a collision with a special slot.
            return set()
    spans.sort()
    if any(a[0] == b[0] and a[2] > b[1] for a, b in zip(spans, spans[1:])):
        return set()
    return indices


def _preserved(walk: _FunctionWalk, instr: Instruction, shape: _Shape) -> bool:
    """Recognize an unbranched prelude. Never step past an unknown clobber."""
    entry = walk.cfg.block_containing(walk.ea)
    if not shape or entry.pred_starts or not walk.ea <= instr.ea < entry.end_ea:
        return False
    parents = {part[1] for part in shape}
    if -1 in parents and instr.is_call:
        # The incoming and outgoing stack arguments have different bases.
        return False
    for index, op in enumerate(walk.cache.iter_range(walk.ea, instr.ea)):
        if index >= 32 or op is None or op.is_control_transfer or op.is_repeated:
            return False
        if op.mnem not in ("nop", "endbr32", "endbr64", "mov", "sub", "add", "lea", "push", "pop"):
            return False
        if -1 in parents and op.mnem not in ("nop", "endbr32", "endbr64"):
            return False
        if len(op.operands) != len(op.operand_written):
            return False
        writes = [(reg, 0) for reg in op.implicit_reg_writes]
        for operand in op.operands:
            if op.is_written(operand.number) and operand.kind is OperandKind.REG:
                writes.append((operand.reg, operand.dtype_size))
        for reg, size in writes:
            view = walk.port.register_view(reg, size)
            if (reg if view is None else view.parent) in parents:
                return False
    return True


def transport(walk: _FunctionWalk, instr: Instruction, slot: ArgSlot) -> ValueRelation:
    """Keep an exact untouched identity or read a fully defined local scalar."""
    shape = _shape(walk.port, slot)
    size = slot.size
    if _preserved(walk, instr, shape):
        for source in walk.layout.slots:
            if special(source) and source.floating == slot.floating and _shape(walk.port, source) == shape:
                return ValueRelation(
                    Symbolic(f"arg{source.index}"), size, arg_index=source.index, source_size=size
                )

    # A bounded backward read recovers, e.g., the low XMM lane of MOVD.
    # It never enters another function or performs typed post-processing.
    if walk.special_reads >= 64:
        return ValueRelation(unknown(UnknownReason.BUDGET_EXCEEDED, "special argument read limit"), size)
    walk.special_reads += 1
    ex = walk.session.extractor
    recorder = ex._new_recorder()
    value = ex.resolver.trace_resolution(
        recorder, lambda: ex._resolve_slot(instr.ea, slot, not instr.is_call)
    )
    evidence = recorder.finish()
    if (
        type(value) is Concrete
        and evidence.is_complete
        and len(evidence.candidates) == 1
        and not evidence.assumptions
        and not evidence.truncated
    ):
        return ValueRelation(value, size)
    return ValueRelation(
        unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "split or floating input not directly transferable"),
        size,
    )
