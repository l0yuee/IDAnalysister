"""Read caller locations once and apply explicit memory effects in order."""

from __future__ import annotations

from dataclasses import dataclass

from idanalysister.conventions.base import CallingConvention, validate_entry_slots
from idanalysister.conventions.inference import PrototypeConvention
from idanalysister.core.architecture import architecture_name, stack_return_size
from idanalysister.core.bitslice import int_of
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.insn_model import Instruction, OperandKind
from idanalysister.core.values import Concrete, ValueKind, ValueLattice, unknown
from idanalysister.core.x86_model import constant_leaf_writes, only_pushes_its_address, runs_part_of_own_function
from idanalysister.errors import ConventionError
from idanalysister.interproc.session import _caller_range
from idanalysister.memory.model import MemoryEffect, MemoryLocation, MemoryRequest, MemorySummary
from idanalysister.memory.replay import Replay
from idanalysister.memory.store import Cell, Stop, Store
from idanalysister.typespec.data import MAX_ELEMENTS


def direct_target(insn: Instruction) -> int | None:
    op = insn.operand(0)
    if op and op.kind in (OperandKind.NEAR, OperandKind.FAR):
        return op.addr
    return None


@dataclass(frozen=True, slots=True)
class Bindings:
    args: tuple[ValueLattice, ...] = ()
    widths: tuple[int | None, ...] = ()
    abi: str = ""
    stack_bytes: int | None = None

    def pointer(self, store: Store, index: int, offset: int, size: int) -> MemoryLocation | None:
        if index >= len(self.args) or self.widths[index] != store.word:
            return None
        location = store.location(self.args[index], offset, size)
        if location is not None and location.space == "stack":
            base = store.location(self.args[index])
            if base is None or not store.within_object(base, location, size):
                return None
        return location

    def extent(self, store: Store, spec: MemoryEffect | MemoryRequest) -> int | None:
        if spec.size is not None:
            size = spec.size
        else:
            index = spec.length_from_arg
            count = int_of(self.args[index]) if index < len(self.args) else None
            if type(count) is not int or count < 0:
                return None
            elements = spec.max_elements if isinstance(spec, MemoryRequest) else MAX_ELEMENTS
            if spec.element_size > 1 and count > elements:
                raise Stop("memory element count limit")
            size = count * spec.element_size
        if size > store.budget.max_bytes:
            raise Stop("requested byte length exceeds max_bytes")
        return size


def bind(
    state: Replay, target: int, required: int,
    convention: CallingConvention | None, num_args: int | None,
    *, tail: bool = False,
) -> Bindings:
    """Capture pre-call arguments. Reject ambiguous or overlapping scalar locations."""
    ex, store = state.ex, state.store
    if num_args is not None and num_args < required:
        raise ValueError("num_args does not cover the requested arguments")
    resolved, count = ex._resolve_convention(target, convention, required if num_args is None else num_args)
    if isinstance(resolved, PrototypeConvention):
        if resolved.guessed:
            store.assumptions.add("guessed_prototype")
        if count > resolved.arg_count:
            store.assumptions.add("prototype_extension")
        count = max(count, resolved.arg_count)
        abi = resolved.prototype.calling_convention
    else:
        if convention is None:
            store.assumptions.add("platform_convention")
        abi = getattr(resolved, "name", "")
    if count > MAX_ELEMENTS:
        raise Stop("memory argument count limit")
    store.budget.charge(count)
    raw = ex._argument_slots(resolved, count)
    if raw is None:
        raise Stop("invalid caller layout", UnknownReason.UNSUPPORTED_OPERAND_SHAPE)
    slots = validate_entry_slots(
        [_caller_range(slot, state.port) for slot in raw], count, state.port, slots=raw, caller=True,
    )
    args, widths = [], []
    # The largest argument referenced in a memory contract is only a lower
    # bound on arity. A callee can pop additional, unmentioned arguments.
    stack_bytes = 0 if num_args is not None or isinstance(resolved, PrototypeConvention) else None
    bias = stack_return_size(state.port)
    for slot in slots:
        widths.append(None if slot is None else slot.size)
        if slot is None:
            args.append(unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "missing or ambiguous scalar"))
            stack_bytes = None
        elif slot.reg is not None:
            args.append(state.regs.get_register(slot.reg, slot.size))
        else:
            offset = slot.stack_offset - bias
            location = state.stack(offset + (bias if tail else 0), slot.size)
            args.append(store.scalar(location, slot.size))
            if stack_bytes is not None:
                stack_bytes = max(stack_bytes, offset + ((slot.size + state.word - 1) // state.word) * state.word)
    return Bindings(tuple(args), tuple(widths), abi, stack_bytes)


def _apply(
    store: Store, ea: int, summary: str, bindings: Bindings, effect: MemoryEffect,
) -> None:
    size = bindings.extent(store, effect)
    destination = bindings.pointer(store, effect.argument, effect.offset, size or 0)
    kind = "summary_" + effect.kind
    if effect.kind == "read" or size == 0:
        store.record(ea, kind, effect.direction, destination, size, effect.argument, summary)
        return
    if destination is None or size is None:
        store.record(ea, kind, effect.direction, destination, size, effect.argument, summary)
        store.invalidate(ea, "possible_alias", "unresolved output address or extent")
        return
    data: bytes | list[Cell] | None = effect.data
    detail = ""
    if effect.kind == "copy":
        source = bindings.pointer(store, effect.source_arg, effect.source_offset, size)
        store.record(ea, "summary_read", "in", source, size, effect.source_arg, summary)
        if source is None:
            detail = "unresolved input pointer"
        elif (not effect.allow_overlap and source.space == destination.space
              and abs(source.offset - destination.offset) < size):
            detail = "overlapping copy without a move contract"
        else:
            # Snapshot first. memmove is defined even if the ranges overlap.
            data = store.read(source, size)
    elif effect.kind == "fill":
        byte = effect.value if effect.value is not None else int_of(bindings.args[effect.value_from_arg])
        if type(byte) is int:
            data = bytes([byte & 0xff]) * size
        else:
            detail = "unresolved fill byte"
    if data is None and not detail:
        detail = "output bytes unspecified"
    store.put(destination, size, ea, kind, data)
    store.record(ea, kind, effect.direction, destination, size, effect.argument, summary, detail)


def _forget_frame(state: Replay, insn: Instruction, abi: str) -> None:
    """Forget the callee's scratch stack, including potential x64 shadow space."""
    store = state.store
    stack = store.cells["stack"]
    top = state.stack()
    if not top or top.space != "stack":
        # SP can point into nominally global data. Neither an x86 return
        # address nor any ABI's callee scratch space is then isolated from
        # the image overlay. Retire both overlays and static fallback.
        store.invalidate(insn.ea, "stack_clobber", "call frame may overlap absolute memory")
        return
    shadow = 32 if architecture_name(state.port) == "x86_64" and abi != "sysv_x64" else 0
    store.budget.charge(len(stack))
    overwritten = [offset for offset in stack if offset < top.offset + shadow]
    if overwritten:
        first = min(overwritten)
        for offset in overwritten:
            stack[offset] = Cell(None, "stack_clobber", insn.ea)
        store.record(insn.ea, "stack_clobber", "out", MemoryLocation("stack", first), top.offset + shadow - first)


def execute_call(
    state: Replay, insn: Instruction, summary: MemorySummary | None, bindings: Bindings | None = None,
    *, pure_result: Concrete | None = None, result_width: int = 0,
) -> None:
    """An undeclared call can clobber any memory. Keep register and stack rules separate."""
    # Apply the same frame checks to earlier calls and the transfer queried
    # by after_call. A normal ABI summary cannot describe a shared frame.
    if runs_part_of_own_function(insn) or insn.moves_stack_pointer:
        raise Stop("call with an unmodelled effect on this function's frame", UnknownReason.INDIRECT_CONTROL_FLOW)
    if only_pushes_its_address(insn):
        state.push_value(insn, Concrete(insn.next_ea, ValueKind.POINTER), state.word)
        return
    store = state.store
    target = direct_target(insn)
    if summary is not None and bindings is None:
        try:
            bindings = bind(state, target, summary.required_args, summary.convention, summary.num_args)
        except ConventionError:
            summary = None
    delta = state.displacement(insn)
    returned = None
    if summary is None:
        store.invalidate(insn.ea, "unknown_call", "no usable effect contract")
    else:
        if pure_result is None:
            store.assumptions.add("declared_call_summary")
        _forget_frame(state, insn, bindings.abi)
        store.record(insn.ea, "pure_return" if pure_result else "call_summary", "contract", None, 0,
                     summary=summary.name)
        for effect in summary.effects:
            _apply(store, insn.ea, summary.name, bindings, effect)
        if summary.returns_arg is not None:
            returned = bindings.args[summary.returns_arg]
        if delta is None:
            delta = summary.stack_cleanup
            if delta is None and (state.word == 8 or bindings.abi == "cdecl"):
                delta = 0
            if delta is None and bindings.abi in ("fastcall", "stdcall", "thiscall"):
                delta = bindings.stack_bytes
    new_top = state.stack(delta) if delta is not None else None
    clobbered = state.port.call_clobbered_registers() | frozenset(insn.implicit_reg_writes)
    writes = constant_leaf_writes(state.port, state.ex.cache, insn, step=store.budget.tick)
    if writes:
        clobbered |= writes
    if architecture_name(state.port) == "x86_64" and (bindings is None or bindings.abi != "ms_x64"):
        # A System V or unresolved callee can also clobber RSI and RDI in an MS database.
        extra = (state.port.register_by_name(name) for name in ("rsi", "rdi"))
        clobbered |= frozenset(reg for reg in extra if reg is not None)
    for reg in clobbered:
        state.regs.invalidate_register(reg)
    state.set_stack(new_top)
    result = state.port.return_value_reg()
    if result is not None and pure_result is not None:
        state.regs.set_integer_return(result, pure_result, result_width)
    elif result is not None:
        state.regs.set_register(result, returned if returned is not None else unknown(UnknownReason.INDIRECT_CONTROL_FLOW))
    for reg, value in insn.call_results:
        state.regs.set_register(reg, Concrete(value, ValueKind.POINTER))
