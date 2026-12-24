"""Conservative, context-free relations for one function.

This walk never follows a call recursively. A call result gets a distinct
typed seed, so neither display text nor values bound by a particular caller
can enter the function summary. Only converged observations are published.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from idanalysister.conventions.base import ArgSlot, SlotKind
from idanalysister.core.architecture import architecture_name, stack_return_size
from idanalysister.core.bitslice import slice_value
from idanalysister.core.cfg_model import build_cfg
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.engine_forward import ForwardSymbolicEngine
from idanalysister.core.frame_model import STACK, FrameModel
from idanalysister.core.ida_types import BasicBlockInfo
from idanalysister.core.insn_model import Instruction, OperandKind
from idanalysister.core.merge import join_all
from idanalysister.core.state import AbstractState
from idanalysister.core.values import ArgumentValue, Concrete, Unknown, ValueLattice, unknown
from idanalysister.core.x86_model import only_pushes_its_address, runs_part_of_own_function
from idanalysister.interproc.models import CallRelation, FunctionSummary, ValueRelation, relation
from idanalysister.interproc.transport import special, transport
from idanalysister.locators.register_locators import MovRegImmLocator

if TYPE_CHECKING:
    from idanalysister.interproc.session import AnalysisSession, Layout

_MAX_CALLS = 1024
_MAX_ARGUMENTS_TOTAL = 8192
_MAX_BLOCKS = 4096
_MAX_EDGES = 16384
_MAX_STACK_CELLS = 1024
_MAX_STATE_ITEMS = 1 << 20
_MAX_ALIAS_CHECKS = 1 << 19
_RETURN = ("ret", "retn")
_SETUP = frozenset(
    {
        "nop",
        "endbr32",
        "endbr64",
        "mov",
        "movzx",
        "movsx",
        "movsxd",
        "xchg",
        "lea",
        "push",
        "pop",
        "add",
        "sub",
        "xor",
        "leave",
    }
)


def _direct(instr: Instruction) -> int | None:
    op = instr.operand(0)
    if op and op.kind is OperandKind.NEAR and type(op.addr) is int and 0 <= op.addr < (1 << 64) - 1:
        return op.addr
    return None


class _FramePort:
    """Frame-only adapter for ABI clobbers and a straight-line SP fallback.

    StackPositions already interprets explicit writes such as sub esp, N
    and mov ebp, esp. It only needs a running delta for pushes and pops.
    Stop at control flow, unknown implicit SP effects or conflicting data.
    Continue across a call only if its ABI leaves SP unchanged.
    """

    def __init__(self, session: AnalysisSession, entry: BasicBlockInfo):
        self.port = session.extractor.port
        self.deltas = {}
        if architecture_name(self.port) == "aarch64":
            # BL updates the link register, and no x86 push sequence applies.
            return
        if entry.pred_starts or self.port.get_sp_delta(entry.start_ea, entry.start_ea) is not None:
            return
        sp = self.port.stack_pointer_reg()
        delta = 0
        word = self.port.pointer_size()
        calls = arguments = 0
        for i, instr in enumerate(session.extractor.cache.iter_range(entry.start_ea, entry.end_ea)):
            if not instr or i >= session.max_instructions:
                break
            if self.port.get_sp_delta(entry.start_ea, instr.ea) is not None:
                break
            self.deltas[instr.ea] = delta
            if only_pushes_its_address(instr):
                delta -= word
                continue
            if instr.is_call:
                target = _direct(instr)
                calls += 1
                if calls > _MAX_CALLS or target is None:
                    break
                called = session.layout(target)
                arguments += len(called.slots)
                if arguments > _MAX_ARGUMENTS_TOTAL:
                    break
                # A register-only callee-cleanup call has no parameters
                # on the stack to remove. A partial declaration cannot
                # give that guarantee.
                leaves_sp = called.convention_name in ("cdecl", "ms_x64", "sysv_x64") or (
                    called.convention_name in ("fastcall", "thiscall", "stdcall")
                    and called.stack_complete
                    and all(slot.kind is SlotKind.REGISTER for slot in called.slots)
                )
                if not leaves_sp:
                    break
                continue
            if instr.is_control_transfer or instr.mnem.startswith(("j", "ret", "loop")):
                break
            if instr.is_push:
                delta -= instr.push_width(word)
            elif instr.mnem == "pop":
                op = instr.operand(0)
                if not op or op.reg == sp or op.dtype_size not in (2, word):
                    break
                delta += op.dtype_size
            elif sp in instr.implicit_reg_writes or instr.mnem in ("enter", "leave", "pushf", "popf"):
                break

    def __getattr__(self, name):
        return getattr(self.port, name)

    def call_clobbered_registers(self) -> frozenset[int]:
        # StackPositions uses a function-wide set. Never carry a stale
        # stack alias in RDI/RSI across a System V call in an MS database.
        clobbered = frozenset(self.port.call_clobbered_registers())
        if architecture_name(self.port) == "x86_64":
            extra = (self.port.register_by_name(name) for name in ("rsi", "rdi"))
            clobbered |= frozenset(reg for reg in extra if reg is not None)
        return clobbered

    def get_sp_delta(self, func_ea: int, ea: int) -> int | None:
        if ea in self.deltas:
            return self.deltas[ea]
        return self.port.get_sp_delta(func_ea, ea)


class _FunctionWalk(ForwardSymbolicEngine):
    _require_verified_frame = True

    def __init__(self, session: AnalysisSession, func_ea: int, layout: Layout):
        ex = session.extractor
        super().__init__(ex.port, ex.cache, ex.registry, max_instructions=session.max_instructions)
        self.session = session
        self.ea = func_ea
        self.layout = layout
        self.word = self.port.pointer_size()
        self.arm = architecture_name(self.port) == "aarch64"
        self.tail_bias = stack_return_size(self.port)
        self.retreg = self.port.return_value_reg()
        self.cfg = build_cfg(self.port, func_ea)
        self.calls: dict[int, CallRelation] = {}
        self.returns: dict[int, int] = {}
        self.literals: dict[int, Concrete] = {}
        self.exits: dict[int, ValueLattice] = {}
        self.writes: dict[int, set[int]] = {}
        self.last: dict[int, Instruction] = {}
        self.failure: Unknown | None = None
        self.total_arguments = 0
        self.special_reads = 0
        self.state_items = 0
        self.alias_checks = 0
        self.external_write = False
        self.simple = True

    def run(self) -> FunctionSummary:
        entry = self.cfg.block_containing(self.ea)
        if entry is None or entry.start_ea != self.ea:
            return _failed(
                self.ea, self.layout, unknown(UnknownReason.NO_DEFINITION_FOUND, "no function entry")
            )
        if (
            len(self.cfg.blocks) > _MAX_BLOCKS
            or sum(len(b.succ_starts) for b in self.cfg.blocks) > _MAX_EDGES
            or sum(len(b.pred_starts) for b in self.cfg.blocks) > _MAX_EDGES
        ):
            return _failed(self.ea, self.layout, unknown(UnknownReason.BUDGET_EXCEEDED, "CFG limit"))
        blocks = sorted(self.cfg.blocks, key=lambda b: b.start_ea)
        if any(b.end_ea < b.start_ea for b in blocks) or any(
            a.end_ea > b.start_ea or a.start_ea == b.start_ea for a, b in zip(blocks, blocks[1:])
        ):
            return _failed(
                self.ea, self.layout, unknown(UnknownReason.INDIRECT_CONTROL_FLOW, "overlapping blocks")
            )
        self._frame = FrameModel(_FramePort(self.session, entry), self.cache, self.registry, self.cfg, self.ea)
        if not self._frame.complete:
            reason = self._frame.positions.failure_reason or UnknownReason.ADAPTER_ERROR
            return _failed(self.ea, self.layout, unknown(reason, "stack analysis incomplete"))
        initial = AbstractState(register_view=self.port.register_view)
        for index, slot in enumerate(self.layout.entries):
            if slot is None:
                continue
            value = ArgumentValue.seed(index, slot.size)
            if slot.reg is None:
                # Validated entry slots cannot overlap. Avoid quadratic
                # interval invalidation when seeding many arguments.
                initial.stack[(STACK, slot.stack_offset, slot.size)] = value
            elif slot.size == 1:
                # AL and AH may be separate parameters of a custom ABI.
                initial.set_register(slot.reg, value, slot.size)
            else:
                initial.seed_argument(slot.reg, value)

        failure = self._run_to_fixpoint(self.cfg, entry, None, 0, initial, self.ea)
        if isinstance(failure, Unknown):
            return _failed(self.ea, self.layout, failure)
        return self._finish(entry)

    def _join_states(self, states: list[AbstractState]) -> AbstractState:
        if len(states) > 1:
            # For every cell absent from a predecessor, load_stack scans
            # that predecessor's entire stack for a covering wider value.
            # Charge the comparisons before a wide switch can multiply them.
            cells = len(set().union(*(state.stack for state in states)))
            self.alias_checks += sum((cells - len(s.stack)) * len(s.stack) for s in states)
            if cells > _MAX_STACK_CELLS or self.alias_checks > _MAX_ALIAS_CHECKS:
                self.failure = unknown(UnknownReason.BUDGET_EXCEEDED, "stack merge comparison limit")
                return AbstractState()
        return super()._join_states(states)

    def _simulate_block(
        self,
        block: BasicBlockInfo,
        in_state: AbstractState,
        func_ea: int,
        budget: dict,
        stop_before_ea: int | None = None,
        start_ea: int | None = None,
    ) -> tuple[AbstractState, Unknown | None]:
        # The fixpoint retains both states of each block. An instruction
        # limit alone doesn't bound the cost of propagating many live cells.
        if self.failure is not None:
            return in_state, self.failure
        state, failure = super()._simulate_block(block, in_state, func_ea, budget, stop_before_ea, start_ea)
        self.state_items += (
            len(in_state.stack) + len(in_state.registers) + len(state.stack) + len(state.registers)
        )
        if self.state_items > _MAX_STATE_ITEMS or len(state.stack) > _MAX_STACK_CELLS:
            self.failure = unknown(UnknownReason.BUDGET_EXCEEDED, "function state limit")
        return state, self.failure or failure

    def _forget_exposed_cells(
        self,
        instr: Instruction,
        state: AbstractState,
        func_ea: int,
        below: int = 0,
    ) -> None:
        # Each cell may require checking every address taken earlier.
        # A sequence of alternating LEAs and calls otherwise has cubic
        # worst-case cost even in a short, straight-line function.
        self.alias_checks += len(state.stack) * self._frame.taken_count
        if self.alias_checks > _MAX_ALIAS_CHECKS:
            self.failure = unknown(UnknownReason.BUDGET_EXCEEDED, "stack alias comparison limit")
            return
        super()._forget_exposed_cells(instr, state, func_ea, below)

    def _argument(
        self, state: AbstractState, slot: ArgSlot, top: tuple[str, int] | None, tail: bool
    ) -> ValueRelation:
        size = slot.size or self.word
        value = unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "unavailable argument location")
        if slot.kind is SlotKind.REGISTER and slot.reg is not None:
            if slot.size is None:
                view = self.port.register_view(slot.reg)
                if view is not None:
                    size = view.bit_size // 8
            value = state.get_register(slot.reg, size)
        elif top is not None:
            offset = _stack_offset(slot, self.word)
            if offset is not None and offset >= 0:
                # A near x86 tail jump retains a stack return address. BL
                # and B on AArch64 have the same argument-area base.
                bias = self.tail_bias if tail else 0
                value = state.load_stack(top[0], top[1] + offset + bias, size)
        return relation(self._fold_literal(value, size), size, self.returns)

    def _narrow_literal(self, instr: Instruction, state: AbstractState) -> None:
        """Keep writes such as mov al, 42 without claiming anything about AH or EAX."""
        dst, src = instr.operand(0), instr.operand(1)
        if (
            dst is None
            or dst.kind is not OperandKind.REG
            or dst.dtype_size not in (1, 2)
            or src is None
            or src.kind is not OperandKind.IMMEDIATE
            or type(src.imm_value) is not int
            or not instr.is_pure_definition_of(0)
            or instr.implicit_reg_writes
            or type(self.registry.match(instr)) is not MovRegImmLocator
        ):
            return
        size = dst.dtype_size
        view = self.port.register_view(dst.reg, size)
        if view is None or view.write_defines_parent or view.bit_size != size * 8:
            return
        number = src.imm_value & ((1 << (8 * size)) - 1)
        # Disjoint namespaces above the input indices: odd offsets for
        # immutable (width, bits) pairs and even offsets for return sites.
        token = len(self.layout.entries) + 2 * ((size << 16) | number) + 1
        self.literals[token] = Concrete(number)
        state.set_register(dst.reg, ArgumentValue(hex(number), token, size, size), size)

    def _fold_literal(self, value: ValueLattice, size: int) -> ValueLattice:
        if isinstance(value, ArgumentValue) and value.arg_index in self.literals:
            return relation(value, size).apply(self.literals[value.arg_index])
        return value

    def _observe_call(self, instr: Instruction, target: int | None, state: AbstractState) -> ValueLattice:
        tail = not instr.is_call
        new = instr.ea not in self.calls
        if new and len(self.calls) >= _MAX_CALLS:
            self.failure = unknown(UnknownReason.BUDGET_EXCEEDED, "call site limit")
            return self.failure
        if target is None or runs_part_of_own_function(instr) or (
            target != self.ea and self.cfg.block_containing(target) is not None
        ):
            failure = unknown(UnknownReason.INDIRECT_CONTROL_FLOW, "indirect or unsupported transfer")
            self.calls[instr.ea] = CallRelation(instr.ea, target, (), tail, failure)
            return failure

        called = self.session.layout(target)
        if new:
            self.total_arguments += len(called.slots)
            if self.total_arguments > _MAX_ARGUMENTS_TOTAL or len(called.slots) > self.session.max_arguments:
                self.failure = unknown(UnknownReason.BUDGET_EXCEEDED, "call arguments limit")
                return self.failure
        top = self._stack_top(instr, self.ea)
        def argument(slot):
            if not special(slot):
                return self._argument(state, slot, top, tail)
            if self.arm and slot.floating:
                # An AAPCS64 wrapper can reload an incoming floating stack
                # slot and spill it back before a tail transfer. Preserve
                # only an exact, untransformed scalar of the same width.
                entry = self._argument(state, slot, top, tail)
                i = entry.arg_index
                if (entry.is_forwarded and 0 <= i < len(self.layout.slots)
                        and self.layout.slots[i].floating and self.layout.slots[i].size == slot.size):
                    return entry
            return transport(self, instr, slot)

        arguments = tuple(argument(slot) for slot in called.slots)
        self.calls[instr.ea] = CallRelation(instr.ea, target, arguments, tail, called.failure)
        if not called.return_supported or self.retreg is None:
            return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "callee has no supported scalar return")
        token = len(self.layout.entries) + 2 * instr.ea
        self.returns[token] = instr.ea
        return ArgumentValue(f"ret({instr.ea:#x})", token, called.return_size, called.return_size)

    def _apply_call(self, instr: Instruction, state: AbstractState, func_ea: int) -> AbstractState:
        if only_pushes_its_address(instr):
            return super()._apply_call(instr, state, func_ea)
        target = _direct(instr)
        result = self._observe_call(instr, target, state)
        if self.failure is not None:
            return state
        state = super()._apply_call(instr, state, func_ea)
        if self.retreg is not None and all(reg != self.retreg for reg, _ in instr.call_results):
            if isinstance(result, ArgumentValue):
                state.seed_argument(self.retreg, result)
            else:
                state.set_register(self.retreg, result)
        called = (
            self.session.layout(target) if target is not None and self.calls[instr.ea].failure is None else None
        )
        abi = called.convention_name if called else None
        if self.word == 8 and not self.arm and abi != "ms_x64":
            # The database may default to MS x64 even when the callee
            # uses System V or the ABI is not known.
            for name in ("rsi", "rdi"):
                reg = self.port.register_by_name(name)
                if reg is not None and all(written != reg for written, _ in instr.call_results):
                    state.invalidate_register(reg, UnknownReason.INDIRECT_CONTROL_FLOW)
        top = self._stack_top(instr, self.ea)
        if top is None or called is None or not called.stack_complete:
            state.stack.clear()
        else:
            # The callee owns its stack arguments, including the home
            # space on MS x64. Distinct locals remain usable.
            if self.word == 8 and not self.arm and abi == "ms_x64":
                state.forget_stack(top[0], top[1], top[1] + 32)
            for slot in called.slots:
                offset = _stack_offset(slot, self.word)
                if offset is not None:
                    start = top[1] + offset
                    state.forget_stack(top[0], start, start + max(slot.size or self.word, self.word))
        return state

    def _observe_writes(self, instr: Instruction, state: AbstractState) -> None:
        for op in instr.operands:
            if not op.is_memory or not instr.is_written(op.number):
                continue
            # Overwrite observations when a loop changes the incoming state.
            modified = self.writes.setdefault(instr.ea, set())
            location = self._frame.locate(op.reg, op.disp, instr.ea)
            if location and location[0] == STACK and not (op.has_index or op.segment_name or instr.is_repeated):
                start = location[1]
                end = start + (op.dtype_size or self.word)
                if end <= 0:
                    continue
                for slot in self.layout.entries:
                    if slot is not None and slot.stack_offset is not None:
                        if slot.stack_offset < end and start < slot.stack_offset + slot.size:
                            modified.add(slot.index)
            elif op.reg is not None and not op.segment_name:
                # A scaled index can be an ordinary integer, even when
                # the base is a known argument pointer.
                source = state.get_register(op.reg, self.word)
                if isinstance(source, ArgumentValue) and source.arg_index < len(self.layout.entries):
                    modified.add(source.arg_index)
            self.external_write = True

    def _step(self, instr: Instruction, state: AbstractState, func_ea: int) -> AbstractState:
        if self.failure is not None:
            return state
        if len(state.stack) > _MAX_STACK_CELLS:
            self.failure = unknown(UnknownReason.BUDGET_EXCEEDED, "live stack cell limit")
            return state
        block = self.cfg.block_containing(instr.ea)
        if block is None or instr.next_ea > block.end_ea:
            self.failure = unknown(UnknownReason.INDIRECT_CONTROL_FLOW, "instruction outside block")
            return state
        self.last[block.start_ea] = instr
        if instr.is_call:
            return self._apply_call(instr, state, func_ea)
        if instr.mnem in _RETURN:
            if self.retreg is None or not self.layout.return_supported:
                result = unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "no supported scalar return")
            else:
                result = state.get_register(self.retreg, self.layout.return_size)
            self.exits[instr.ea] = self._fold_literal(result, self.layout.return_size)
            return state
        if instr.mnem.startswith(("j", "loop")):
            target = _direct(instr)
            if target is not None and self.cfg.block_containing(target) and target not in block.succ_starts:
                self.failure = unknown(UnknownReason.INDIRECT_CONTROL_FLOW, "missing branch edge")
                return state
            if instr.mnem != "jmp":
                self.simple = False
                if target is not None and target not in block.succ_starts:
                    self.failure = unknown(UnknownReason.INDIRECT_CONTROL_FLOW, "unresolved branch exit")
                return super()._step(instr, state, func_ea)
            if target is not None and self.cfg.block_containing(target) is None:
                owner = self.port.get_func_start(target)
                if owner is not None and owner != target:
                    target = None
            elif target is not None or block.succ_starts:
                # A local jump or switch dispatch is not a call.
                self.simple = False
                return state
            result = self._observe_call(instr, target, state)
            self.exits[instr.ea] = slice_value(result, 0, self.layout.return_size * 8)
            return state

        self.writes.pop(instr.ea, None)
        self._observe_writes(instr, state)
        if instr.mnem not in _SETUP or instr.is_repeated:
            self.simple = False
            if instr.mnem not in ("test", "cmp") and not instr.mnem.startswith("j"):
                self.external_write = True
        state = super()._step(instr, state, func_ea)
        if instr.mnem == "mov":
            self._narrow_literal(instr, state)
        return state

    def _wrapper(self, result: ValueRelation) -> int | None:
        if not self.simple or self.external_write or len(self.calls) != 1 or len(self.exits) != 1:
            return None
        call = next(iter(self.calls.values()))
        if call.target_ea in (None, self.ea):
            return None
        if call.is_tail and call.call_ea == self.ea and len(self.last) == 1:
            # A one-instruction thunk needs no type information to name
            # its destination. Argument facts still require known layouts.
            return call.target_ea
        if (
            self.layout.failure
            or call.failure
            or not self.session.layout(call.target_ea).stack_complete
            or any(not (a.is_forwarded or isinstance(a.value, Concrete)) for a in call.arguments)
        ):
            return None
        if not self.layout.returns_void and (result.return_call_ea != call.call_ea or result.transforms):
            return None
        return call.target_ea

    def _finish(self, entry: BasicBlockInfo) -> FunctionSummary:
        order = self.cfg.reverse_postorder(entry)
        incomplete = False
        terminal = set()
        for start in order:
            block = self.cfg.block_at(start)
            if block.start_ea == block.end_ea:
                continue  # IDA external block
            if len(block.succ_starts) > 1 or start in self.cfg.cyclic_starts:
                self.simple = False
            last = self.last.get(start)
            if last is not None and last.ea in self.exits:
                terminal.add(last.ea)
                if block.succ_starts:
                    call = self.calls.get(last.ea)
                    if call is None or block.succ_starts != (call.target_ea,):
                        incomplete = True
            elif not block.succ_starts or any(self.cfg.block_containing(s) is None for s in block.succ_starts):
                incomplete = True
        if terminal != self.exits.keys():
            return _failed(
                self.ea, self.layout, unknown(UnknownReason.INDIRECT_CONTROL_FLOW, "exit within block")
            )
        if incomplete:
            self.simple = False
            self.external_write = True
            value = unknown(UnknownReason.INDIRECT_CONTROL_FLOW, "unresolved function exit")
        elif not self.layout.return_supported:
            value = unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "no supported scalar return")
        else:
            value = join_all(self.exits.values())
        result = relation(value, self.layout.return_size, self.returns)
        return FunctionSummary(
            self.ea,
            self.layout.entries,
            tuple(self.calls[ea] for ea in sorted(self.calls)),
            result,
            return_sites=tuple(sorted(self.exits)),
            modified_arguments=tuple(sorted(set().union(*self.writes.values()))),
            unknown_effects=self.external_write or bool(self.calls),
            wrapper_target=self._wrapper(result),
            layout_failure=self.layout.failure,
        )


def _stack_offset(slot: ArgSlot, word: int) -> int | None:
    if slot.kind is SlotKind.STACK_PUSH and slot.stack_push_position is not None:
        return slot.stack_push_position * word
    if slot.kind is SlotKind.STACK_OFFSET:
        return slot.stack_offset
    return None


def _failed(ea: int, layout: Layout, failure: Unknown) -> FunctionSummary:
    return FunctionSummary(
        ea,
        layout.entries,
        (),
        ValueRelation(failure, layout.return_size),
        unknown_effects=True,
        failure=failure,
        layout_failure=layout.failure,
    )


def analyze(session: AnalysisSession, func_ea: int) -> FunctionSummary:
    """Summarize all reachable blocks under the session's fixed layouts."""
    return _FunctionWalk(session, func_ea, session.layout(func_ea)).run()
