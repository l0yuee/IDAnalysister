"""Forward symbolic propagation engine — drives intra-function argument
value resolution (3.3).

Given the register or stack slot an argument enters a function in, `ForwardSymbolicEngine`
seeds an `AbstractState` with a `Symbolic` placeholder for it and runs a
bounded worklist fixpoint over the function's control-flow graph, applying
each instruction's effect. A locator that actually implements
`apply_forward` gets first refusal; only then does the engine's own central
handling of values moving into or out of memory run. That ordering matters:
`lea reg, [ebp-8]` has a source operand shaped exactly like a memory read
but names an address rather than reading one, so dispatching on operand
shape alone would load the slot's contents instead of computing a pointer
to it. The central path in turn only carries a value
across when the locator says the instruction is a plain move
(`Locator.copied_value`): `bsf ecx, [ebp-8]` has the same operand flags as
`mov ecx, [ebp-8]` and a completely different result.

Whatever else an instruction writes — other operands, registers it changes
without naming them (`Instruction.implicit_reg_writes`), stack cells a
callee holds a pointer to — is dropped from the state, whichever path
handled it. Stack cells are located through the same `core.frame_model` the
backward resolver uses, so `[ebp-8]` and `[esp+18h]` are one cell.

Only blocks that can reach the target are walked, and the walk is bounded by
the number of instructions it simulates. That limit follows the `max_steps`
of the `ParamExtractor`.

At CFG merge points, per-location values are joined via `core.merge.join`; a
block whose incoming state keeps changing is widened to `Unknown` for any
location that hasn't converged, guaranteeing termination.

Stack arguments use a callee-entry location supplied by the convention.
Unknown layouts are rejected. Only stack memory (spills and
reloads of a tracked value) is modeled; writes through any other pointer
(heap/struct pointers) are not tracked as scalar state — see `core.values.MutatedRegion` and the
architecture notes for why that is a deliberate boundary, not an oversight.
"""

from __future__ import annotations

import heapq
from dataclasses import replace
from typing import TYPE_CHECKING

from idanalysister.core.aarch64_model import AArch64Instruction, adjusted_base, index_value
from idanalysister.core.bitslice import int_of, origins_of, sign_extend_value
from idanalysister.core.cfg_model import CfgModel, build_cfg
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.frame_model import FRAME, STACK, FrameModel
from idanalysister.core.ida_types import BasicBlockInfo
from idanalysister.core.insn_model import Instruction, Operand, OperandKind
from idanalysister.core.merge import join_all, join_registers, widen_register
from idanalysister.core.stack_positions import StackRange
from idanalysister.core.state import AbstractState
from idanalysister.core.tracking import TrackingHistory
from idanalysister.core.values import ArgumentValue, Concrete, Symbolic, Unknown, ValueKind, ValueLattice, unknown
from idanalysister.core.x86_model import LeafLimit, constant_leaf_writes, only_pushes_its_address, runs_part_of_own_function
from idanalysister.logging_ import get_logger

if TYPE_CHECKING:
    from idanalysister.adapters.ida_port import IdaPort
    from idanalysister.core.insn_cache import InstructionCache
    from idanalysister.locators.base import LocatorRegistry

_logger = get_logger("core.engine_forward")

_UNTRACKED = unknown(UnknownReason.NO_DEFINITION_FOUND)

#: Below any address: the open end of a range.
_FAR = 1 << 64

#: Instructions a forward walk may simulate per step of `max_steps`. One
#: walk covers the whole function where a backward one looks for a single
#: definition.
STEPS_PER_BACKWARD_STEP = 50


def _defines_forward_semantics(locator) -> bool:
    """Whether `locator` actually implements a forward transfer function,
    rather than inheriting `Locator.apply_forward`'s conservative "clobber
    whatever this writes" default. Only the former is worth running in
    place of the engine's own memory handling."""
    from idanalysister.locators.base import Locator

    return type(locator).apply_forward is not Locator.apply_forward


class ForwardSymbolicEngine:
    # Legacy single-argument walks may use relative frame cells in
    # prologue-free fragments. Whole-function summaries require a proven
    # stack address even when the frame register has no other known value.
    _require_verified_frame = False

    def __init__(
        self,
        port: "IdaPort",
        cache: "InstructionCache",
        registry: "LocatorRegistry",
        max_instructions: int = 200 * STEPS_PER_BACKWARD_STEP,
        max_block_visits: int = 64,
        loop_widen_after: int = 3,
    ):
        self.port = port
        self.cache = cache
        self.registry = registry
        self.max_instructions = max_instructions
        self.max_block_visits = max_block_visits
        self.loop_widen_after = loop_widen_after
        self._frame: FrameModel | None = None
        self._history: TrackingHistory | None = None
        self._active_budget: dict | None = None

    def resolve_at(
        self, func_ea: int, arg_index: int, target_ea: int, initial_reg: int | None, initial_size: int = 0,
        *, stack_offset: int | None = None, history: TrackingHistory | None = None,
    ) -> ValueLattice:
        if (initial_reg is None) == (stack_offset is None):
            return unknown(
                UnknownReason.UNSUPPORTED_OPERAND_SHAPE,
                detail="expected exactly one register or stack position at function entry",
            )
        cfg = build_cfg(self.port, func_ea)
        if cfg.is_empty():
            return unknown(UnknownReason.NO_DEFINITION_FOUND, detail="no CFG for function")
        entry_block = cfg.block_containing(func_ea)
        target_block = cfg.block_containing(target_ea)
        if entry_block is None or target_block is None:
            return unknown(UnknownReason.NO_DEFINITION_FOUND, detail="entry or target not within function")
        self._frame = FrameModel(self.port, self.cache, self.registry, cfg, func_ea)

        initial_state = AbstractState(register_view=self.port.register_view)
        view = self.port.register_view(initial_reg, initial_size) if initial_reg is not None else None
        size = initial_size or (view.bit_size // 8 if view else self.port.pointer_size())
        argument = ArgumentValue.seed(arg_index, size)
        if initial_reg is not None:
            initial_state.seed_argument(initial_reg, argument)
        else:
            if not self._frame.complete:
                return unknown(self._frame.positions.failure_reason or UnknownReason.ADAPTER_ERROR,
                               detail="incomplete stack scan for entry argument")
            initial_state.store_stack(STACK, stack_offset, size, argument)

        self._history = history
        try:
            result = self._run_to_fixpoint(cfg, entry_block, target_block, target_ea, initial_state, func_ea)
        finally:
            self._history = None
        if isinstance(result, Unknown):
            return result
        assert result is not None  # a target was requested
        if history is not None:
            history.finish(cfg, entry_block, target_block, target_ea, result, self._frame.complete)
        value = (result.get_register(initial_reg, size) if initial_reg is not None
                 else result.load_stack(STACK, stack_offset, size))
        return Symbolic(value.expr) if isinstance(value, ArgumentValue) else value

    # -- fixpoint machinery -------------------------------------------------------------
    def _run_to_fixpoint(
        self,
        cfg: CfgModel,
        entry_block: BasicBlockInfo,
        target_block: BasicBlockInfo | None,
        target_ea: int,
        initial_state: AbstractState,
        func_ea: int,
    ) -> AbstractState | Unknown | None:
        """The state just before the target, once every path has contributed.
        A snapshot from an unfinished walk cannot safely be reported.
        With no target, visit all reachable blocks for a function summary
        and return None on convergence."""
        by_start = {b.start_ea: b for b in cfg.blocks}
        order = cfg.reverse_postorder(entry_block)
        on_the_way = self._blocks_before(cfg, target_block) if target_block is not None else set(order)
        target_state = None
        if target_block is not None:
            target_state = unknown(
                UnknownReason.NO_DEFINITION_FOUND, detail="target block never reached in forward walk"
            )
        # Reverse reachability follows predecessor lists. A missing edge
        # there can silently discard a reachable definition on another arm.
        for start in order:
            block = by_start[start]
            if target_block is None and any(s not in by_start for s in block.succ_starts):
                return unknown(UnknownReason.INDIRECT_CONTROL_FLOW, detail=f"unknown successor at {start:#x}")
            if any(s in on_the_way and start not in by_start[s].pred_starts for s in block.succ_starts):
                return unknown(UnknownReason.INDIRECT_CONTROL_FLOW, detail=f"missing successor edge from {start:#x}")
        for start in on_the_way:
            block = by_start[start]
            if any(
                p not in by_start or start not in by_start[p].succ_starts for p in block.pred_starts
            ):
                return unknown(UnknownReason.INDIRECT_CONTROL_FLOW, detail=f"missing incoming edge at {start:#x}")
        if entry_block.start_ea not in on_the_way:
            return target_state
        in_states: dict[int, AbstractState] = {}
        out_states: dict[int, AbstractState] = {}
        # How often each block's incoming state has *changed*. Being looked
        # at again because one more of its ninety predecessors finished
        # doesn't count.
        changes: dict[int, int] = dict.fromkeys(by_start, 0)
        budget = {"instr": 0}
        pending = [(order[entry_block.start_ea], entry_block.start_ea)]
        queued = {entry_block.start_ea}
        while pending:
            _position, start = heapq.heappop(pending)
            queued.discard(start)
            block = by_start[start]
            incoming = [
                self._on_edge(p, block, out_states[p.start_ea])
                for p in cfg.predecessors(block) if p.start_ea in out_states
            ]
            if start == entry_block.start_ea:
                # Also when it is the head of a loop: being called is one
                # more way in.
                incoming.append(initial_state)
            if not incoming:
                return unknown(UnknownReason.INDIRECT_CONTROL_FLOW, detail="inconsistent CFG predecessors")
            computed_in = self._join_states(incoming)
            previous = in_states.get(start)
            if previous is not None:
                if changes[start] > self.loop_widen_after:
                    computed_in = self._widen(previous, computed_in)
                if self._same_state(previous, computed_in):
                    continue
            changes[start] += 1
            if changes[start] > self.max_block_visits:
                return unknown(UnknownReason.BUDGET_EXCEEDED, detail="forward walk exceeded its block visit limit")
            in_states[start] = computed_in
            if self._history is not None:
                self._history.begin_block(start)
            successors = [s for s in cfg.successors(block) if s.start_ea in on_the_way]
            resume_at = None
            if block == target_block:
                target_state, failure = self._simulate_block(
                    block, computed_in, func_ea, budget, stop_before_ea=target_ea
                )
                if failure is not None:
                    return failure
                if not successors:
                    continue
                # Only a loop can bring instructions at or after the
                # target back to it. Resume without replaying the prefix.
                computed_in, resume_at = target_state, target_ea
            out_states[start], failure = self._simulate_block(block, computed_in, func_ea, budget, start_ea=resume_at)
            if failure is not None:
                return failure
            for successor in successors:
                if successor.start_ea not in queued:
                    queued.add(successor.start_ea)
                    heapq.heappush(pending, (order[successor.start_ea], successor.start_ea))
        return target_state

    def _on_edge(self, source: BasicBlockInfo, target: BasicBlockInfo, state: AbstractState) -> AbstractState:
        """An exception edge does not carry the normal return value."""
        if source.end_ea == target.start_ea:
            return state
        last = self.port.prev_head(source.end_ea, source.start_ea)
        call = None if last is None else self.cache.get(last)
        if call is None or not call.is_call or only_pushes_its_address(call):
            return state
        exceptional = state.copy()
        for reg in self.port.call_clobbered_registers():
            exceptional.invalidate_register(reg, UnknownReason.INDIRECT_CONTROL_FLOW)
        result = self.port.return_value_reg()
        if result is not None:
            exceptional.invalidate_register(result, UnknownReason.INDIRECT_CONTROL_FLOW)
        for reg, _ in call.call_results:
            exceptional.invalidate_register(reg, UnknownReason.INDIRECT_CONTROL_FLOW)
        return exceptional

    @staticmethod
    def _blocks_before(cfg: CfgModel, target: BasicBlockInfo) -> set[int]:
        """Start addresses of `target` and the blocks that can reach it."""
        seen = {target.start_ea}
        pending = [target]
        while pending:
            for predecessor in cfg.predecessors(pending.pop()):
                if predecessor.start_ea not in seen:
                    seen.add(predecessor.start_ea)
                    pending.append(predecessor)
        return seen

    @staticmethod
    def _same_state(old: AbstractState, new: AbstractState) -> bool:
        """Public value equality ignores provenance. Alias decisions cannot."""
        return old == new and all(
            origins_of(value) == origins_of(other[key])
            for values, other in ((old.stack, new.stack), (old.registers, new.registers))
            for key, value in values.items()
        )

    @staticmethod
    def _join_states(states: list[AbstractState]) -> AbstractState:
        result = AbstractState(register_view=states[0].register_view)
        for reg in set().union(*(s.registers for s in states)):
            result.registers[reg] = join_registers(s.registers.get(reg, _UNTRACKED) for s in states)
        for cell in set().union(*(s.stack for s in states)):
            result.stack[cell] = join_all(s.load_stack(*cell) for s in states)
        return result

    @staticmethod
    def _widen(prev_state: AbstractState, new_state: AbstractState) -> AbstractState:
        result = AbstractState(register_view=new_state.register_view)
        widened = unknown(UnknownReason.LOOP_NON_CONVERGENT)
        for into, prev, new in (
            (result.registers, prev_state.registers, new_state.registers),
            (result.stack, prev_state.stack, new_state.stack),
        ):
            for key in set(prev) | set(new):
                value = prev.get(key, _UNTRACKED)
                current = new.get(key, _UNTRACKED)
                if into is result.registers:
                    into[key] = widen_register(value, current, widened)
                else:
                    into[key] = join_all((value, current)) if value == current else widened
        return result

    def _simulate_block(
        self,
        block: BasicBlockInfo,
        in_state: AbstractState,
        func_ea: int,
        budget: dict,
        stop_before_ea: int | None = None,
        start_ea: int | None = None,
    ) -> tuple[AbstractState, Unknown | None]:
        state = in_state.copy()
        state.register_view = self.port.register_view
        if start_ea is None:
            self._forget_space(self._frame_for(func_ea).positions.space_started_by_block(block.start_ea), state)
            start_ea = block.start_ea
        end_ea = block.end_ea if stop_before_ea is None else min(block.end_ea, stop_before_ea)
        for instr in self.cache.iter_range(start_ea, end_ea):
            if instr is None:
                return state, unknown(UnknownReason.ADAPTER_ERROR, detail=f"cannot decode block at {block.start_ea:#x}")
            if stop_before_ea is not None and instr.next_ea > stop_before_ea:
                return state, unknown(
                    UnknownReason.UNSUPPORTED_OPERAND_SHAPE,
                    detail=f"target {stop_before_ea:#x} lies inside instruction {instr.ea:#x}",
                )
            budget["instr"] += 1
            if budget["instr"] > self.max_instructions:
                return state, unknown(UnknownReason.BUDGET_EXCEEDED, detail="forward walk exceeded its instruction limit")
            if instr.mnem == "pop" and not instr.stack_destination_adjusted:
                dst = instr.operand(0)
                if dst and dst.is_memory and dst.reg == self.port.stack_pointer_reg():
                    # A POP targeting [SP+disp] computes its destination
                    # after advancing SP. Frame positions are pre-instruction.
                    if dst.dtype_size not in (2, self.port.pointer_size()) or len(instr.operands) != 1:
                        return state, unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "unsupported stack POP")
                    instr = replace(instr, operands=(replace(dst, disp=dst.disp + dst.dtype_size),))
            if self._history is not None:
                self._history.reads(instr, state, self._frame)
            try:
                self._active_budget = budget
                state = self._step(instr, state, func_ea)
            except LeafLimit:
                return state, unknown(UnknownReason.BUDGET_EXCEEDED, detail="constant leaf scan")
            except Exception:
                # Extensions may have modified any part of the state before
                # raising. Even unrelated copies are now unsafe to publish.
                _logger.exception("Forward transfer failed at %#x", instr.ea)
                return state, unknown(UnknownReason.INTERNAL_ERROR, detail=f"forward transfer failed at {instr.ea:#x}")
            finally:
                self._active_budget = None
            if self._history is not None:
                self._history.register_writes(instr, state, self._frame)
        return state, None

    def _frame_for(self, func_ea: int) -> FrameModel:
        if self._frame is None or self._frame.func_ea != func_ea:
            cfg = build_cfg(self.port, func_ea)
            self._frame = FrameModel(self.port, self.cache, self.registry, cfg, func_ea)
        return self._frame

    # -- per-instruction transfer function -----------------------------------------------
    def _step(self, instr: Instruction, state: AbstractState, func_ea: int) -> AbstractState:
        if instr.is_call:
            return self._apply_call(instr, state, func_ea)

        base = None
        if isinstance(instr, AArch64Instruction):
            if instr.writeback is not None:
                base = next((op.reg for op in instr.operands if op.is_memory), None)
                if base is not None:
                    adjusted = adjusted_base(state.get_register(base, 8), instr.writeback)
            if any(op.index_reg is not None for op in instr.operands):
                operands = []
                for op in instr.operands:
                    if op.is_memory and op.index_reg is not None and op.scale in (1, 2, 4, 8):
                        index = index_value(op, int_of(state.get_register(op.index_reg, 8)))
                        if index is not None:
                            op = replace(op, index_reg=None, disp=op.disp + index * op.scale)
                    operands.append(op)
                instr = replace(instr, operands=tuple(operands))

        # A locator that defines real forward semantics gets first refusal,
        # *before* the central memory handling below looks at operand
        # shapes. `lea reg, [ebp-8]` is why: its source operand looks
        # exactly like a memory read but names an address rather than
        # reading one, so classifying by shape alone would load the stack
        # slot's contents instead of computing a pointer to it.
        locator = self.registry.match(instr)
        moved = None
        pair = {}
        if (isinstance(instr, AArch64Instruction) and instr.mnem in ("ldp", "ldnp", "ldpsw", "stp", "stnp")
                and len(instr.operands) == 4):
            # Read both sources against the pre-instruction state. In
            # particular an LDP destination can also be the input base.
            for op in instr.operands:
                if instr.is_written(op.number):
                    value = self._read(instr, instr.operand(op.number ^ 2), state, func_ea)
                    pair[op.number] = sign_extend_value(value, 32, 64) if instr.mnem == "ldpsw" else value
            for i, value in pair.items():
                op = instr.operand(i)
                if op.kind is OperandKind.REG:
                    state.set_register(op.reg, value, op.dtype_size)
        elif locator is not None and _defines_forward_semantics(locator):
            state = locator.apply_forward(instr, state)
            if not isinstance(state, AbstractState):
                raise TypeError("expected AbstractState from forward locator")
            state = self._invalidate_partial_register_writes(instr, state)
        else:
            if locator is not None:
                moved = self._moved_value(locator, instr, state, func_ea)
            elif instr.mnem == "pop" and len(instr.operands) == 1 and not instr.is_repeated:
                dst = instr.operands[0]
                if (dst.kind is OperandKind.REG and dst.reg != self.port.stack_pointer_reg()
                        and dst.dtype_size in (2, self.port.pointer_size())):
                    top = self._stack_top(instr, func_ea)
                    if top is not None and self._frame_for(func_ea).complete:
                        moved = state.load_stack(*top, dst.dtype_size)
            for op in instr.operands:
                if op.kind is OperandKind.REG and instr.is_written(op.number):
                    if moved is not None and instr.is_pure_definition_of(op.number):
                        state.set_register(op.reg, moved, op.dtype_size)
                    else:
                        state.invalidate_register(op.reg, UnknownReason.UNSUPPORTED_INSTRUCTION)
        for op in instr.operands:
            if op.is_memory and instr.is_written(op.number):
                # A read-modify-write (`add [ebp-8], eax`) leaves a function
                # of the old contents behind, not the source operand.
                stored = pair.get(op.number, moved) if instr.is_pure_definition_of(op.number) else None
                self._store(instr, op, stored, state, func_ea)
        if instr.may_write_other_memory:
            # An implicit store can also hit a previously tracked stack
            # location outside any one declared destination.
            for cell in state.stack:
                state.stack[cell] = unknown(UnknownReason.MUTATED_MEMORY_CONTENT)
        if instr.enters_kernel:
            self._forget_exposed_cells(instr, state, func_ea, _FAR)
        if base is None:
            self._apply_stack_growth(instr, moved, state, func_ea)
        for reg in instr.implicit_reg_writes:
            state.invalidate_register(reg, UnknownReason.UNSUPPORTED_INSTRUCTION)
        if base is not None:
            state.set_register(base, adjusted, 8)
        frame = self._frame_for(func_ea)
        self._forget_old_frame(instr, state, frame)
        self._forget_space(frame.positions.space_started_by(instr.ea), state)
        return state

    def _moved_value(
        self, locator, instr: Instruction, state: AbstractState, func_ea: int
    ) -> ValueLattice | None:
        """The value a plain move puts in its destination; `None` if this
        instruction isn't one."""
        try:
            return locator.copied_value(instr, lambda op: self._read(instr, op, state, func_ea))
        except Exception:
            _logger.exception("Locator %s raised in copied_value on %s at %#x", locator.name, instr.mnem, instr.ea)
            return None

    def _read(self, instr: Instruction, op: Operand, state: AbstractState, func_ea: int) -> ValueLattice:
        if op.kind is OperandKind.REG:
            return state.get_register(op.reg, op.dtype_size)
        if op.kind is OperandKind.IMMEDIATE:
            return Concrete(op.imm_value, ValueKind.INT)
        # `[esp+eax*4]` / `gs:[...]` — a runtime index or an unknown segment
        # base, so this names no single cell (see
        # `locators._common.unsupported_address_shape`).
        if op.is_memory and not op.has_index and not op.segment_name:
            frame = self._frame_for(func_ea)
            if frame.positions.failure_reason is not None:
                return unknown(frame.positions.failure_reason, detail="stack scan incomplete, cannot verify reload")
            location = frame.locate(op.reg, op.disp, instr.ea)
            if location is not None:
                return state.load_stack(*location, op.dtype_size or self.port.pointer_size())
        return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE)

    def _invalidate_partial_register_writes(self, instr: Instruction, state: AbstractState) -> AbstractState:
        """Undo any assignment made for a write that only covers part of a
        register (`mov al, 5`, `mov ax, 5`).

        `AbstractState.set_register` already does this when told the
        operand's size, but a locator may leave the size out, and `ax` and
        `eax` are the same register number."""
        for op in instr.operands:
            if op.kind is not OperandKind.REG or not instr.is_written(op.number):
                continue
            view = self.port.register_view(op.reg, op.dtype_size)
            if view is not None and not view.write_defines_parent:
                if state.has_argument_view(view):
                    continue
                state.invalidate_register(op.reg, UnknownReason.UNSUPPORTED_OPERAND_SHAPE)
        return state

    def _apply_call(self, instr: Instruction, state: AbstractState, func_ea: int) -> AbstractState:
        """A call leaves the return register holding the callee's result
        and every other caller-saved register holding nothing knowable.

        Handled here rather than in `CallReturnLocator.apply_forward`
        because which registers a call destroys is a property of the
        platform, which only `IdaPort` knows — the same reason the backward
        resolver treats a call specially rather than pushing it into a
        locator."""
        if only_pushes_its_address(instr):
            self._apply_stack_growth(instr, Concrete(instr.next_ea, ValueKind.POINTER), state, func_ea)
            return state
        if runs_part_of_own_function(instr):
            for reg in list(state.registers):
                state.invalidate_register(reg, UnknownReason.INDIRECT_CONTROL_FLOW)
            for cell in state.stack:
                state.stack[cell] = unknown(UnknownReason.MUTATED_MEMORY_CONTENT)
        def charge():
            if self._active_budget is not None:
                self._active_budget["instr"] += 1
                return self._active_budget["instr"] <= self.max_instructions
            return True

        writes = constant_leaf_writes(self.port, self.cache, instr, step=charge)
        for reg in self.port.call_clobbered_registers() if writes is None else writes:
            if reg != self.port.stack_pointer_reg():
                state.invalidate_register(reg, UnknownReason.INDIRECT_CONTROL_FLOW)
        for reg in instr.implicit_reg_writes:
            if reg != self.port.stack_pointer_reg():
                state.invalidate_register(reg, UnknownReason.INDIRECT_CONTROL_FLOW)
        return_reg = self.port.return_value_reg()
        if return_reg is not None and not runs_part_of_own_function(instr):
            state.set_register(return_reg, Symbolic(f"ret({instr.ea:#x})"))
        # A recognized PC thunk may itself write EAX/RAX.
        for reg, value in instr.call_results:
            state.set_register(reg, Concrete(value, ValueKind.POINTER))
        frame = self._frame_for(func_ea)
        if (frame.fp_reg in instr.implicit_reg_writes or any(reg == frame.fp_reg for reg, _ in instr.call_results)
                or writes is not None and frame.fp_reg in writes):
            self._forget_space(FRAME, state)
        # The callee runs on the stack below this point, and may write to
        # any local it was given the address of.
        self._forget_overlapping(self._below_top(instr, func_ea), state, func_ea)
        self._forget_exposed_cells(instr, state, func_ea)
        self._forget_space(frame.positions.space_started_by(instr.ea), state)
        return state

    def _below_top(self, instr: Instruction, func_ea: int) -> StackRange | None:
        top = self._stack_top(instr, func_ea)
        return None if top is None else StackRange(top[0], top[1] - _FAR, top[1])

    def _forget_exposed_cells(self, instr: Instruction, state: AbstractState, func_ea: int, below: int = 0) -> None:
        frame = self._frame_for(func_ea)
        for space, offset, size in list(state.stack):
            if frame.may_be_written_through_pointer(space, offset, offset + size, instr.ea, below):
                state.store_stack(space, offset, size, unknown(UnknownReason.MUTATED_MEMORY_CONTENT))

    def _forget_overlapping(self, written: StackRange | None, state: AbstractState, func_ea: int) -> None:
        """Drop cells a stack write may have changed. Without a stack
        delta (`written=None`), no stack offset is known to be safe."""
        frame = self._frame_for(func_ea)
        for cell in list(state.stack):
            space, offset, size = cell
            if space != FRAME and (written is None or frame.may_overlap(written, StackRange(space, offset, offset + size))):
                del state.stack[cell]

    @staticmethod
    def _forget_space(space: str | None, state: AbstractState) -> None:
        """Where a stack space begins, cells of the same name are from the
        last time round a loop."""
        for cell in [c for c in state.stack if space is not None and c[0] == space]:
            del state.stack[cell]

    def _stack_top(self, instr: Instruction, func_ea: int) -> tuple[str, int] | None:
        return self._frame_for(func_ea).locate(self.port.stack_pointer_reg(), 0, instr.ea)

    def _store(
        self, instr: Instruction, op: Operand, value: ValueLattice | None, state: AbstractState, func_ea: int
    ) -> None:
        """Record a write to memory operand `op`; `value` is `None` when
        what was written is not known."""
        if op.segment_name:
            return
        frame = self._frame_for(func_ea)
        location = frame.locate(op.reg, op.disp, instr.ea)
        if location is not None and not op.has_index and not instr.is_repeated:
            if location[0] == FRAME and (
                self._require_verified_frame or not isinstance(state.get_register(op.reg), Unknown)
            ):
                # EBP/RBP can hold an argument pointer or another non-stack
                # value. A write through it can alias an exposed local, and
                # a later store or call can change the pointed-to memory.
                self._forget_space(FRAME, state)
                if frame.frame_pointer_may_point_into_stack(instr.ea):
                    self._forget_overlapping(None, state, func_ea)
                else:
                    self._forget_exposed_cells(instr, state, func_ea, max(0, -op.disp))
                return
            self._store_at(instr, location, op.dtype_size or self.port.pointer_size(), value, state, func_ea, op.number)
            return
        if any(
            reg is not None and (reg in (frame.sp_reg, frame.fp_reg) or frame.positions.address_in(reg, instr.ea))
            for reg in (op.reg, op.index_reg)
        ):
            # An indexed or repeated write through any stack alias may
            # reach other slots, even beyond a declared variable. A stack
            # pointer can also be the index in `[eax+ebp]`.
            for cell in list(state.stack):
                state.stack[cell] = unknown(UnknownReason.MUTATED_MEMORY_CONTENT)
            return
        # Through any other register this falls under the same no-aliasing
        # approximation the backward resolver documents — notably the
        # canonical `[ptr_reg+counter]` decryption loop, whose writes must
        # not be allowed to wipe the caller's stack model. The exception is
        # a local whose own address was taken before, unless the pointer is
        # known to be something else.
        if op.reg is not None and not frame.points_elsewhere(state.get_register(op.reg)):
            self._forget_exposed_cells(instr, state, func_ea, _FAR if op.has_index else max(0, -op.disp))

    def _store_at(
        self,
        instr: Instruction,
        location: tuple[str, int],
        width: int,
        value: ValueLattice | None,
        state: AbstractState,
        func_ea: int,
        operand: int | None = None,
    ) -> None:
        space, offset = location
        frame = self._frame_for(func_ea)
        if space != FRAME:
            self._forget_overlapping(StackRange(space, offset, offset + width), state, func_ea)
        if frame.frame_pointer_may_point_into_stack(instr.ea):
            # `FRAME` cells may be ordinary stack cells after all.
            for cell in [c for c in state.stack if (c[0] == FRAME) != (space == FRAME)]:
                del state.stack[cell]
        state.store_stack(space, offset, width, unknown(UnknownReason.UNSUPPORTED_INSTRUCTION) if value is None else value)
        if self._history is not None and frame.complete:
            self._history.stack_write(instr, operand, (space, offset, width), state)

    def _apply_stack_growth(
        self, instr: Instruction, pushed: ValueLattice | None, state: AbstractState, func_ea: int
    ) -> None:
        """Stack writes of `push`, and of `pushf`/`pusha`/`enter`, whose
        contents are not modeled."""
        is_push = instr.is_push or only_pushes_its_address(instr)
        if not is_push and self.port.stack_pointer_reg() not in instr.implicit_reg_writes:
            return
        top = self._stack_top(instr, func_ea)
        if top is None:
            self._forget_overlapping(None, state, func_ea)
            return
        before = self.port.get_sp_delta(func_ea, instr.ea)
        after = self.port.get_sp_delta(func_ea, instr.next_ea)
        grown = None if before is None or after is None else before - after
        if is_push:
            width = instr.push_width(self.port.pointer_size())
            if grown is not None and 0 < grown <= width:
                width = grown
            self._store_at(instr, (top[0], top[1] - width), width, pushed, state, func_ea)
        elif grown is not None and grown > 0:
            self._forget_overlapping(StackRange(top[0], top[1] - grown, top[1]), state, func_ea)

    @staticmethod
    def _forget_old_frame(instr: Instruction, state: AbstractState, frame: FrameModel) -> None:
        """Offsets from the frame pointer name different cells once it is
        assigned. (Those converted to stack offsets are unaffected.)"""
        fp_reg = frame.fp_reg
        if fp_reg is None or not state.stack:
            return
        if fp_reg in instr.implicit_reg_writes or any(
            op.kind is OperandKind.REG
            and instr.is_written(op.number)
            and frame.positions.parent_of(op.reg, op.dtype_size) == fp_reg
            for op in instr.operands
        ):
            for cell in [c for c in state.stack if c[0] == FRAME]:
                del state.stack[cell]
