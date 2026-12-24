"""Which stack address each register holds, at every point of one function.

`[ebp-8]`, `[esp+18h]` and `[esi+4]` after `lea esi, [ebp-0Ch]` can all be
the same cell. Telling requires knowing where each of those registers
points, and none of that may be assumed: `ebp` is a general register in much
of today's code, and `esp` can be moved by an amount nobody knows
statically. So stack addresses are followed through the control-flow graph
like any other value.

**Spaces.** An address is an offset within a *space*. `STACK` counts from
the stack pointer at function entry, where offset 0 is the return address.
`and esp, -16` or `sub esp, eax` leaves the stack pointer somewhere that
cannot be expressed that way, and starts a space of its own, as does a point
where paths with different stack depths meet. Offsets within one space
compare exactly. Between two spaces all there may be is an upper bound — the
stack pointer was moved *down* from a known place — which still separates
what is pushed afterwards from the locals above (`may_overlap`).

A space belongs to one execution of the instruction that starts it. The next
time round a loop it is a different piece of the stack under the same name,
so nothing may be carried across a space's starting point.

IDA's stack deltas usually supply the effect of `push`, `pop` and `call`.
Explicit assignments and missing changes on known stack operations are
evaluated here.
"""

from __future__ import annotations

import heapq
from bisect import bisect_left
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Iterator, NamedTuple

from idanalysister.core.bitslice import int_of
from idanalysister.core.cfg_model import CfgModel
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.ida_types import BasicBlockInfo
from idanalysister.core.insn_model import Instruction, Operand, OperandKind
from idanalysister.core.values import Concrete, ValueKind, ValueLattice, unknown
from idanalysister.core.x86_model import only_pushes_its_address, runs_part_of_own_function
from idanalysister.locators.base import ResolutionContext
from idanalysister.logging_ import get_logger

if TYPE_CHECKING:
    from idanalysister.adapters.ida_port import IdaPort
    from idanalysister.core.insn_cache import InstructionCache
    from idanalysister.locators.base import LocatorRegistry

_logger = get_logger("core.stack_positions")

#: Offsets from the stack pointer at function entry.
STACK = "stack"

#: The space of an address that points into the stack on some path at least,
#: and nothing more is known: `lea esi, [ebp-8]` on one side of a branch and
#: `lea esi, [ebp-20h]` on the other. Never exact.
_SOMEWHERE = "somewhere"

#: Key in `_State.registers` standing for "the frame pointer was stored
#: while it held a stack address", on some path. From then on, loading the
#: frame pointer (`pop ebp`, `popa`) may bring that address back.
_SAVED_FRAME_POINTER = -1

#: Functions longer than this are not analyzed.
_MAX_INSTRUCTIONS = 20_000

#: Limit on block visits, as a multiple of the number of blocks. Each
#: block's state can only degrade a few times; this is a safety net.
_MAX_VISITS_PER_BLOCK = 50

_UNBOUNDED = float("inf")

#: Stand-ins for a register's value when evaluating an instruction, and how
#: far apart those of different registers are. Two sets, differing in their
#: low bits: a result at the same distance from both is the register plus a
#: constant, any other (`and esp, -16`) is not.
_TRIALS = ((0x1000_0000, 0x0100_0000), (0x2345_6789, 0x0123_4567))


@dataclass(frozen=True)
class StackAddress:
    space: str
    offset: int
    #: If false, the address is known only to be this one or a lower one.
    exact: bool = True

    @property
    def is_anywhere(self) -> bool:
        """Whether not even the space is known."""
        return self.space == _SOMEWHERE


class StackRange(NamedTuple):
    """Bytes `[low, high)` of a space."""

    space: str
    low: int
    high: int


@dataclass(frozen=True)
class _StackPointer:
    """Where the stack pointer is: at IDA's stack delta plus `correction`,
    counted in `space`."""

    space: str = STACK
    correction: int = 0


@dataclass(frozen=True)
class _State:
    sp: _StackPointer
    #: Canonical register number -> address, for every other register that
    #: holds one.
    registers: dict[int, StackAddress]


@dataclass(frozen=True)
class _SpaceInfo:
    block_start: int
    #: Where the stack pointer can come from when this space starts: offset
    #: 0 of it is at or below offset `shift` of `space` for one of these
    #: `(space, shift)`. A `None` among them could be anywhere.
    origins: tuple[tuple[str, int] | None, ...]


class StackPositions:
    def __init__(
        self,
        port: "IdaPort",
        cache: "InstructionCache",
        registry: "LocatorRegistry",
        cfg: CfgModel,
        func_ea: int,
    ):
        self.port = port
        self.cache = cache
        self.registry = registry
        self.cfg = cfg
        self.func_ea = func_ea
        self.sp_reg = port.stack_pointer_reg()
        self.fp_reg = port.frame_pointer_reg()
        #: On failure only the raw IDA stack delta remains available.
        self.failure_reason: UnknownReason | None = None
        self._destroyed_by_call = port.call_clobbered_registers() | {port.return_value_reg()}
        self._code: dict[int, list[Instruction]] = {}
        self._roots: dict[int, _State] = {}  # states control can enter the function with
        self._after: dict[int, tuple[_State, int | None]] = {}  # block start -> state and IDA's delta at its end
        self._given_up: set[tuple[int, int]] = set()  # (block, register) on which paths disagree
        self._at_entry: dict[int, _State] = {}
        # block start -> register -> [(address, what it holds afterwards)]
        self._changes: dict[int, dict[int, list[tuple[int, StackAddress | None]]]] = {}
        self._sp_changes: dict[int, list[tuple[int, _StackPointer]]] = {}
        self._spaces: dict[str, _SpaceInfo] = {}
        self._bounds: dict[str, dict[str, float]] = {}
        self._started_at: dict[int, str] = {}  # instruction -> space it starts
        self._meeting: set[int] = set()  # blocks where stack depths disagree
        self._analyze()

    # -- queries --------------------------------------------------------------------
    @property
    def complete(self) -> bool:
        return self.failure_reason is None

    def address_in(self, reg: int | None, ea: int) -> StackAddress | None:
        """The stack address `reg` holds at `ea`, if it holds one — or may
        hold one, see `StackAddress.is_anywhere`."""
        if reg is None:
            return None
        block = self.cfg.block_containing(ea)
        start = None if block is None else block.start_ea
        if reg == self.sp_reg:
            sp = self._latest(self._sp_changes.get(start, ()), ea)
            if sp is None:
                sp = self._at_entry[start].sp if start in self._at_entry else _StackPointer()
            return self._stack_pointer_address(sp, ea)
        if start not in self._at_entry:
            return None
        changes = self._changes[start].get(reg, ())
        if changes and changes[0][0] < ea:
            return self._latest(changes, ea)
        return self._at_entry[start].registers.get(reg)

    def may_overlap(self, a: StackRange, b: StackRange) -> bool:
        if a.space == b.space:
            return a.low < b.high and b.low < a.high
        for lower, upper in ((a, b), (b, a)):
            if self.restarts(upper.space):
                continue
            shift = self._bound(lower.space, upper.space)
            if shift is not None and lower.high + shift <= upper.low:
                return False
        return True

    def assigned_address(self, reg: int, block_start: int, ea: int) -> StackAddress | None:
        """A new stack address assigned to a general register at `ea`.

        Query the recorded change itself. The following instruction in
        memory can be in a different block with other incoming paths.
        """
        changes = self._changes.get(block_start, {}).get(reg, ())
        position = bisect_left(changes, ea, key=lambda change: change[0])
        if position < len(changes) and changes[position][0] == ea:
            return changes[position][1]
        return None

    def highest_stack_offset(self, address: StackAddress) -> int | None:
        """An offset in `STACK` that `address` is not above."""
        shift = self._bound(address.space, STACK)
        return None if shift is None else address.offset + shift

    def space_started_by(self, ea: int) -> str | None:
        """The space that begins with the instruction at `ea`."""
        return self._started_at.get(ea)

    def space_started_by_block(self, start: int) -> str | None:
        """The space that begins when control enters the block at `start`."""
        return _meeting_space(start) if start in self._meeting else None

    def restarts(self, space: str, after_block: int | None = None) -> bool:
        """Whether `space` may be started again: at all (it is in a loop),
        or after control leaves the block `after_block`."""
        info = self._spaces.get(space)
        return info is not None and info.block_start in self.cfg.blocks_after(
            info.block_start if after_block is None else after_block
        )

    def instructions(self, block: BasicBlockInfo) -> Iterator[Instruction]:
        if block.start_ea in self._code:
            yield from self._code[block.start_ea]
            return
        for instr in self.cache.iter_range(block.start_ea, block.end_ea):
            if instr is None:
                self.failure_reason = UnknownReason.ADAPTER_ERROR
                return
            yield instr

    def release(self) -> None:
        """Let go of what only the analysis needed. Queries still work."""
        self._code.clear()
        self._after.clear()
        self._given_up.clear()
        self._roots.clear()

    def parent_of(self, reg: int, size: int = 0) -> int:
        view = self.port.register_view(reg, size)
        return reg if view is None else view.parent

    # -- analysis -------------------------------------------------------------------
    def _analyze(self) -> None:
        budget = _MAX_INSTRUCTIONS
        for block in self.cfg.blocks:
            code = []
            for instr in self.instructions(block):
                budget -= 1
                if budget < 0:
                    _logger.info("Function %#x is too long to follow its stack addresses", self.func_ea)
                    self.failure_reason = UnknownReason.BUDGET_EXCEEDED
                    self._code.clear()
                    return
                code.append(instr)
            if not self.complete:
                self._code.clear()
                return
            self._code[block.start_ea] = code
        order = self._run_to_fixpoint()
        if order is None:
            if self.failure_reason is None:
                _logger.warning("Stack addresses of function %#x did not converge", self.func_ea)
                self.failure_reason = UnknownReason.LOOP_NON_CONVERGENT
            self._at_entry.clear()
            self._started_at.clear()
            self._meeting.clear()
            return
        self._started_at.clear()
        for start in sorted(order, key=order.__getitem__):
            self._record(start)

    def _run_to_fixpoint(self) -> dict[int, int] | None:
        """Fills `_at_entry`; returns the order of the blocks it reached."""
        entry = self.cfg.block_containing(self.func_ea)
        if entry is None:
            return {}
        # Exception handlers and the cases of an unrecognized `switch` have
        # no predecessors in the flow chart. For the stack pointer there is
        # IDA's word, and a frame pointer that has only one value has it
        # there as well.
        # The same goes for a block that is also entered from elsewhere.
        others = [
            b for b in self.cfg.blocks
            if b is not entry and (not b.pred_starts or len(self.cfg.predecessors(b)) != len(b.pred_starts))
        ]
        frame = self._only_frame_pointer_value() if others else None
        registers = {} if frame is None else {self.fp_reg: frame}
        order = self.cfg.reverse_postorder(entry, *others)
        self._roots = {
            entry.start_ea: _State(_StackPointer(STACK, -(self._delta(self.func_ea) or 0)), {}),
            **{b.start_ea: _State(_StackPointer(), registers) for b in others},
        }
        pending = [(order[start], start) for start in self._roots]
        heapq.heapify(pending)
        queued = set(self._roots)
        visits = len(order) * _MAX_VISITS_PER_BLOCK
        while pending:
            visits -= 1
            if visits < 0:
                return None
            _position, start = heapq.heappop(pending)
            queued.discard(start)
            block = self.cfg.block_at(start)
            state = self._join(block)
            if state is None:
                self.failure_reason = UnknownReason.INDIRECT_CONTROL_FLOW
                return None
            if self._at_entry.get(start) == state:
                continue
            self._at_entry[start] = state
            code = self._code[start]
            for instr in code:
                state = self._step(instr, state)
            self._after[start] = (state, self._delta_after(code[-1]) if code else self._delta(start))
            for successor in self.cfg.successors(block):
                if successor.start_ea not in queued:
                    queued.add(successor.start_ea)
                    heapq.heappush(pending, (order[successor.start_ea], successor.start_ea))
        return order

    def _only_frame_pointer_value(self) -> StackAddress | None:
        """The frame pointer's value if the function sets it once, with the
        classic `push ebp; mov ebp, esp`, and otherwise just restores its
        caller's."""
        value = None
        for code in self._code.values():
            for instr in code:
                if self.sp_reg in instr.implicit_reg_writes and not instr.is_call:
                    continue  # `pop ebp`, `leave`
                if self.fp_reg in instr.implicit_reg_writes:
                    return None
                for op in instr.operands:
                    if (
                        op.kind is OperandKind.REG
                        and instr.is_written(op.number)
                        and self.parent_of(op.reg, op.dtype_size) == self.fp_reg
                    ):
                        if value is not None:
                            return None
                        value = self.evaluate(instr, op, _State(_StackPointer(), {}))
                        if value != StackAddress(STACK, -self.port.pointer_size()):
                            return None
        return value

    def _incoming(self, block: BasicBlockInfo) -> list[_State]:
        """The states control can enter `block` with, as far as known."""
        here = self._delta(block.start_ea)
        states = []
        for predecessor in self.cfg.predecessors(block):
            if predecessor.start_ea not in self._after:
                continue
            state, delta = self._after[predecessor.start_ea]
            if here is not None and delta is not None and delta != here:
                # IDA's delta depends on the address and not on the path, so
                # it can jump along an edge. The stack pointer doesn't.
                sp = _StackPointer(state.sp.space, state.sp.correction + delta - here)
                state = _State(sp, state.registers)
            states.append(state)
        if block.start_ea in self._roots:
            states.append(self._roots[block.start_ea])
        return states

    def _join(self, block: BasicBlockInfo) -> _State | None:
        start = block.start_ea
        states = self._incoming(block)
        if not states:
            # The graph lists this successor without an incoming edge
            # from any block that has reached it.
            return None
        # Once paths have been seen to disagree they stay that way, or this
        # might go round in circles.
        if len({state.sp for state in states}) > 1:
            self._meeting.add(start)
        registers = {}
        for reg in set().union(*(state.registers for state in states)):
            found = {state.registers.get(reg) for state in states}
            if len(found) > 1:
                self._given_up.add((start, reg))
            registers[reg] = _ANYWHERE if (start, reg) in self._given_up else found.pop()
        if start not in self._meeting:
            return _State(states[0].sp, registers)
        space = _meeting_space(start)
        return _State(_StackPointer(space), _leaving_space(registers, space))

    def _record(self, start: int) -> None:
        """Replay a block with its final state, noting what changes where."""
        state = self._at_entry[start]
        changes: dict[int, list[tuple[int, StackAddress | None]]] = {}
        sp_changes: list[tuple[int, _StackPointer]] = []
        if start in self._meeting:
            origins = [(q.sp.space, q.sp.correction) for q in self._incoming(self.cfg.block_at(start))]
            self._spaces[_meeting_space(start)] = _SpaceInfo(start, tuple(origins))
        for instr in self._code[start]:
            after = self._step(instr, state, recording=start)
            if after is state:
                continue
            if after.sp != state.sp:
                sp_changes.append((instr.ea, after.sp))
            for reg in after.registers.keys() | state.registers.keys():
                if after.registers.get(reg) != state.registers.get(reg):
                    changes.setdefault(reg, []).append((instr.ea, after.registers.get(reg)))
            state = after
        self._changes[start] = changes
        self._sp_changes[start] = sp_changes

    def _bound(self, space: str, above: str) -> int | None:
        """The smallest known `shift` for which offset 0 of `space` is at or
        below offset `shift` of `above`."""
        if above not in self._bounds:
            self._bounds[above] = self._find_bounds(above)
        shift = self._bounds[above].get(space, _UNBOUNDED)
        return None if shift == _UNBOUNDED else shift

    def _find_bounds(self, above: str) -> dict[str, float]:
        """`_bound` of every space. Loops make them depend on one another,
        so start from nothing and raise them until they all agree."""
        highest: dict[str, float] = {above: 0}
        for attempt in range(2 * len(self._spaces) + 2):
            settled = True
            for space, info in self._spaces.items():
                if space == above:
                    continue
                for origin in info.origins:
                    if origin is None or (origin[0] not in self._spaces and origin[0] != above):
                        found = _UNBOUNDED
                    elif origin[0] in highest:
                        found = highest[origin[0]] + origin[1]
                    else:
                        continue  # not reached yet
                    if found > highest.get(space, -_UNBOUNDED):
                        # Still rising after everyone had a turn: a loop in
                        # which the stack pointer goes up.
                        highest[space] = found if attempt <= len(self._spaces) else _UNBOUNDED
                        settled = False
            if settled:
                break
        return highest

    # -- one instruction ------------------------------------------------------------
    def _step(self, instr: Instruction, state: _State, recording: int | None = None) -> _State:
        """The state after `instr`; `state` itself if nothing changes.
        While `recording`, the number of the block."""
        updates: dict[int, StackAddress | None] = {}
        if instr.is_call and not only_pushes_its_address(instr):
            updates = dict.fromkeys(self._destroyed_by_call)
            updates.update(dict.fromkeys(reg for reg in instr.implicit_reg_writes if reg != self.sp_reg))
            updates.update(dict.fromkeys(reg for reg, _value in instr.call_results))
            if runs_part_of_own_function(instr):
                updates.update(dict.fromkeys(state.registers, _ANYWHERE))
            sp = state.sp
            if instr.moves_stack_pointer:
                before, after = self._delta(instr.ea), self._delta_after(instr)
                if before is None or after is None or before == after:
                    highest = self._stack_pointer_address(state.sp, instr.ea)
                    sp = self._start_space(instr, highest, after, recording)
                    state = _State(state.sp, _leaving_space(state.registers, sp.space))
            return self._updated(state, sp, updates)
        sp, moved = state.sp, False
        if instr.is_push or only_pushes_its_address(instr):
            # IDA may leave the delta unchanged even though the operation
            # pushes a word. This includes CALL to the next instruction.
            before = self._delta(instr.ea)
            if before is not None and before == self._delta_after(instr):
                sp = _StackPointer(sp.space, sp.correction - instr.push_width(self.port.pointer_size()))
            if instr.is_call:
                return self._updated(state, sp, updates)
        elif instr.mnem == "pop" and len(instr.operands) == 1:
            # The matching POP in a call-next/POP pair may also have a
            # flat stack delta. A POP into SP itself is handled below.
            dst = instr.operands[0]
            before = self._delta(instr.ea)
            if (dst.kind is OperandKind.REG and dst.reg != self.sp_reg
                    and dst.dtype_size in (2, self.port.pointer_size())
                    and before is not None and before == self._delta_after(instr)):
                sp = _StackPointer(sp.space, sp.correction + dst.dtype_size)
        implicit = set(instr.implicit_reg_writes)
        if implicit:
            updates = dict.fromkeys(implicit)
            writeback = getattr(instr, "writeback", None)
            if writeback is not None:
                base = next((op.reg for op in instr.operands if op.is_memory), None)
                if base == self.sp_reg:
                    before, after = self._delta(instr.ea), self._delta_after(instr)
                    if before is not None and after is not None:
                        sp = _StackPointer(sp.space, sp.correction + writeback - (after - before))
                elif base in state.registers:
                    old = state.registers[base]
                    if old and not old.is_anywhere:
                        updates[base] = StackAddress(old.space, old.offset + writeback, old.exact)
            if implicit == {self.sp_reg, self.fp_reg}:
                sp, updates[self.fp_reg] = self._step_frame_instruction(instr, state, recording)
                moved = True
        for op in instr.operands:
            if op.kind is not OperandKind.REG or not instr.is_written(op.number):
                continue
            reg = self.parent_of(op.reg, op.dtype_size)
            if reg == self.sp_reg:
                sp, moved = self._assign_stack_pointer(instr, op, state, recording), True
            else:
                updates[reg] = self.evaluate(instr, op, state)
        if self._stores_frame_pointer(instr, state):
            updates[_SAVED_FRAME_POINTER] = _ANYWHERE
        if (
            (_SAVED_FRAME_POINTER in state.registers or _SAVED_FRAME_POINTER in updates)
            and updates.get(self.fp_reg, _ANYWHERE) is None
            and not self.sets_constant(instr, self.fp_reg)
        ):
            updates[self.fp_reg] = _ANYWHERE
        state = self._updated(state, sp, updates)
        if moved and sp.space == self._started_at.get(instr.ea):
            # Whatever still points into this space points into the one from
            # the last time round.
            state = _State(sp, _leaving_space(state.registers, sp.space))
        return state

    def _stores_frame_pointer(self, instr: Instruction, state: _State) -> bool:
        if self.fp_reg not in state.registers:
            return False
        if any(
            op.kind is OperandKind.REG and op.reg == self.fp_reg and instr.is_read(op.number) for op in instr.operands
        ):
            return True
        # Without naming it: `pusha`, `enter`.
        if instr.is_push or self.sp_reg not in instr.implicit_reg_writes:
            return False
        before, after = self._delta(instr.ea), self._delta_after(instr)
        return self.fp_reg in instr.implicit_reg_writes or (
            before is None or after is None or before - after > self.port.pointer_size()
        )

    def sets_constant(self, instr: Instruction, reg: int) -> bool:
        """Whether `instr` sets `reg` to the same value every time."""
        return any(
            op.kind is OperandKind.REG
            and op.reg == reg
            and instr.is_written(op.number)
            and self._evaluate_with(instr, op, {}) is not None
            for op in instr.operands
        )

    def _updated(
        self, state: _State, sp: _StackPointer, updates: dict[int, StackAddress | None]
    ) -> _State:
        if sp == state.sp and all(state.registers.get(reg) == address for reg, address in updates.items()):
            return state
        registers = {**state.registers, **updates}
        return _State(sp, {reg: address for reg, address in registers.items() if address is not None})

    def _step_frame_instruction(
        self, instr: Instruction, state: _State, recording: int | None
    ) -> tuple[_StackPointer, StackAddress | None]:
        """`enter` and `leave`: the stack and frame pointer, and nothing
        else, change without being named."""
        pointer_size = self.port.pointer_size()
        before, after = self._delta(instr.ea), self._delta_after(instr)
        if before is not None and after is not None and after < before:
            # push ebp; mov ebp, esp; sub esp, N
            return state.sp, StackAddress(state.sp.space, before + state.sp.correction - pointer_size)
        # mov esp, ebp; pop ebp
        frame = state.registers.get(self.fp_reg)
        if frame is None or not frame.exact:
            return self._start_space(instr, None, after, recording), None
        if after is None:
            return state.sp, None
        return _StackPointer(frame.space, frame.offset + pointer_size - after), None

    def _assign_stack_pointer(
        self, instr: Instruction, op: Operand, state: _State, recording: int | None
    ) -> _StackPointer:
        before, after = self._delta(instr.ea), self._delta_after(instr)
        value = self.evaluate(instr, op, state)
        if value is not None and value.exact:
            if after is not None:
                return _StackPointer(value.space, value.offset - after)
            if value.space == state.sp.space:
                return state.sp
        elif (
            before is not None
            and after is not None
            and after != before
            and instr.is_read(op.number)
            and not any(other.kind is OperandKind.IMMEDIATE for other in instr.operands)
        ):
            # `sub rsp, rax`, and IDA has worked out what is in rax.
            return state.sp
        return self._start_space(instr, value, before if after is None else after, recording)

    def _start_space(
        self, instr: Instruction, highest: StackAddress | None, delta: int | None, recording: int | None
    ) -> _StackPointer:
        space = f"moved@{instr.ea:#x}"
        self._started_at[instr.ea] = space
        if recording is not None:
            origin = None
            if highest is not None and not highest.is_anywhere:
                origin = (highest.space, highest.offset - (delta or 0))
            self._spaces[space] = _SpaceInfo(recording, (origin,))
        return _StackPointer(space)

    def evaluate(self, instr: Instruction, op: Operand, state: _State) -> StackAddress | None:
        """The stack address `instr` puts in register operand `op`, if it is
        one. The matching locator does the arithmetic, on stand-ins."""
        if op.dtype_size not in (0, self.port.pointer_size()):
            return None
        sources = {}
        for source in instr.operands:
            if source.number == op.number and instr.is_pure_definition_of(op.number):
                continue
            if source.kind is OperandKind.REG or (source.is_memory and instr.takes_address):
                if source.reg is None:
                    continue
                reg = self.parent_of(source.reg, source.dtype_size if source.kind is OperandKind.REG else 0)
                address = (
                    self._stack_pointer_address(state.sp, instr.ea)
                    if reg == self.sp_reg
                    else state.registers.get(reg)
                )
                if address is not None:
                    sources[reg] = address
        if not sources:
            return None
        distances = []
        for first, step in _TRIALS:
            values = {reg: first + step * position for position, reg in enumerate(sources)}
            result = self._evaluate_with(instr, op, values)
            distances.append({} if result is None else {r: self._signed(result - v) for r, v in values.items()})
        for reg, address in sources.items():
            distance = distances[0].get(reg)
            if distance is not None and distance == distances[1].get(reg):
                return _ANYWHERE if address.is_anywhere else replace(address, offset=address.offset + distance)
        old = sources.get(self.parent_of(op.reg, op.dtype_size))
        if instr.lowers_destination and op.number == 0 and old is not None:
            # A zero idiom such as sub esi,esi does not leave a pointer
            # somewhere below the previous address.
            if self._evaluate_with(instr, op, {}) is not None:
                return None
            return _ANYWHERE if old.is_anywhere else replace(old, exact=False)
        return None

    def _evaluate_with(self, instr: Instruction, op: Operand, values: dict[int, int]) -> int | None:
        locator = self.registry.match(instr)
        if locator is None:
            return None
        pointer_size = self.port.pointer_size()
        mask = (1 << (pointer_size * 8)) - 1
        nothing = unknown(UnknownReason.NO_DEFINITION_FOUND)

        def resolve_register(reg: int, _ea: int, size: int = 0) -> ValueLattice:
            value = values.get(self.parent_of(reg, size))
            if value is None or size not in (0, pointer_size):
                return nothing
            return Concrete(value & mask, ValueKind.POINTER)

        context = ResolutionContext(
            port=self.port,
            cache=self.cache,
            func_ea=self.func_ea,
            resolve_register=resolve_register,
            resolve_memory=lambda *_args, **_kwargs: nothing,
            dereference=lambda *_args, **_kwargs: nothing,
        )
        try:
            outcome = locator.extract(instr, op.number, context)
        except Exception:
            _logger.exception("Locator %s raised on %s at %#x", locator.name, instr.mnem, instr.ea)
            return None
        return int_of(outcome.value) if outcome.is_resolved else None

    # -- helpers --------------------------------------------------------------------
    def _delta(self, ea: int) -> int | None:
        return self.port.get_sp_delta(self.func_ea, ea)

    def _delta_after(self, instr: Instruction) -> int | None:
        """IDA's delta once `instr` has run."""
        if instr.is_control_transfer and not instr.is_call:
            # What follows in memory is not what runs next, and IDA may have
            # corrected the delta there.
            return self._delta(instr.ea)
        if self.port.get_func_start(instr.next_ea) != self.func_ea:
            return None
        return self._delta(instr.next_ea)

    def _stack_pointer_address(self, sp: _StackPointer, ea: int) -> StackAddress | None:
        delta = self._delta(ea)
        return None if delta is None else StackAddress(sp.space, delta + sp.correction)

    def _signed(self, value: int) -> int:
        bits = self.port.pointer_size() * 8
        value &= (1 << bits) - 1
        return value - (1 << bits) if value >> (bits - 1) else value

    @staticmethod
    def _latest(changes, ea: int):
        """What the last change before `ea` left behind."""
        position = bisect_left(changes, ea, key=lambda change: change[0])
        return changes[position - 1][1] if position else None


def _meeting_space(block_start: int) -> str:
    return f"meeting@{block_start:#x}"


_ANYWHERE = StackAddress(_SOMEWHERE, 0, exact=False)


def _leaving_space(registers: dict[int, StackAddress], space: str) -> dict[int, StackAddress]:
    """`registers` once `space` means another piece of the stack."""
    return {reg: _ANYWHERE if address.space == space else address for reg, address in registers.items()}
