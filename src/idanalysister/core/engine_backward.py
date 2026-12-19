"""Backward def-use resolver — drives call-site argument extraction (3.1).

Given a register, or a memory location described as `(base_reg, disp)`, and
a point in the program to resolve it as-used-at, `BackwardResolver` walks
backward through the owning function's control-flow graph to every
definition that can reach that point, delegating interpretation of each to
whichever `Locator` matches it (`locators.base`). The results are joined via
`core.merge.join`; the walk is bounded by a
per-query `ResolutionBudget` so a pathological CFG fails closed quickly
rather than hanging, and every "couldn't resolve" outcome carries a
`core.diagnostics.UnknownReason`.

Each block is scanned at most once per walk, so the cost follows the size
of the function and not the number of paths through it. A block already
scanned contributes nothing new — in particular, a path that loops back on
itself says nothing about where a value came from, and must not turn the
paths that do into `Unknown`. The function's entry block is different: when
it is also the head of a loop, "came in through the front door" is one more
path, on which the location was never written.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Callable

from idanalysister.core.bitslice import int_of, slice_value
from idanalysister.core.cfg_model import CfgModel, build_cfg
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.frame_model import FRAME, FrameModel
from idanalysister.core.ida_types import BasicBlockInfo
from idanalysister.core.insn_cache import InstructionCache
from idanalysister.core.insn_model import Instruction, Operand, OperandKind
from idanalysister.core.merge import join_all
from idanalysister.core.stack_positions import STACK, StackRange
from idanalysister.core.values import Concrete, MemoryRef, Unknown, ValueKind, ValueLattice, unknown
from idanalysister.locators.base import LocatorOutcome, LocatorRegistry, ResolutionContext
from idanalysister.logging_ import get_logger

if TYPE_CHECKING:
    from idanalysister.adapters.ida_port import IdaPort

_logger = get_logger("core.engine_backward")

#: Safety cap on a contiguous push-sequence scan, independent of the
#: general step budget (push sequences are always short in practice; this
#: only guards against a pathological run of `push` mnemonics).
_MAX_PUSH_SEQUENCE = 64

#: Safety cap on how many non-push instructions `collect_push_sequence` will
#: skip over looking for more pushes, independent of the general step
#: budget — bounds the cost of scanning through unrelated code once the
#: push sequence has clearly ended.
_MAX_TRANSPARENT_SKIP = 16

#: How many definitions may be interpreted inside one another (`mov eax,
#: ebx` <- `mov ebx, ecx` <- ...). Each level costs several Python frames;
#: this keeps a long chain well clear of the interpreter's recursion limit.
_MAX_DEFINITION_DEPTH = 48

#: Beyond any address: the open end of a range.
_FAR = 1 << 64
_WHOLE_STACK = StackRange(STACK, -_FAR, _FAR)

#: Limit on all steps of a query, address lookups included, as a multiple of
#: `max_steps`.
_TOTAL_STEP_FACTOR = 10


def _is_transparent_to_push_sequence(instr: Instruction, sp_reg: int | None) -> bool:
    """Whether `instr` can be skipped over while scanning backward for a
    push sequence without treating it as ending that sequence: it must not
    alter control flow (call/jmp/ret/...) and must not write to the stack
    pointer register — named as an operand or not, as in `pop ecx` — or to
    stack-pointer-relative memory (which would mean
    it's itself adjusting/using the stack in a way `collect_push_sequence`
    doesn't model, e.g. a `mov [esp+N], reg` argument write — the
    STACK_OFFSET convention path handles that shape, not this one)."""
    if instr.is_control_transfer:
        return False
    if sp_reg is None:
        return True
    if sp_reg in instr.implicit_reg_writes:
        return False
    for op in instr.operands:
        if not instr.is_written(op.number):
            continue
        if op.kind is OperandKind.REG and op.reg == sp_reg:
            return False
        if op.is_memory and op.reg == sp_reg:
            return False
    return True


class _NotFound:
    """Sentinel distinguishing "no local write found, caller should decide
    on a fallback" from a resolved `Unknown` value (which must be returned
    as-is, not overridden by a fallback)."""

    __slots__ = ()

    def __repr__(self) -> str:  # pragma: no cover - cosmetic
        return "<not found>"


_NOT_FOUND = _NotFound()


def _interruption(value: ValueLattice) -> Unknown | None:
    """A failed walk can't establish that an address is unrelated to a write."""
    if isinstance(value, Unknown) and value.reason in (UnknownReason.BUDGET_EXCEEDED, UnknownReason.ADAPTER_ERROR):
        return value
    return None


@dataclass
class ResolutionBudget:
    """Per-top-level-query bound shared across every recursive callback a
    walk triggers (including locators calling back into the resolver),
    ensuring one argument's resolution can never run unbounded."""

    max_steps: int = 200
    max_blocks: int = 64
    steps_used: int = field(default=0, init=False)
    blocks_used: int = field(default=0, init=False)
    parent: "ResolutionBudget | None" = None

    def step(self) -> bool:
        self.steps_used += 1
        within_parent = self.parent is None or self.parent.step()
        return within_parent and self.steps_used <= self.max_steps

    def step_block(self) -> bool:
        self.blocks_used += 1
        return self.blocks_used <= self.max_blocks


@dataclass(frozen=True)
class _RegisterQuery:
    """Bits `[low, high)` of a register, or — when the port has no layout
    information — a register compared by its raw number."""

    reg: int
    parent: int | None = None
    low: int = 0
    high: int = 0


@dataclass(frozen=True)
class _MemoryQuery:
    """A memory location being looked for, by every name it is known under.

    A stack cell has exactly one name, `stack`: its space and its offset
    there (see `core.stack_positions`). Anything else can have two: a linear
    `address`, if the base register's value is known, and `(base, disp)` for
    as long as the base register keeps that value. Walking back past an
    assignment to the register takes the second name away."""

    size: int
    stack: tuple[str, int] | None = None
    address: int | None = None
    base: int | None = None
    disp: int = 0
    #: One call argument can be assembled from two narrower writes.
    is_argument_slot: bool = False
    #: Only an argument whose size is unknown can have unwritten padding.
    allow_padding: bool = False
    #: The last write to an argument slot covered only its first bytes.
    #: This is their value; the query is now for the bytes above.
    lower_bytes: ValueLattice | None = None
    lower_size: int = 0
    #: Looking for the base register's value was interrupted, so the
    #: lack of an `address` says nothing about where this is.
    base_error: Unknown | None = None
    #: The base register points into the stack, but it is not known where:
    #: somewhere in this range.
    within: StackRange | None = None

    @property
    def stack_range(self) -> StackRange:
        space, offset = self.stack
        return StackRange(space, offset, offset + self.size)

    def without_more_writes(self) -> ValueLattice | _NotFound:
        if self.allow_padding and self.lower_bytes is not None:
            return self.lower_bytes
        return _NOT_FOUND


class BackwardResolver:
    def __init__(
        self,
        port: "IdaPort",
        cache: InstructionCache,
        registry: LocatorRegistry,
        max_steps: int = 200,
        max_blocks: int = 64,
    ):
        self.port = port
        self.cache = cache
        self.registry = registry
        self._max_steps = max_steps
        self._max_blocks = max_blocks
        self._func_cache: dict[int, int | None] = {}
        self._cfg_cache: dict[int, CfgModel] = {}
        self._frame_cache: dict[int, FrameModel] = {}
        self._cache_generation = cache.generation
        self._registry_generation = registry.generation
        self._begin_query()

    # -- public API -----------------------------------------------------------------
    def resolve_register(self, reg: int, before_ea: int, size: int = 0) -> ValueLattice:
        self._begin_query()
        return self._resolve_register_impl(reg, before_ea, size)

    def resolve_memory(self, base_reg: int | None, disp: int, before_ea: int, size: int) -> ValueLattice:
        self._begin_query()
        return self._resolve_memory_impl(base_reg, disp, before_ea, size)

    def resolve_argument_slot(
        self, stack_offset: int, call_ea: int, size: int, *, allow_padding: bool = True
    ) -> ValueLattice:
        """The stack argument at `[sp+stack_offset]` when `call_ea` is
        reached, however it got there: `push`, `mov [esp+N], ...`, or one on
        each side of a branch. If the argument's width is known, pass
        `allow_padding=False` to require all its bytes to be defined."""
        self._begin_query()
        sp = self.port.stack_pointer_reg()
        if sp is None:
            return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, detail="no stack pointer register")
        return self._resolve_memory_impl(
            sp, stack_offset, call_ea, size, is_argument_slot=True, allow_padding=allow_padding
        )

    def resolve_pushed_argument(self, position: int, call_ea: int) -> ValueLattice:
        """The stack argument that the `position`-th most recent `push`
        before `call_ea` would leave (0 = the last one).

        That is a fixed slot, and the slot is what gets looked up: the
        argument may have been written with `mov [esp+N], ...`, pushed
        before a nested call (`g(f(2), 1)`), pushed differently on each side
        of a branch (`f(x ? 1 : 2)`), or overwritten after the `push`. Only
        without stack deltas are the pushes themselves counted."""
        if position < 0:
            return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, detail="negative push position")
        self._drop_stale_caches()
        func_ea = self._func_ea_for(call_ea)
        if func_ea is not None and self.port.get_sp_delta(func_ea, call_ea) is not None:
            width = self.port.pointer_size()
            return self.resolve_argument_slot(position * width, call_ea, width)
        pushes, failure = self._scan_pushes(call_ea, min(position + 1, _MAX_PUSH_SEQUENCE))
        if position < len(pushes):
            return self._resolve_at_instruction_impl(pushes[position], 0)
        return failure or unknown(UnknownReason.NO_DEFINITION_FOUND, detail="push sequence too short")

    def resolve_at_instruction(self, ea: int, dest_operand: int = 0) -> ValueLattice:
        self._begin_query()
        return self._resolve_at_instruction_impl(ea, dest_operand)

    def dereference(self, addr: int, size: int) -> ValueLattice:
        if not self._budget.step():
            return unknown(UnknownReason.BUDGET_EXCEEDED)
        raw = self.port.read_int(addr, size)
        if raw is None:
            return MemoryRef(addr=addr, value=unknown(UnknownReason.MEMORY_READ_FAILED))
        return MemoryRef(addr=addr, value=Concrete(raw, ValueKind.INT))

    def collect_push_sequence(self, call_ea: int) -> list[int]:
        """Addresses of `push` instructions preceding `call_ea`, in program
        (chronological) order — the last element is the push closest to the
        call. Non-`push` instructions interleaved between them are skipped
        transparently as long as they don't touch the stack pointer or
        alter control flow (see `_is_transparent_to_push_sequence`) — real
        compiler output very commonly inserts unrelated bookkeeping (e.g.
        MSVC's `/EHsc` unwind-state tracking, `mov [ebp+var], N`) between
        the last argument push and the call itself.

        The scan follows control flow backward, and only as long as there is
        one way to have come: where paths meet, each may have pushed
        something else (see `resolve_pushed_argument`)."""
        return self._scan_pushes(call_ea)[0][::-1]

    # -- push sequences -----------------------------------------------------------------
    def _scan_pushes(self, call_ea: int, limit: int = _MAX_PUSH_SEQUENCE) -> tuple[list[int], Unknown | None]:
        """Pushes, nearest first, and any error that interrupted the scan.

        Stop at the requested push to leave the rest of this query's budget
        for interpreting its source.
        """
        self._begin_query()
        func_ea = self._func_ea_for(call_ea)
        if func_ea is None:
            return [], None
        sp_reg = self.port.stack_pointer_reg()
        cfg = self._cfg_for(func_ea)
        block = self._block_for(cfg, func_ea, call_ea)
        visited = {block.start_ea}
        pushes: list[int] = []
        skipped = 0
        boundary = call_ea
        entered_from_below = False  # at the end of `block`, arriving from its successor
        while len(pushes) < limit:
            ea = self.port.prev_head(boundary, block.start_ea)
            if ea is None:
                predecessors = cfg.predecessors(block)
                is_entry = block.start_ea == func_ea
                if len(predecessors) + is_entry > 1:
                    return pushes, unknown(UnknownReason.DIVERGENT_PATHS, detail="multiple paths into push sequence")
                if not predecessors or predecessors[0].start_ea in visited:
                    break
                if not self._budget.step_block():
                    return pushes, unknown(UnknownReason.BUDGET_EXCEEDED)
                block = predecessors[0]
                visited.add(block.start_ea)
                boundary = block.end_ea
                entered_from_below = True
                continue
            if not self._budget.step():
                return pushes, unknown(UnknownReason.BUDGET_EXCEEDED)
            instr = self.cache.get(ea)
            if instr is None:
                return pushes, unknown(UnknownReason.ADAPTER_ERROR, detail=f"failed to decode {ea:#x}")
            if instr.is_push:
                pushes.append(ea)
            elif entered_from_below and instr.is_control_transfer and not instr.is_call:
                pass  # the jump that brought us here leaves the stack alone
            elif skipped < _MAX_TRANSPARENT_SKIP and _is_transparent_to_push_sequence(instr, sp_reg):
                skipped += 1
            else:
                break
            entered_from_below = False
            boundary = ea
        return pushes, None

    # -- walking ------------------------------------------------------------------------
    def _walk(
        self,
        query,
        before_ea: int,
        func_ea: int,
        match: Callable,
        at_block_start: Callable = lambda _block_start, _query: None,
        at_entry: Callable = lambda _query: _NOT_FOUND,
    ) -> list:
        """Every outcome `query` can have when control reaches `before_ea`.

        `match(instr, query)` inspects one instruction and returns `None` to
        continue, a new query of the same type to continue with that, or a
        final result. An `Unknown` ends the walk at once: no other path can
        turn it into an answer. `at_block_start(start, query)` may end a
        path with a result where control enters a block. A path that
        reaches the start of the function contributes `at_entry(query)`."""
        cfg = self._cfg_for(func_ea)
        pending = [(self._block_for(cfg, func_ea, before_ea), before_ea, query)]
        visited: set[tuple] = set()
        results: list = []
        while pending:
            block, boundary, current = pending.pop()
            ea = self.port.prev_head(boundary, block.start_ea)
            outcome = None
            while ea is not None:
                if not self._budget.step():
                    return [unknown(UnknownReason.BUDGET_EXCEEDED)]
                instr = self.cache.get(ea)
                if instr is None:
                    # prev_head identified an instruction here. Its writes
                    # are unknown, so no older definition is safe to use.
                    return [unknown(UnknownReason.ADAPTER_ERROR, detail=f"failed to decode {ea:#x}")]
                outcome = match(instr, current)
                if type(outcome) is type(current):
                    current, outcome = outcome, None
                if outcome is not None:
                    break
                ea = self.port.prev_head(ea, block.start_ea)
            if outcome is None:
                outcome = at_block_start(block.start_ea, current)
            if isinstance(outcome, Unknown):
                return [outcome]
            if outcome is not None:
                results.append(outcome)
                continue
            predecessors = cfg.predecessors(block)
            if block.start_ea == func_ea or not predecessors:
                results.append(at_entry(current))
            for predecessor in reversed(predecessors):
                key = (predecessor.start_ea, current)
                if key in visited:
                    continue
                visited.add(key)
                if not self._budget.step_block():
                    return [unknown(UnknownReason.BUDGET_EXCEEDED)]
                pending.append((predecessor, predecessor.end_ea, current))
        return results

    @staticmethod
    def _block_for(cfg: CfgModel, func_ea: int, ea: int) -> BasicBlockInfo:
        """The block containing `ea`. Without one — no flow chart, or an
        address it leaves out — the code from the function's start up to
        `ea` is taken as a straight line."""
        return cfg.block_containing(ea) or BasicBlockInfo(func_ea, ea, (), ())

    # -- register resolution ----------------------------------------------------------
    def _resolve_register_impl(self, reg: int, before_ea: int, size: int = 0) -> ValueLattice:
        if reg is None:
            return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, detail="no register to resolve")
        if not self._budget.step():
            return unknown(UnknownReason.BUDGET_EXCEEDED)
        func_ea = self._func_ea_for(before_ea)
        if func_ea is None:
            return unknown(UnknownReason.NO_DEFINITION_FOUND, detail="no owning function")
        view = self.port.register_view(reg, size)
        if view is None:
            query = _RegisterQuery(reg)
        else:
            query = _RegisterQuery(reg, view.parent, view.bit_offset, view.bit_offset + view.bit_size)
        results = self._walk(
            query, before_ea, func_ea, lambda instr, q: self._match_register_definition(instr, q, func_ea)
        )
        if not results:
            return unknown(UnknownReason.NO_DEFINITION_FOUND, detail="every path into this block loops back")
        if _NOT_FOUND in results:
            return unknown(UnknownReason.NO_DEFINITION_FOUND)
        return join_all(results)

    def _match_register_definition(
        self, instr: Instruction, query: _RegisterQuery, func_ea: int
    ) -> ValueLattice | None:
        identity = query.reg if query.parent is None else query.parent
        width = query.high - query.low
        if instr.is_call:
            # A call both defines the return register (requirement 3.1
            # form #8) and destroys every other caller-saved one. Carrying
            # a value backward past a call through a volatile register
            # would report what the caller set up before the call as if the
            # callee had left it alone.
            if identity == self.port.return_value_reg():
                returned = self._interpret_definition(instr, 0, func_ea)
                return slice_value(returned, query.low, width) if width else returned
            if identity in self.port.call_clobbered_registers():
                return unknown(
                    UnknownReason.NO_DEFINITION_FOUND,
                    detail=f"caller-saved register is destroyed by the call at {instr.ea:#x}",
                )
        for op in instr.operands:
            if op.kind is not OperandKind.REG or not instr.is_written(op.number):
                continue
            write = self.port.register_view(op.reg, op.dtype_size)
            if query.parent is None or write is None:
                # No register-layout information: fall back to raw number
                # identity, which is what this used to do unconditionally.
                if op.reg == query.reg:
                    return self._interpret_definition(instr, op.number, func_ea)
                continue
            if write.parent != query.parent:
                continue
            low, high = write.bit_offset, write.bit_offset + write.bit_size
            if not write.write_defines_parent and (high <= query.low or query.high <= low):
                continue  # `mov al, 5` says nothing about `ah`
            if write.write_defines_parent or (low <= query.low and query.high <= high):
                value = slice_value(self._interpret_definition(instr, op.number, func_ea), 0, write.bit_size)
                return slice_value(value, query.low - low, width)
            # A partial write (`mov al, 5` into a tracked `eax`) leaves the
            # rest of the register holding an older value. Walking past it
            # would report that older value as if it were the whole
            # register — the exact shape of guess this framework exists to
            # avoid — and folding the two halves together is beyond a
            # value-level dataflow walk.
            return unknown(
                UnknownReason.UNSUPPORTED_OPERAND_SHAPE,
                detail=f"{instr.mnem} at {instr.ea:#x} writes only bits [{low}, {high}) of the tracked register",
            )
        if identity in instr.implicit_reg_writes:
            return unknown(
                UnknownReason.UNSUPPORTED_INSTRUCTION,
                detail=f"{instr.mnem} at {instr.ea:#x} changes the register as a side effect",
            )
        return None

    def _redefines(self, instr: Instruction, reg: int) -> bool:
        """Whether `instr` changes any part of `reg`."""
        view = self.port.register_view(reg)
        parent = reg if view is None else view.parent
        if parent in instr.implicit_reg_writes:
            return True
        if instr.is_call and (parent == self.port.return_value_reg() or parent in self.port.call_clobbered_registers()):
            return True
        for op in instr.operands:
            if op.kind is OperandKind.REG and instr.is_written(op.number):
                write = self.port.register_view(op.reg, op.dtype_size)
                if (op.reg if write is None else write.parent) == parent:
                    return True
        return False

    # -- memory resolution --------------------------------------------------------------
    def _resolve_memory_impl(
        self,
        base_reg: int | None,
        disp: int,
        before_ea: int,
        size: int,
        *,
        is_argument_slot: bool = False,
        allow_padding: bool = False,
    ) -> ValueLattice:
        if size <= 0:
            return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, detail="invalid memory read width")
        if not self._budget.step():
            return unknown(UnknownReason.BUDGET_EXCEEDED)
        func_ea = self._func_ea_for(before_ea)
        if base_reg is None:
            query = _MemoryQuery(size, address=self._wrap_address(disp))
        else:
            failure = self._frame_for(func_ea).positions.failure_reason if func_ea is not None else None
            stack = self._stack_cell(base_reg, disp, before_ea, func_ea)
            if failure is not None and base_reg == self.port.stack_pointer_reg():
                return unknown(failure, detail="stack scan incomplete, stack position is unreliable")
            if stack is not None:
                query = _MemoryQuery(size, stack=stack, is_argument_slot=is_argument_slot, allow_padding=allow_padding)
            elif base_reg == self.port.stack_pointer_reg():
                return unknown(UnknownReason.NO_DEFINITION_FOUND, detail="stack pointer position is unknown here")
            else:
                base_value = self._base_value(base_reg, before_ea)
                base_int = int_of(base_value)
                if failure is not None and base_int is None:
                    # The missing frame can hide a copy of the stack
                    # pointer in either the read or a later store.
                    return unknown(failure, detail="stack scan incomplete, cannot rule out stack aliases")
                address = None if base_int is None else self._wrap_address(base_int + disp)
                query = _MemoryQuery(
                    size,
                    address=address,
                    base=base_reg,
                    disp=disp,
                    base_error=_interruption(base_value),
                    within=self._possible_stack_range(base_reg, disp, size, before_ea, func_ea),
                )
        if func_ea is not None:
            results = self._walk(
                query,
                before_ea,
                func_ea,
                lambda instr, q: self._match_memory_definition(instr, q, func_ea),
                at_block_start=lambda start, q: self._leave_stack_space(
                    q, self._frame_for(func_ea).positions.space_started_by_block(start), start
                ),
                at_entry=_MemoryQuery.without_more_writes,
            )
            found = [r for r in results if r is not _NOT_FOUND]
            if found and len(found) != len(results):
                return unknown(
                    UnknownReason.DIVERGENT_PATHS,
                    detail="memory location defined on some incoming paths but not others",
                )
            if found:
                return join_all(found)
        if query.address is not None:
            return self.dereference(query.address, size)
        return query.base_error or unknown(UnknownReason.NO_DEFINITION_FOUND)

    def _match_memory_definition(self, instr: Instruction, query: _MemoryQuery, func_ea: int):
        if query.lower_bytes is not None:
            return self._match_rest_of_slot(instr, query, func_ea)
        if instr.is_call:
            changed = self._match_call_effect(instr, query, func_ea)
            if changed is not None:
                return changed
        live = query
        if query.base is not None and self._redefines(instr, query.base):
            # Above this point the register held something else, so
            # `[reg+disp]` up there is a different cell — including in this
            # instruction's own operands, which use the old value.
            if query.address is None:
                return _NOT_FOUND
            live = replace(query, base=None)
        for op in instr.operands:
            if op.is_memory and instr.is_written(op.number) and not op.segment_name:
                # (A write through fs:/gs: has no statically known linear
                # address: it can neither satisfy nor shadow the query.)
                result = self._match_store(instr, op, live, func_ea)
                if result is not None:
                    return result
        result = self._match_stack_growth(instr, live, func_ea)
        if result is None:
            result = self._leave_stack_space(
                live, self._frame_for(func_ea).positions.space_started_by(instr.ea), instr.ea
            )
        if result is not None:
            return result
        return live if live is not query else None

    def _match_rest_of_slot(self, instr: Instruction, query: _MemoryQuery, func_ea: int):
        """Resolve the bytes above a narrow argument write for this call.

        Use the same overlap and alias checks as for any other stack read.
        Skipping an indexed store could resurrect an older upper half.
        """
        if instr.is_call:
            return query.without_more_writes()  # earlier writes were for that call
        end = self._leave_stack_space(query, self._frame_for(func_ea).positions.space_started_by(instr.ea), instr.ea)
        if end is not None:
            return end
        bare = _MemoryQuery(query.size, stack=query.stack)
        upper = self._match_memory_definition(instr, bare, func_ea)
        if upper is None or isinstance(upper, Unknown):
            return upper
        low, high = int_of(query.lower_bytes), int_of(upper)
        if low is None or high is None:
            return unknown(
                UnknownReason.UNSUPPORTED_OPERAND_SHAPE,
                detail=f"argument slot is put together from several writes, one of them at {instr.ea:#x}",
            )
        return Concrete(low | high << (query.lower_size * 8), ValueKind.INT)

    def _leave_stack_space(self, query: _MemoryQuery, space: str | None, ea: int) -> ValueLattice | None:
        """The end of a walk at the point where the query's stack space
        begins. What was on the stack before has no known position in it."""
        if space is None or query.stack is None or query.stack[0] != space:
            return None
        if query.allow_padding and query.lower_bytes is not None:
            return query.lower_bytes
        return unknown(
            UnknownReason.NO_DEFINITION_FOUND,
            detail=f"the stack pointer moved by an unknown amount at {ea:#x}; nothing was written here since",
        )

    def _match_call_effect(self, instr: Instruction, query: _MemoryQuery, func_ea: int) -> ValueLattice | None:
        frame = self._frame_for(func_ea)
        if query.stack is not None or query.within is not None:
            cell = query.stack_range if query.stack is not None else query.within
            top = self._stack_cell(self.port.stack_pointer_reg(), 0, instr.ea, func_ea)
            if top is None:
                return unknown(
                    UnknownReason.NO_DEFINITION_FOUND, detail=f"unknown stack position at the call at {instr.ea:#x}"
                )
            if frame.may_overlap(StackRange(top[0], -_FAR, top[1]), cell):
                return unknown(
                    UnknownReason.NO_DEFINITION_FOUND,
                    detail=f"stack below the stack pointer is destroyed by the call at {instr.ea:#x}",
                )
        elif query.base is not None and query.base == self.port.frame_pointer_reg():
            cell = StackRange(FRAME, query.disp, query.disp + query.size)
        else:
            return None
        if frame.may_be_written_through_pointer(*cell, instr.ea):
            return unknown(
                UnknownReason.MUTATED_MEMORY_CONTENT,
                detail=f"address of this local was taken; the call at {instr.ea:#x} may have changed it",
            )
        return None

    def _match_store(
        self, instr: Instruction, op: Operand, query: _MemoryQuery, func_ea: int
    ) -> ValueLattice | None:
        """What the memory write to `op` means for `query`; `None` if it
        went somewhere else."""
        # A runtime index or a `rep` count: the write lands on *some* cells
        # starting from here.
        unbounded = op.has_index or instr.is_repeated
        width = op.dtype_size or self.port.pointer_size()
        if op.has_index and op.index_reg == query.base:
            return self._possible_alias(instr)
        if unbounded and (query.stack is not None or query.within is not None):
            # A stack address can be either term of [base+index]. A
            # repeated store may also run backwards past its starting
            # cell. Neither is confined to the original local's extent.
            positions = self._frame_for(func_ea).positions
            if any(positions.address_in(reg, instr.ea) is not None for reg in (op.reg, op.index_reg)):
                return self._possible_alias(instr)
        if op.kind is OperandKind.MEM_DIRECT:
            if query.address is None:
                return query.base_error
            if unbounded:
                return self._possible_alias(instr)
            return self._apply_store(instr, op.number, op.addr, width, query.address, query, func_ea)
        if op.reg is None:
            return None

        cell = self._stack_cell(op.reg, op.disp, instr.ea, func_ea)
        if query.stack is not None:
            if cell is not None:
                return self._apply_stack_store(instr, op.number, cell, width, query, func_ea)
            if op.reg == self.port.stack_pointer_reg():
                return self._possible_alias(instr)
            return self._match_store_through_pointer(instr, op, query, func_ea)

        if query.base is not None and op.reg == query.base:
            if unbounded:
                return self._possible_alias(instr)
            return self._apply_store(instr, op.number, op.disp, width, query.disp, query, func_ea)
        if query.address is None:
            if self._may_point_to(query, op, cell, width, unbounded, instr, func_ea):
                return self._possible_alias(instr)
            if query.base_error is not None and cell is None:
                return query.base_error
            # Two different registers, neither with a known value. Assuming
            # they point to different cells is the one documented
            # approximation here: there is no general aliasing analysis.
            return None
        if cell is not None or op.reg == self.port.stack_pointer_reg():
            return None  # the query is for a fixed address, not the stack
        base_value = self._base_value(op.reg, instr.ea)
        base = int_of(base_value)
        if base is None:
            return _interruption(base_value)
        if unbounded:
            return self._possible_alias(instr)
        target = self._wrap_address(base + op.disp)
        return self._apply_store(instr, op.number, target, width, query.address, query, func_ea)

    def _match_store_through_pointer(
        self, instr: Instruction, op: Operand, query: _MemoryQuery, func_ea: int
    ) -> ValueLattice | None:
        """A write to `[reg+disp]` while looking for a stack cell, with no
        known stack address in `reg`: harmless if the cell's address was
        never taken, or if the register is known to point elsewhere."""
        frame = self._frame_for(func_ea)
        below = _FAR if op.has_index else max(0, -op.disp)
        reachable = frame.may_be_written_through_pointer(*query.stack_range, instr.ea, below) or (
            op.reg == self.port.frame_pointer_reg() and frame.frame_pointer_may_point_into_stack(instr.ea)
        )
        if not reachable or int_of(self._base_value(op.reg, instr.ea)) is not None:
            return None
        return self._possible_alias(instr)

    def _may_point_to(
        self,
        query: _MemoryQuery,
        op: Operand,
        cell: tuple[str, int] | None,
        width: int,
        unbounded: bool,
        instr: Instruction,
        func_ea: int,
    ) -> bool:
        """Whether the query, made through a register of unknown value, may
        be for what `instr` writes at `op`, which is the stack cell `cell`
        if that is known.

        Two pointers about which nothing is known are assumed to differ. If
        one of them is known to point into the stack, the other one may
        point to the same place if that place had its address taken."""
        if cell is None:
            written = self._possible_stack_range(op.reg, op.disp, width, instr.ea, func_ea)
        elif unbounded:
            written = StackRange(cell[0], -_FAR, _FAR)
        else:
            written = StackRange(cell[0], cell[1], cell[1] + width)
        if written is not None:
            return self._may_be_at(query, written, instr, func_ea)
        wanted = self._possible_range_of(query, instr, func_ea)
        if wanted is None:
            return False
        below = _FAR if unbounded else max(0, -op.disp)
        return (
            self._frame_for(func_ea).may_be_written_through_pointer(*wanted, instr.ea, below)
            and int_of(self._base_value(op.reg, instr.ea)) is None
        )

    def _may_be_at(self, query: _MemoryQuery, written: StackRange, instr: Instruction, func_ea: int) -> bool:
        """Whether the query, made through a register of unknown value, may
        be for some of the stack bytes `written`."""
        frame = self._frame_for(func_ea)
        wanted = self._possible_range_of(query, instr, func_ea)
        if wanted is not None:
            return frame.may_overlap(written, wanted)
        return frame.may_be_written_through_pointer(*written, instr.ea, max(0, -query.disp))

    def _possible_range_of(self, query: _MemoryQuery, instr: Instruction, func_ea: int) -> StackRange | None:
        if query.within is None and query.base == self.port.frame_pointer_reg():
            # The register is the same throughout the walk, but what could
            # be in it is only known at `instr`.
            return self._possible_stack_range(query.base, query.disp, query.size, instr.ea, func_ea)
        return query.within

    def _possible_stack_range(
        self, reg: int, disp: int, size: int, ea: int, func_ea: int | None
    ) -> StackRange | None:
        """Where in the stack `[reg+disp]` may be at `ea`, given that its
        cell is not known; `None` if nothing says it is there at all."""
        if func_ea is None:
            return None
        frame = self._frame_for(func_ea)
        address = frame.positions.address_in(reg, ea)
        if address is not None and not address.exact:
            return StackRange(address.space, -_FAR, _FAR if address.is_anywhere else address.offset + disp + size)
        if reg == self.port.frame_pointer_reg() and frame.frame_pointer_may_point_into_stack(ea):
            return _WHOLE_STACK
        return None

    def _match_stack_growth(
        self, instr: Instruction, query: _MemoryQuery, func_ea: int
    ) -> ValueLattice | None:
        """Writes made by moving the stack pointer down: `push`, and those
        such as `pushf`/`pusha`/`enter` whose contents are not modeled."""
        sp_reg = self.port.stack_pointer_reg()
        if not instr.is_push and sp_reg not in instr.implicit_reg_writes:
            return None
        if query.stack is None and (query.address is not None or query.base is None):
            return None  # the query is for a fixed address, not the stack
        top = self._stack_cell(sp_reg, 0, instr.ea, func_ea)
        if top is None:
            return None if query.stack is None else self._possible_alias(instr)
        if not instr.is_push:
            before = self.port.get_sp_delta(func_ea, instr.ea)
            after = self.port.get_sp_delta(func_ea, instr.next_ea)
            if before is None or after is None or after >= before:
                return None
            written = StackRange(top[0], top[1] + after - before, top[1])
            if query.stack is None:
                hit = self._may_be_at(query, written, instr, func_ea)
            else:
                hit = self._frame_for(func_ea).may_overlap(written, query.stack_range)
            if hit:
                return unknown(
                    UnknownReason.UNSUPPORTED_INSTRUCTION, detail=f"{instr.mnem} at {instr.ea:#x} wrote this slot"
                )
            return None
        width = self._push_width(instr, func_ea)
        cell = (top[0], top[1] - width)
        if query.stack is None:
            hit = self._may_be_at(query, StackRange(cell[0], cell[1], top[1]), instr, func_ea)
            return self._possible_alias(instr) if hit else None
        return self._apply_stack_store(instr, 0, cell, width, query, func_ea)

    def _push_width(self, instr: Instruction, func_ea: int) -> int:
        pointer_size = self.port.pointer_size()
        before = self.port.get_sp_delta(func_ea, instr.ea)
        after = self.port.get_sp_delta(func_ea, instr.next_ea)
        if before is not None and after is not None and 0 < before - after <= pointer_size:
            return before - after  # `push ax` moves the stack by 2
        return pointer_size

    def _apply_stack_store(
        self,
        instr: Instruction,
        operand_number: int,
        cell: tuple[str, int],
        width: int,
        query: _MemoryQuery,
        func_ea: int,
    ) -> ValueLattice | _MemoryQuery | None:
        """`instr` writes `width` bytes at the stack cell `cell`."""
        space, offset = cell
        if space == query.stack[0]:
            return self._apply_store(instr, operand_number, offset, width, query.stack[1], query, func_ea)
        if self._frame_for(func_ea).may_overlap(StackRange(space, offset, offset + width), query.stack_range):
            return self._possible_alias(instr)
        return None

    def _apply_store(
        self,
        instr: Instruction,
        operand_number: int,
        target: int,
        width: int,
        wanted: int,
        query: _MemoryQuery,
        func_ea: int,
    ) -> ValueLattice | _MemoryQuery | None:
        """`instr` writes `width` bytes at `target`; the query wants
        `query.size` bytes at `wanted`, in the same address space."""
        if target + width <= wanted or wanted + query.size <= target:
            return None
        if query.is_argument_slot and target == wanted and width < query.size <= self.port.pointer_size():
            value = slice_value(self._interpret_definition(instr, operand_number, func_ea), 0, width * 8)
            if isinstance(value, Unknown):
                return value
            space, offset = query.stack
            return replace(
                query, size=query.size - width, stack=(space, offset + width), lower_bytes=value, lower_size=width
            )
        if wanted < target or target + width < wanted + query.size:
            return unknown(
                UnknownReason.UNSUPPORTED_OPERAND_SHAPE,
                detail=f"{instr.mnem} at {instr.ea:#x} overwrites only part of the queried location",
            )
        value = self._interpret_definition(instr, operand_number, func_ea)
        return slice_value(value, (wanted - target) * 8, query.size * 8)

    @staticmethod
    def _possible_alias(instr: Instruction) -> Unknown:
        return unknown(
            UnknownReason.UNSUPPORTED_OPERAND_SHAPE,
            detail=f"{instr.mnem} at {instr.ea:#x} writes to an address that may alias the queried location",
        )

    def _stack_cell(self, base_reg: int, disp: int, ea: int, func_ea: int | None) -> tuple[str, int] | None:
        """The stack cell `[base_reg+disp]` names at `ea`, as `(space,
        offset)`, if the register is known to point into the stack."""
        if func_ea is None:
            return None
        cell = self._frame_for(func_ea).locate(base_reg, disp, ea)
        return None if cell is None or cell[0] == FRAME else cell

    def _base_value(self, reg: int, before_ea: int) -> ValueLattice:
        """The value of an address's base register, on a budget of its own:
        a long hunt for it must not use up the steps needed to find the
        write itself."""
        key = (reg, before_ea)
        if key not in self._base_values:
            value = self._base_value_further_on(reg, before_ea)
            if value is None:
                # Looked up while it is being looked up: a pointer that
                # depends on itself, as in `mov eax, [eax]` in a loop.
                self._base_values[key] = unknown(UnknownReason.LOOP_NON_CONVERGENT)
                with self._separate_budget(self._max_steps):
                    value = self._resolve_register_impl(reg, before_ea)
            self._base_values[key] = value
            self._base_value_seen[reg] = before_ea
        return self._base_values[key]

    def _base_value_further_on(self, reg: int, before_ea: int) -> ValueLattice | None:
        """The answer from the last time, if the same register was looked up
        later in the same block and still holds the same there. A walk
        passing a row of writes through one pointer needs it only once."""
        later = self._base_value_seen.get(reg)
        func_ea = self._func_ea_for(before_ea)
        if later is None or later <= before_ea or func_ea is None:
            return None
        block = self._cfg_for(func_ea).block_containing(before_ea)
        if block is None or later >= block.end_ea:
            return None
        ea = before_ea
        while ea < later:
            instr = self.cache.get(ea)
            if instr is None or instr.size <= 0 or self._redefines(instr, reg):
                return None
            ea = instr.next_ea
        return self._base_values[(reg, later)]

    def _wrap_address(self, address: int) -> int:
        return address & ((1 << (self.port.pointer_size() * 8)) - 1)

    # -- shared instruction interpretation -----------------------------------------------
    def _resolve_at_instruction_impl(self, ea: int, dest_operand: int) -> ValueLattice:
        if not self._budget.step():
            return unknown(UnknownReason.BUDGET_EXCEEDED)
        instr = self.cache.get(ea)
        if instr is None:
            return unknown(UnknownReason.ADAPTER_ERROR, detail=f"failed to decode {ea:#x}")
        func_ea = self._func_ea_for(ea)
        return self._interpret_definition(instr, dest_operand, func_ea)

    def _interpret_definition(self, instr: Instruction, dest_operand: int, func_ea: int | None) -> ValueLattice:
        key = (instr.ea, dest_operand)
        if key in self._interpreted:
            return self._interpreted[key]
        if key in self._in_progress:
            # The value is computed from itself around a loop (`add esi, 1`).
            return unknown(
                UnknownReason.LOOP_NON_CONVERGENT, detail=f"{instr.mnem} at {instr.ea:#x} depends on its own result"
            )
        if len(self._in_progress) >= _MAX_DEFINITION_DEPTH:
            return unknown(UnknownReason.BUDGET_EXCEEDED, detail="chain of definitions is too long")
        self._in_progress.add(key)
        try:
            value = self._interpret(instr, dest_operand, func_ea)
        finally:
            self._in_progress.discard(key)
        if _interruption(value) is None:
            self._interpreted[key] = value
        return value

    def _interpret(self, instr: Instruction, dest_operand: int, func_ea: int | None) -> ValueLattice:
        locator = self.registry.match(instr)
        if locator is None:
            return unknown(UnknownReason.UNSUPPORTED_INSTRUCTION, detail=f"{instr.mnem} at {instr.ea:#x}")
        ctx = self._make_context(func_ea)
        outcome = self._safe_extract(locator, instr, dest_operand, ctx)
        if not outcome.is_resolved:
            return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, detail=f"{instr.mnem} at {instr.ea:#x}")
        return outcome.value

    def _safe_extract(self, locator, instr: Instruction, dest_operand: int, ctx: ResolutionContext) -> LocatorOutcome:
        try:
            return locator.extract(instr, dest_operand, ctx)
        except Exception:
            _logger.exception("Locator %s raised on %s at %#x", locator.name, instr.mnem, instr.ea)
            return LocatorOutcome.not_applicable()

    def _make_context(self, func_ea: int | None) -> ResolutionContext:
        return ResolutionContext(
            port=self.port,
            cache=self.cache,
            func_ea=func_ea,
            resolve_register=self._resolve_register_impl,
            resolve_memory=self._resolve_memory_impl,
            dereference=self.dereference,
        )

    # -- per-query state -----------------------------------------------------------------
    def _begin_query(self) -> None:
        self._drop_stale_caches()
        total = ResolutionBudget(self._max_steps * _TOTAL_STEP_FACTOR)
        self._budget = ResolutionBudget(self._max_steps, self._max_blocks, parent=total)
        # (address, operand) -> value that definition gives its operand
        self._interpreted: dict[tuple[int, int], ValueLattice] = {}
        self._in_progress: set[tuple[int, int]] = set()
        self._base_values: dict[tuple[int, int], ValueLattice] = {}
        self._base_value_seen: dict[int, int] = {}  # register -> where it was last looked up

    @contextmanager
    def _separate_budget(self, max_steps: int):
        outer = self._budget
        self._budget = ResolutionBudget(max_steps, self._max_blocks, parent=outer.parent)
        try:
            yield
        finally:
            self._budget = outer

    # -- caching ----------------------------------------------------------------------------
    def _drop_stale_caches(self) -> None:
        if self._cache_generation != self.cache.generation:
            self._cache_generation = self.cache.generation
            self._func_cache.clear()
            self._cfg_cache.clear()
            self._frame_cache.clear()
        if self._registry_generation != self.registry.generation:
            # Stack positions depend on locators' interpretation of copies
            # and arithmetic, even when the instructions haven't changed.
            self._registry_generation = self.registry.generation
            self._frame_cache.clear()

    def _func_ea_for(self, ea: int) -> int | None:
        if ea in self._func_cache:
            return self._func_cache[ea]
        func_ea = self.port.get_func_start(ea)
        self._func_cache[ea] = func_ea
        return func_ea

    def _cfg_for(self, func_ea: int) -> CfgModel:
        if func_ea in self._cfg_cache:
            return self._cfg_cache[func_ea]
        cfg = build_cfg(self.port, func_ea)
        self._cfg_cache[func_ea] = cfg
        return cfg

    def _frame_for(self, func_ea: int) -> FrameModel:
        if func_ea not in self._frame_cache:
            self._frame_cache[func_ea] = FrameModel(
                self.port, self.cache, self.registry, self._cfg_for(func_ea), func_ea
            )
        return self._frame_cache[func_ea]
