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

from idanalysister.core.aarch64_model import AArch64Instruction, adjusted_base, index_value
from idanalysister.core.architecture import architecture_name
from idanalysister.core.bitslice import computed, dependent_on, int_of, origins_of, slice_value
from idanalysister.core.cfg_model import CfgModel, build_cfg
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.evidence import TraceRecorder, describe
from idanalysister.core.frame_model import FRAME, FrameModel
from idanalysister.core.ida_types import BasicBlockInfo
from idanalysister.core.insn_cache import InstructionCache
from idanalysister.core.insn_model import Instruction, Operand, OperandKind
from idanalysister.core.merge import join_all
from idanalysister.core.stack_positions import STACK, StackRange
from idanalysister.core.values import (
    Concrete,
    MemoryRef,
    Symbolic,
    Unknown,
    ValueKind,
    ValueLattice,
    unknown,
)
from idanalysister.core.x86_model import LeafLimit, constant_leaf_writes, only_pushes_its_address, runs_part_of_own_function
from idanalysister.locators.base import LocatorOutcome, LocatorRegistry, ResolutionContext
from idanalysister.locators.scalar_locators import is_byte_set
from idanalysister.errors import WrongThreadError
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
    if instr.is_control_transfer or instr.may_write_other_memory:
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
    if isinstance(value, Unknown) and value.reason in (
        UnknownReason.BUDGET_EXCEEDED, UnknownReason.ADAPTER_ERROR, UnknownReason.INTERNAL_ERROR,
    ):
        return value
    return None


def _address_failure(value: ValueLattice) -> Unknown | None:
    """A divergent base may alias a concrete address on just one branch."""
    if isinstance(value, Unknown) and value.reason in (
        UnknownReason.DIVERGENT_PATHS, UnknownReason.DIVERGENT_SYMBOLIC,
        UnknownReason.LOOP_NON_CONVERGENT, UnknownReason.INDIRECT_CONTROL_FLOW,
    ):
        return value
    return _interruption(value)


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
        if self.parent is not None:
            self.parent.blocks_used += 1
        return self.blocks_used <= self.max_blocks


@dataclass(frozen=True)
class _RegisterQuery:
    """Bits `[low, high)` of a register, or — when the port has no layout
    information — a register compared by its raw number."""

    reg: int
    parent: int | None = None
    low: int = 0
    high: int = 0
    # Bits supplied by more recent scalar MOVs, relative to this query.
    # Include them in the walk's visited key so branches stay independent.
    known_mask: int = 0
    known_bits: int = 0
    known_from: tuple[ValueLattice, ...] = field(default=(), compare=False)
    # Equal partial values can still depend on different memory. Do not
    # discard one of the paths at their common predecessor.
    known_origins: tuple[int, ...] = ()

    def combine(self, older: ValueLattice) -> ValueLattice:
        if not self.known_mask or not older.is_known:
            return older
        bits = int_of(older)
        if type(bits) is not int:
            return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "partial register over symbolic input")
        return computed((bits & ~self.known_mask) | self.known_bits, ValueKind.INT, older, *self.known_from)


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
    lower_origins: tuple[int, ...] = ()
    #: Looking for the base register's value was interrupted, so the
    #: lack of an `address` says nothing about where this is.
    base_error: Unknown | None = None
    #: The base register points into the stack, but it is not known where:
    #: somewhere in this range.
    within: StackRange | None = None
    #: What the base register holds, if that has a name (`ret(0x...)`):
    #: another register holding the same writes to the same address.
    symbol: ValueLattice | None = None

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
        self._arm = architecture_name(port) == "aarch64"
        self._trace: TraceRecorder | None = None
        self._begin_query()

    # -- public API -----------------------------------------------------------------
    def _stop(self, reason: UnknownReason, ea: int | None, detail: str) -> Unknown:
        """Keep the failure site structured, including exits before a match."""
        failure = unknown(reason, detail)
        if self._trace:
            kind = "limit" if reason is UnknownReason.BUDGET_EXCEEDED else "stop"
            self._trace.record(kind, ea, describe(failure))
        return failure

    def trace_resolution(self, recorder: TraceRecorder, resolve: Callable[[], ValueLattice]) -> ValueLattice:
        """Instrument one slot, keeping the unmodified first answer authoritative."""
        def run() -> ValueLattice:
            prior = self._budget
            try:
                return resolve()
            finally:
                if prior is not self._budget:
                    total = self._budget.parent
                    recorder.steps_used += total.steps_used
                    recorder.blocks_used += total.blocks_used

        previous, self._trace = self._trace, recorder
        try:
            primary = run()
            try:
                recorder.explore(primary, run)
            except WrongThreadError:
                raise
            except Exception:
                _logger.exception("Could not collect all argument alternatives")
                recorder.fail("candidate analysis interrupted")
            return primary
        finally:
            self._trace = previous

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
        if size > self.port.pointer_size():
            from idanalysister.core.argument_slots import resolve_wide_stack

            return resolve_wide_stack(self, call_ea, stack_offset, size)
        sp = self.port.stack_pointer_reg()
        if sp is None:
            return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, detail="no stack pointer register")
        return self._resolve_memory_impl(
            sp, stack_offset, call_ea, size, is_argument_slot=True, allow_padding=allow_padding
        )

    def resolve_pushed_argument(self, position: int, call_ea: int, size: int | None = None) -> ValueLattice:
        """The stack argument that the `position`-th most recent `push`
        before `call_ea` would leave (0 = the last one).

        That is a fixed slot, and the slot is what gets looked up: the
        argument may have been written with `mov [esp+N], ...`, pushed
        before a nested call (`g(f(2), 1)`), pushed differently on each side
        of a branch (`f(x ? 1 : 2)`), or overwritten after the `push`. Only
        without stack deltas are the pushes themselves counted."""
        if self._arm:
            return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "no push slots in AAPCS64")
        if size is not None and (type(size) is not int or not 0 < size <= self.port.pointer_size()):
            return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, detail="invalid pushed argument width")
        if position < 0:
            return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, detail="negative push position")
        self._drop_stale_caches()
        func_ea = self._func_ea_for(call_ea)
        if func_ea is not None and self.port.get_sp_delta(func_ea, call_ea) is not None:
            width = self.port.pointer_size()
            return self.resolve_argument_slot(position * width, call_ea, size or width, allow_padding=size is None)
        if self._trace:
            self._trace.assume("push_sequence_without_stack_delta", call_ea)
        pushes, failure = self._scan_pushes(call_ea, min(position + 1, _MAX_PUSH_SEQUENCE))
        if position < len(pushes):
            word = self.port.pointer_size()
            for index, ea in enumerate(pushes):
                instr = self.cache.get(ea)
                if instr is None:
                    return self._stop(UnknownReason.ADAPTER_ERROR, ea, f"failed to decode push at {ea:#x}")
                required = word if index < position else size
                if required is not None and instr.push_width(word) < required:
                    return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, detail=f"narrow push at {ea:#x}")
            value = self._resolve_at_instruction_impl(pushes[position], 0)
            return slice_value(value, 0, size * 8) if size is not None else value
        return failure or unknown(UnknownReason.NO_DEFINITION_FOUND, detail="push sequence too short")

    def resolve_at_instruction(self, ea: int, dest_operand: int = 0) -> ValueLattice:
        self._begin_query()
        return self._resolve_at_instruction_impl(ea, dest_operand)

    def dereference(self, addr: int, size: int) -> ValueLattice:
        if not self._budget.step():
            return self._stop(
                UnknownReason.BUDGET_EXCEEDED, self._trace.current_ea if self._trace else None,
                f"step limit reading {size} byte(s) at {addr:#x}",
            )
        raw = self.port.read_int(addr, size)
        if self._trace:
            self._trace.record(
                "memory_read", self._trace.current_ea, "IDB" if raw is not None else "unreadable",
                address=addr, width=size,
            )
            if raw is not None:
                self._trace.assume("static_memory_snapshot", self._trace.current_ea)
        if raw is None:
            return MemoryRef(addr=addr, value=self._stop(
                UnknownReason.MEMORY_READ_FAILED, self._trace.current_ea if self._trace else None,
                f"cannot read {size} byte(s) at {addr:#x}",
            ))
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
                predecessors = self._predecessors(cfg, block)
                is_entry = block.start_ea == func_ea
                if predecessors is None:
                    return pushes, self._missing_predecessor(block)
                if len(predecessors) + is_entry > 1:
                    return pushes, unknown(UnknownReason.DIVERGENT_PATHS, detail="multiple paths into push sequence")
                if not predecessors or predecessors[0].start_ea in visited:
                    break
                if not self._budget.step_block():
                    return pushes, self._stop(
                        UnknownReason.BUDGET_EXCEEDED, block.start_ea, f"push scan before {block.start_ea:#x}"
                    )
                block = predecessors[0]
                visited.add(block.start_ea)
                boundary = block.end_ea
                entered_from_below = True
                continue
            if not self._budget.step():
                return pushes, self._stop(UnknownReason.BUDGET_EXCEEDED, ea, f"push scan at {ea:#x}")
            instr = self.cache.get(ea)
            if instr is None:
                return pushes, self._stop(UnknownReason.ADAPTER_ERROR, ea, f"failed to decode {ea:#x}")
            if instr.is_push or only_pushes_its_address(instr):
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
    def _missing_predecessor(self, block: BasicBlockInfo) -> Unknown:
        return self._stop(
            UnknownReason.INDIRECT_CONTROL_FLOW, block.start_ea, f"missing predecessor of {block.start_ea:#x}"
        )

    def _predecessors(self, cfg: CfgModel, block: BasicBlockInfo) -> tuple[BasicBlockInfo, ...] | None:
        preds = cfg.predecessors(block)
        if len(preds) != len(block.pred_starts):
            if self._trace:
                self._trace.record("incomplete_cfg", block.start_ea, "missing incoming block")
            return None
        if len(preds) > 1:
            self._merges += 1
        if self._trace is None or len(preds) < 2:
            return preds
        start = block.start_ea
        # Pinning one incoming edge for every iteration of a loop would
        # silently exclude different histories. Keep the ordinary join.
        if start == cfg.func_ea or start in cfg.cyclic_starts:
            self._trace.record("loop", start, "cyclic predecessors kept together")
            return preds
        choice = self._trace.choose("merge", start, tuple(p.start_ea for p in preds))
        return preds if choice is None else tuple(p for p in preds if p.start_ea == choice)

    def _walk(
        self,
        query,
        before_ea: int,
        func_ea: int,
        match: Callable,
        at_block_start: Callable = lambda _block_start, _query: None,
        at_entry: Callable = lambda _query: _NOT_FOUND,
        across_edge: Callable = lambda _source, _block, _query: None,
    ) -> list:
        """Every outcome `query` can have when control reaches `before_ea`.

        `match(instr, query)` inspects one instruction and returns `None` to
        continue, a new query of the same type to continue with that, or a
        final result. An `Unknown` ends the walk at once: no other path can
        turn it into an answer. `at_block_start(start, query)` may end a
        path with a result where control enters a block, and
        `across_edge(predecessor, block, query)` the whole walk on the way
        from one to the next. A path that reaches the start of the function contributes `at_entry(query)`."""
        cfg = self._cfg_for(func_ea)
        if self._trace and cfg.block_containing(before_ea) is None:
            self._trace.assume("linear_fallback", before_ea)
        pending = [(self._block_for(cfg, func_ea, before_ea), before_ea, query)]
        visited: set[tuple] = set()
        results: list = []
        while pending:
            block, boundary, current = pending.pop()
            ea = self.port.prev_head(boundary, block.start_ea)
            outcome = None
            while ea is not None:
                if not self._budget.step():
                    return [self._stop(UnknownReason.BUDGET_EXCEEDED, ea, f"step limit scanning {ea:#x}")]
                instr = self.cache.get(ea)
                if instr is None:
                    # prev_head identified an instruction here. Its writes
                    # are unknown, so no older definition is safe to use.
                    return [self._stop(UnknownReason.ADAPTER_ERROR, ea, f"failed to decode {ea:#x}")]
                outcome = match(instr, current)
                if type(outcome) is type(current):
                    current, outcome = outcome, None
                if outcome is not None:
                    break
                ea = self.port.prev_head(ea, block.start_ea)
            if outcome is None:
                outcome = at_block_start(block.start_ea, current)
            if isinstance(outcome, Unknown):
                if self._trace:
                    self._trace.record("stop", ea if ea is not None else block.start_ea, describe(outcome))
                return [outcome]
            if outcome is not None:
                results.append(outcome)
                continue
            predecessors = self._predecessors(cfg, block)
            if predecessors is None:
                return [self._missing_predecessor(block)]
            if block.start_ea == func_ea or not predecessors:
                results.append(at_entry(current))
            for predecessor in reversed(predecessors):
                outcome = across_edge(predecessor, block, current)
                if outcome is not None:
                    return [outcome]
                key = (predecessor.start_ea, current)
                if key in visited:
                    continue
                visited.add(key)
                if not self._budget.step_block():
                    return [self._stop(
                        UnknownReason.BUDGET_EXCEEDED, block.start_ea, f"block limit before {block.start_ea:#x}"
                    )]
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
        if self._trace:
            self._trace.record("register", before_ea, f"reg{reg}", width=size or None)
        if reg is None:
            return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, detail="no register to resolve")
        if not self._budget.step():
            return self._stop(
                UnknownReason.BUDGET_EXCEEDED, before_ea, f"step limit resolving reg{reg} before {before_ea:#x}"
            )
        func_ea = self._func_ea_for(before_ea)
        if func_ea is None:
            return self._stop(UnknownReason.NO_DEFINITION_FOUND, before_ea, "no owning function")
        view = self.port.register_view(reg, size)
        if self._arm:
            if view is None:
                return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "unsupported AArch64 register")
            if reg == self.port.register_by_name("xzr"):
                return Concrete(0)
        if view is None:
            query = _RegisterQuery(reg)
        else:
            query = _RegisterQuery(reg, view.parent, view.bit_offset, view.bit_offset + view.bit_size)
        results = self._walk(
            query, before_ea, func_ea, lambda instr, q: self._match_register_definition(instr, q, func_ea),
            across_edge=self._arrives_by_exception,
        )
        if not results:
            return self._stop(UnknownReason.NO_DEFINITION_FOUND, before_ea, "every path into this block loops back")
        if _NOT_FOUND in results:
            return self._stop(
                UnknownReason.NO_DEFINITION_FOUND, func_ea, f"reg{reg} undefined on entry before {before_ea:#x}"
            )
        return join_all(results)

    def _arrives_by_exception(
        self, source: BasicBlockInfo, block: BasicBlockInfo, query: _RegisterQuery
    ) -> ValueLattice | None:
        """What the return register holds in an exception handler that a
        call leads to: the exception, not what the call returned."""
        identity = query.reg if query.parent is None else query.parent
        if block.start_ea == source.end_ea:
            return None
        last = self.port.prev_head(source.end_ea, source.start_ea)
        instr = None if last is None else self.cache.get(last)
        if instr is None or not instr.is_call or only_pushes_its_address(instr):
            return None
        if (identity != self.port.return_value_reg() and identity not in self.port.call_clobbered_registers()
                and all(identity != reg for reg, _ in instr.call_results)):
            return None
        return self._stop(
            UnknownReason.INDIRECT_CONTROL_FLOW, instr.ea,
            f"reached when the call at {instr.ea:#x} throws an exception",
        )

    def _match_register_definition(
        self, instr: Instruction, query: _RegisterQuery, func_ea: int
    ) -> ValueLattice | _RegisterQuery | None:
        identity = query.reg if query.parent is None else query.parent
        width = query.high - query.low
        if instr.is_call and not only_pushes_its_address(instr):
            for reg, number in instr.call_results:
                if reg == identity:
                    result = Concrete(number, ValueKind.POINTER)
                    return query.combine(slice_value(result, query.low, width) if width else result)
            if runs_part_of_own_function(instr) and identity != self.port.stack_pointer_reg():
                return unknown(
                    UnknownReason.INDIRECT_CONTROL_FLOW,
                    detail=f"the call at {instr.ea:#x} runs another part of this function",
                )
            # A call both defines the return register (requirement 3.1
            # form #8) and destroys every other caller-saved one. Carrying
            # a value backward past a call through a volatile register
            # would report what the caller set up before the call as if the
            # callee had left it alone.
            if identity == self.port.return_value_reg():
                returned = self._interpret_definition(instr, 0, func_ea)
                return query.combine(slice_value(returned, query.low, width) if width else returned)
            try:
                writes = constant_leaf_writes(self.port, self.cache, instr, step=self._budget.step)
            except LeafLimit:
                return self._stop(UnknownReason.BUDGET_EXCEEDED, instr.ea, "constant leaf scan")
            if writes is not None and identity in writes and identity != self.port.stack_pointer_reg():
                return unknown(UnknownReason.NO_DEFINITION_FOUND,
                               detail=f"the leaf called at {instr.ea:#x} writes the register")
            if identity in self.port.call_clobbered_registers():
                if writes is not None and identity not in writes:
                    if self._trace:
                        self._trace.record("preserved_register", instr.ea, "constant leaf", address=instr.operand(0).addr)
                    return None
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
                    if query.known_mask:
                        return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "missing register view")
                    return self._interpret_definition(instr, op.number, func_ea)
                continue
            if write.parent != query.parent:
                continue
            low, high = write.bit_offset, write.bit_offset + write.bit_size
            if not write.write_defines_parent and (high <= query.low or query.high <= low):
                continue  # `mov al, 5` says nothing about `ah`
            if write.write_defines_parent or (low <= query.low and query.high <= high):
                lane = width // 8 if write.bit_size > 64 and query.low == 0 else None
                value = self._interpret_definition(instr, op.number, func_ea, lane)
                value = slice_value(value, 0, write.bit_size)
                return query.combine(slice_value(value, query.low - low, width))
            # Narrow integer writes preserve all other lanes. Keep the
            # newest definition of each bit until every bit is accounted for.
            if (
                (instr.mnem in ("mov", "and", "or", "xor") or is_byte_set(instr))
                and op.number == 0 and not instr.is_repeated
                and identity not in instr.implicit_reg_writes
                and 0 <= query.low <= low < high <= query.high <= 64
                and write.bit_size in (8, 16) and write.parent_bit_size <= 64
            ):
                shift = low - query.low
                mask = (((1 << write.bit_size) - 1) << shift) & ~query.known_mask
                if not mask:
                    return None
                part = self._interpret_definition(instr, op.number, func_ea)
                if not part.is_known:
                    return part
                bits = int_of(part)
                if type(bits) is int:
                    combined = query.known_bits | ((bits << shift) & mask)
                    known = query.known_mask | mask
                    if self._trace:
                        self._trace.record("partial_write", instr.ea, f"bits [{low}, {high})")
                    sources = (*query.known_from, part)
                    if known == (1 << width) - 1:
                        return computed(combined, ValueKind.INT, *sources)
                    return replace(query, known_mask=known, known_bits=combined, known_from=sources,
                                   known_origins=(*query.known_origins, *origins_of(part)))
            return unknown(
                UnknownReason.UNSUPPORTED_OPERAND_SHAPE,
                detail=f"{instr.mnem} at {instr.ea:#x} writes only bits [{low}, {high}) of the tracked register",
            )
        if identity in instr.implicit_reg_writes:
            if (isinstance(instr, AArch64Instruction) and instr.writeback is not None
                    and any(op.is_memory and op.reg == identity for op in instr.operands)):
                key = (instr.ea, -1, None)
                if key in self._in_progress or len(self._in_progress) >= _MAX_DEFINITION_DEPTH:
                    return self._stop(UnknownReason.BUDGET_EXCEEDED, instr.ea, "writeback limit")
                self._in_progress.add(key)
                try:
                    if self._trace:
                        self._trace.record("definition", instr.ea, "base register writeback", width=8)
                    old = self._resolve_register_impl(identity, instr.ea, 8)
                    value = adjusted_base(old, instr.writeback)
                    return query.combine(slice_value(value, query.low, width) if width else value)
                finally:
                    self._in_progress.discard(key)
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
        if instr.is_call and not only_pushes_its_address(instr):
            if parent == self.port.return_value_reg() or parent in self.port.call_clobbered_registers():
                return True
            if any(parent == reg for reg, _ in instr.call_results):
                return True
            if runs_part_of_own_function(instr) and parent != self.port.stack_pointer_reg():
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
        if self._trace:
            location = f"reg{base_reg}{disp:+#x}" if base_reg is not None else f"{disp:#x}"
            self._trace.record("memory", before_ea, location, width=size)
        if size <= 0:
            return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, detail="invalid memory read width")
        if not self._budget.step():
            return self._stop(
                UnknownReason.BUDGET_EXCEEDED, before_ea, f"step limit resolving memory before {before_ea:#x}"
            )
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
                return self._stop(UnknownReason.NO_DEFINITION_FOUND, before_ea, "stack pointer position is unknown here")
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
                    base_error=_address_failure(base_value),
                    within=self._possible_stack_range(base_reg, disp, size, before_ea, func_ea),
                    symbol=base_value if isinstance(base_value, Symbolic) else None,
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
                at_entry=self._without_more_writes,
            )
            found = [r for r in results if r is not _NOT_FOUND]
            if found and len(found) != len(results):
                return unknown(
                    UnknownReason.DIVERGENT_PATHS,
                    detail="memory location defined on some incoming paths but not others",
                )
            if found:
                value = join_all(found)
                return value if query.base is None else dependent_on(value, base_value)
        if query.address is not None:
            value = self.dereference(query.address, size)
            return value if query.base is None else dependent_on(value, base_value)
        return query.base_error or unknown(
            UnknownReason.NO_DEFINITION_FOUND, detail=f"no reaching memory write before {before_ea:#x}"
        )

    def _without_more_writes(self, query: _MemoryQuery) -> ValueLattice | _NotFound:
        result = query.without_more_writes()
        if self._trace and result is not _NOT_FOUND:
            self._trace.assume("argument_padding")
        return result

    def _match_memory_definition(self, instr: Instruction, query: _MemoryQuery, func_ea: int):
        if instr.may_write_other_memory:
            return self._possible_alias(instr)
        if self._trace and instr.lowers_destination and query.stack is not None:
            dst = instr.operand(0)
            if dst is not None and dst.reg == self.port.stack_pointer_reg():
                self._trace.assume("downward_stack_adjustment", instr.ea)
        if query.lower_bytes is not None:
            return self._match_rest_of_slot(instr, query, func_ea)
        if (instr.is_call and not only_pushes_its_address(instr)) or instr.enters_kernel:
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
        if instr.is_call and not only_pushes_its_address(instr):
            return self._without_more_writes(query)  # earlier writes were for that call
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
        return computed(low | high << (query.lower_size * 8), ValueKind.INT, query.lower_bytes, upper)

    def _leave_stack_space(self, query: _MemoryQuery, space: str | None, ea: int) -> ValueLattice | None:
        """The end of a walk at the point where the query's stack space
        begins. What was on the stack before has no known position in it."""
        if space is None or query.stack is None or query.stack[0] != space:
            return None
        if query.allow_padding and query.lower_bytes is not None:
            if self._trace:
                self._trace.assume("argument_padding", ea)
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
            if top is None and instr.is_call:
                return unknown(
                    UnknownReason.NO_DEFINITION_FOUND, detail=f"unknown stack position at the call at {instr.ea:#x}"
                )
            # (The kernel has a stack of its own.)
            if instr.is_call and frame.may_overlap(StackRange(top[0], -_FAR, top[1]), cell):
                return unknown(
                    UnknownReason.NO_DEFINITION_FOUND,
                    detail=f"stack below the stack pointer is destroyed by the call at {instr.ea:#x}",
                )
        elif query.base is not None and query.base == self.port.frame_pointer_reg():
            cell = StackRange(FRAME, query.disp, query.disp + query.size)
        else:
            if self._trace:
                self._trace.assume("nonstack_memory_survives_call", instr.ea)
            return None
        if runs_part_of_own_function(instr):
            return unknown(
                UnknownReason.MUTATED_MEMORY_CONTENT,
                detail=f"the call at {instr.ea:#x} runs another part of this function, which can change its locals",
            )
        if frame.may_be_written_through_pointer(*cell, instr.ea):
            return unknown(
                UnknownReason.MUTATED_MEMORY_CONTENT,
                detail=f"address of this local was taken; the {instr.mnem} at {instr.ea:#x} may have changed it",
            )
        return None

    def _match_store(
        self, instr: Instruction, op: Operand, query: _MemoryQuery, func_ea: int
    ) -> ValueLattice | None:
        """What the memory write to `op` means for `query`; `None` if it
        went somewhere else."""
        if instr.mnem == "pop" and not instr.stack_destination_adjusted and op.reg == self.port.stack_pointer_reg():
            if op.dtype_size not in (2, self.port.pointer_size()):
                return self._possible_alias(instr)
            op = replace(op, disp=op.disp + op.dtype_size)
        # A runtime index or a `rep` count: the write lands on *some* cells
        # starting from here.
        if (isinstance(instr, AArch64Instruction) and op.index_reg is not None
                and op.scale in (1, 2, 4, 8) and not op.address_size):
            source = self._resolve_register_impl(op.index_reg, instr.ea, 8)
            index = index_value(op, int_of(source))
            if index is None or origins_of(source):
                return self._possible_alias(instr)
            op = replace(op, disp=op.disp + index * op.scale, index_reg=None)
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
                if self._trace and query.stack is None and query.base_error is None:
                    self._trace.assume("unresolved_pointers_distinct", instr.ea)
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
            if query.symbol is not None and cell is None and self._base_value(op.reg, instr.ea) == query.symbol:
                # Another copy of the pointer the query goes through. (In a
                # loop, it can be from an earlier round.)
                block = self._cfg_for(func_ea).block_containing(instr.ea)
                if unbounded or block is None or block.start_ea in self._cfg_for(func_ea).cyclic_starts:
                    return self._possible_alias(instr)
                return self._apply_store(instr, op.number, op.disp, width, query.disp, query, func_ea)
            # Two different registers, neither with a known value. Assuming
            # they point to different cells is the one documented
            # approximation here: there is no general aliasing analysis.
            if self._trace and cell is None:
                self._trace.assume("unresolved_pointers_distinct", instr.ea)
            return None
        if cell is not None or op.reg == self.port.stack_pointer_reg():
            return None  # the query is for a fixed address, not the stack
        base_value = self._base_value(op.reg, instr.ea)
        base = int_of(base_value)
        if base is None:
            if op.disp > 0 and self.port.is_mapped(op.disp) and _address_failure(base_value) is None:
                return self._possible_alias(instr)  # `table[eax]`
            if self._trace and _address_failure(base_value) is None:
                self._trace.assume("unresolved_pointers_distinct", instr.ea)
            return _address_failure(base_value)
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
        if not reachable or frame.points_elsewhere(self._base_value(op.reg, instr.ea)):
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
        frame = self._frame_for(func_ea)
        return (
            frame.may_be_written_through_pointer(*wanted, instr.ea, below)
            and not frame.points_elsewhere(self._base_value(op.reg, instr.ea))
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
        pushed = instr.is_push or only_pushes_its_address(instr)
        if not pushed and sp_reg not in instr.implicit_reg_writes:
            return None
        if query.stack is None and (query.address is not None or query.base is None):
            return None  # the query is for a fixed address, not the stack
        top = self._stack_cell(sp_reg, 0, instr.ea, func_ea)
        if top is None:
            return None if query.stack is None else self._possible_alias(instr)
        if not pushed:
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
        return instr.push_width(pointer_size)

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
                query, size=query.size - width, stack=(space, offset + width), lower_bytes=value, lower_size=width,
                lower_origins=origins_of(value),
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
                merges = self._merges
                with self._separate_budget(self._max_steps):
                    value = self._resolve_register_impl(reg, before_ea)
                if self._merges != merges and not value.is_known and _address_failure(value) is None:
                    # A single failed incoming path may hide an alias on
                    # another. Do not use the ordinary distinct-pointer
                    # assumption to step past this write.
                    value = unknown(
                        UnknownReason.DIVERGENT_PATHS, detail=f"unresolved incoming address before {before_ea:#x}"
                    )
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
            return self._stop(UnknownReason.BUDGET_EXCEEDED, ea, f"step limit interpreting {ea:#x}")
        instr = self.cache.get(ea)
        if instr is None:
            return self._stop(UnknownReason.ADAPTER_ERROR, ea, f"failed to decode {ea:#x}")
        func_ea = self._func_ea_for(ea)
        return self._interpret_definition(instr, dest_operand, func_ea)

    def _interpret_definition(
        self, instr: Instruction, dest_operand: int, func_ea: int | None, lane: int | None = None
    ) -> ValueLattice:
        key = (instr.ea, dest_operand, lane)
        if self._trace:
            op = instr.operand(dest_operand)
            self._trace.record(
                "definition", instr.ea, f"{getattr(instr, 'native_mnem', instr.mnem)} operand {dest_operand}",
                address=op.addr if instr.is_call and op and op.kind in (OperandKind.NEAR, OperandKind.FAR) else None,
                width=op.dtype_size if op and op.dtype_size else None,
            )
        if key in self._interpreted:
            return self._interpreted[key]
        if key in self._in_progress:
            # The value is computed from itself around a loop (`add esi, 1`).
            return unknown(
                UnknownReason.LOOP_NON_CONVERGENT, detail=f"{instr.mnem} at {instr.ea:#x} depends on its own result"
            )
        if len(self._in_progress) >= _MAX_DEFINITION_DEPTH:
            return self._stop(UnknownReason.BUDGET_EXCEEDED, instr.ea, "chain of definitions is too long")
        self._in_progress.add(key)
        if self._trace:
            previous_ea = self._trace.current_ea
            self._trace.current_ea = instr.ea
            self._trace.depth += 1
        try:
            value = self._interpret(instr, dest_operand, func_ea, lane)
        finally:
            if self._trace:
                self._trace.depth -= 1
                self._trace.current_ea = previous_ea
            self._in_progress.discard(key)
        if self._trace:
            self._trace.record("computed", instr.ea, describe(value))
        if _interruption(value) is None:
            self._interpreted[key] = value
        return value

    def _interpret(
        self, instr: Instruction, dest_operand: int, func_ea: int | None, lane: int | None = None
    ) -> ValueLattice:
        if only_pushes_its_address(instr) and dest_operand == 0:
            return Concrete(instr.next_ea, ValueKind.POINTER)
        locator = self.registry.match(instr)
        if locator is None:
            if instr.mnem == "pop" and dest_operand == 0 and len(instr.operands) == 1:
                # The destination uses the incremented SP, but the source
                # is the stack top *before* POP, under this walk's budget.
                dst = instr.operands[0]
                sp = self.port.stack_pointer_reg()
                from_top = (dst.is_memory and not dst.has_index and dst.reg == sp) or (
                    dst.kind is OperandKind.REG and dst.reg != sp
                )
                if (from_top and sp is not None and dst.dtype_size in (2, self.port.pointer_size())
                        and not instr.is_repeated):
                    return self._resolve_memory_impl(sp, 0, instr.ea, dst.dtype_size)
            return unknown(UnknownReason.UNSUPPORTED_INSTRUCTION, detail=f"{instr.mnem} at {instr.ea:#x}")
        if self._trace:
            from idanalysister.locators.base import is_builtin_locator

            if not is_builtin_locator(locator):
                self._trace.assume("custom_locator", instr.ea)
        ctx = self._make_context(func_ea, lane)
        outcome = self._safe_extract(locator, instr, dest_operand, ctx)
        if not outcome.is_resolved:
            return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, detail=f"{instr.mnem} at {instr.ea:#x}")
        return outcome.value

    def _safe_extract(self, locator, instr: Instruction, dest_operand: int, ctx: ResolutionContext) -> LocatorOutcome:
        try:
            outcome = locator.extract(instr, dest_operand, ctx)
            if not isinstance(outcome, LocatorOutcome) or (
                outcome.is_resolved and not isinstance(outcome.value, ValueLattice)
            ):
                raise TypeError("invalid locator outcome")
            return outcome
        except WrongThreadError:
            raise
        except Exception:
            name = type(locator).__name__
            _logger.exception("Locator %s failed on %s at %#x", name, instr.mnem, instr.ea)
            return LocatorOutcome.resolved(unknown(
                UnknownReason.INTERNAL_ERROR, detail=f"locator {name} failed at {instr.ea:#x}"
            ))

    def _make_context(self, func_ea: int | None, lane: int | None = None) -> ResolutionContext:
        def choose(kind: str, ea: int, options: tuple[int, ...]) -> int | None:
            if func_ea is not None:
                cfg = self._cfg_for(func_ea)
                block = cfg.block_containing(ea)
                if block and block.start_ea in cfg.cyclic_starts:
                    self._trace.record("loop", ea, "condition may vary across iterations")
                    return None
            selected = self._trace.choose(kind, ea, options)
            if selected is not None:
                self._merges += 1
            return selected

        return ResolutionContext(
            port=self.port,
            cache=self.cache,
            func_ea=func_ea,
            resolve_register=self._resolve_register_impl,
            resolve_memory=self._resolve_memory_impl,
            dereference=self.dereference,
            choose=choose if self._trace else None,
            vector_lane_size=lane,
        )

    # -- per-query state -----------------------------------------------------------------
    def _begin_query(self) -> None:
        self._drop_stale_caches()
        self._merges = 0
        total = ResolutionBudget(self._max_steps * _TOTAL_STEP_FACTOR)
        self._budget = ResolutionBudget(self._max_steps, self._max_blocks, parent=total)
        # Vector copies may have different answers for low 32 and low 64 bits.
        self._interpreted: dict[tuple[int, int, int | None], ValueLattice] = {}
        self._in_progress: set[tuple[int, int, int | None]] = set()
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
            self._arm = architecture_name(self.port) == "aarch64"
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
