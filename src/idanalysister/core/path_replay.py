"""Enumerate bounded call histories and replay all slots on the same history.

Repeated blocks have separate caches. This keeps an increment on a later
loop iteration from reusing the result of an earlier one at the same EA.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import TYPE_CHECKING, Callable, Iterator

from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.engine_backward import BackwardResolver, _MAX_DEFINITION_DEPTH, _NOT_FOUND
from idanalysister.core.evidence import TraceRecorder, describe
from idanalysister.core.ida_types import BasicBlockInfo
from idanalysister.core.insn_model import Instruction, OperandKind
from idanalysister.core.path_conditions import ChoiceKey, Choices
from idanalysister.core.values import Unknown, ValueLattice, unknown

if TYPE_CHECKING:
    from idanalysister.core.cfg_model import CfgModel


@dataclass(frozen=True)
class Route:
    blocks: tuple[BasicBlockInfo, ...]
    code: tuple[tuple[Instruction, ...], ...] = ()
    problem: str = ""
    linear: bool = False

    @property
    def starts(self) -> tuple[int, ...]:
        return tuple(block.start_ea for block in self.blocks)


class WorkLimit(Exception):
    """Stop further expansion while preserving the completed combinations."""


class RouteSearch:
    """An incoming-edge walk. Both the queue and the expansion work are capped."""

    def __init__(self, resolver: BackwardResolver, max_paths: int, max_loop_visits: int):
        self.resolver = resolver
        self.max_paths = max_paths
        self.max_loop_visits = max_loop_visits
        self.limits: dict[str, None] = {}
        self._remaining = 262144

    def charge(self, cost: int = 1) -> None:
        self._remaining -= cost
        if self._remaining < 0:
            self.limits["work"] = None
            raise WorkLimit

    def _decode(self, blocks: tuple[BasicBlockInfo, ...], call: Instruction, *, linear: bool = False) -> Route:
        remaining = min(10000, 10 * self.resolver._max_steps)
        code = []
        for i, block in enumerate(blocks):
            cursor = call.ea if i == len(blocks) - 1 else block.end_ea
            body = []
            while cursor > block.start_ea:
                self.charge()
                head = self.resolver.port.prev_head(cursor, block.start_ea)
                if head is None:
                    break
                if not remaining:
                    self.limits["instructions"] = None
                    return Route(blocks, problem="instruction budget exhausted")
                remaining -= 1
                if type(head) is not int or not block.start_ea <= head < cursor:
                    return Route(blocks, problem=f"invalid previous instruction before {cursor:#x}")
                instr = self.resolver.cache.get(head)
                if instr is None or instr.ea != head or instr.size <= 0 or instr.next_ea > cursor:
                    return Route(blocks, problem=f"cannot decode instruction at {head:#x}")
                if instr.is_control_transfer and not instr.is_call and (body or i == len(blocks) - 1):
                    return Route(blocks, problem=f"unmodelled control transfer at {head:#x}")
                if not body and i + 1 < len(blocks):
                    target = instr.operand(0)
                    if instr.mnem.startswith("ret") or (
                        instr.mnem == "jmp" and target and target.kind is OperandKind.NEAR
                        and target.addr != blocks[i + 1].start_ea
                    ):
                        return Route(blocks, problem=f"inconsistent successor at {head:#x}")
                    if (
                        instr.mnem.startswith(("j", "loop", "b.")) and instr.mnem != "jmp"
                        or instr.mnem in ("cbz", "cbnz", "tbz", "tbnz")
                    ):
                        # A stale chart can omit both halves of an edge.
                        # Compare it with the instruction itself as well as
                        # checking the reciprocal predecessor lists.
                        cfg = self.resolver._cfg_for(blocks[0].start_ea)
                        near = next((op.addr for op in instr.operands if op.kind is OperandKind.NEAR), None)
                        for successor in (near, instr.next_ea):
                            if (
                                successor is not None and cfg.block_at(successor) is not None
                                and successor not in block.succ_starts
                            ):
                                return Route(blocks, problem=f"missing conditional successor at {head:#x}")
                body.append(instr)
                cursor = head
            code.append(tuple(reversed(body)))
        return Route(blocks, tuple(code), linear=linear)

    def routes(self, call: Instruction) -> Iterator[Route]:
        owner = self.resolver.port.get_func_start(call.ea)
        if owner is None:
            yield Route((), problem="no caller function")
            return
        cfg = self.resolver._cfg_for(owner)
        last = cfg.block_containing(call.ea)
        if last is None:
            if cfg.is_empty():
                yield self._decode((BasicBlockInfo(owner, call.next_ea, (), ()),), call, linear=True)
            else:
                yield Route((), problem="call outside flow chart")
            return
        # Check both sides. A predecessor omitted by the receiving block
        # would otherwise silently turn several possibilities into one.
        incoming: dict[int, set[int]] = {}
        for node in cfg.blocks:
            self.charge(1 + len(node.succ_starts) + len(node.pred_starts))
            for successor in node.succ_starts:
                incoming.setdefault(successor, set()).add(node.start_ea)
        omitted = set()
        for node in cfg.blocks:
            observed = incoming.get(node.start_ea)
            # Spurious declared predecessors are reported individually below.
            if observed and set(node.pred_starts) < observed:
                omitted.add(node.start_ea)
        pending = deque([(last,)])
        while pending:
            self.charge()
            blocks = pending.popleft()
            block = blocks[0]
            if block.start_ea == owner:
                # The entry can itself be a loop head. Continue past it to
                # inspect earlier iterations, even after yielding this path.
                yield self._decode(blocks, call)
            elif not block.pred_starts and block.start_ea not in omitted:
                yield Route(blocks, problem=f"no incoming edge at {block.start_ea:#x}")
            if block.start_ea in omitted:
                yield Route(blocks, problem=f"missing predecessor at {block.start_ea:#x}")
            if not block.pred_starts:
                continue
            if len(blocks) > self.resolver._max_blocks or len(blocks) >= 1024:
                self.limits["max_blocks"] = None
                continue
            seen = set()
            for start in block.pred_starts:
                self.charge()
                if start in seen:
                    continue
                seen.add(start)
                pred = cfg.block_at(start)
                if pred is None or block.start_ea not in pred.succ_starts:
                    yield Route(blocks, problem=f"missing predecessor edge at {start:#x}")
                    continue
                if sum(b.start_ea == start for b in blocks) >= self.max_loop_visits:
                    self.limits["max_loop_visits"] = None
                    continue
                if len(pending) >= self.max_paths:
                    self.limits["max_paths"] = None
                    break
                pending.append((pred,) + blocks)


class PathResolver(BackwardResolver):
    """The ordinary location and instruction semantics, with a fixed predecessor."""

    def prepare(self, route: Route, choices: Choices) -> None:
        self.route = route
        self.choices = choices
        self.fork: ChoiceKey | None = None
        self.unsupported = ""

    def trace_once(self, recorder: TraceRecorder, resolve: Callable[[], ValueLattice]) -> ValueLattice:
        self._trace = recorder
        try:
            if self.route.linear:
                recorder.assume("linear_fallback")
            return resolve()
        finally:
            self._trace = None

    def _begin_query(self) -> None:
        super()._begin_query()
        self._occurrences: dict[int, tuple] = {}
        self.position = len(self.route.blocks) - 1 if hasattr(self, "route") else 0
        self._enter(self.position)

    def _enter(self, position: int) -> None:
        self.position = position
        if position not in self._occurrences:
            self._occurrences[position] = ({}, set(), {}, {})
        self._interpreted, self._in_progress, self._base_values, self._base_value_seen = self._occurrences[position]

    def _predecessors(self, cfg: CfgModel, block: BasicBlockInfo) -> tuple[BasicBlockInfo, ...] | None:
        # Only the no-stack-deltas PUSH fallback still uses this API.
        # Repeated pushes cannot be identified by address alone.
        starts = self.route.starts
        if starts.count(block.start_ea) != 1:
            return None
        i = starts.index(block.start_ea)
        return (self.route.blocks[i - 1],) if i else ()

    def _choose(self, kind: str, ea: int, options: tuple[int, ...]) -> int | None:
        if kind not in ("conditional_move", "conditional_carry", "conditional_set", "masked_bit") or options != (0, 1):
            self.unsupported = f"unsupported conditional operation at {ea:#x}"
            return None
        key = (self.position, ea, kind)
        if key in self.choices:
            return self.choices[key]
        if self.fork is None:
            self.fork = key
        return None

    def _make_context(self, func_ea: int | None, lane: int | None = None):
        context = super()._make_context(func_ea, lane)
        context.choose = self._choose
        return context

    def _walk(
        self, query, before_ea: int, func_ea: int, match: Callable,
        at_block_start: Callable = lambda _block_start, _query: None,
        at_entry: Callable = lambda _query: _NOT_FOUND,
        across_edge: Callable = lambda _source, _block, _query: None,
    ) -> list:
        if self._trace.depth >= _MAX_DEFINITION_DEPTH:
            return [unknown(UnknownReason.BUDGET_EXCEEDED, "chain of path definitions is too long")]
        outer = self.position
        blocks = self.route.blocks
        # The PUSH fallback can start a nested query in an earlier block.
        start = next(
            (i for i in range(outer, -1, -1) if blocks[i].start_ea <= before_ea < blocks[i].end_ea), None
        )
        if start is None or func_ea != blocks[0].start_ea:
            return [unknown(UnknownReason.INDIRECT_CONTROL_FLOW, "operand outside selected route")]
        try:
            for position in range(start, -1, -1):
                if position < start and not self._budget.step_block():
                    return [unknown(UnknownReason.BUDGET_EXCEEDED, "path block budget exhausted")]
                self._enter(position)
                for instr in reversed(self.route.code[position]):
                    if position == start and instr.ea >= before_ea:
                        continue
                    if not self._budget.step():
                        return [unknown(UnknownReason.BUDGET_EXCEEDED, f"path step limit at {instr.ea:#x}")]
                    result = match(instr, query)
                    if type(result) is type(query):
                        query = result
                    elif result is not None:
                        if isinstance(result, Unknown):
                            self._trace.record("stop", instr.ea, describe(result))
                        return [result]
                result = at_block_start(blocks[position].start_ea, query)
                if result is None and position:
                    result = across_edge(blocks[position - 1], blocks[position], query)
                if result is not None:
                    return [result]
            return [at_entry(query)]
        finally:
            self._enter(outer)
