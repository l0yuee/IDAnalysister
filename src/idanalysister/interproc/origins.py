"""Demand-driven, context-sensitive substitution of scalar function summaries.

A dependency can point to one input parameter or one returned value. Only an
*unbound* parameter fans out across callers. Entering a callee for its return
pushes the exact call on a branch-local stack. Following a parameter of that
callee pops the binding instead of considering unrelated callers.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import TYPE_CHECKING

from idanalysister.api.results import _JsonResult
from idanalysister.core.bitslice import int_of, opaque
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.insn_model import OperandKind
from idanalysister.core.merge import join, join_all
from idanalysister.core.values import Concrete, MemoryRef, Unknown, ValueLattice, unknown
from idanalysister.interproc.models import is_finite_float
from idanalysister.logging_ import get_logger

if TYPE_CHECKING:
    from idanalysister.interproc.models import ValueRelation
    from idanalysister.interproc.session import AnalysisSession

_logger = get_logger("interproc.origins")


def _address(ea: int | None) -> bool:
    return type(ea) is int and 0 <= ea < (1 << 64) - 1


def _candidate_key(value: ValueLattice) -> object:
    if isinstance(value, MemoryRef):
        return MemoryRef, value.addr, _candidate_key(value.value)
    if isinstance(value, Concrete):
        raw = value.value
        if type(raw) is float:
            return Concrete, float, raw.hex()  # preserve both signs of zero
        return Concrete, type(raw), bytes(raw) if type(raw) is bytearray else raw
    return value


@dataclass(frozen=True)
class OriginStep(_JsonResult):
    """One local relation before substitution. None for arg_index means return."""

    call_ea: int
    caller_ea: int | None
    func_ea: int | None
    arg_index: int | None
    value: ValueLattice
    depth: int
    tail_call: bool = False


@dataclass(frozen=True)
class OriginPath(_JsonResult):
    """A single calling context. Steps run from the query toward the source."""

    value: ValueLattice
    steps: tuple[OriginStep, ...]


@dataclass(frozen=True)
class OriginResult(_JsonResult):
    """Known candidates are still useful when the overall value is unknown."""

    call_ea: int
    arg_index: int | None
    value: ValueLattice
    paths: tuple[OriginPath, ...]
    complete: bool
    truncated: bool

    @property
    def is_unique(self) -> bool:
        return self.complete and self.value.is_known

    @property
    def candidates(self) -> tuple[ValueLattice, ...]:
        # Match the merge rule: an integer and the same integer labelled
        # as a pointer agree on the value. Preserve all paths independently.
        seen: dict[object, ValueLattice] = {}
        for path in self.paths:
            value = path.value
            if not value.is_known:
                continue
            key = _candidate_key(value)
            try:
                previous = seen.get(key)
            except TypeError:
                # Manually assembled results may contain opaque payloads.
                seen[object()] = value
                continue
            seen[key] = join(previous, value) if previous is not None else value
        return tuple(seen.values())


@dataclass(frozen=True)
class _Edge:
    call: int
    owner: int
    target: int
    tail: bool


@dataclass(frozen=True)
class _Context:
    depth: int = 0
    bindings: tuple[_Edge, ...] = ()
    callers: tuple[int, ...] = ()
    steps: tuple[OriginStep, ...] = ()
    operations: tuple[ValueRelation, ...] = ()
    visited: frozenset[tuple[int, int | None, tuple[_Edge, ...]]] = frozenset()


class _LimitReached(Exception):
    """Stop all remaining branches without claiming a partial answer is unique."""


class _Traversal:
    def __init__(self, session: AnalysisSession, max_depth: int, max_paths: int):
        self.session = session
        self.extractor = session.extractor
        self.port = self.extractor.port
        self.max_depth = max_depth
        self.max_paths = max_paths
        self.chain: list[_Edge] = []
        self.paths: list[OriginPath] = []
        # Charge ignored and duplicate xrefs too. A path limit alone cannot
        # bound work when a target has many stale or unrelated references.
        self.remaining = min(65536, max(256, max_paths * (3 * max_depth + 4)))

    def _charge(self) -> None:
        self.remaining -= 1
        if self.remaining < 0:
            raise _LimitReached

    def _edge(self, ea: int, *, xref_to: int | None = None) -> _Edge | Unknown | None:
        """Return None only for an irrelevant reference in an automatic xref scan."""
        self._charge()
        if not _address(ea):
            return unknown(UnknownReason.ADAPTER_ERROR, "invalid reference address")
        try:
            return self._read_edge(ea, xref_to)
        except Exception:
            _logger.exception("Cannot inspect transfer at %#x", ea)
            return unknown(UnknownReason.ADAPTER_ERROR, "transfer lookup failed")

    def _read_edge(self, ea: int, xref_to: int | None) -> _Edge | Unknown | None:
        insn = self.extractor._transfer_at(ea)
        if (
            insn is None
            or not _address(insn.ea)
            or insn.ea != ea
            or type(insn.size) is not int
            or insn.size <= 0
            or not self.port.is_instruction_head(ea)
        ):
            return unknown(UnknownReason.ADAPTER_ERROR, "not a decodable instruction head")
        if not insn.is_call and insn.mnem != "jmp":
            return (
                None
                if xref_to is not None
                else unknown(UnknownReason.UNSUPPORTED_INSTRUCTION, "expected call or tail jump")
            )
        op = insn.operand(0)
        if op is None or op.kind not in (OperandKind.NEAR, OperandKind.FAR):
            return unknown(UnknownReason.INDIRECT_CONTROL_FLOW, "indirect transfer")
        target = op.addr
        if not _address(target):
            return unknown(UnknownReason.ADAPTER_ERROR, "invalid direct target")
        if xref_to is not None and target != xref_to:
            # An old xref may outlive a patched direct call.
            return None
        if op.kind is OperandKind.FAR:
            return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "far transfer has no near-call layout")
        owner = self.port.get_func_start(ea)
        if not _address(owner):
            return unknown(UnknownReason.NO_DEFINITION_FOUND, "unknown caller function")
        if not insn.is_call and target == owner:
            return (
                None
                if xref_to is not None
                else unknown(UnknownReason.INDIRECT_CONTROL_FLOW, "intra-function jump")
            )
        start = self.port.get_func_start(target)
        if start is not None and (not _address(start) or start != target):
            return unknown(UnknownReason.INDIRECT_CONTROL_FLOW, "transfer into a function body")
        return _Edge(ea, owner, target, not insn.is_call)

    def _finish(self, ctx: _Context, value: ValueLattice) -> None:
        if len(self.paths) >= self.max_paths:
            raise _LimitReached
        if type(int_of(value)) is not int and not is_finite_float(value):
            # In particular, do not treat a string from an extension such
            # as Symbolic("ret(...)") as an interprocedural fact.
            value = opaque(value, "no scalar origin")
        if value.is_known:
            for operation in reversed(ctx.operations):
                value = operation.apply(value)
                if not value.is_known:
                    break
        self.paths.append(OriginPath(value, ctx.steps))

    def _callers(self, ctx: _Context, owner: int, index: int) -> None:
        if ctx.depth >= self.max_depth:
            self._finish(ctx, unknown(UnknownReason.BUDGET_EXCEEDED, "caller depth limit"))
            return
        rank = len(ctx.callers)
        parent = replace(ctx, depth=ctx.depth + 1, callers=ctx.callers + (owner,))
        if rank < len(self.chain):
            self._caller(parent, self.chain[rank], index)
            return
        try:
            refs = self.session.callers(owner)
        except Exception:
            _logger.exception("Cannot enumerate references to %#x", owner)
            self._finish(ctx, unknown(UnknownReason.ADAPTER_ERROR, "caller lookup failed"))
            return
        seen = set()
        found = False
        for ea in refs:
            if _address(ea) and ea in seen:
                self._charge()
                continue
            if _address(ea):
                seen.add(ea)
            edge = self._edge(ea, xref_to=owner)
            if edge is None:
                continue
            found = True
            if isinstance(edge, Unknown):
                if _address(ea):
                    step = OriginStep(ea, None, None, index, edge, parent.depth)
                    self._finish(replace(parent, steps=parent.steps + (step,)), edge)
                else:
                    self._finish(parent, edge)
            else:
                self._caller(parent, edge, index)
        if not found:
            self._finish(ctx, unknown(UnknownReason.NO_DEFINITION_FOUND, "no verified caller"))

    def _caller(self, ctx: _Context, edge: _Edge, index: int) -> None:
        if edge.owner in ctx.callers:
            self._stop(ctx, edge, index, unknown(UnknownReason.LOOP_NON_CONVERGENT, "recursive caller"))
        else:
            self._follow(ctx, edge, index)

    def _stop(self, ctx: _Context, edge: _Edge, index: int | None, failure: Unknown) -> None:
        step = OriginStep(edge.call, edge.owner, edge.target, index, failure, ctx.depth, edge.tail)
        self._finish(replace(ctx, steps=ctx.steps + (step,)), failure)

    def _follow(self, ctx: _Context, edge: _Edge, index: int | None) -> None:
        if len(self.paths) >= self.max_paths:
            raise _LimitReached
        self._charge()
        # A loop may feed a call's own return back into its arguments.
        # The same instruction in two distinct bound invocations is legal.
        state = edge.call, index, ctx.bindings
        if state in ctx.visited:
            self._stop(ctx, edge, index, unknown(UnknownReason.LOOP_NON_CONVERGENT, "cyclic value dependency"))
            return
        ctx = replace(ctx, visited=ctx.visited | {state})
        if index is None:
            if ctx.depth >= self.max_depth:
                self._stop(ctx, edge, index, unknown(UnknownReason.BUDGET_EXCEEDED, "return depth limit"))
                return
            if edge.owner == edge.target or any(b.owner == edge.target for b in ctx.bindings):
                self._stop(ctx, edge, index, unknown(UnknownReason.LOOP_NON_CONVERGENT, "recursive return"))
                return
            ctx = replace(ctx, depth=ctx.depth + 1, bindings=ctx.bindings + (edge,))
            owner = edge.target
        else:
            owner = edge.owner
        summary = self.session.summary(owner)
        if summary.failure is not None:
            self._stop(ctx, edge, index, summary.failure)
            return
        if index is None:
            relation = summary.return_value
        else:
            call = summary.call(edge.call)
            if call is None or call.target_ea != edge.target or call.is_tail != edge.tail:
                self._stop(ctx, edge, index, unknown(UnknownReason.NO_DEFINITION_FOUND, "call not in summary"))
                return
            relation = call.argument(index)
            if call.failure is not None or relation is None:
                failure = call.failure or unknown(
                    UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "argument not in layout"
                )
                self._stop(ctx, edge, index, failure)
                return
        step = OriginStep(edge.call, edge.owner, edge.target, index, relation.value, ctx.depth, edge.tail)
        ctx = replace(ctx, steps=ctx.steps + (step,))
        if ctx.operations and relation.value.is_known:
            consumer = ctx.operations[-1]
            width = consumer.size if consumer.source_size is None else consumer.source_size
            if relation.size < width:
                self._finish(ctx, unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "incomplete source width"))
                return
        if not relation.value.is_known or (relation.arg_index is None and relation.return_call_ea is None):
            self._finish(ctx, relation.value)
            return
        ctx = replace(ctx, operations=ctx.operations + (relation,))
        if relation.arg_index is not None:
            if ctx.bindings:
                # This input belongs to the exact invocation producing the
                # requested return. Rebinding does not spend another depth.
                self._follow(replace(ctx, bindings=ctx.bindings[:-1]), ctx.bindings[-1], relation.arg_index)
            else:
                self._callers(ctx, owner, relation.arg_index)
        else:
            nested = self._edge(relation.return_call_ea)
            if isinstance(nested, _Edge) and nested.owner == owner:
                self._follow(ctx, nested, None)
            else:
                failure = (
                    nested
                    if isinstance(nested, Unknown)
                    else unknown(UnknownReason.INDIRECT_CONTROL_FLOW, "return source outside the caller")
                )
                self._finish(ctx, failure)

    def run(self, ea: int, index: int | None, chain: tuple[int, ...]) -> OriginResult:
        edge = self._edge(ea)
        if not isinstance(edge, _Edge):
            failure = edge or unknown(UnknownReason.INDIRECT_CONTROL_FLOW)
            step = OriginStep(ea, None, None, index, failure, 0)
            return OriginResult(ea, index, failure, (OriginPath(failure, (step,)),), False, False)
        owner = edge.owner
        for site in chain:
            parent = self._edge(site)
            if not isinstance(parent, _Edge) or parent.target != owner:
                failure = (
                    parent
                    if isinstance(parent, Unknown)
                    else unknown(UnknownReason.INDIRECT_CONTROL_FLOW, "caller chain target mismatch")
                )
                self._stop(_Context(), edge, index, failure)
                return OriginResult(ea, index, failure, tuple(self.paths), False, False)
            self.chain.append(parent)
            owner = parent.owner
        try:
            self._follow(_Context(), edge, index)
        except _LimitReached:
            failure = unknown(UnknownReason.BUDGET_EXCEEDED, "origin path or reference limit")
            return OriginResult(ea, index, failure, tuple(self.paths), False, True)
        values = tuple(p.value for p in self.paths)
        failures = [v for v in values if isinstance(v, Unknown)]
        budget = next((f for f in failures if f.reason is UnknownReason.BUDGET_EXCEEDED), None)
        value = budget or (failures[0] if failures else join_all(values))
        complete = bool(values) and all(v.is_known for v in values)
        return OriginResult(ea, index, value, tuple(self.paths), complete, budget is not None)


def trace(
    session: AnalysisSession,
    call_ea: int,
    arg_index: int | None,
    *,
    max_depth: int,
    max_paths: int,
    caller_chain: tuple[int, ...] | None = None,
) -> OriginResult:
    """Follow direct scalar relations under query-local, branch-local bindings."""
    return _Traversal(session, max_depth, max_paths).run(call_ea, arg_index, caller_chain or ())
