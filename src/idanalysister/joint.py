"""Correlated, bounded evidence for one call. No cross-report path joins."""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import asdict, replace

from idanalysister.api.assessment import AnalysisMode
from idanalysister.api.facade import ParamExtractor, _check_ea, _named
from idanalysister.api.paths import _GAPS, _Query, _leaf
from idanalysister.api.reporting import _value
from idanalysister.api.returns import ReturnPolicy
from idanalysister.conventions.base import CallingConvention
from idanalysister.core.bitslice import int_of
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.path_replay import WorkLimit
from idanalysister.core.values import Concrete, Symbolic, Unknown
from idanalysister.discovery.session import DiscoverySession, _Search, _Site, _indirect
from idanalysister.errors import ConventionError
from idanalysister.interproc.expressions import ExpressionSession
from idanalysister.interproc.models import FunctionSpec
from idanalysister.interproc.queries import _specs
from idanalysister.interproc.substitution import bound_return
from idanalysister.memory.contracts import bind, direct_target, execute_call
from idanalysister.memory.engine import _contracts, _observe
from idanalysister.memory.model import MemoryRequest, MemorySummary
from idanalysister.memory.replay import Replay
from idanalysister.memory.store import Budget, Stop
from idanalysister.typespec.data import MAX_BYTES, bounded


class _Session(DiscoverySession):
    """Calls, discovery, argument replay and memory share one work account."""

    def __init__(self, ex, specs, max_paths, budget, contracts):
        super().__init__(ex, specs, False, 16, max_paths, budget.steps)
        self.budget = budget
        self.contracts = contracts
        policy = ex.return_policy or ReturnPolicy()
        self.expressions = ExpressionSession(ex, specs, policy)
        self.rows = []
        self.excluded = []
        self.unresolved = []
        self.limits = {}

    def charge(self, cost=1):
        self.budget.tick(cost)

    def _invoke(self, state, insn, returns):
        target = direct_target(insn)
        spec = self.signatures.get(target)
        contract = self.contracts.get(target)
        if (target is None or contract is not None or insn.local_call_target is not None
                or insn.moves_stack_pointer or insn.call_results
                or (spec is None and self.ex.return_policy is None)):
            execute_call(state, insn, contract)
            return
        spec = spec or FunctionSpec()
        session = self.expressions
        initial = session.remaining = min(self.budget.steps, session.remaining)
        failure = session.signature_failure(target)
        binding = None
        trace = None
        if failure is None:
            count = len(session.layout(target).entries)
            binding = bind(state, target, count, spec.convention, count)
            trace = bound_return(session, state.owner, insn.ea, target, binding.args, binding.widths)
            failure = trace.failure
        self.charge(initial - session.remaining)
        if failure is not None:
            if failure.reason is UnknownReason.BUDGET_EXCEEDED:
                self.limits["returns"] = None
            execute_call(state, insn, None)
        else:
            contract = MemorySummary((), spec.convention, count, "verified integer return")
            execute_call(state, insn, contract, binding, pure_result=trace.value,
                         result_width=session.layout(target).return_size)
        returns.append({
            "call_ea": hex(insn.ea), "func_ea": hex(target),
            "source": "explicit" if target in self.signatures else "prototype",
            "trace": trace.to_dict() if trace else None,
            "failure": _value(failure) if failure else None,
        })

    def _observe_route(self, query, route, path, values, returns, assumptions, request):
        """Re-execute this history only, without searching or merging memory paths."""
        state = Replay(self.ex, route.blocks[0].start_ea, self.budget)
        state.store.assumptions.update(assumptions)
        for body in route.code:
            for insn in body:
                self.charge()
                if insn.is_call:
                    self._invoke(state, insn, returns)
                else:
                    state.execute(insn)
        plan = query.plan
        bound = bind(state, query.target, plan.num_args, plan.convention, plan.num_args,
                     tail=not query.call.is_call)
        assumptions.update(state.store.assumptions)
        args = list(bound.args)
        for i, raw in enumerate(values):
            witness = args[i]
            if isinstance(raw, Symbolic):
                # A successful, typed invocation is necessary, and the
                # independently replayed register must still carry its value.
                for item in returns:
                    trace = item["trace"]
                    if (trace and trace["complete"] and trace["original"] == _value(raw)
                            and _value(witness) == trace["value"]):
                        values[i] = witness
                        item.setdefault("used_by", []).append(i)
        if request is None:
            return None
        for i in (request.arg_index, request.length_from_arg):
            if i is None:
                continue
            if i >= plan.num_args:
                raise Stop("request exceeds argument count", UnknownReason.UNSUPPORTED_OPERAND_SHAPE)
            number, observed = int_of(values[i]), int_of(args[i])
            if number is not None and observed is not None and number != observed:
                what = "length" if i == request.length_from_arg else "pointer"
                raise Stop(f"conflicting {what} evidence", UnknownReason.UNVERIFIED_EVIDENCE)
            if number is not None and observed is None:
                if self.ex.analysis_mode is AnalysisMode.STRICT and assumptions:
                    raise Stop("unverified memory inputs", UnknownReason.UNVERIFIED_EVIDENCE)
                # Never reinterpret an entry-SP relative location as an absolute address.
                if state.store.location(args[i]) is not None:
                    raise Stop("conflicting pointer spaces", UnknownReason.UNVERIFIED_EVIDENCE)
                args[i] = values[i]
            if i == request.length_from_arg and number is None:
                raise Stop("unresolved length", UnknownReason.NO_DEFINITION_FOUND)
        return _observe(state, route.blocks, query.call, request, None,
                        plan.convention, plan.num_args, query.target, False,
                        pinned=replace(bound, args=tuple(args)))

    def _row(self, query, route, path, proof, request):
        values = list(path.values)
        returns = []
        assumptions = set(path.assumptions)
        reason = path.reason
        memory = None
        if request is not None or any(isinstance(v, Symbolic) for v in values):
            try:
                memory = self._observe_route(query, route, path, values, returns, assumptions, request)
            except Stop as exc:
                if exc.failure.reason is UnknownReason.BUDGET_EXCEEDED:
                    raise
                reason = str(exc)
        if memory is not None:
            assumptions.update(memory.assumptions)
            for result in (memory.raw_value, memory.value):
                if isinstance(result, Unknown):
                    reason = reason or result.detail or result.reason.name
                    if result.reason is UnknownReason.BUDGET_EXCEEDED:
                        self.limits["memory"] = None
        resolved = all(isinstance(_leaf(v), Concrete) for v in values)
        if not resolved and not reason:
            reason = "unresolved argument"
        conditions = not route.linear and all(d.verified for d in path.decisions)
        if proof is not None:
            conditions = conditions and proof.verified
        self.rows.append({
            "path_id": len(self.rows) + 1, "target": hex(query.target),
            "target_evidence": proof.to_dict() if proof else None,
            "blocks": [hex(ea) for ea in path.blocks],
            "decisions": [{**asdict(d), "ea": hex(d.ea),
                           "condition_ea": None if d.condition_ea is None else hex(d.condition_ea),
                           "target": None if d.target is None else hex(d.target)} for d in path.decisions],
            "origins": [[hex(ea) for ea in group] for group in path.origins],
            "raw_values": [_value(v) for v in path.values], "values": [_value(v) for v in values],
            "assumptions": sorted(assumptions), "returns": returns, "reason": reason,
            "memory": memory.to_dict() if memory else None,
            "verified": conditions, "evidence_complete": not reason and not query.search.limits,
        })

    def _arguments(self, call, target, convention, num_args, route, request, choices, proof):
        spec = self.signatures.get(target, FunctionSpec())
        try:
            plan = self.ex._prepare_call(target, convention or spec.convention,
                                         spec.num_args if num_args is None else num_args, None, True, "raw")
            if plan.slots is None or plan.num_args > 256:
                raise ConventionError("unsupported or oversized argument layout")
            query = _Query(self.ex, call, target, _indirect(call), plan, self.max_paths, self.max_paths, 1)
            pending = deque([choices])
            while pending:
                if len(self.rows) + len(self.excluded) + len(self.unresolved) >= self.max_paths:
                    raise WorkLimit
                pinned = pending.popleft()
                self.charge((1 + plan.num_args) * (1 + sum(map(len, route.code))))
                path = query._replay(route, pinned)
                self.limits.update(query.search.limits)
                if path is not None:
                    self._row(query, route, path, proof, request)
                elif query.excluded:
                    excluded = query.excluded.pop()
                    self.excluded.append({"blocks": [hex(a) for a in excluded.blocks], "reason": excluded.reason})
                else:
                    fork = query.resolver.fork
                    if fork is None or fork in pinned or len(pending) >= self.max_paths:
                        raise WorkLimit
                    pending.extend({**pinned, fork: choice} for choice in (0, 1))
        except ConventionError as exc:
            self.unresolved.append({"target": hex(target), "reason": str(exc)})

    def inspect(self, call, target, convention, num_args, request):
        if target is None:
            owner = self.port.get_func_start(call.ea)
            if not self._transfer(call, owner):
                raise ValueError("expected a call or non-local tail jump")
            site = _Site(self, call, owner)
            site._discover()
            for gap in site.gaps:
                self.unresolved.append(gap.to_dict())
                if gap.failure.reason is UnknownReason.BUDGET_EXCEEDED:
                    self.limits["discovery"] = None
            for address, sources in site.sources.items():
                for source in sources:
                    self._arguments(call, address, convention, num_args, source.route, request,
                                    source.choices, source.evidence)
        else:
            search = _Search(self)
            for route in search.routes(call):
                if route.problem:
                    self.unresolved.append({"reason": route.problem, "blocks": [hex(a) for a in route.starts]})
                    continue
                self._arguments(call, target, convention, num_args, route, request, {}, None)
            self.limits.update(search.limits)


def inspect_call(
    extractor: ParamExtractor, call_ea: int, func_ea: int | str | None = None,
    convention: CallingConvention | str | None = None, num_args: int | None = None, *,
    request: MemoryRequest | None = None, summaries: Mapping[int, MemorySummary] | None = None,
    signatures: Mapping[int, FunctionSpec] | None = None, max_paths: int = 64, max_steps: int = 10000,
    max_bytes: int = 65536, cancelled: Callable[[], bool] | None = None,
) -> dict:
    """Join evidence within a single bounded replay. Return a versioned JSON-ready document."""
    _check_ea("call_ea", call_ea)
    if request is not None and type(request) is not MemoryRequest:
        raise TypeError("expected a MemoryRequest")
    if cancelled is not None and not callable(cancelled):
        raise TypeError("expected a cancellation callback")
    bounded(max_paths, "max_paths", 1, 4096)
    bounded(max_steps, "max_steps", 0, 100000)
    bounded(max_bytes, "max_bytes", 0, MAX_BYTES)
    budget = Budget(max_steps, max_bytes, min(100000, max_paths * extractor.max_evidence), cancelled=cancelled)
    specs = dict(extractor.return_policy.signatures) if extractor.return_policy else {}
    specs.update(_specs(signatures))
    session = _Session(extractor, specs, max_paths, budget, _contracts(summaries))
    stamp = session.revision, extractor.registry.generation
    call = extractor._transfer_at(call_ea)
    if call is None or call.ea != call_ea or not extractor.port.is_instruction_head(call_ea):
        raise ValueError("expected a transfer instruction")
    target = None
    if not _indirect(call) or func_ea is not None:
        call, target, _ = extractor._validated_transfer(call_ea, extractor._address(func_ea))
    try:
        session.inspect(call, target, _named(convention), num_args, request)
    except WorkLimit:
        session.limits["path or work limit"] = None
    except Stop as exc:
        if exc.failure.reason is UnknownReason.BUDGET_EXCEEDED:
            session.limits[str(exc)] = None
        else:
            session.unresolved.append({"reason": str(exc)})
    if stamp != (extractor._sync_database(), extractor.registry.generation):
        session.rows.clear()
        session.excluded.clear()
        session.unresolved = [{"reason": "ANALYSIS_CHANGED"}]
    rows = session.rows
    complete = bool(rows) and not session.limits and not session.unresolved and all(
        _GAPS.isdisjoint(p["assumptions"]) for p in rows
    )
    evidence = complete and all(p["evidence_complete"] for p in rows)
    return {
        "type": "JointCall", "schema_version": 1, "call_ea": hex(call_ea),
        "paths": rows, "excluded": session.excluded, "unresolved": session.unresolved,
        "limits": list(session.limits), "truncated": bool(session.limits), "complete": complete,
        "verified": complete and all(p["verified"] for p in rows), "evidence_complete": evidence,
        "is_unique": evidence and all((p["target"], p["values"]) == (rows[0]["target"], rows[0]["values"])
                                      for p in rows),
        "steps_used": min(max_steps, max_steps - budget.steps),
        "request": None if request is None else {"arg_index": request.arg_index,
                                                  "length_from_arg": request.length_from_arg,
                                                  "element_size": request.element_size,
                                                  "size": request.size, "offset": request.offset},
    }
