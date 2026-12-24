"""Refine a symbolic result using a direct edge and invocation-local bindings.

No expression or call address is recovered by parsing a display string.
The ordinary backward answer must agree with an independent typed forward
relationship in the caller. A successful substitution retains that answer
in ReturnTrace. Any uncertainty keeps the original argument unchanged.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from idanalysister.api.returns import ReturnPolicy, ReturnStep, ReturnTrace
from idanalysister.core.bitslice import int_of
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.evidence import describe
from idanalysister.core.values import Concrete, Symbolic, Unknown, ValueLattice, unknown
from idanalysister.interproc.expressions import ExpressionSession, Formula
from idanalysister.interproc.models import CallRelation, FunctionSpec, FunctionSummary, ValueRelation
from idanalysister.interproc.queries import _override
from idanalysister.interproc.summary import _direct
from idanalysister.locators.call_return_locators import CallReturnLocator
from idanalysister.logging_ import get_logger

if TYPE_CHECKING:
    from idanalysister.api.facade import ParamExtractor, _CallPlan
    from idanalysister.core.evidence import TraceRecorder


_logger = get_logger("interproc.substitution")


def _unsupported(detail: str) -> Unknown:
    return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, detail)


def _limit(detail: str) -> Unknown:
    return unknown(UnknownReason.BUDGET_EXCEEDED, detail)


@dataclass(frozen=True)
class _Term:
    value: ValueLattice
    expression: str


@dataclass
class _Frame:
    """Caches in this frame are private to precisely one invocation."""

    body: FunctionSummary
    arguments: tuple[ValueLattice, ...] = ()
    ancestors: tuple[int, ...] = ()
    results: dict[int, ValueLattice] = field(default_factory=dict)
    terms: dict[int, _Term] = field(default_factory=dict)
    pending: set[int] = field(default_factory=set)


class _Substitution:
    def __init__(self, session: ExpressionSession):
        self.session = session
        self.steps: list[ReturnStep] = []
        self.active = 0

    def _formula(self, frame: _Frame, token: int, operation: Formula) -> _Term:
        if token in frame.terms:
            return frame.terms[token]
        left, right = self._term(frame, operation.left), self._term(frame, operation.right)
        label = operation.expression(left.expression, right.expression)
        if len(label) > 512:
            return _Term(_limit("return expression length limit"), "expression too long")
        a, b = int_of(left.value), int_of(right.value)
        if isinstance(left.value, Unknown):
            value = left.value
        elif isinstance(right.value, Unknown):
            value = right.value
        elif type(a) is int and type(b) is int:
            value = operation.apply(a, b, left.value, right.value)
        else:
            value = _unsupported("non-integer formula operand")
        frame.terms[token] = _Term(value, label)
        return frame.terms[token]

    def _term(self, frame: _Frame, fact: ValueRelation) -> _Term:
        self.session.remaining -= 1
        if self.session.remaining < 0 or self.active >= 64:
            return _Term(_limit("return substitution limit"), "limit")
        self.active += 1
        try:
            return self._substitute(frame, fact)
        finally:
            self.active -= 1

    def _substitute(self, frame: _Frame, fact: ValueRelation) -> _Term:
        if isinstance(fact.value, Unknown):
            return _Term(fact.value, fact.value.reason.name)
        if fact.return_call_ea is not None:
            call = frame.body.call(fact.return_call_ea)
            if call is None:
                return _Term(_unsupported("return source outside caller"), "unbound call")
            source = self._call(frame, call)
            label = f"ret({call.call_ea:#x})"
        elif fact.arg_index is not None:
            index = fact.arg_index
            operation = self.session.details[frame.body.func_ea].formulas.get(index)
            if operation is not None:
                term = self._formula(frame, index, operation)
                source, label = term.value, term.expression
            elif 0 <= index < len(frame.arguments):
                source, label = frame.arguments[index], f"arg{index}"
            else:
                source = unknown(UnknownReason.NO_DEFINITION_FOUND, "unbound entry argument")
                label = f"arg{index}"
        elif type(fact.value) is Concrete and type(fact.value.value) in (int, float):
            return _Term(fact.value, str(fact.value.value))
        else:
            return _Term(_unsupported("no typed scalar source"), "unbound value")
        expression = fact.apply(Symbolic(label))
        if isinstance(expression, Symbolic):
            label = expression.expr
        if len(label) > 512:
            return _Term(_limit("return expression length limit"), "expression too long")
        return _Term(fact.apply(source), label)

    def _call(self, frame: _Frame, call: CallRelation) -> ValueLattice:
        ea = call.call_ea
        if ea in frame.results:
            return frame.results[ea]
        if ea in frame.pending:
            return unknown(UnknownReason.LOOP_NON_CONVERGENT, "cyclic call dependency")
        if call.failure is not None:
            return call.failure
        if call.target_ea is None:
            return unknown(UnknownReason.INDIRECT_CONTROL_FLOW, "indirect return source")
        frame.pending.add(ea)
        try:
            bindings, term, sites = self._invoke(frame, call)
            self.steps.append(
                ReturnStep(
                    ea,
                    call.target_ea,
                    bindings,
                    term.expression,
                    term.value,
                    1 + len(frame.ancestors),
                    call.is_tail,
                    sites,
                )
            )
            frame.results[ea] = term.value
            return term.value
        finally:
            frame.pending.remove(ea)

    def _invoke(
        self, frame: _Frame, call: CallRelation
    ) -> tuple[tuple[ValueLattice, ...], _Term, tuple[int, ...]]:
        session = self.session
        ex = session.extractor
        owner, target = frame.body.func_ea, call.target_ea
        if target == owner or target in frame.ancestors:
            failure = unknown(UnknownReason.LOOP_NON_CONVERGENT, "recursive return")
            return (), _Term(failure, "recursive call"), ()
        if len(frame.ancestors) >= session.policy.max_depth:
            return (), _Term(_limit("return depth limit"), "limit"), ()
        session.paths -= 1
        if session.paths < 0 or session.remaining <= 0:
            return (), _Term(_limit("return path or step limit"), "limit"), ()
        insn = ex._transfer_at(call.call_ea)
        if (
            insn is None
            or insn.ea != call.call_ea
            or ex.port.get_func_start(call.call_ea) != owner
            or not ex.port.is_instruction_head(call.call_ea)
            or _direct(insn) != target
            or (insn.mnem != "jmp" if call.is_tail else not insn.is_call)
        ):
            return (
                (),
                _Term(unknown(UnknownReason.INDIRECT_CONTROL_FLOW, "unverified direct edge"), "edge"),
                (),
            )
        if not call.is_tail and type(ex.registry.match(insn)) is not CallReturnLocator:
            failure = unknown(UnknownReason.UNVERIFIED_EVIDENCE, "untrusted return locator")
            return (), _Term(failure, "locator"), ()
        issue = session.signature_failure(target)
        if issue:
            return (), _Term(issue, "signature"), ()
        args = tuple(self._term(frame, fact).value for fact in call.arguments)
        missing = next((arg for arg in args if isinstance(arg, Unknown)), None)
        if missing is not None:
            return args, _Term(missing, "unresolved argument"), ()
        body = session.summary(target)
        if body.failure:
            return args, _Term(body.failure, "summary"), ()
        sites = body.return_sites
        session.paths -= max(0, len(sites) - 1)
        if session.paths < 0:
            return args, _Term(_limit("return path limit"), "limit"), sites
        details = session.details[target]
        if details.untrusted:
            failure = unknown(
                UnknownReason.UNVERIFIED_EVIDENCE, "unverified instruction or locator in return source"
            )
            return args, _Term(failure, "unverified operation"), sites
        if details.external_write or body.modified_arguments:
            failure = unknown(
                UnknownReason.MUTATED_MEMORY_CONTENT, "external write or unsupported side effect"
            )
            return args, _Term(failure, "unknown effects"), sites
        nested = _Frame(body, args, frame.ancestors + (owner,))
        term = self._term(nested, body.return_value)
        # The result may be independent of a prior call. Its side effects
        # must still be checked before treating this as a pure invocation.
        if term.value.is_known:
            for other in body.calls:
                check = self._call(nested, other)
                if isinstance(check, Unknown):
                    return args, _Term(check, term.expression), sites
        if term.value.is_known and (type(term.value) is not Concrete or type(term.value.value) is not int):
            return args, _Term(_unsupported("non-integer return"), term.expression), sites
        return args, term, sites

    def run(self, owner: int, call_ea: int, func_ea: int, index: int, original: Symbolic) -> ReturnTrace:
        body = self.session.summary(owner)
        if body.failure:
            return ReturnTrace(original, body.failure)
        call = body.call(call_ea)
        if call is None or call.target_ea != func_ea:
            reason = unknown(UnknownReason.INDIRECT_CONTROL_FLOW, "unverified consuming call")
            return ReturnTrace(original, reason)
        if call.failure is not None:
            return ReturnTrace(original, call.failure)
        if self.session.details[owner].untrusted:
            issue = unknown(UnknownReason.UNVERIFIED_EVIDENCE, "unverified instruction or locator in caller")
            return ReturnTrace(original, issue)
        fact = call.argument(index)
        if fact is None or fact.return_call_ea is None:
            issue = (
                fact.value
                if fact is not None and isinstance(fact.value, Unknown)
                else (_unsupported("no independent return dependency"))
            )
            return ReturnTrace(original, issue)
        # Authorize a source only with a typed edge. Equality here is an
        # extra consistency check with the backward answer, never a parser.
        if original not in (fact.value, Symbolic(f"ret({fact.return_call_ea:#x})")):
            return ReturnTrace(original, _unsupported("inconsistent return origin"))
        term = self._term(_Frame(body), fact)
        value = term.value
        if not isinstance(value, Unknown) and not (type(value) is Concrete and type(value.value) is int):
            value = _unsupported("no verified scalar return")
        return ReturnTrace(original, value, tuple(self.steps))

    def direct(self, owner: int, call_ea: int, original: Symbolic) -> ReturnTrace:
        body = self.session.summary(owner)
        if body.failure:
            return ReturnTrace(original, body.failure)
        call = body.call(call_ea)
        if call is None:
            return ReturnTrace(original, unknown(UnknownReason.NO_DEFINITION_FOUND, "no verified invocation"))
        if self.session.details[owner].untrusted:
            return ReturnTrace(original, unknown(UnknownReason.UNVERIFIED_EVIDENCE, "untrusted caller"))
        value = self._call(_Frame(body), call)
        return ReturnTrace(original, value, tuple(self.steps))


def bound_return(
    session: ExpressionSession, owner: int, call_ea: int, target: int,
    bindings: tuple[ValueLattice, ...], widths: tuple[int, ...],
) -> ReturnTrace:
    """Evaluate a direct, pure invocation with the current replay's own bindings.

    Reuse signature, edge, side-effect and depth checks. Building this tiny
    call frame avoids consulting a merged summary of unrelated caller paths.
    """
    args = tuple(ValueRelation(arg, size) for arg, size in zip(bindings, widths, strict=True))
    call = CallRelation(call_ea, target, args)
    original = Symbolic(f"ret({call_ea:#x})")
    caller = FunctionSummary(owner, (), (call,), ValueRelation(original, 0))
    engine = _Substitution(session)
    value = engine._call(_Frame(caller), call)
    return ReturnTrace(original, value, tuple(engine.steps))


def explain(extractor: ParamExtractor, call_ea: int, policy: ReturnPolicy) -> ReturnTrace:
    original = Symbolic(f"ret({call_ea:#x})")
    revision = extractor._sync_database()
    try:
        owner = extractor._caller(call_ea)
        if owner is None:
            return ReturnTrace(original, unknown(UnknownReason.NO_DEFINITION_FOUND, "missing caller"))
        session = ExpressionSession(extractor, dict(policy.signatures), policy)
        result = _Substitution(session).direct(owner, call_ea, original)
        if revision == extractor._sync_database():
            return result
        return ReturnTrace(
            original, unknown(UnknownReason.ANALYSIS_CHANGED, "analysis changed during return")
        )
    except Exception:
        _logger.exception("Direct return analysis failed at %#x", call_ea)
        return ReturnTrace(original, unknown(UnknownReason.ADAPTER_ERROR, "return analysis failed"))


def _publish(trace: ReturnTrace, recorder: TraceRecorder | None, call_ea: int) -> ReturnTrace:
    if recorder is None:
        return trace
    if trace.complete:
        original = recorder.finish()
        origins = tuple(ea for step in trace.steps for ea in (step.call_ea, *step.return_sites))
        if (
            not original.is_complete
            or original.truncated
            or not recorder.refine_return(trace.original, trace.value, origins)
        ):
            failure = unknown(UnknownReason.UNVERIFIED_EVIDENCE, "caller evidence incomplete")
            trace = ReturnTrace(trace.original, failure, trace.steps)
    for step in trace.steps:
        recorder.record(
            "return_summary",
            step.call_ea,
            f"{step.expression} -> {describe(step.value)}",
            address=step.func_ea,
        )
    if trace.failure:
        recorder.record("return_stop", call_ea, describe(trace.failure))
    return trace


def refine(
    extractor: ParamExtractor,
    call_ea: int,
    func_ea: int,
    plan: _CallPlan,
    primary: list[tuple[ValueLattice, TraceRecorder | None]],
) -> tuple[list[tuple[ValueLattice, TraceRecorder | None]], tuple[ReturnTrace | None, ...]]:
    policy = plan.return_policy
    owner = extractor._caller(call_ea)
    session = None
    results, traces = list(primary), [None] * len(primary)
    for index, (original, recorder) in enumerate(primary):
        if type(original) is not Symbolic:
            continue
        try:
            if owner is None:
                trace = ReturnTrace(original, unknown(UnknownReason.NO_DEFINITION_FOUND, "missing caller"))
            else:
                if session is None:
                    specs = dict(policy.signatures)
                    _override(specs, func_ea, FunctionSpec(plan.convention, plan.num_args))
                    session = ExpressionSession(extractor, specs, policy)
                trace = _Substitution(session).run(owner, call_ea, func_ea, index, original)
            trace = _publish(trace, recorder, call_ea)
            if trace.complete:
                results[index] = trace.value, recorder
        except Exception:
            _logger.exception("Direct return analysis failed at %#x, argument %d", call_ea, index)
            trace = ReturnTrace(original, unknown(UnknownReason.ADAPTER_ERROR, "return analysis failed"))
        traces[index] = trace
    return results, tuple(traces)
