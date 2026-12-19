"""Evidence-aware review of immutable reports, independent of IDA and event order."""
from __future__ import annotations

from dataclasses import dataclass, replace
from typing import TYPE_CHECKING

from idanalysister.api.analysis import _by_address, _comparison_key, _key, _unwrap, value_kind
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.values import Unknown

if TYPE_CHECKING:
    from idanalysister.api.results import ArgumentResult, BatchReport, CallSiteResult, ExtractionReport

    type Report = ExtractionReport | BatchReport


@dataclass(frozen=True)
class QueryScope:
    """Which references were eligible. None on legacy reports means unknown scope."""

    source: str = "known_references"
    convention: str | None = None
    num_args: int | None = None
    analysis_mode: str | None = None
    engine_mode: str | None = None
    tracing: bool | None = None
    returns: bool | None = None
    filters: tuple[str, ...] = ()
    settings: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if type(self.source) is not str or self.source not in {"known_references", "single", "unknown", "discovery"}:
            raise ValueError("invalid query source")
        if self.num_args is not None and (type(self.num_args) is not int or not 0 <= self.num_args < 2**53):
            raise ValueError("invalid argument count")
        if any(v is not None and type(v) is not bool for v in (self.tracing, self.returns)):
            raise ValueError("invalid query flags")
        if any(type(t) is not tuple for t in (self.filters, self.settings)):
            raise ValueError("expected immutable query metadata")
        for item in (self.source, *self.filters, *self.settings):
            if type(item) is not str:
                raise ValueError("invalid query text")
            item.encode("utf-8")
        for item in (self.convention, self.analysis_mode, self.engine_mode):
            if item is not None:
                if type(item) is not str:
                    raise ValueError("invalid query mode")
                item.encode("utf-8")

    def selected(self, selection: str) -> QueryScope:
        return replace(self, filters=self.filters + (selection,))

    def to_dict(self) -> dict:
        return dict(source=self.source, convention=self.convention, num_args=self.num_args,
                    analysis_mode=self.analysis_mode, engine_mode=self.engine_mode,
                    tracing=self.tracing, returns=self.returns,
                    filters=list(self.filters), settings=list(self.settings))

    @property
    def configuration(self) -> tuple:
        return self.convention, self.num_args, self.analysis_mode, self.engine_mode, self.tracing, self.returns, self.settings


@dataclass(frozen=True)
class ArgumentReview:
    """Raw alternatives and final interpretation have different completeness rules."""

    coverage: str
    unique: bool | None
    interpretation: str
    raw_reason: UnknownReason | None
    reason: UnknownReason | None
    stop_ea: int | None
    last_definition: int | None
    limits: tuple[str, ...]
    suggestion: str

    def to_dict(self) -> dict:
        from idanalysister.api.reporting import _address, _text

        return dict(
            coverage=self.coverage, unique=self.unique, interpretation=self.interpretation,
            raw_reason=self.raw_reason.name if self.raw_reason else None,
            reason=self.reason.name if self.reason else None,
            stop_ea=None if self.stop_ea is None else _address(self.stop_ea),
            last_definition=None if self.last_definition is None else _address(self.last_definition),
            limits=[_text(s) for s in self.limits], suggestion=self.suggestion,
        )


_HINTS = {
    UnknownReason.NO_DEFINITION_FOUND: "Check the caller entry and argument locations.",
    UnknownReason.DIVERGENT_PATHS: "Inspect the values together on each incoming path.",
    UnknownReason.DIVERGENT_SYMBOLIC: "Compare the incoming expressions.",
    UnknownReason.BUDGET_EXCEEDED: "Inspect the limit and simplify or narrow the query before increasing it.",
    UnknownReason.UNSUPPORTED_INSTRUCTION: "Check the defining instruction and its implicit writes.",
    UnknownReason.UNSUPPORTED_OPERAND_SHAPE: "Verify operand widths and the selected calling convention.",
    UnknownReason.INDIRECT_CONTROL_FLOW: "Review possible transfer targets and their signatures.",
    UnknownReason.MEMORY_READ_FAILED: "Check the read address, element count and data type.",
    UnknownReason.LOOP_NON_CONVERGENT: "Inspect the loop entry and back edges separately.",
    UnknownReason.MUTATED_MEMORY_CONTENT: "Check intervening writes and calls that can reach this object.",
    UnknownReason.ANALYSIS_CHANGED: "Repeat the query on the current database.",
    UnknownReason.ENGINE_CONFLICT: "Compare both engines against the instruction and prototype.",
    UnknownReason.UNVERIFIED_EVIDENCE: "Review assumptions and raw coverage before interpreting the value.",
}


def review_argument(arg: ArgumentResult) -> ArgumentReview:
    trace = arg.trace
    events = arg.evidence
    raw, final = _unwrap(arg.raw_value)[1], _unwrap(arg.processed_value)[1]
    raw_reason = raw.reason if type(raw) is Unknown else None
    reason = final.reason if type(final) is Unknown else None
    limits = tuple(dict.fromkeys(s.detail for s in events if s.kind == "limit"))
    failure = arg.return_trace.failure if arg.return_trace else None
    if failure is not None and arg.return_trace.truncated:
        limits = tuple(dict.fromkeys((*limits, failure.detail or "return budget")))
    if trace is None:
        coverage = "uncollected"
    elif trace.truncated:
        coverage = "truncated"
        limits = limits or ("trace capacity",)
    else:
        coverage = "complete" if trace.is_complete else "partial"
    # Preserve only observed addresses. Never parse addresses out of a diagnostic.
    stop_event = max((s for s in events if s.kind in {"stop", "limit", "error", "incomplete_cfg", "return_stop"}
                      and s.ea is not None), key=lambda s: (s.kind == "limit", s.depth), default=None)
    stop = stop_event.ea if stop_event is not None else None
    definition = next((s.ea for s in reversed(events) if s.kind == "definition" and s.ea is not None), None)
    hint = _HINTS.get(reason or raw_reason or (failure.reason if failure is not None else None), "")
    if not hint and trace is None:
        hint = "Collect a trace to inspect raw alternatives."
    elif not hint and limits:
        hint = "Review the truncated evidence and the applicable budget."
    elif not hint and arg.assumptions:
        hint = "Check the recorded assumptions."
    elif not hint and failure is not None:
        hint = "Check the return expression, callee signature and stopping reason."
    elif not hint and reason is not None:
        hint = "Check adapter and processor diagnostics."
    return ArgumentReview(coverage, arg.is_unique, value_kind(final), raw_reason, reason, stop, definition, limits, hint)


def evidence_key(arg: ArgumentResult) -> dict[str, object]:
    """Stable semantic comparison. Ignore timing, repeated visits and trace order."""
    def key(value):
        return _key(value, portable=True)

    trace = arg.trace
    returns = arg.return_trace
    substitutions = None
    if returns is not None:
        substitutions = (
            key(returns.original), key(returns.value),
            tuple((s.call_ea, s.func_ea, tuple(map(key, s.arguments)), s.expression, key(s.value),
                   s.depth, s.is_tail, frozenset(s.return_sites)) for s in returns.steps),
        )
    return {
        "raw": key(arg.raw_value),
        "processed": key(arg.processed_value),
        "metadata": (arg.label, arg.type_name, arg.source),
        "engines": _comparison_key(arg, portable=True),
        "level": arg.evidence_level,
        "coverage": None if trace is None else (trace.is_complete, trace.truncated, arg.is_unique),
        "assumptions": frozenset(arg.assumptions),
        "candidates": frozenset(key(c.value) for c in arg.candidates),
        "origins": frozenset((key(c.value), frozenset(c.origins)) for c in arg.candidates),
        "evidence": frozenset((s.kind, s.ea, s.detail, s.width, s.address) for s in arg.evidence
                              if s.kind not in {"path", "alternative", "assumption", "computed", "raw"}),
        "returns": substitutions,
    }


@dataclass(frozen=True)
class ArgumentChange:
    index: int
    fields: tuple[str, ...]


@dataclass(frozen=True)
class EvidenceChange:
    before: CallSiteResult
    after: CallSiteResult
    arguments: tuple[ArgumentChange, ...]
    caller_changed: bool


@dataclass(frozen=True)
class CoverageGap:
    site: CallSiteResult
    missing_from: str
    reason: str


@dataclass(frozen=True)
class EvidenceDiff:
    """Only fully enumerated, unfiltered targets can substantiate absence."""

    added: tuple[CallSiteResult, ...]
    removed: tuple[CallSiteResult, ...]
    changed: tuple[EvidenceChange, ...]
    uncovered: tuple[CoverageGap, ...]
    configuration_changed: tuple[int, ...]
    scope_changed: tuple[int, ...]
    unknown_scope: tuple[int, ...]

    def to_dict(self) -> dict:
        from idanalysister.api.reporting import _address

        def site_id(site):
            return dict(func_ea=_address(site.func_ea), call_ea=_address(site.call_ea))

        return dict(
            added=[site_id(s) for s in self.added], removed=[site_id(s) for s in self.removed],
            changed=[dict(**site_id(c.after), caller_changed=c.caller_changed,
                          arguments=[dict(index=a.index, fields=list(a.fields)) for a in c.arguments])
                     for c in self.changed],
            uncovered=[dict(**site_id(g.site), missing_from=g.missing_from, reason=g.reason) for g in self.uncovered],
            configuration_changed=[_address(ea) for ea in self.configuration_changed],
            scope_changed=[_address(ea) for ea in self.scope_changed],
            unknown_scope=[_address(ea) for ea in self.unknown_scope],
        )


def _index(rows, field):
    indexed = {getattr(item, field): item for item in rows}
    if len(indexed) != len(rows):
        raise ValueError(f"duplicate {field} in evidence comparison")
    return indexed


def compare_site(before: CallSiteResult, after: CallSiteResult) -> EvidenceChange | None:
    a, b = _index(before.arguments, "index"), _index(after.arguments, "index")
    changes = []
    for index in sorted(a.keys() | b.keys()):
        if index not in a or index not in b:
            fields = ("added" if index in b else "removed",)
        else:
            old, new = evidence_key(a[index]), evidence_key(b[index])
            fields = tuple(key for key in old if old[key] != new[key])
        if fields:
            changes.append(ArgumentChange(index, fields))
    if changes or before.caller_ea != after.caller_ea:
        return EvidenceChange(before, after, tuple(changes), before.caller_ea != after.caller_ea)
    return None


def _coverage(report: Report) -> dict[int, tuple[QueryScope | None, str | None]]:
    from idanalysister.api.results import BatchReport

    batch = isinstance(report, BatchReport)
    targets = _index(report.reports if batch else (report,), "func_ea")
    coverage = {}
    if batch:
        for ea in report.requested_targets:
            coverage[ea] = (None, "cancelled" if report.cancelled else "not_processed")
    for ea, target in targets.items():
        scope = target.scope
        if target.cancelled:
            reason = "cancelled"
        elif scope and scope.filters:
            reason = "filtered"
        elif scope is None or scope.source == "unknown":
            reason = "unknown_scope"
        elif scope.source != "known_references":
            reason = scope.source
        else:
            reason = None
        coverage[ea] = (scope, reason)
    if batch:
        for failure in report.failures:
            coverage[failure.func_ea] = (None, "failed")
    return coverage


def compare_reports(before: Report, after: Report) -> EvidenceDiff:
    a, b = _by_address(before.call_sites), _by_address(after.call_sites)
    left, right = _coverage(before), _coverage(after)
    added, removed, changed, gaps = [], [], [], []
    config, scope, unknown = [], [], []
    missing = (None, "outside_request")
    for ea in sorted(left.keys() | right.keys()):
        old, prior = left.get(ea, missing)
        new, current = right.get(ea, missing)
        if not old or not new or "unknown" in {old.source, new.source}:
            unknown.append(ea)
        elif old.configuration != new.configuration:
            config.append(ea)
        if prior != current or (old and new and (old.source, old.filters) != (new.source, new.filters)):
            scope.append(ea)
    for key, site in a.items():
        if key in b:
            if delta := compare_site(site, b[key]):
                changed.append(delta)
        elif why := right.get(site.func_ea, missing)[1]:
            gaps.append(CoverageGap(site, "after", why))
        else:
            removed.append(site)
    for key, site in b.items():
        if key not in a:
            if why := left.get(site.func_ea, missing)[1]:
                gaps.append(CoverageGap(site, "before", why))
            else:
                added.append(site)
    return EvidenceDiff(tuple(added), tuple(removed), tuple(changed), tuple(gaps),
                        tuple(config), tuple(scope), tuple(unknown))
