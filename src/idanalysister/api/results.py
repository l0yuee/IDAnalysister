"""Public result dataclasses returned by `api.facade.ParamExtractor`."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from os import PathLike
from typing import TYPE_CHECKING

from idanalysister.api.analysis import ReportQueries
from idanalysister.api.assessment import EvidenceLevel, assess
from idanalysister.api.comparison import ComparisonStatus, EngineComparison
from idanalysister.api.exports import ExportMixin
from idanalysister.api.review import ArgumentReview, QueryScope, review_argument
from idanalysister.conventions.base import EntrySlot
from idanalysister.core.evidence import ArgumentTrace, Candidate, EvidenceStep
from idanalysister.core.tracking import ArgumentAccess, TrackedLocation
from idanalysister.core.values import Unknown, ValueLattice

if TYPE_CHECKING:
    from idanalysister.api.returns import ReturnTrace


class _JsonResult:
    def to_dict(self) -> dict:
        from idanalysister.api.reporting import to_dict

        return to_dict(self)

    def to_json(self, *, indent: int | None = 2) -> str:
        from idanalysister.api.reporting import to_json

        return to_json(self, indent=indent)

    def export_json(self, path: str | PathLike[str], *, indent: int | None = 2) -> None:
        from idanalysister.api.reporting import export_json

        export_json(self, path, indent=indent)


@dataclass(frozen=True)
class ArgumentTrackingResult(_JsonResult):
    """Facts at the target, plus observations on paths leading to it.

    A failed walk publishes no partial facts. A successful walk may have
    lost the value in the entry location yet still know of other copies.
    """

    func_ea: int
    arg_index: int
    target_ea: int
    entry: EntrySlot | None
    value: ValueLattice
    live_locations: tuple[TrackedLocation, ...] = ()
    derived_values: tuple[TrackedLocation, ...] = ()
    definitions: tuple[ArgumentAccess, ...] = ()
    uses: tuple[ArgumentAccess, ...] = ()
    last_uses: tuple[int, ...] = ()
    last_use: int | None = None
    failure: Unknown | None = None
    stack_complete: bool = False


@dataclass(frozen=True)
class ArgumentResult(_JsonResult):
    index: int
    #: The value as directly resolved by the backward/forward engine,
    #: before any post-processing (still fully dereferenced per the "never
    #: return a bare address" requirement — this is not "raw bytes", it's
    #: "raw *before user-declared type interpretation*").
    raw_value: ValueLattice
    #: `raw_value` after running the `ArgTypeSpec`-bound post-processor
    #: chain, if one was declared for this index; identical to `raw_value`
    #: otherwise.
    processed_value: ValueLattice
    label: str | None = None
    #: Origin of raw_value before interpretation. In compare mode a conflict
    #: selects Unknown and keeps both originals in comparison.
    source: str = "raw"
    #: Optional evidence from the original raw pass, even if a later
    #: decompiler fallback or post-processor supplied a different answer.
    trace: ArgumentTrace | None = None
    #: The declared interpretation, independent of the value actually found.
    type_name: str | None = None
    comparison: EngineComparison | None = None
    return_trace: ReturnTrace | None = None

    @property
    def review(self) -> ArgumentReview:
        return review_argument(self)

    @property
    def evidence_level(self) -> EvidenceLevel:
        """Support for this answer under the selected model and observed paths."""
        return assess(self)

    @property
    def has_conflict(self) -> bool:
        return self.comparison is not None and self.comparison.status is ComparisonStatus.CONFLICT

    @property
    def evidence(self) -> tuple[EvidenceStep, ...]:
        return self.trace.evidence if self.trace else ()

    @property
    def path_evidence(self) -> tuple[EvidenceStep, ...]:
        """Control-flow choices and outcomes, in exploration order."""
        kinds = {"merge", "conditional_move", "conditional_set", "conditional_carry", "path", "alternative",
                 "loop", "incomplete_cfg", "limit"}
        return tuple(event for event in self.evidence if event.kind in kinds)

    @property
    def assumptions(self) -> tuple[str, ...]:
        return self.trace.assumptions if self.trace else ()

    @property
    def candidates(self) -> tuple[Candidate, ...]:
        return self.trace.candidates if self.trace else ()

    @property
    def is_complete(self) -> bool | None:
        """Coverage of raw alternatives. None means tracing was disabled."""
        return self.trace.is_complete if self.trace else None

    @property
    def is_unique(self) -> bool | None:
        """A single raw alternative with no missing outcomes."""
        if self.has_conflict:
            return False
        return self.is_complete and len(self.candidates) == 1

    @property
    def is_known(self) -> bool:
        return self.processed_value.is_known


@dataclass(frozen=True)
class CallSiteResult(_JsonResult):
    call_ea: int
    func_ea: int
    arguments: tuple[ArgumentResult, ...]
    caller_ea: int | None = None

    def argument(self, index: int) -> ArgumentResult | None:
        for arg in self.arguments:
            if arg.index == index:
                return arg
        return None


@dataclass(frozen=True)
class ExtractionReport(_JsonResult, ReportQueries, ExportMixin):
    func_ea: int
    call_sites: tuple[CallSiteResult, ...]
    cancelled: bool = False
    scope: QueryScope | None = field(default=None, compare=False, kw_only=True)

    @property
    def complete(self) -> bool:
        return not self.cancelled

    def _with_sites(self, sites: tuple[CallSiteResult, ...], selection: str = "selection") -> ExtractionReport:
        scope = self.scope or QueryScope("unknown")
        return replace(self, call_sites=sites, scope=scope.selected(selection))

    @property
    def call_count(self) -> int:
        return len(self.call_sites)


@dataclass(frozen=True)
class BatchFailure:
    """A target-level failure independent of individual argument diagnostics."""

    func_ea: int
    message: str


@dataclass(frozen=True)
class BatchReport(_JsonResult, ReportQueries, ExportMixin):
    """A snapshot in request order. Only completed calls can appear here."""

    reports: tuple[ExtractionReport, ...]
    failures: tuple[BatchFailure, ...] = ()
    cancelled: bool = False
    requested_targets: tuple[int, ...] = ()

    @property
    def call_sites(self) -> tuple[CallSiteResult, ...]:
        return tuple(site for report in self.reports for site in report.call_sites)

    @property
    def call_count(self) -> int:
        return sum(report.call_count for report in self.reports)

    @property
    def complete(self) -> bool:
        return (
            not self.cancelled and not self.failures and all(report.complete for report in self.reports)
            and (not self.requested_targets or self.requested_targets == tuple(r.func_ea for r in self.reports))
        )

    def _with_sites(self, sites: tuple[CallSiteResult, ...], selection: str = "selection") -> BatchReport:
        # Queries return an ordered subsequence of the original objects.
        # Keep target boundaries even in hand-assembled, repeated reports.
        selected = iter(sites)
        current = next(selected, None)
        reports = []
        for report in self.reports:
            kept = []
            for site in report.call_sites:
                if site is current:
                    kept.append(site)
                    current = next(selected, None)
            reports.append(report._with_sites(tuple(kept), selection))
        return replace(self, reports=tuple(reports))
