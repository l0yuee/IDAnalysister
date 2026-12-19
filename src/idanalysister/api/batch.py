"""Cooperative batch queries. All IDB access runs on the caller's thread."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING

from idanalysister.api.results import BatchFailure, BatchReport, CallSiteResult, ExtractionReport
from idanalysister.errors import ConventionError
from idanalysister.logging_ import get_logger

if TYPE_CHECKING:
    from idanalysister.api.facade import ParamExtractor, _CallPlan
    from idanalysister.conventions.base import CallingConvention
    from idanalysister.typespec.argtype import ArgTypeSpec

_logger = get_logger("api.batch")


@dataclass(frozen=True)
class BatchTarget:
    """One self-contained request. Common defaults apply to integer targets only."""

    func_ea: int
    convention: CallingConvention | None = None
    num_args: int | None = None
    arg_types: dict[int, ArgTypeSpec] | None = None


@dataclass(frozen=True)
class BatchProgress:
    total_targets: int
    completed_targets: int
    completed_sites: int
    func_ea: int | None
    total_refs: int
    processed_refs: int


def requests(
    targets: Iterable[int | BatchTarget],
    convention: CallingConvention | None,
    num_args: int | None,
    arg_types: dict[int, ArgTypeSpec] | None,
) -> tuple[BatchTarget, ...]:
    from idanalysister.api.facade import _check_ea

    unique = {}
    for item in targets:
        request = item if isinstance(item, BatchTarget) else BatchTarget(item, convention, num_args, arg_types)
        _check_ea("func_ea", request.func_ea)
        if request.arg_types is not None:
            request = replace(request, arg_types=dict(request.arg_types))
        previous = unique.setdefault(request.func_ea, request)
        # Repeated targets may share one plan. Distinct custom processor
        # chains cannot be assumed equivalent, even if named alike.
        if type(previous.num_args) is not type(request.num_args) or previous != request:
            raise ValueError(f"conflicting batch requests for {request.func_ea:#x}")
    return tuple(unique.values())


def _uses_local_types(specs: dict[int, ArgTypeSpec] | None) -> bool:
    from idanalysister.postproc.base import PostProcessorChain
    from idanalysister.postproc.typed import Interpret
    from idanalysister.typespec.argtype import ArgTypeSpec

    if specs is None:
        return False
    # Keep malformed extensions inside the existing per-argument error
    # boundary. Unknown containers opt into stricter invalidation.
    if type(specs) is not dict:
        return True
    return any(
        type(step) is Interpret and step.data_type.uses_local_types
        for spec in specs.values()
        if type(spec) is ArgTypeSpec and type(spec.postprocessors) is PostProcessorChain
        and type(spec.postprocessors.steps) in (list, tuple)
        for step in spec.postprocessors.steps
    )


class BatchJob:
    """Advance one target setup or reference per step, e.g. from an IDA timer."""

    def __init__(
        self, extractor: ParamExtractor, targets: tuple[BatchTarget, ...], *, trace: bool,
        strict: bool = False, engine_mode: str | None = None,
    ):
        if type(trace) is not bool:
            raise ValueError("trace must be a boolean")
        self._extractor = extractor
        self._engine_mode = extractor._mode(engine_mode)
        self._targets = targets
        self._strict = strict
        self._trace = trace
        self._reports: list[ExtractionReport] = []
        self._failures: list[BatchFailure] = []
        self._index = 0
        self._completed_sites = 0
        self._plan: _CallPlan | None = None
        self._refs: tuple[int, ...] = ()
        self._cursor = 0
        self._sites: list[CallSiteResult] = []
        self._cancelled = False
        self._stepping = False
        self._revision = None
        self._types_revision = None

    @property
    def done(self) -> bool:
        return self._cancelled or self._index == len(self._targets)

    @property
    def progress(self) -> BatchProgress:
        current = None if self.done else self._targets[self._index].func_ea
        return BatchProgress(
            len(self._targets), self._index, self._completed_sites, current, len(self._refs), self._cursor
        )

    def cancel(self) -> None:
        """Idempotent. Keep the completed prefix and discard any in-flight call."""
        if not self.done:
            self._cancelled = True

    def step(self) -> bool:
        """Return true while more work remains. Do not call concurrently."""
        if self.done:
            return False
        if self._stepping:
            raise RuntimeError("batch step is already running")
        self._stepping = True
        try:
            self._advance(self._targets[self._index])
        finally:
            self._stepping = False
        return not self.done

    def _consistent(self, ea: int) -> bool:
        revision = self._extractor._sync_database()
        if self._revision is None:
            self._revision = revision
        if self._revision == revision and (
            self._types_revision is None or self._types_revision == self._extractor._guard.local_types_revision
        ):
            return True
        # The list of callers and the plan are one snapshot. Never join an
        # old reference list with a new instruction stream after an edit.
        self._failures.append(
            BatchFailure(ea, "Database or locator registry changed during analysis. Run again.")
        )
        self.cancel()
        return False

    def _advance(self, request: BatchTarget) -> None:
        ex = self._extractor
        ea = request.func_ea
        if not self._consistent(ea):
            return
        if self._plan is None:
            try:
                plan = ex._prepare_call(
                    ea, request.convention, request.num_args, request.arg_types, self._trace, self._engine_mode
                )
                refs = tuple(sorted(set(ex.cache.code_refs_to(ea))))
            except Exception as exc:
                if self._strict:
                    raise
                if self.done or not self._consistent(ea):
                    return
                # An extension exception's text may contain private state.
                if isinstance(exc, ConventionError):
                    message = "Check the function prototype, calling convention and argument count."
                else:
                    _logger.exception("Failed to prepare target %#x", ea)
                    message = "Target preparation failed."
                self._failures.append(BatchFailure(ea, message))
                self._index += 1
                return
            if self.done or not self._consistent(ea):
                return
            self._plan, self._refs = plan, refs
        else:
            ref = self._refs[self._cursor]
            call = ex._transfer_at(ref)
            site = None
            # Ignore conditional jumps. Keep undecodable references for diagnostics.
            if not self.done and ex._matches_reference(call, ea):
                site = ex._extract_one_call_safe(ref, ea, self._plan, call)
            if self.done or not self._consistent(ea):
                return
            if site is not None:
                # The first decompilation may load the type library before
                # interpretation. Once a named layout was used, even an
                # unnumbered notification can invalidate earlier results.
                if self._types_revision is None and not self._sites and _uses_local_types(self._plan.arg_types):
                    self._types_revision = ex._guard.local_types_revision
                self._sites.append(site)
                self._completed_sites += 1
            self._cursor += 1
        if self._cursor == len(self._refs):
            self._reports.append(ExtractionReport(ea, tuple(self._sites)))
            self._index += 1
            self._sites.clear()
            self._plan, self._refs, self._cursor = None, (), 0

    def run(
        self,
        *,
        cancel: Callable[[], bool] | None = None,
        on_progress: Callable[[BatchProgress], None] | None = None,
    ) -> BatchReport:
        """Drain the job. Callbacks run between steps. Exceptions from callbacks propagate."""
        while not self.done:
            if cancel is not None and cancel():
                self.cancel()
                break
            self.step()
            if on_progress is not None:
                on_progress(self.progress)
        return self.result()

    def result(self) -> BatchReport:
        if not self.done or self._stepping:
            raise RuntimeError("batch is still running")
        reports = tuple(self._reports)
        if self._cancelled and self._plan is not None:
            reports += (
                ExtractionReport(self._targets[self._index].func_ea, tuple(self._sites), cancelled=True),
            )
        return BatchReport(
            reports, tuple(self._failures), self._cancelled, tuple(t.func_ea for t in self._targets)
        )
