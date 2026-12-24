"""Cooperative batch queries. All IDB access runs on the caller's thread."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING

from idanalysister.api.results import BatchFailure, BatchReport, CallSiteResult, ExtractionReport
from idanalysister.conventions.templates import RegisterThenStackConvention
from idanalysister.errors import ConventionError, WrongThreadError
from idanalysister.logging_ import get_logger

if TYPE_CHECKING:
    from idanalysister.api.facade import ParamExtractor, _CallPlan
    from idanalysister.conventions.base import CallingConvention
    from idanalysister.core.insn_model import Instruction
    from idanalysister.typespec.argtype import ArgTypeSpec

_logger = get_logger("api.batch")


@dataclass(frozen=True)
class BatchTarget:
    """One self-contained request. Common defaults apply to integer targets only."""

    func_ea: int | str
    convention: CallingConvention | str | None = None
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
    extractor: ParamExtractor,
    targets: Iterable[int | str | BatchTarget],
    convention: CallingConvention | str | None,
    num_args: int | None,
    arg_types: dict[int, ArgTypeSpec] | None,
) -> tuple[BatchTarget, ...]:
    from idanalysister.api.facade import _check_ea, _named

    unique = {}
    if isinstance(targets, str):
        targets = (targets,)
    for item in targets:
        request = item if isinstance(item, BatchTarget) else BatchTarget(item, convention, num_args, arg_types)
        if isinstance(request.func_ea, str) or isinstance(request.convention, str):
            request = replace(request, func_ea=extractor._address(request.func_ea), convention=_named(request.convention))
        _check_ea("func_ea", request.func_ea)
        if request.arg_types is not None:
            request = replace(request, arg_types=dict(request.arg_types))
        previous = unique.setdefault(request.func_ea, request)
        # Repeated targets may share one plan. Distinct custom processor
        # chains cannot be assumed equivalent, even if named alike.
        if type(previous.num_args) is not type(request.num_args) or previous != request:
            raise ValueError(f"conflicting batch requests for {request.func_ea:#x}")
    return tuple(unique.values())


def _input_signature(request: BatchTarget) -> str | None:
    """Watch mutable declarations without re-reading a prototype on every step."""
    conv = request.convention
    if request.arg_types is None and (
        conv is None or type(conv) is RegisterThenStackConvention and type(conv.register_names) is tuple
    ):
        return None
    from idanalysister.api.checkpoints import signature

    return signature((conv, request.arg_types))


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
        self._return_policy = extractor.return_policy
        self._limits = self._live_settings()
        self._targets = targets
        self._inputs = tuple(map(_input_signature, targets))
        self._strict = strict
        self._trace = trace
        self._reports: list[ExtractionReport] = []
        self._failures: list[BatchFailure] = []
        self._index = 0
        self._completed_sites = 0
        self._plan: _CallPlan | None = None
        self._query_scope = None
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

    def _live_settings(self) -> tuple:
        ex = self._extractor
        return (
            ex.max_steps, ex.max_blocks, ex.max_arguments, ex.max_evidence, ex.max_candidates,
            ex.analysis_mode, id(ex.registry), id(ex.port),
        )

    def _settings_changed(self) -> bool:
        if self._extractor.return_policy is not self._return_policy or self._live_settings() != self._limits:
            return True
        if self._index < len(self._inputs) and self._inputs[self._index] is not None:
            return self._inputs[self._index] != _input_signature(self._targets[self._index])
        return False

    def _consistent(self, ea: int) -> bool:
        if self._settings_changed():
            self._failures.append(BatchFailure(ea, "Analysis settings changed during the batch. Run again."))
            self.cancel()
            return False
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

    def _resolve_site(self, ref: int, ea: int, call: Instruction | None) -> CallSiteResult:
        """Subclasses may reuse an individual verified site within the same consistency checks."""
        return self._extractor._extract_one_call_safe(ref, ea, self._plan, call)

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
                scope = ex._scope(plan)
                refs = ex._references_to(ea)
            except WrongThreadError:
                raise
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
            self._plan, self._refs, self._query_scope = plan, refs, scope
        else:
            ref = self._refs[self._cursor]
            call = ex._transfer_at(ref)
            site = None
            # Ignore conditional jumps. Keep undecodable references for diagnostics.
            if not self.done and ex._matches_reference(call, ea):
                site = self._resolve_site(ref, ea, call)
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
            self._reports.append(ExtractionReport(ea, tuple(self._sites), scope=self._query_scope))
            self._index += 1
            self._sites.clear()
            self._plan, self._refs, self._cursor, self._query_scope = None, (), 0, None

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
                ExtractionReport(self._targets[self._index].func_ea, tuple(self._sites), cancelled=True,
                                 scope=self._query_scope),
            )
        return BatchReport(
            reports, tuple(self._failures), self._cancelled, tuple(t.func_ea for t in self._targets)
        )
