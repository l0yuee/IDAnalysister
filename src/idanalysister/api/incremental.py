"""Chunked batch queries with locally persisted, dependency-aware checkpoints."""

from __future__ import annotations

from bisect import bisect_left
from collections import Counter
from collections.abc import Iterable, Mapping
from os import PathLike
from typing import TYPE_CHECKING

from idanalysister.adapters.ida_port import IdaPort
from idanalysister.api.batch import BatchJob, BatchTarget, _uses_local_types, requests
from idanalysister.api.checkpoints import (
    Checkpoint, CheckpointSource, SiteKey, encoded, environment, identity, load_checkpoint, plan_signature, signature,
    unchanged_site,
)
from idanalysister.api.reporting import _atomic_output
from idanalysister.api.results import BatchReport, CallSiteResult, ExtractionReport
from idanalysister.core.bitslice import origins_of
from idanalysister.core.insn_model import Instruction
from idanalysister.typespec.data import bounded

if TYPE_CHECKING:
    from idanalysister.api.builds import SiteFingerprint
    from idanalysister.api.facade import ParamExtractor
    from idanalysister.conventions.base import CallingConvention
    from idanalysister.typespec.argtype import ArgTypeSpec


def _addresses(values: Iterable[int], limit: int) -> tuple[int, ...]:
    from idanalysister.api.facade import _check_ea

    result = set()
    for count, address in enumerate(values, 1):
        if count > limit:
            raise ValueError("too many addresses for a checkpoint")
        _check_ea("dependency", address)
        result.add(address)
    return tuple(sorted(result))


def _dependencies(items: Mapping[SiteKey, Iterable[int]] | None) -> dict[SiteKey, tuple[int, ...]]:
    if items is None:
        return {}
    if not isinstance(items, Mapping) or len(items) > 1_000_000:
        raise ValueError("expected a mapping of site keys to dependencies")
    result = {}
    remaining = 1_000_000
    for key, values in items.items():
        if type(key) is not tuple or len(key) != 2:
            raise ValueError("expected (func_ea, call_ea) as a dependency key")
        _addresses(key, 2)
        result[key] = _addresses(values, min(remaining, 4096))
        remaining -= len(result[key])
    return result


class _Changes:
    """An explicit edit list is complete by contract. Retain independent checks."""

    def __init__(self, ex: ParamExtractor, addresses: Iterable[int] | None):
        self.ordered = _addresses(addresses if addresses is not None else (), 1_000_000)
        self.exact = set(self.ordered)
        self.owners = set()
        for ea in self.ordered:
            owner = ex.port.get_func_start(ea)
            if owner is not None:
                self.owners.add(owner)

    def touches(self, start: int, width: int = 1) -> bool:
        pos = bisect_left(self.ordered, start)
        return pos < len(self.ordered) and self.ordered[pos] < start + max(1, width)

    def include_callers(self, ex: ParamExtractor) -> bool:
        """A call's decoded effects can change when only its callee changes.

        Invalidate the caller even for the reverse transition, where a
        formerly ordinary callee has become a PC thunk or stack probe.
        """
        if len(self.owners) > 4096:
            return False
        callers = set()
        for owner in self.owners:
            for ref in ex.cache.code_refs_to(owner):
                caller = ex.port.get_func_start(ref)
                if caller is not None:
                    callers.add(caller)
        self.owners.update(callers)
        return True

    def affects(self, site: CallSiteResult, explicit: tuple[int, ...] | None) -> bool:
        if not self.ordered:
            return False
        for address in (site.func_ea, site.call_ea, site.caller_ea, *(explicit or ())):
            if address is not None and (address in self.exact or address in self.owners):
                return True
        if site.caller_ea is None:
            return True
        for arg in site.arguments:
            sources = set(origins_of(arg.raw_value))
            sources.update(origins_of(arg.processed_value))
            if not sources.isdisjoint(self.exact):
                return True
            # Callers may explicitly supply all external dependencies on a
            # per-site basis. Missing automatic coverage otherwise means recompute.
            if arg.trace is None:
                if explicit is None or not sources.issubset(explicit):
                    return True
                continue
            if arg.trace.truncated or not arg.trace.is_complete or arg.return_trace is not None:
                return True
            if any(ea in self.exact for candidate in arg.candidates for ea in candidate.origins):
                return True
            for event in arg.evidence:
                if event.ea in self.exact or event.kind == "named_type":
                    return True
                if event.kind == "memory_read" and (event.address is None or event.width is None):
                    return True
                if event.address is not None and self.touches(event.address, event.width or 1):
                    return True
        return False


class IncrementalJob(BatchJob):
    """A resumable batch. Re-enumerate xrefs even when the checkpoint is complete."""

    def __init__(
        self, extractor: ParamExtractor, targets: tuple[BatchTarget, ...], *,
        database_id: str, profile_id: str, trace: bool, engine_mode: str | None,
        checkpoint: CheckpointSource | None, changed_addresses: Iterable[int] | None,
        dependencies: Mapping[SiteKey, Iterable[int]] | None,
    ):
        super().__init__(extractor, targets, trace=trace, engine_mode=engine_mode)
        self._database = identity(database_id)
        self._profile = identity(profile_id)
        self._revision = extractor._sync_database()
        self._stamp = self._revision_stamp()
        self._environment = environment(extractor, trace, self._engine_mode)
        self._explicit = _dependencies(dependencies)
        self._changes = _Changes(extractor, changed_addresses)
        self._plans: dict[int, str | None] = {}
        self._calls: dict[SiteKey, str | None] = {}
        self._cache: dict[SiteKey, CallSiteResult] = {}
        self._old_scopes = {}
        self._reused = 0
        self._pending_reuse = False
        self._reasons: Counter[str] = Counter()
        self._previous: Checkpoint | None = None
        self.reuse_status = "fresh"
        if checkpoint is not None:
            previous = load_checkpoint(checkpoint)
            self.reuse_status = self._check_previous(previous)
            if self.reuse_status in ("same_revision", "selective"):
                self._previous = previous
                for report in previous.report.reports:
                    self._old_scopes[report.func_ea] = report.scope
                    for site in report.call_sites:
                        self._cache[site.func_ea, site.call_ea] = site

    def _revision_stamp(self) -> tuple[int | None, int, int]:
        (number, epoch), _ = self._revision
        guard = self._extractor._guard
        if (getattr(guard, "_counter", None) is None or not guard._reliable
                or getattr(type(self._extractor.port), "database_revision", None) is IdaPort.database_revision
                or type(number) is not int
                or not 0 <= number < (1 << 64)):
            number = None
        return number, epoch, guard.local_types_revision

    def _check_previous(self, previous: Checkpoint) -> str:
        if self._database != previous.database:
            return "different_database"
        if self._profile != previous.profile or self._environment != previous.settings:
            return "configuration_changed"
        if self._environment is None or self._stamp[0] is None or previous.revision[0] is None:
            return "unverifiable"
        if self._stamp == previous.revision and not self._changes.ordered:
            return "same_revision"
        if (not self._changes.ordered or self._stamp[2] != previous.revision[2]
                or self._stamp[0] < previous.revision[0]):
            return "revision_changed"
        if self._engine_mode != "raw" or self._extractor.return_policy is not None:
            return "external_dependencies"
        if not self._changes.include_callers(self._extractor):
            return "external_dependencies"
        return "selective"

    @property
    def reused_sites(self) -> int:
        return self._reused

    @property
    def analyzed_sites(self) -> int:
        return self._completed_sites - self._reused

    @property
    def reuse_reasons(self) -> dict[str, int]:
        """One reason per completed site, never counting abandoned work."""
        return dict(self._reasons)

    def _advance(self, request: BatchTarget) -> None:
        self._pending_reuse = False
        before = self._completed_sites
        super()._advance(request)
        if self._completed_sites > before:
            self._reasons[self._reason] += 1
            if self._pending_reuse:
                self._reused += 1

    def _lookup(self, key: SiteKey) -> CallSiteResult | None:
        return self._cache.pop(key, None)

    def _decision(self, key: SiteKey, old: CallSiteResult | None) -> str:
        previous = self._previous
        ea, ref = key
        if previous is None:
            return self.reuse_status
        if old is None:
            return "not_saved"
        if self._plans[ea] is None or previous.plans.get(ea) != self._plans[ea]:
            return "plan_changed"
        if self._calls[key] is None or previous.calls.get(key) != self._calls[key]:
            return "instruction_changed"
        if previous.dependencies.get(key) != self._explicit.get(key):
            return "dependencies_changed"
        if self._old_scopes.get(ea) != self._query_scope:
            return "scope_changed"
        if old.caller_ea is None or old.caller_ea != self._extractor._caller(ref):
            return "caller_changed"
        if not unchanged_site(old, self._plan.num_args, old.caller_ea, self._engine_mode):
            return "retry_failure"
        if self._changes.ordered and _uses_local_types(self._plan.arg_types):
            return "type_dependency"
        if self._changes.affects(old, self._explicit.get(key)):
            return "affected_or_incomplete"
        return "reused"

    def _resolve_site(self, ref: int, ea: int, call: Instruction | None) -> CallSiteResult:
        key = ea, ref
        ex = self._extractor
        if ea not in self._plans:
            self._plans[ea] = plan_signature(ex, ea, self._plan)
        self._calls[key] = signature(call) if call is not None else None
        old = self._lookup(key)
        self._reason = self._decision(key, old)
        if self._reason == "reused":
            self._pending_reuse = True
            return old
        return super()._resolve_site(ref, ea, call)

    def step_many(self, limit: int = 128) -> bool:
        """Run at most limit ordinary setup/reference steps. True means more remain."""
        bounded(limit, "limit", 1, 1_000_000)
        for _ in range(limit):
            if not self.step():
                return False
        return not self.done

    def _check_snapshot(self) -> None:
        if self._stepping:
            raise RuntimeError("cannot checkpoint an in-flight site")
        if (self._revision != self._extractor._sync_database() or self._settings_changed()
                or self._types_revision is not None
                and self._types_revision != self._extractor._guard.local_types_revision):
            raise RuntimeError("cannot checkpoint a stale batch")

    def checkpoint(self) -> dict:
        """Snapshot the completed prefix between steps, including a partial target."""
        self._check_snapshot()
        reports = tuple(self._reports)
        if self._plan is not None:
            reports += (
                ExtractionReport(self._targets[self._index].func_ea, tuple(self._sites), cancelled=True,
                                 scope=self._query_scope),
            )
        snapshot = BatchReport(
            reports, tuple(self._failures), self._cancelled or not self.done,
            tuple(target.func_ea for target in self._targets),
        )
        return Checkpoint(
            self._database, self._profile, self._environment, self._revision_stamp(),
            self._plans, self._calls, self._explicit, snapshot,
        ).to_dict()

    def save_checkpoint(self, path: str | PathLike[str]) -> None:
        """Atomically save the UTF-8 document without serializing executable settings."""
        text = encoded(self.checkpoint())
        with _atomic_output(path) as stream:
            stream.write(text + "\n")


class IncrementalQueries:
    def start_incremental(
        self, targets: Iterable[int | str | BatchTarget], convention: CallingConvention | str | None = None,
        num_args: int | None = None, arg_types: dict[int, ArgTypeSpec] | None = None, *,
        database_id: str, profile_id: str, trace: bool = False, engine_mode: str | None = None,
        checkpoint: CheckpointSource | None = None, changed_addresses: Iterable[int] | None = None,
        dependencies: Mapping[SiteKey, Iterable[int]] | None = None,
    ) -> IncrementalJob:
        """Start or resume a batch using trusted identity tokens and an optional complete edit list."""
        return IncrementalJob(
            self, requests(self, targets, convention, num_args, arg_types), database_id=database_id,
            profile_id=profile_id, trace=trace, engine_mode=engine_mode, checkpoint=checkpoint,
            changed_addresses=changed_addresses, dependencies=dependencies,
        )

    def fingerprint_calls(
        self, report: ExtractionReport | BatchReport, *, window: int = 5,
        names: Mapping[int, str] | None = None,
    ) -> dict[SiteKey, SiteFingerprint]:
        """Capture bounded, address-independent call context for later build comparisons."""
        from idanalysister.api.builds import fingerprint_calls

        return fingerprint_calls(self, report, window=window, names=names)
