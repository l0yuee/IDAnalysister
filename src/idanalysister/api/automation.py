"""Cooperative, measured analysis jobs with optional periodic local checkpoints."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import KW_ONLY, asdict, dataclass
from itertools import batched, groupby
from os import PathLike
from pathlib import Path
from time import perf_counter_ns
from typing import TYPE_CHECKING

from idanalysister.api.batch import BatchProgress, BatchTarget, requests
from idanalysister.api.checkpoints import Checkpoint, SiteKey
from idanalysister.api.incremental import IncrementalJob
from idanalysister.api.journal import Journal, Part, Timings, publish, write_part
from idanalysister.api.results import BatchReport, CallSiteResult, ExtractionReport
from idanalysister.typespec.data import bounded

if TYPE_CHECKING:
    from idanalysister.api.facade import ParamExtractor
    from idanalysister.conventions.base import CallingConvention
    from idanalysister.typespec.argtype import ArgTypeSpec


@dataclass(frozen=True)
class CheckpointPolicy:
    """A private index file and adjacent .parts directory, with one writer at a time."""

    path: str | PathLike[str]
    _: KW_ONLY
    every: int = 256
    chunk_size: int = 128
    strategy: str = "reuse"

    def __post_init__(self):
        bounded(self.every, "every", 1, 1_000_000)
        bounded(self.chunk_size, "chunk_size", 1, 4096)
        if self.strategy not in ("reuse", "auto", "recompute"):
            raise ValueError("strategy must be reuse, auto or recompute")
        path = Path(self.path).absolute()
        if not path.name or path.is_dir() or path.is_symlink() or path.is_junction():
            raise ValueError("expected a regular checkpoint index path")
        object.__setattr__(self, "path", path)


@dataclass(frozen=True)
class RunStats:
    """Timings exclude callbacks and target planning. Read includes JSON parsing."""

    reuse_status: str
    reuse_reasons: dict[str, int]
    reused_sites: int
    analyzed_sites: int
    read_ns: int
    validation_ns: int
    evaluate_ns: int
    save_ns: int
    loaded_parts: int
    saves: int

    def to_dict(self) -> dict:
        return asdict(self)


class _PeriodicJob(IncrementalJob):
    def __init__(self, *args, policy, **kwargs):
        super().__init__(*args, checkpoint=None, **kwargs)
        self._policy = policy
        self._timings = Timings()
        self._source: Journal | None = None
        self._current_part = None
        self._skip = None
        self._pending: list[tuple[CallSiteResult, object, bool]] = []
        self._published: list[Part] = []
        self._measurements: dict[int, list[int]] = {}
        self._reads: dict[int, list[int]] = {}
        self._slow: set[int] = set()
        self._start_eval = 0
        if policy and policy.path.exists():
            saved = Journal(policy.path, self._timings)
            self.reuse_status = self._check_previous(saved.header)
            if policy.strategy == "recompute":
                self.reuse_status = "recompute_requested"
            elif self.reuse_status in ("same_revision", "selective"):
                self._source = saved

    def _lookup(self, key: SiteKey) -> CallSiteResult | None:
        ea, ref = key
        self._skip = None
        if self._source is None:
            return None
        part = self._source.find(ea, ref)
        if part is None:
            self._skip = "not_saved"
            return None
        if ea in self._slow:
            self._skip = "cheaper_to_recompute"
            return None
        if part != self._current_part:
            self._current_part = part
            self._previous = None
            self._cache.clear()
            start = perf_counter_ns()
            try:
                previous = self._source.read(part)
            except (OSError, ValueError):
                # An unreadable part never supplies values. Other parts are independent.
                previous = None
            if previous is not None:
                cost = self._source.costs.get(ea, 0)
                read = self._reads.setdefault(ea, [0, 0])
                read[0] += perf_counter_ns() - start
                read[1] += part.count
                if self._policy.strategy == "auto" and cost and read[0] >= cost * read[1]:
                    self._slow.add(ea)
                    self._skip = "cheaper_to_recompute"
                    return None
                self._previous = previous
                report, = previous.report.reports
                self._old_scopes[ea] = report.scope
                self._cache.update(((ea, s.call_ea), s) for s in report.call_sites)
        if self._previous is None:
            self._skip = "invalid_part"
            return None
        return self._cache.pop(key, None)

    def _decision(self, key, old):
        start = perf_counter_ns()
        reason = self._skip or super()._decision(key, old)
        self._start_eval = perf_counter_ns()
        self._timings.validation_ns += self._start_eval - start
        return reason

    def _resolve_site(self, ref, ea, call):
        site = super()._resolve_site(ref, ea, call)
        if not self._pending_reuse:
            elapsed = perf_counter_ns() - self._start_eval
            self._timings.evaluate_ns += elapsed
            stats = self._measurements.setdefault(ea, [0, 0])
            stats[0] += elapsed
            stats[1] += 1
        return site

    def _save(self):
        self._check_snapshot()
        start = perf_counter_ns()
        # Keep the same header across parts, even if first-use type loading
        # changes the optional decompiler's local type counter between saves.
        header = Checkpoint(self._database, self._profile, self._environment, self._stamp,
                            {}, {}, {}, BatchReport(()))
        policy = self._policy
        new = []
        for ea, entries in groupby(self._pending, key=lambda pair: pair[0].func_ea):
            for rows in batched(entries, policy.chunk_size):
                sites = tuple(row[0] for row in rows)
                if self.reuse_status == "same_revision" and all(row[2] for row in rows):
                    part = self._source.find(ea, sites[0].call_ea)
                    if (part and part.first == sites[0].call_ea and part.last == sites[-1].call_ea
                            and part.count == len(sites)):
                        new.append(part)
                        continue
                report = ExtractionReport(ea, sites, cancelled=True, scope=rows[0][1])
                snapshot = Checkpoint(
                    header.database, header.profile, header.settings, header.revision,
                    {ea: self._plans[ea]}, self._calls, self._explicit,
                    BatchReport((report,), cancelled=True, requested_targets=(ea,)),
                )
                new.append(write_part(policy.path, snapshot))
        costs = dict(self._source.costs) if self._source else {}
        costs.update({ea: total // count for ea, (total, count) in self._measurements.items()})
        self._check_snapshot()
        # An interruption while validating an old prefix must not erase the
        # remaining verified checkpoint just because we re-read its first block.
        rewind = (self.reuse_status == "same_revision" and self._reused == self._completed_sites
                  and self._completed_sites < self._source.count and (not self.done or self._cancelled))
        if not rewind:
            publish(policy.path, header, self._published + new, costs)
            self._timings.saves += 1
        self._published.extend(new)
        self._pending.clear()
        self._timings.save_ns += perf_counter_ns() - start

    def step(self) -> bool:
        if self.done:
            return False
        count = self._completed_sites
        more = super().step()
        if self._policy is not None and not self._cancelled:
            if count < self._completed_sites:
                if self._sites:
                    self._pending.append((self._sites[-1], self._query_scope, self._pending_reuse))
                else:
                    report = self._reports[-1]
                    self._pending.append((report.call_sites[-1], report.scope, self._pending_reuse))
            if not more or len(self._pending) >= self._policy.every:
                self._save()
        return more

    def cancel(self) -> None:
        if self.done:
            return
        super().cancel()
        if not self._stepping and self._policy is not None and self._pending:
            self._save()


def resume_job(
    extractor: ParamExtractor,
    targets: Iterable[int | str | BatchTarget],
    convention: CallingConvention | str | None = None,
    num_args: int | None = None,
    arg_types: dict[int, ArgTypeSpec] | None = None,
    *,
    database_id: str,
    profile_id: str,
    policy: CheckpointPolicy | None = None,
    trace: bool = False,
    engine_mode: str | None = None,
    changed_addresses: Iterable[int] | None = None,
    dependencies: Mapping[SiteKey, Iterable[int]] | None = None,
) -> IncrementalJob:
    """Use the current IDA thread. Without a policy no checkpoint is read or written."""
    if policy is not None and type(policy) is not CheckpointPolicy:
        raise TypeError("expected a CheckpointPolicy")
    return _PeriodicJob(
        extractor, requests(extractor, targets, convention, num_args, arg_types),
        database_id=database_id, profile_id=profile_id, policy=policy, trace=trace,
        engine_mode=engine_mode, changed_addresses=changed_addresses, dependencies=dependencies,
    )


def run_incremental(
    job: IncrementalJob, *, cancel: Callable[[], bool] | None = None,
    on_progress: Callable[[BatchProgress], None] | None = None,
) -> tuple[BatchReport, RunStats]:
    """Drain a job created by resume_job, reporting reuse and timings for the whole job."""
    if not isinstance(job, _PeriodicJob):
        raise TypeError("use resume_job to create a measured job")
    result = job.run(cancel=cancel, on_progress=on_progress)
    return result, RunStats(job.reuse_status, job.reuse_reasons, job.reused_sites,
                            job.analyzed_sites, **asdict(job._timings))
