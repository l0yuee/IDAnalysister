"""Offline checkpoint accounting on known light and longer synthetic definitions."""

from __future__ import annotations

import argparse
import json
import platform
import sys
import tracemalloc
from dataclasses import replace
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter_ns, sleep

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from idanalysister import MS_X64, Concrete, ParamExtractor, __version__
from idanalysister.api.automation import CheckpointPolicy, resume_job, run_incremental
from idanalysister.core.ida_types import BasicBlockInfo

from .run import CALLER, TARGET, CountingPort, _mov, _transfer


class _TrialDirectory(TemporaryDirectory):
    def cleanup(self):
        # Windows can report ERROR_DIR_NOT_EMPTY while deleted parts are
        # still pending removal. Retry outside the timed region only.
        for delay in (0.01, 0.03, 0.1):
            try:
                return super().cleanup()
            except OSError as exc:
                if getattr(exc, "winerror", None) != 145:
                    raise
                sleep(delay)
        super().cleanup()


def _fixture(count, long):
    """Long calls have two dependent additions interleaved with writes to a different register."""
    port = CountingPort(pointer_size=8)
    port.set_function(TARGET, TARGET + 1)
    ea = CALLER
    for n in range(1, count + 1):
        port.add_instruction(_mov(ea, n))
        ea += 5
        if long:
            for i in range(32):
                insn = _mov(ea, i + 1)
                if i in (15, 31):
                    insn = replace(insn, mnem="add", operand_read=(True, True))
                else:
                    dst, src = insn.operands
                    insn = replace(insn, operands=(replace(dst, reg=port.register_by_name("edx")), src))
                port.add_instruction(insn)
                ea += insn.size
        port.add_instruction(_transfer(ea, "call", TARGET))
        ea += 5
    port.set_function(CALLER, ea, (BasicBlockInfo(CALLER, ea, (), ()),))
    return port


def _one(port, count, policy, stop=None):
    maximum = cancel = 0
    with ParamExtractor(port) as ex:
        start = perf_counter_ns()
        job = resume_job(ex, [TARGET], MS_X64, 1, database_id="generated", profile_id="traced",
                         policy=policy, trace=True)
        while not job.done:
            before = perf_counter_ns()
            if stop is not None and job.progress.completed_sites >= stop:
                job.cancel()
                cancel = perf_counter_ns() - before
                break
            job.step()
            maximum = max(maximum, perf_counter_ns() - before)
        report, stats = run_incremental(job)
        elapsed = perf_counter_ns() - start
    if report.call_count != (count if stop is None else stop) or report.cancelled != (stop is not None):
        raise RuntimeError("unexpected progress")
    row = dict(total_ms=elapsed / 1e6, max_step_ms=maximum / 1e6, cancel_ms=cancel / 1e6,
               reused=stats.reused_sites, analyzed=stats.analyzed_sites,
               loaded_parts=stats.loaded_parts, saves=stats.saves)
    for name in ("read", "validation", "evaluate", "save"):
        row[name + "_ms"] = getattr(stats, name + "_ns") / 1e6
    return report, row


def _trial(port, count, strategy, expected, *, measure_memory=False):
    with _TrialDirectory(prefix="ida-batch-") as directory:
        policy = CheckpointPolicy(Path(directory) / "index.json", every=count // 4 + 1, chunk_size=16,
                                  strategy=strategy)
        partial, prefix = _one(port, count, policy, count // 2)
        if partial.call_sites != expected.call_sites[:count // 2]:
            raise RuntimeError("incorrect cancelled prefix")
        if measure_memory:
            tracemalloc.start()
        try:
            report, row = _one(port, count, policy)
            if measure_memory:
                row["peak_bytes"] = tracemalloc.get_traced_memory()[1]
        finally:
            if measure_memory:
                tracemalloc.stop()
        if report.to_dict() != expected.to_dict() or (strategy == "reuse" and row["reused"] != count // 2):
            raise RuntimeError("restart changed evidence")
        row["prefix_save_ms"] = prefix["save_ms"]
        row["cancel_ms"] = prefix["cancel_ms"]
        return row


def measure(count=128, repeats=3):
    if not 4 <= count <= 4096 or not 1 <= repeats <= 20:
        raise ValueError("use 4..4096 sites and 1..20 repeats")
    rows = {}
    for case in ("light", "long"):
        long = case == "long"
        port = _fixture(count, long)
        expected, _ = _one(port, count, None)
        if not expected.complete or any(
                s.argument(0).raw_value != Concrete(n + (48 if long else 0))
                for n, s in enumerate(expected.call_sites, 1)):
            raise RuntimeError("incorrect generated values")
        rows[case] = dict(fresh_ms=median(_one(port, count, None)[1]["total_ms"] for _ in range(repeats)))
        for strategy in ("reuse", "auto", "recompute"):
            trials = [_trial(port, count, strategy, expected) for _ in range(repeats)]
            entry = {key: median(row[key] for row in trials) for key in trials[0]}
            entry["peak_bytes"] = (None if tracemalloc.is_tracing() else
                                   _trial(port, count, strategy, expected, measure_memory=True)["peak_bytes"])
            rows[case][strategy] = entry
    return dict(python=platform.python_version(), package=__version__, sites=count, repeats=repeats, medians=rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sites", type=int, default=128)
    parser.add_argument("--repeats", type=int, default=3)
    options = parser.parse_args()
    print(json.dumps(measure(options.sites, options.repeats), indent=2))
