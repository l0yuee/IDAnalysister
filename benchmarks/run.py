"""Time synthetic call-site extraction. Run with python -m benchmarks.run."""

import argparse
import json
import platform
import sys
import tomllib
import tracemalloc
from pathlib import Path
from time import perf_counter_ns

if __name__ == "__main__":
    # Always measure this checkout even if another version is installed.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import idanalysister
from idanalysister import (
    MS_X64,
    CallSiteResult,
    Concrete,
    ExtractionReport,
    ParamExtractor,
    Unknown,
    UnknownReason,
    ValueKind,
)
from idanalysister.adapters.fake_port import FakeIdaPort
from idanalysister.core.ida_types import BasicBlockInfo
from idanalysister.core.insn_model import Instruction, Operand, OperandKind

if __package__:
    from .comparison import CONFIGURATIONS, compare, read_baseline, runtime
else:
    from comparison import CONFIGURATIONS, compare, read_baseline, runtime

CALLER = 0x401000
TARGET = 0x601000


class CountingPort(FakeIdaPort):
    """Count calls reaching the adapter without changing the cache."""

    decodes = 0
    xrefs = 0

    def decode_at(self, ea):
        self.decodes += 1
        return super().decode_at(ea)

    def code_refs_to(self, ea):
        self.xrefs += 1
        return super().code_refs_to(ea)


def _mov(ea: int, value: int) -> Instruction:
    ecx = Operand(OperandKind.REG, 0, reg=FakeIdaPort.DEFAULT_REGISTERS["ecx"], dtype_size=4)
    imm = Operand(OperandKind.IMMEDIATE, 1, imm_value=value, dtype_size=4)
    return Instruction(ea, "mov", 1, 5, (ecx, imm), (True, False), (False, True))


def _transfer(ea: int, mnem: str, target: int) -> Instruction:
    operand = Operand(OperandKind.NEAR, 0, addr=target, dtype_size=8)
    size = 5 if mnem == "call" or not -128 <= target - (ea + 2) <= 127 else 2
    return Instruction(ea, mnem, 2, size, (operand,), (False,), (True,), is_control_transfer=True)


def _fixture(case: str, batch_size: int) -> tuple[CountingPort, tuple[int, ...]]:
    port = CountingPort(pointer_size=8)
    port.set_function(TARGET, TARGET + 1)
    if case == "branch":
        # A diamond where the two definitions of ECX disagree.
        start, left, right, call = CALLER, CALLER + 2, CALLER + 9, CALLER + 14
        port.add_instructions(
            [
                _transfer(start, "jne", right),
                _mov(left, 1),
                _transfer(left + 5, "jmp", call),
                _mov(right, 2),
                _transfer(call, "call", TARGET),
            ]
        )
        port.set_function(
            start,
            call + 5,
            (
                BasicBlockInfo(start, left, (left, right), ()),
                BasicBlockInfo(left, right, (call,), (start,)),
                BasicBlockInfo(right, call, (call,), (start,)),
                BasicBlockInfo(call, call + 5, (), (left, right)),
            ),
        )
        return port, (call,)

    count = batch_size if case == "batch" else 1
    calls = tuple(CALLER + 10 * i + 5 for i in range(count))
    for value, call in enumerate(calls, 1):
        port.add_instructions([_mov(call - 5, value), _transfer(call, "call", TARGET)])
    end = calls[-1] + 5
    port.set_function(CALLER, end, (BasicBlockInfo(CALLER, end, (), ()),))
    return port, calls


def _integer(value):
    if type(value) is Concrete and value.kind is ValueKind.INT and type(value.value) is int:
        return value.value
    return None


def _check(case: str, calls: tuple[int, ...], trace: bool, result: CallSiteResult | ExtractionReport):
    # Explicit checks also protect benchmark runs under python -O.
    sites = result.call_sites if isinstance(result, ExtractionReport) else (result,)
    if isinstance(result, ExtractionReport) and result.cancelled:
        raise RuntimeError(f"{case}: incomplete extraction")
    if any(type(site.call_ea) is not int for site in sites) or tuple(site.call_ea for site in sites) != calls:
        raise RuntimeError(f"{case}: unexpected call sites")
    for i, site in enumerate(sites, 1):
        arg = site.argument(0)
        if (
            type(site.func_ea) is not int
            or site.func_ea != TARGET
            or arg is None
            or type(arg.index) is not int
            or len(site.arguments) != 1
        ):
            raise RuntimeError(f"{case}: unexpected target or missing argument")
        if (arg.trace is not None) != trace:
            raise RuntimeError(f"{case}: unexpected tracing mode")
        raw = arg.raw_value
        if case == "branch":
            if not isinstance(raw, Unknown) or raw.reason != UnknownReason.DIVERGENT_PATHS:
                raise RuntimeError("branch: expected conflicting definitions")
            if trace and (
                not arg.is_complete
                or len(arg.candidates) != 2
                or {_integer(c.value) for c in arg.candidates} != {1, 2}
            ):
                raise RuntimeError("branch: incorrect candidates")
        elif _integer(raw) != i:
            raise RuntimeError(f"{case}: expected {i}, got {raw!r}")
        if trace and not any(step.kind == "definition" for step in arg.evidence):
            raise RuntimeError(f"{case}: missing definition evidence")


def _statistics(samples_ns: list[int], sites: int) -> dict:
    ordered = sorted(samples_ns)
    n = len(ordered)
    elapsed = sum(ordered)
    if not elapsed:
        raise RuntimeError("The timer did not advance")
    return {
        "mean_ms": elapsed / n / 1e6,
        # Nearest rank, including when n is smaller than 100.
        **{f"p{p}_ms": ordered[(p * n - 1) // 100] / 1e6 for p in (50, 95, 99)},
        "sites_per_second": n * sites * 1e9 / elapsed,
    }


def _profile(extractor, port, query, check) -> dict:
    """One untimed query. Do not perturb a profiler that already owns tracemalloc."""
    lookups = 0
    before = port.decodes
    get = extractor.cache.get

    def count(ea):
        nonlocal lookups
        lookups += 1
        return get(ea)

    own_trace = not tracemalloc.is_tracing()
    extractor.cache.get = count
    try:
        if own_trace:
            tracemalloc.start()
        result = query()
        peak = tracemalloc.get_traced_memory()[1] if own_trace else None
    finally:
        del extractor.cache.get
        if own_trace:
            tracemalloc.stop()
    check(result)
    misses = port.decodes - before
    return {
        "instruction_lookups": lookups,
        "instruction_hit_rate": (lookups - misses) / lookups if lookups else None,
        "peak_python_bytes": peak,
    }


def _measure(case: str, cache: str, trace: bool, iterations: int, batch_size: int) -> dict:
    port, calls = _fixture(case, batch_size)
    extractor = ParamExtractor(port=port)

    def query():
        if case == "batch":
            return extractor.extract_calls(TARGET, convention=MS_X64, num_args=1, trace=trace)
        return extractor.extract_call(calls[0], convention=MS_X64, num_args=1, trace=trace)

    _check(case, calls, trace, query())  # unmeasured warm-up and correctness check
    port.decodes = port.xrefs = 0
    samples = []
    for _ in range(iterations):
        if cache == "cold":
            extractor.close()
            extractor = ParamExtractor(port=port)
        start = perf_counter_ns()
        result = query()
        samples.append(perf_counter_ns() - start)
        _check(case, calls, trace, result)
        del result
    row = {
        "case": case,
        "cache": cache,
        "trace": trace,
        "sites_per_query": len(calls),
        **_statistics(samples, len(calls)),
        "decodes_per_query": port.decodes / iterations,
        "xref_lookups_per_query": port.xrefs / iterations,
    }
    if cache == "cold":
        extractor.close()
        extractor = ParamExtractor(port=port)
    with extractor:
        row.update(_profile(extractor, port, query, lambda result: _check(case, calls, trace, result)))
    return row


def benchmark(iterations: int = 100, batch_size: int = 32) -> dict:
    if any(type(number) is not int or number < 1 for number in (iterations, batch_size)):
        raise ValueError("iterations and batch size must be positive")
    project = Path(__file__).resolve().parents[1] / "pyproject.toml"
    if Path(idanalysister.__file__).resolve().parent != (project.parent / "src" / "idanalysister").resolve():
        raise RuntimeError(
            "Benchmark requires this checkout. Use python -m benchmarks.run from the repository root."
        )
    return {
        "schema_version": 1,
        "suite": "performance",
        "workload": "calls-v1",
        "runtime": runtime(),
        "idanalysister": tomllib.loads(project.read_text(encoding="utf-8"))["project"]["version"],
        "adapter": "FakeIdaPort",
        "python": platform.python_version(),
        "system": platform.system(),
        "iterations": iterations,
        "batch_size": batch_size,
        "results": [
            _measure(case, cache, trace, iterations, batch_size) for case, cache, trace in CONFIGURATIONS
        ],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iterations", type=int, default=100, help="timed queries per case (default 100)")
    parser.add_argument("--batch-size", type=int, default=32, help="sites per batch query (default 32)")
    parser.add_argument("--json", action="store_true", help="print JSON instead of a table")
    parser.add_argument("--baseline", type=Path, help="performance report from a comparable environment")
    parser.add_argument("--max-slowdown-pct", type=float, help="maximum P95 increase vs baseline (default 20)")
    parser.add_argument(
        "--fail-on-regression", action="store_true", help="exit 1 if a relative limit is exceeded"
    )
    parser.add_argument("--max-p95-ms", type=float, help="exit 1 if any row exceeds this absolute P95 in ms")
    args = parser.parse_args(argv)
    if args.iterations < 1 or args.batch_size < 1:
        parser.error("iterations and batch size must be positive")
    if not args.baseline and (args.max_slowdown_pct is not None or args.fail_on_regression):
        parser.error("--max-slowdown-pct and --fail-on-regression require --baseline")
    try:
        baseline = read_baseline(args.baseline) if args.baseline else None
        report = benchmark(args.iterations, args.batch_size)
        if baseline is not None or args.max_p95_ms is not None:
            report["comparison"] = compare(
                report,
                baseline,
                max_slowdown_pct=20 if args.max_slowdown_pct is None else args.max_slowdown_pct,
                max_p95_ms=args.max_p95_ms,
            )
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    if args.json:
        print(json.dumps(report, indent=2, allow_nan=False))
    else:
        _show(report)
    delta = report.get("comparison", {})
    if delta.get("over_budget_count") or (args.fail_on_regression and delta["regression_count"]):
        return 1
    return 0


def _show(report):
    print(
        (
            "IDAnalysister {idanalysister} / {adapter} / Python {python} / {system} / "
            "{iterations} queries per row / batch size {batch_size}"
        ).format(**report)
    )
    print(
        "case   cache trace  mean_ms   p50_ms   p95_ms   p99_ms    sites/s  decodes   xrefs     hits  peak_bytes"
    )
    for row in report["results"]:
        print(
            (
                "{case:6} {cache:5} {trace!s:5} {mean_ms:8.4f} {p50_ms:8.4f} {p95_ms:8.4f}"
                " {p99_ms:8.4f} {sites_per_second:10.1f} {decodes_per_query:8.2f}"
                " {xref_lookups_per_query:7.2f}"
            ).format(**row),
            f"{row['instruction_hit_rate']:8.1%}" if row["instruction_hit_rate"] is not None else "     n/a",
            f"{row['peak_python_bytes']:11}" if row["peak_python_bytes"] is not None else "        n/a",
        )
    if delta := report.get("comparison"):
        print("P95 regressions", delta["regression_count"], "over budget", delta["over_budget_count"])
        for row in delta["rows"]:
            if row["regressed"] or row["over_budget"]:
                change = row["change_pct"]
                print(
                    row["case"],
                    row["cache"],
                    "trace",
                    row["trace"],
                    "p95_ms",
                    row["p95_ms"],
                    "change_pct",
                    f"{change:+.3f}" if change is not None else "n/a",
                    "regression" if row["regressed"] else "",
                    "over budget" if row["over_budget"] else "",
                )


if __name__ == "__main__":
    raise SystemExit(main())
