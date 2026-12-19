"""Time verified single-site queries against the bundled NASM fixtures in idalib."""

from __future__ import annotations

import argparse
import json
import math
import platform
import sys
from contextlib import nullcontext
from pathlib import Path
from time import perf_counter_ns

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from idanalysister import (
    CDECL,
    Concrete,
    ConventionBuilder,
    MemoryRef,
    ParamExtractor,
    __version__,
    check_compatibility,
)


def measure(ea, convention, expected, *, iterations, trace, cache):
    """Exclude setup, teardown and result checking. Always warm up the native library."""
    if type(iterations) is not int or not 1 <= iterations <= 10000 or cache not in ("cold", "warm"):
        raise ValueError("invalid measurement settings")
    times = []
    with ParamExtractor() as shared:
        for iteration in range(iterations + 1):
            session = ParamExtractor() if cache == "cold" else nullcontext(shared)
            with session as extractor:
                start = perf_counter_ns()
                site = extractor.extract_call(ea, convention=convention, num_args=len(expected), trace=trace)
                elapsed = perf_counter_ns() - start
                if len(site.arguments) != len(expected):
                    raise ValueError("unexpected argument count")
                for index, (arg, target) in enumerate(zip(site.arguments, expected, strict=True)):
                    if type(arg.index) is not int or arg.index != index:
                        raise ValueError("unexpected argument order")
                    value = arg.raw_value
                    if isinstance(value, MemoryRef):
                        value = value.value
                    if (
                        type(value) is not Concrete
                        or type(value.value) is not type(target)
                        or value.value != target
                    ):
                        raise ValueError("incorrect raw answer in timed workload")
                if iteration:
                    times.append(elapsed)
    times.sort()
    return {
        "cache": cache,
        "trace": trace,
        "arguments": len(expected),
        "mean_ms": round(sum(times) / iterations / 1e6, 6),
        **{f"p{p}_ms": times[math.ceil(p * iterations / 100) - 1] / 1e6 for p in (50, 95, 99)},
    }


def run(iterations):
    from tests.integration.conftest import open_fixture, transfer_sites

    mixed = (
        ConventionBuilder("mixed_x64")
        .reg(0, "xmm0", size=4, floating=True)
        .reg(1, "xmm1", size=8, floating=True)
        .reg(2, "edi", size=4)
        .build()
    )
    cases = (
        ("probe", "caller_partial_reg", "target_func", CDECL, (0x1122335A,)),
        ("abi64", "fp_caller64", "takes_fp64", mixed, (1.5, -0.5, 42)),
    )
    rows = []
    for fixture, caller, target, convention, expected in cases:
        with open_fixture(fixture):
            runtime = check_compatibility()
            if not runtime.compatible:
                raise RuntimeError("unsupported IDA session")
            (ea,) = transfer_sites(caller, target)
            for cache in ("cold", "warm"):
                for trace in (False, True):
                    row = measure(ea, convention, expected, iterations=iterations, trace=trace, cache=cache)
                    rows.append({"case": caller, "bits": runtime.bits, **row})
    return {
        "schema_version": 1,
        "idanalysister": __version__,
        "adapter": "IdaPortImpl",
        "ida": runtime.ida_version,
        "python": runtime.python_version,
        "system": platform.system(),
        "iterations": iterations,
        "results": rows,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iterations", type=int, default=100)
    parser.add_argument("--max-p95-ms", type=float, default=100.0)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    if not 1 <= args.iterations <= 10000 or not math.isfinite(args.max_p95_ms) or args.max_p95_ms <= 0:
        parser.error("expected 1 to 10000 iterations and a positive finite P95 limit")
    try:
        import pytest
    except ImportError:
        parser.error("install the dev extra for the bundled fixtures")
    try:
        result = run(args.iterations)
    except pytest.skip.Exception as exc:
        parser.error(str(exc))
    except (pytest.fail.Exception, RuntimeError, ValueError, OSError):
        parser.error("fixture initialization or result verification failed")
    rows = result["results"]
    if args.json:
        print(json.dumps(result, indent=2, allow_nan=False))
    else:
        for row in rows:
            print(row["case"], row["cache"], "trace", row["trace"], "P95 ms", row["p95_ms"])
    return int(any(row["p95_ms"] > args.max_p95_ms for row in rows))


if __name__ == "__main__":
    raise SystemExit(main())
