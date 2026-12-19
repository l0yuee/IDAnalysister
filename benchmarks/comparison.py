"""Read baseline data and compare matching runs without rounding gate decisions."""

from __future__ import annotations

import gc
import json
import math
import os
import platform
import sys
import tracemalloc
from fractions import Fraction
from itertools import product
from pathlib import Path

CASES = ("single", "branch", "batch")
CACHES = ("cold", "warm")
CONFIGURATIONS = tuple(product(CASES, CACHES, (False, True)))


def read_baseline(path: Path) -> dict:
    """Reject duplicate fields and non-standard numbers instead of letting a later key win."""

    def unique(items):
        data = dict(items)
        if len(data) != len(items):
            raise ValueError("duplicate baseline field")
        return data

    def invalid(_):
        raise ValueError("non-finite baseline number")

    def number(value):
        result = float(value)
        return result if math.isfinite(result) else invalid(value)

    try:
        result = json.loads(
            path.read_bytes(), object_pairs_hook=unique, parse_float=number, parse_constant=invalid
        )
    except RecursionError as exc:
        raise ValueError("excessively nested baseline") from exc
    if type(result) is not dict:
        raise ValueError("expected a baseline object")
    return result


def runtime() -> dict:
    """Coarse public environment tags. Never collect usernames, hostnames or paths."""
    requested = "" if sys.flags.ignore_environment else os.environ.get("PYTHONMALLOC", "")
    allocators = {
        "default",
        "malloc",
        "pymalloc",
        "mimalloc",
        "debug",
        "malloc_debug",
        "pymalloc_debug",
        "mimalloc_debug",
    }
    return {
        "implementation": platform.python_implementation(),
        "machine": platform.machine().lower(),
        "interpreter_bits": 64 if sys.maxsize > 2**32 else 32,
        "optimization": sys.flags.optimize,
        "dev_mode": sys.flags.dev_mode,
        "allocator_setting": requested if requested in allocators else "other" if requested else "auto",
        "garbage_collection": gc.isenabled(),
        "tracemalloc": tracemalloc.is_tracing(),
        "trace_hook": sys.gettrace() is not None,
        "profile_hook": sys.getprofile() is not None,
    }


def _latency(row: dict, field: str) -> Fraction:
    value = row.get(field)
    if type(value) not in (int, float) or not 1e-6 <= value <= 1e12:
        raise ValueError(f"invalid latency {field}")
    # Compare decimal milliseconds exactly as serialized. Rounding the printed
    # percentage first would turn some small regressions into passes.
    return Fraction(str(value))


def _rows(report: dict) -> dict[tuple, dict]:
    if type(report.get("results")) is not list:
        raise ValueError("missing performance results")
    by_key = {}
    for row in report["results"]:
        if type(row) is not dict or type(row.get("trace")) is not bool:
            raise ValueError("invalid performance row")
        key = row.get("case"), row.get("cache"), row["trace"]
        if key not in CONFIGURATIONS or key in by_key:
            raise ValueError("unknown or duplicate performance row")
        count = report["batch_size"] if key[0] == "batch" else 1
        if type(row.get("sites_per_query")) is not int or row["sites_per_query"] != count:
            raise ValueError("inconsistent sites per query")
        if not _latency(row, "p50_ms") <= _latency(row, "p95_ms") <= _latency(row, "p99_ms"):
            raise ValueError("inconsistent latency percentiles")
        by_key[key] = row
    if len(by_key) != len(CONFIGURATIONS):
        raise ValueError("incomplete performance results")
    return by_key


def _check_environment(current: dict, baseline: dict) -> None:
    # A version change in the project itself is the intended comparison.
    for key in (
        "schema_version",
        "suite",
        "workload",
        "adapter",
        "python",
        "system",
        "iterations",
        "batch_size",
        "runtime",
    ):
        old, new = baseline.get(key), current[key]
        if type(old) is not type(new) or old != new:
            raise ValueError(f"incompatible performance baseline ({key})")
        if type(new) is dict and any(type(old[name]) is not type(value) for name, value in new.items()):
            raise ValueError(f"incompatible performance baseline ({key})")


def compare(
    current: dict,
    baseline: dict | None,
    *,
    max_slowdown_pct: float = 20.0,
    max_p95_ms: float | None = None,
) -> dict:
    """Evaluate the relative P95 threshold per row and an optional absolute budget."""
    if type(max_slowdown_pct) not in (int, float) or not 0 <= max_slowdown_pct < math.inf:
        raise ValueError("expected a finite non-negative slowdown percentage")
    if max_p95_ms is not None and (type(max_p95_ms) not in (int, float) or not 0 < max_p95_ms < math.inf):
        raise ValueError("expected a finite positive P95 budget")
    rows = _rows(current)
    if baseline is not None:
        _check_environment(current, baseline)
        previous = _rows(baseline)
    comparisons = []
    regressions = breaches = 0
    for key in CONFIGURATIONS:
        row = rows[key]
        after = _latency(row, "p95_ms")
        before = change = None
        slower = over_budget = False
        if baseline is not None:
            before = _latency(previous[key], "p95_ms")
            change = (after - before) * 100 / before
            slower = change > Fraction(str(max_slowdown_pct))
        if max_p95_ms is not None:
            over_budget = after > Fraction(str(max_p95_ms))
        regressions += slower
        breaches += over_budget
        comparisons.append(
            {
                "case": key[0],
                "cache": key[1],
                "trace": key[2],
                "before_p95_ms": float(before) if before is not None else None,
                "p95_ms": float(after),
                "change_pct": float(change) if change is not None else None,
                "regressed": slower,
                "over_budget": over_budget,
            }
        )
    return {
        "max_slowdown_pct": max_slowdown_pct if baseline is not None else None,
        "max_p95_ms": max_p95_ms,
        "regression_count": regressions if baseline is not None else None,
        "over_budget_count": breaches if max_p95_ms is not None else None,
        "rows": comparisons,
    }
