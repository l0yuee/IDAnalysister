"""Deterministic performance gates. No test depends on wall-clock speed."""

from copy import deepcopy
import json
from pathlib import Path

import pytest

from benchmarks import run
from benchmarks.comparison import compare, runtime
from idanalysister import ArgumentResult, CallSiteResult, Concrete, ValueKind


@pytest.fixture
def performance():
    report = run.benchmark(2, 2)
    for row in report["results"]:
        row.update(p50_ms=0.1, p95_ms=0.2, p99_ms=0.3)
    return report


@pytest.mark.parametrize(
    "index,ea,value",
    [
        (False, 42, Concrete(1)),
        (0, 42.0, Concrete(1)),
        (0, 42, Concrete(True)),
        (0, 42, Concrete(1.0)),
        (0, 42, Concrete(1, ValueKind.FLOAT)),
    ],
)
def test_bool_and_float_aliases_cannot_pass_the_timed_query_check(index, ea, value):
    result = CallSiteResult(ea, run.TARGET, (ArgumentResult(index, value, value),))
    with pytest.raises(RuntimeError):
        run._check("single", (42,), False, result)


def test_relative_limit_is_exact_inclusive_and_based_on_stable_keys(performance):
    current = deepcopy(performance)
    current["idanalysister"] = "future"
    current["results"].reverse()
    current["results"][-1]["p95_ms"] = 0.24
    current["results"][0]["p95_ms"] = 0.24000001
    delta = compare(current, performance, max_slowdown_pct=20, max_p95_ms=0.24)
    assert delta["regression_count"] == delta["over_budget_count"] == 1
    first, last = delta["rows"][0], delta["rows"][-1]
    assert first["change_pct"] == 20 and not first["regressed"] and not first["over_budget"]
    assert last["case"] == "batch" and last["cache"] == "warm" and last["trace"]
    assert last["change_pct"] > 20 and last["regressed"] and last["over_budget"]


def test_without_a_baseline_only_an_absolute_budget_is_reported(performance):
    check = compare(performance, None, max_p95_ms=0.19)
    assert check["regression_count"] is None and check["over_budget_count"] == 12
    assert all(row["change_pct"] is None for row in check["rows"])


def test_debug_allocator_and_dev_mode_are_distinct_and_unrecognized_values_are_private(
    performance, monkeypatch
):
    baseline = deepcopy(performance)
    baseline["runtime"]["dev_mode"] = not baseline["runtime"]["dev_mode"]
    with pytest.raises(ValueError, match="runtime"):
        compare(performance, baseline)
    monkeypatch.setenv("PYTHONMALLOC", "private-label")
    assert "private-label" not in json.dumps(runtime())
    baseline = deepcopy(performance)
    baseline["runtime"]["allocator_setting"] = (
        "malloc_debug" if performance["runtime"]["allocator_setting"] == "auto" else "auto"
    )
    with pytest.raises(ValueError, match="runtime"):
        compare(performance, baseline)


@pytest.mark.parametrize(
    "field",
    [
        "python",
        "system",
        "adapter",
        "runtime",
        "iterations",
        "batch_size",
        "workload",
        "schema_version",
        "suite",
    ],
)
def test_incompatible_metadata_is_rejected(performance, field):
    baseline = deepcopy(performance)
    if field == "runtime":
        baseline[field]["optimization"] = False
    elif field == "schema_version":
        baseline[field] = True
    else:
        baseline.pop(field)
    with pytest.raises(ValueError, match="incompatible"):
        compare(performance, baseline)


@pytest.mark.parametrize(
    "change",
    [
        {"case": "other"},
        {"cache": "other"},
        {"trace": 0},
        {"sites_per_query": True},
        {"sites_per_query": 2},
        {"p95_ms": 0.09},
        {"p95_ms": 0.31},
        {"p95_ms": float("nan")},
        {"p95_ms": float("inf")},
        {"p95_ms": -1},
        {"p95_ms": "0.2"},
        {"p50_ms": 0},
        {"p99_ms": True},
    ],
)
def test_invalid_row_is_rejected(performance, change):
    baseline = deepcopy(performance)
    baseline["results"][0].update(change)
    with pytest.raises(ValueError):
        compare(performance, baseline)


@pytest.mark.parametrize("issue", ["duplicate", "missing", "absent", "broken"])
def test_incomplete_or_duplicate_rows_are_rejected(performance, issue):
    baseline = deepcopy(performance)
    rows = baseline["results"]
    if issue == "missing":
        rows.pop()
    elif issue == "duplicate":
        rows[-1] = rows[0]
    elif issue == "broken":
        rows[0] = None
    else:
        del baseline["results"]
    with pytest.raises(ValueError):
        compare(performance, baseline)


def test_cli_emits_reports_before_returning_gate_exit_code(performance, tmp_path, monkeypatch, capsys):
    baseline = tmp_path / "performance.json"
    baseline.write_text(json.dumps(performance), encoding="utf-8-sig")
    cmd = ["--baseline", str(baseline), "--max-slowdown-pct", "5"]
    performance["results"][0]["p95_ms"] = 0.211
    monkeypatch.setattr(run, "benchmark", lambda *args: deepcopy(performance))
    assert run.main(cmd) == 0
    assert "P95 regressions 1" in capsys.readouterr().out
    assert run.main([*cmd, "--json", "--fail-on-regression"]) == 1
    checked = json.loads(capsys.readouterr().out)
    assert checked["comparison"]["regression_count"] == 1
    assert run.main(["--max-p95-ms", "0.21"]) == 1
    assert "over budget 1" in capsys.readouterr().out
    assert run.main([*cmd, "--max-slowdown-pct", "6", "--fail-on-regression"]) == 0


@pytest.mark.parametrize(
    "args",
    [
        ["--fail-on-regression"],
        ["--max-slowdown-pct", "1"],
        ["--max-p95-ms", "inf"],
        ["--max-p95-ms", "nan"],
        ["--max-p95-ms", "0"],
        ["--max-p95-ms", "-1"],
    ],
)
def test_cli_rejects_invalid_thresholds(performance, monkeypatch, args):
    monkeypatch.setattr(run, "benchmark", lambda *a: performance)
    with pytest.raises(SystemExit) as error:
        run.main(args)
    assert error.value.code == 2


@pytest.mark.parametrize("limit", [True, -1, float("nan"), float("inf")])
def test_invalid_relative_threshold(performance, limit):
    with pytest.raises(ValueError):
        compare(performance, performance, max_slowdown_pct=limit)


def test_versioned_performance_reference_is_structurally_comparable():
    path = Path(__file__).resolve().parents[2] / "benchmarks" / "baselines" / "performance.json"
    baseline = json.loads(path.read_bytes())
    assert baseline["iterations"] == 500 and baseline["batch_size"] == 32
    check = compare(baseline, baseline, max_slowdown_pct=0)
    assert check["regression_count"] == 0 and len(check["rows"]) == 12
