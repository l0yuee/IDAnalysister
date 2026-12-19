"""Recount the published v2 observations without IDA, compilers or timing gates."""
import hashlib
from collections import Counter
from itertools import product
from pathlib import Path
from statistics import median

import pytest

from benchmarks import compiler_matrix as matrix, joint
from benchmarks.comparison import compare, read_baseline
from benchmarks.scoring import _baseline, analyst_metrics

BASE = Path(__file__).resolve().parents[2] / "benchmarks" / "baselines"
V2 = BASE / "v2"


@pytest.mark.parametrize("suite,unique,multi,whole,exact,covered", [
    ("compiled", (186, 198), (18, 18), 62, 18, 36),
    ("returns", (196, 198), (18, 18), 71, 18, 36),
    ("holdout", (162, 162), (50, 54), 68, 32, 64),
])
def test_all_builds_and_branch_observations(suite, unique, multi, whole, exact, covered):
    report = read_baseline(V2 / f"{suite}.json")
    assert report["suite"] == suite and report["idanalysister"] == "2.0.0"
    source, truth = ((matrix._HOLDOUT, matrix._HOLDOUT_TRUTH) if suite == "holdout"
                     else (matrix._SOURCE, matrix._TRUTH))
    sha = hashlib.sha256(source.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    builds = [matrix.Build(*v) for v in product(matrix.COMPILERS, matrix.BITS, matrix.PROFILES)]
    configs = matrix._check_baseline(report, builds, sha)
    assert len(configs) == 18
    assert all(row["status"] == "measured" and row["compiler_version"] for row in configs.values())
    assert report["counts"]["total"] == 216
    assert report["counts"]["missing"] == report["counts"]["false_concrete"] == 0
    assert not report["regressions"] and not report["unexpected_candidates"]
    rows = _baseline(report)
    assert {k: set(v.expected) for k, v in rows.items()} == {
        f"{b.key}/{caller}/{i}": set(map(hex, alternatives)) for b in builds
        for caller, args in truth.items() for i, alternatives in enumerate(args)
    }
    metrics = analyst_metrics(report)
    assert metrics == report["analyst"] and not metrics["extra_candidates"]
    for key, pair in (("unique_recovered", unique), ("multiple_exact", multi),
                      ("calls_observed", (72, 72)), ("calls_exact", (whole, 72))):
        assert (metrics[key]["count"], metrics[key]["total"]) == pair

    answers = {f"{b.key}/{name}": values for b in builds for name, values in joint.oracle(suite).items()}
    section = report["joint_paths"]
    assert joint.evaluate(answers, section["samples"], report) == section
    assert section["exact_calls"] == exact and section["covered"] == covered
    assert section["missing"] == section["extra"] == 0 and not section["regressions"]


def test_same_source_and_held_out_results_are_separate():
    old = read_baseline(BASE / "compiled.json")
    default = read_baseline(V2 / "compiled.json")
    refined = read_baseline(V2 / "returns.json")
    holdout = read_baseline(V2 / "holdout.json")
    assert old["source_sha256"] == default["source_sha256"] == refined["source_sha256"]
    assert holdout["source_sha256"] != default["source_sha256"]
    symbolic = {k for k, s in _baseline(old).items() if s.status == "symbolic"}
    original, updated = _baseline(default), _baseline(refined)
    assert len(symbolic) == 10
    assert all(original[k].status == "symbolic" and updated[k].status == "correct" for k in symbolic)
    assert all(original[k] == updated[k] for k in original.keys() - symbolic)


def test_small_query_measurements_have_all_profiles_and_reproducible_comparisons():
    native = read_baseline(V2 / "ida_latency.json")
    assert native["iterations"] == 200 and len(native["results"]) == 8
    assert {(r["bits"], r["cache"], r["trace"]) for r in native["results"]} == set(
        product((32, 64), ("cold", "warm"), (True, False)))
    simulated = read_baseline(V2 / "performance.json")
    comparison = compare(simulated, read_baseline(BASE / "performance.json"),
                         max_slowdown_pct=20, max_p95_ms=100)
    assert comparison == simulated["comparison"]


def test_paired_measurements_retain_both_versions_and_earlier_results():
    data = read_baseline(V2 / "paired.json")
    reference = read_baseline(BASE / "performance.json")
    assert data["iterations"] == reference["iterations"] == 500
    assert data["batch_size"] == reference["batch_size"] == 32
    assert data["order"] == ["v1-v2", "v2-v1", "v1-v2", "v2-v1", "v1-v2"]
    assert len(data["rows"]) == len(reference["results"]) == 12
    for trial, row in zip(data["rows"], reference["results"], strict=True):
        assert all(trial[key] == row[key] for key in ("case", "cache", "trace"))
        assert trial["reference_p95_ms"] == row["p95_ms"]
        assert len(trial["preceding_p95_ms"]) == 2 and all(t > 0 for t in trial["preceding_p95_ms"])
        for phase, version in product(("prior", "final"), ("v1", "v2")):
            quantiles = trial[phase][version]
            p50, p95, p99 = (quantiles[q] for q in ("p50_ms", "p95_ms", "p99_ms"))
            assert len(p50) == len(p95) == len(p99) == 5
            assert all(0 < x <= y <= z for x, y, z in zip(p50, p95, p99, strict=True))
    single = next(row for row in data["rows"]
                  if row["case"] == "single" and row["cache"] == "cold" and not row["trace"])
    # Reproduce the documented observation, without running a wall-clock test.
    assert [median(single["final"][v]["p95_ms"]) for v in ("v1", "v2")] == [0.0280, 0.0355]


def test_scale_reports_include_every_profile_and_a_verified_restart():
    trials = read_baseline(V2 / "scale.json")["trials"]
    assert Counter(t["sites"] for t in trials) == {1000: 3, 10000: 3}
    profiles = {(e, t, c) for e, t in (("raw", False), ("raw", True), ("compare", True))
                for c in ("cold", "warm")}
    for run in trials:
        n = run["sites"]
        assert run["adapter"] == "idalib" and run["ida_version"] and run["auto_analysis_ms"] > 0
        assert run["progress"]["equals_fresh"] is True and run["progress"]["reused_sites"] == n // 2
        assert run["progress"]["checkpoint_bytes"] > 0
        samples = run["measurements"]
        assert len(samples) == 6 and {(r["engine"], r["trace"], r["cache"]) for r in samples} == profiles
        for row in samples:
            assert row["steps"] == n
            assert row["peak_python_bytes"] > 0 and row["cancel_ms"] >= 0
            assert 0 <= row["step_p95_ms"] <= row["max_step_ms"] <= row["total_ms"]
            assert 0 <= row["setup_ms"] <= row["total_ms"]
            assert row["engine_outcomes"] == ({"agreement": n} if row["engine"] == "compare" else {})
