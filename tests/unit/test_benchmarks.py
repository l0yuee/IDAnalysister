"""Benchmark conformance. No wall-clock thresholds."""

import json
import tracemalloc

import pytest

from benchmarks import run
from idanalysister import ArgumentResult, CallSiteResult, Concrete


def test_nearest_rank_and_batch_throughput():
    samples = [i * 1_000_000 for i in range(100, 0, -1)]
    assert run._statistics(samples, 2) == {
        "mean_ms": 50.5,
        "p50_ms": 50,
        "p95_ms": 95,
        "p99_ms": 99,
        "sites_per_second": pytest.approx(2000 / 50.5),
    }
    assert run._statistics([500_000], 1)["p99_ms"] == 0.5


def test_benchmark_json_covers_all_cases_and_cache_modes(capsys):
    run.main(["--json", "--iterations", "2", "--batch-size", "3"])
    report = json.loads(capsys.readouterr().out)
    assert report["adapter"] == "FakeIdaPort"
    assert report["idanalysister"]
    assert (report["iterations"], report["batch_size"]) == (2, 3)
    rows = report["results"]
    assert len(rows) == 12
    for case in ("single", "branch", "batch"):
        for trace in (True, False):
            by_cache = {r["cache"]: r for r in rows if r["case"] == case and r["trace"] == trace}
            cold, warm = by_cache["cold"], by_cache["warm"]
            assert cold["sites_per_query"] == warm["sites_per_query"] == (3 if case == "batch" else 1)
            assert cold["decodes_per_query"] > warm["decodes_per_query"]
            assert 0 <= cold["instruction_hit_rate"] < warm["instruction_hit_rate"] == 1
            assert cold["instruction_lookups"] > 0
            if not tracemalloc.is_tracing():
                assert warm["peak_python_bytes"] > 0
            if case == "batch":
                assert cold["xref_lookups_per_query"] == 1
                assert warm["xref_lookups_per_query"] == 0


def test_memory_probe_preserves_external_tracer():
    owned = not tracemalloc.is_tracing()
    if owned:
        tracemalloc.start()
    try:
        row = run._measure("single", "warm", False, 1, 1)
        assert row["peak_python_bytes"] is None and tracemalloc.is_tracing()
    finally:
        if owned:
            tracemalloc.stop()


def test_table_handles_single_sample_and_single_site_batch(capsys):
    run.main(["--iterations", "1", "--batch-size", "1"])
    lines = capsys.readouterr().out.splitlines()
    assert "FakeIdaPort" in lines[0]
    assert "p99_ms" in lines[1]
    assert len(lines[2:]) == 12


def test_cannot_mislabel_an_unrelated_installation(monkeypatch):
    monkeypatch.setattr(run.idanalysister, "__file__", __file__)
    with pytest.raises(RuntimeError, match="checkout"):
        run.benchmark(1, 1)


def test_incorrect_extraction_fails_benchmark():
    bad = ArgumentResult(0, Concrete(7), Concrete(7))
    site = CallSiteResult(123, run.TARGET, (bad,))
    with pytest.raises(RuntimeError, match="expected 1"):
        run._check("single", (123,), False, site)


@pytest.mark.parametrize("args", [["--iterations", "0"], ["--batch-size", "-3"]])
def test_cli_rejects_nonpositive_counts(args):
    with pytest.raises(SystemExit) as exc:
        run.main(args)
    assert exc.value.code == 2
