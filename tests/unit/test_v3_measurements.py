"""Verify v3 source identities and recompute both scores from the published observations."""
import hashlib
from itertools import product
from pathlib import Path

import pytest

from benchmarks import compiler_matrix, joint
from benchmarks.comparison import read_baseline
from benchmarks.scoring import _baseline, analyst_metrics

BASE = Path(__file__).parents[2] / "benchmarks/baselines/v3"


@pytest.mark.parametrize("suite,exact,single,branch", [
    ("compiled", 62, 188, 18), ("returns", 72, 198, 18), ("holdout", 72, 162, 36),
    ("layout", 72, 162, 36), ("warehouse", 70, 160, 36),
])
def test_published_observations_match_the_c_source(suite, exact, single, branch):
    data = read_baseline(BASE / f"{suite}.json")
    source, oracle = compiler_matrix._fixture(suite)
    digest = hashlib.sha256(source.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    assert data["source_sha256"] == digest
    assert data["suite"] == suite and data["idanalysister"] == "3.0.0"
    builds = [compiler_matrix.Build(*row) for row in product(
        compiler_matrix.COMPILERS, compiler_matrix.BITS, compiler_matrix.PROFILES
    )]
    measured = compiler_matrix._check_baseline(data, builds, digest)
    assert len(measured) == 18 and all(row["status"] == "measured" for row in measured.values())
    expected = {f"{b.key}/{name}/{i}": set(map(hex, values)) for b in builds
                for name, args in oracle.items() for i, values in enumerate(args)}
    assert {name: set(row.expected) for name, row in _baseline(data).items()} == expected
    result = analyst_metrics(data)
    assert result == data["analyst"]
    assert data["counts"]["false_concrete"] == data["counts"]["missing"] == result["extra_candidates"] == 0
    assert result["calls_exact"]["total"] == 72 and result["calls_exact"]["count"] == exact
    assert result["unique_recovered"]["count"] == single
    answers = {f"{b.key}/{name}": pairs for b in builds for name, pairs in joint.oracle(suite).items()}
    section = data["joint_paths"]
    assert joint.evaluate(answers, section["samples"], data) == section
    assert section["exact_calls"] == branch and section["covered"] == 2 * branch
    assert sum(v["unverified"] for v in section["samples"].values()) == section["covered"]
    assert section["extra"] == 0 and not section["regressions"] and not data["regressions"]


def test_independent_family_preserves_unknown_outcomes():
    data = read_baseline(BASE / "warehouse.json")
    misses = [s for s in data["samples"] if set(s["expected"]) != set(s["candidates"])]
    assert {s["key"] for s in misses} == {"msvc/32/debug/cartons/1", "msvc/64/debug/cartons/1"}
    assert all(r["status"] == "unknown" for r in misses)
    assert len({read_baseline(f)["source_sha256"] for f in BASE.glob("*.json")}) == 4
