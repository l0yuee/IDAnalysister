"""Fixed corpora, missing data, changes in toolchain and CLI gates."""

import json
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace

import pytest

from benchmarks import accuracy, compiler_matrix
from benchmarks.comparison import read_baseline
from benchmarks.scoring import evaluate
from idanalysister import (
    ArgumentResult,
    ArgumentTrace,
    Candidate,
    Concrete,
    MemoryRef,
    Symbolic,
    Unknown,
    UnknownReason,
    ValueKind,
)

BASELINES = Path(__file__).resolve().parents[2] / "benchmarks" / "baselines"


@pytest.mark.parametrize("suite,n,hits", [("synthetic", 11, 12), ("extended", 13, 14)])
def test_portable_baselines_guard_every_case(suite, n, hits, capsys):
    path = BASELINES / f"{suite}.json"
    assert (
        accuracy.main(
            [
                "--suite",
                suite,
                "--baseline",
                str(path),
                "--fail-on-regression",
                "--fail-on-false-concrete",
                "--json",
            ]
        )
        == 0
    )
    current = json.loads(capsys.readouterr().out)
    baseline = read_baseline(path)
    assert current["samples"] == baseline["samples"]
    assert current["counts"]["total"] == n and current["counts"]["correct"] == n - 1
    assert current["counts"]["expected_candidates"] == current["counts"]["covered_candidates"] == hits
    assert current["metrics"]["regression_count"] == 0
    assert current["unexpected_candidates"] == []
    if suite == "extended":
        rows = {r["key"]: r for r in current["samples"]}
        assert rows["pop/1"]["actual"] == "0x7"
        assert rows["aliases/0"]["actual"] == "0x123abff"
        assert rows["correlated/0"]["candidates"] == ["0x200000001", "0x400000003"]
        assert rows["correlated/0"]["status"] == "unknown"


def test_absent_or_duplicate_fixture_cannot_reduce_the_denominator(monkeypatch, capsys):
    cases = list(accuracy._extended_cases())
    monkeypatch.setattr(accuracy, "_extended_cases", lambda: cases[1:])
    assert accuracy.main(["--suite", "extended", "--json"]) == 2
    counts = json.loads(capsys.readouterr().out)["counts"]
    assert counts["missing"] == 2 and counts["total"] == 13
    monkeypatch.setattr(accuracy, "_extended_cases", lambda: cases + [cases[0]])
    with pytest.raises(ValueError, match="duplicate"):
        accuracy.extended()


def test_spurious_pair_is_a_regression_with_perfect_coverage():
    value = Unknown(UnknownReason.DIVERGENT_PATHS)
    expected = {"pair": (1, 2)}

    def candidate(*values):
        trace = ArgumentTrace(candidates=tuple(Candidate(Concrete(n)) for n in values))
        return ArgumentResult(0, value, value, trace=trace)

    base = evaluate(expected, {"pair": candidate(1, 2)})
    after = evaluate(expected, {"pair": candidate(1, 2, 5)}, baseline=base)
    assert after["metrics"]["candidate_coverage"] == 1
    assert after["unexpected_candidates"] == [{"key": "pair", "values": ["0x5"]}]
    assert after["regressions"][0]["reasons"] == ["new_unexpected_candidate"]


def test_lost_symbolic_relations_are_detected_without_integer_candidates():
    reference = read_baseline(BASELINES / "compiled.json")
    rows = [row for row in reference["samples"] if row["status"] == "symbolic"]
    assert len(rows) == 10 and all(not row["candidates"] for row in rows)
    expected = {row["key"]: tuple(int(n, 16) for n in row["expected"]) for row in rows}
    before = dict(reference, samples=rows, counts={"total": len(rows)})
    value = Unknown(UnknownReason.NO_DEFINITION_FOUND)
    observed = {key: ArgumentResult(0, value, value) for key in expected}
    result = evaluate(expected, observed, baseline=before, require_full_baseline=True)
    assert result["metrics"]["regression_count"] == 10
    assert all(item["reasons"] == ["lost_symbolic"] for item in result["regressions"])


def test_symbolic_to_known_is_an_improvement_and_missing_is_classified_separately():
    symbol = MemoryRef(0x20, Symbolic("input"))
    expected = {"bound": (5,), "absent": (6,)}
    before = evaluate(expected, {key: ArgumentResult(0, symbol, symbol) for key in expected})
    after = evaluate(expected, {"bound": ArgumentResult(0, Concrete(5), Concrete(5))}, baseline=before)
    assert after["regressions"] == [
        {"key": "absent", "before": "symbolic", "after": "missing", "reasons": ["missing"]}
    ]


def test_complete_coverage_is_required_only_for_fixed_suites():
    before = evaluate({"a": (1,)}, {})
    assert not evaluate({"a": (1,), "b": (2,)}, {}, baseline=before)["regressions"]
    with pytest.raises(ValueError, match="incomplete baseline"):
        accuracy.synthetic(baseline=before)


@pytest.mark.parametrize(
    "text",
    [
        '{"x": 1, "x": 2}',
        '{"x": {"y": 1, "y": 2}}',
        "[]",
        '{"x": NaN}',
        '{"x": 1e999}',
        '{"x": -Infinity}',
    ],
)
def test_baseline_loader_rejects_ambiguous_or_nonfinite_json(tmp_path, text):
    path = tmp_path / "report.json"
    path.write_text(text, encoding="utf8")
    with pytest.raises(ValueError):
        read_baseline(path)


def test_invalid_integer_kinds_never_improve_results_and_deep_reads_terminate():
    item = Concrete(1, ValueKind.FLOAT)
    arg = ArgumentResult(0, item, item, trace=ArgumentTrace(candidates=(Candidate(item),)))
    observed = evaluate({"key": (1,)}, {"key": arg})
    assert observed["counts"]["false_concrete"] == 1
    assert not observed["counts"]["covered_candidates"]
    value = Concrete(1)
    for _ in range(65):
        value = MemoryRef(0, value)
    with pytest.raises(ValueError, match="nested"):
        evaluate({"key": (1,)}, {"key": ArgumentResult(0, value, value)})


def test_gate_for_incorrect_constants_works_without_a_baseline(monkeypatch, capsys):
    value = Concrete(8)
    row = evaluate({"k": (7,)}, {"k": ArgumentResult(0, value, value)})
    monkeypatch.setattr(accuracy, "synthetic", lambda **kw: row)
    assert accuracy.main(["--json", "--fail-on-false-concrete"]) == 1
    assert json.loads(capsys.readouterr().out)["counts"]["false_concrete"] == 1
    assert accuracy.main([]) == 0
    assert "false concrete k" in capsys.readouterr().out


def test_compiled_reference_matches_checked_in_c_source_and_all_profiles():
    baseline = read_baseline(BASELINES / "compiled.json")
    assert len(baseline["configurations"]) == 18
    assert len(baseline["samples"]) == baseline["counts"]["total"] == 216
    assert baseline["counts"] == baseline["measured"]["counts"]
    assert baseline["counts"]["false_concrete"] == baseline["counts"]["missing"] == 0
    assert {row["status"] for row in baseline["configurations"]} == {"measured"}
    source = compiler_matrix._SOURCE.read_bytes().replace(b"\r\n", b"\n")
    assert compiler_matrix.hashlib.sha256(source).hexdigest() == baseline["source_sha256"]


@pytest.fixture
def compiler(monkeypatch):
    monkeypatch.setattr(compiler_matrix.Build, "executable", lambda self: "compiler")
    monkeypatch.setattr(compiler_matrix, "_compiler_version", lambda *args: "1.2.3")
    monkeypatch.setattr(compiler_matrix, "_ida_version", lambda: "9.4")
    value = Concrete(17)
    row = {"pass_direct/0": ArgumentResult(0, value, value)}
    monkeypatch.setattr(compiler_matrix, "_measure", lambda *args: (row, "measured"))
    return compiler_matrix.matrix("gcc", 32, "debug")


@pytest.mark.parametrize(
    "invalid", ["build", "flags", "version", "source", "ida", "duplicate", "status", "unknown"]
)
def test_compiled_comparison_rejects_missing_or_incompatible_metadata(compiler, invalid):
    before = deepcopy(compiler)
    config = before["configurations"][0]
    if invalid == "build":
        config["build"] = "gcc/64/release"
    elif invalid == "flags":
        config["flags"] = []
    elif invalid == "version":
        config["compiler_version"] = "1.3.0"
    elif invalid == "source":
        del before["source_sha256"]
    elif invalid == "ida":
        before["ida_version"] = "9.5"
    elif invalid == "duplicate":
        before["configurations"].append(config)
    elif invalid == "status":
        del config["status"]
    else:
        del before["configurations"]
    with pytest.raises(ValueError):
        compiler_matrix.matrix("gcc", 32, "debug", baseline=before)


def test_missing_build_is_a_regression_not_a_smaller_oracle(compiler, monkeypatch):
    monkeypatch.setattr(compiler_matrix, "_measure", lambda *args: ({}, "no_compiler"))
    result = compiler_matrix.matrix("gcc", 32, "debug", baseline=compiler)
    assert result["counts"]["total"] == result["counts"]["missing"] == 12
    assert result["measured"]["counts"]["total"] == 0
    assert result["metrics"]["regression_count"] == 1
    assert result["regressions"][0]["key"] == "gcc/32/debug/pass_direct/0"


def test_forged_build_status_cannot_bypass_toolchain_checks(compiler):
    compiler["configurations"][0].update(status="no_compiler", compiler_version="999.9")
    compiler["ida_version"] = "999.9"
    with pytest.raises(ValueError, match="unmeasured build"):
        compiler_matrix.matrix("gcc", 32, "debug", baseline=compiler)


def test_cancelled_or_ambiguous_observation_does_not_count_twice():
    arg = ArgumentResult(0, Concrete(1), Concrete(1))
    call = SimpleNamespace(func_ea=0x100, caller_ea=0x200, arguments=(arg, arg))
    report = SimpleNamespace(call_sites=[call], cancelled=False)
    ex = SimpleNamespace(extract_calls=lambda *a, **k: report)
    for cancelled in (False, True):
        report.cancelled = cancelled
        assert compiler_matrix.score_calls(ex, 0x100, None, {0x200: "a"}, {"a": ((1,),)}) == {}
        call.arguments = (arg,)


def test_measured_but_missing_arguments_fail_cli(compiler, capsys):
    assert (
        accuracy.main(
            ["--suite", "compiled", "--compiler", "gcc", "--bits", "32", "--profile", "debug", "--json"]
        )
        == 2
    )
    report = json.loads(capsys.readouterr().out)
    assert report["measured"]["counts"]["correct"] == 1 and report["measured"]["counts"]["missing"] == 11
