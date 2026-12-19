"""Accuracy metrics, baseline comparison and compiler discovery without IDA."""

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from benchmarks import accuracy, compiler_matrix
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
)


def _arg(value, *candidates):
    return ArgumentResult(
        0, value, Concrete(123), trace=ArgumentTrace(candidates=tuple(Candidate(c) for c in candidates))
    )


def test_score_raw_values_and_candidate_coverage_per_expected_value():
    expected = {"good": (1,), "wrong": (2,), "unknown": (3, 4), "symbolic": (5,), "missing": (6,)}
    observed = {
        "good": _arg(MemoryRef(0xA0, Concrete(1)), Concrete(1)),
        "wrong": _arg(Concrete(77), Concrete(77)),
        "unknown": _arg(
            MemoryRef(0xA1, Unknown(UnknownReason.DIVERGENT_PATHS)),
            Concrete(3),
            MemoryRef(0xB0, Concrete(3)),
            Concrete(4),
            Concrete(19),
        ),
        "symbolic": _arg(Symbolic("arg1")),
    }
    result = evaluate(expected, observed)
    assert result["counts"] == {
        "total": 5,
        "concrete": 2,
        "correct": 1,
        "false_concrete": 1,
        "unknown": 1,
        "symbolic": 1,
        "missing": 1,
        "expected_candidates": 6,
        "covered_candidates": 3,
    }
    assert result["metrics"] == {
        "precision": 0.5,
        "resolution_rate": 0.4,
        "false_concrete_rate": 0.2,
        "unknown_rate": 0.4,
        "candidate_coverage": 0.5,
        "regression_count": None,
    }
    assert next(s for s in result["samples"] if s["key"] == "unknown")["reason"] == "DIVERGENT_PATHS"
    assert (
        evaluate(expected, observed, baseline=json.loads(json.dumps(result)))["metrics"]["regression_count"]
        == 0
    )


def test_zero_denominators_and_missing_call_sites_are_explicit():
    assert set(evaluate({}, {})["metrics"].values()) == {None}
    missing = evaluate({"a": (1,)}, {})
    assert missing["metrics"]["precision"] is None
    assert missing["metrics"]["unknown_rate"] == 1
    assert missing["metrics"]["candidate_coverage"] == 0
    assert missing["samples"][0]["status"] == "missing"


@pytest.mark.parametrize(
    "value,expected",
    [
        (1, (1, 2)),
        (1.0, (1,)),
        (True, (1,)),
        (None, (1,)),
        ("1", (1,)),
    ],
)
def test_false_certain_answers_do_not_count_as_correct(value, expected):
    report = evaluate({"a": expected}, {"a": _arg(Concrete(value))})
    assert report["counts"]["false_concrete"] == 1
    assert report["metrics"]["precision"] == 0
    assert evaluate({"a": expected}, {}, baseline=report)["metrics"]["regression_count"] == 1


def test_regressions_are_counted_once_per_key_and_report_all_reasons():
    expected = {"a": (1,), "b": (2, 3), "c": (4,), "d": (5,), "e": (6,)}
    before = {
        "a": _arg(Concrete(1), Concrete(1)),
        "b": _arg(Unknown(UnknownReason.DIVERGENT_PATHS), Concrete(2), Concrete(3)),
        "c": _arg(Concrete(4)),
        "d": _arg(Symbolic("arg0")),
        "e": _arg(Concrete(6)),
    }
    baseline = evaluate(expected, before)
    del expected["c"]
    after = {
        "a": _arg(Concrete(0)),
        "b": _arg(Unknown(UnknownReason.DIVERGENT_PATHS), Concrete(3)),
        "d": _arg(Concrete(5)),
    }
    result = evaluate(expected, after, baseline=baseline)
    assert result["metrics"]["regression_count"] == 4
    assert {r["key"]: set(r["reasons"]) for r in result["regressions"]} == {
        "a": {"lost_candidate", "new_false_concrete", "lost_correct"},
        "b": {"lost_candidate"},
        "c": {"removed"},
        "e": {"missing", "lost_correct"},
    }


@pytest.mark.parametrize("bad", [(), (1, 1), (True,), (0.5,), ("4",)])
def test_malformed_oracle_rejected(bad):
    with pytest.raises(ValueError):
        evaluate({"sample": bad}, {})


def test_oracle_drift_extra_keys_and_invalid_baselines_are_rejected():
    expected = {"a": (1,)}
    with pytest.raises(ValueError, match="unexpected"):
        evaluate(expected, {"b": _arg(Concrete(1))})
    with pytest.raises(ValueError, match="key"):
        evaluate({"": (1,)}, {})
    with pytest.raises(ValueError, match="oracle changed"):
        evaluate(expected, {}, baseline=evaluate({"a": (2,)}, {}))
    base = evaluate(expected, {})
    row = base["samples"][0]
    for bad in (
        None,
        {},
        {"samples": []},
        dict(base, schema_version=True),
        dict(base, samples=[]),
        dict(base, counts={"total": 2}, samples=[row, row]),
        dict(base, samples=[None]),
    ):
        if bad is not None:
            with pytest.raises(ValueError):
                evaluate(expected, {}, baseline=bad)
    for invalid in (
        {"key": ""},
        {"expected": []},
        {"expected": [1]},
        {"actual": "0x2"},
        {"candidates": ["0x01"]},
        {"status": "correct"},
        {"status": "other"},
    ):
        with pytest.raises(ValueError):
            evaluate(expected, {}, baseline=dict(base, samples=[dict(row, **invalid)]))


def test_offline_cli_json_repeat_and_baseline_regression(tmp_path, capsys):
    assert accuracy.main(["--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["suite"] == "synthetic" and data["idanalysister"]
    assert data["counts"]["correct"] == 10 and data["counts"]["unknown"] == 1
    assert data["metrics"]["candidate_coverage"] == 1
    assert any(s["actual"] == "0xabcd00001234ffff" for s in data["samples"])
    base = tmp_path / "base.json"
    base.write_text(json.dumps(data), encoding="utf-8-sig")
    args = ["--baseline", str(base), "--fail-on-regression"]
    assert accuracy.main(args) == 0
    assert "regression_count 0" in capsys.readouterr().out
    data["samples"].append(dict(data["samples"][0], key="old_case"))
    data["counts"]["total"] += 1
    base.write_text(json.dumps(data), encoding="utf-8")
    assert accuracy.main(args) == 1
    assert "regression old_case removed" in capsys.readouterr().out


@pytest.mark.parametrize("args", [["--bits", "32"], ["--fail-on-regression"], ["--compiler", "cc"]])
def test_invalid_arguments(args):
    with pytest.raises(SystemExit) as exc:
        accuracy.main(args)
    assert exc.value.code == 2


def test_invalid_baseline_cli(tmp_path):
    base = tmp_path / "report.json"
    for text in ("not json", "null", '{"suite":"compiled"}', '{"suite":"synthetic"}'):
        base.write_text(text, encoding="utf-8")
        with pytest.raises(SystemExit) as exc:
            accuracy.main(["--baseline", str(base)])
        assert exc.value.code == 2


def test_missing_compilers_cannot_shrink_a_matrix(monkeypatch, capsys):
    monkeypatch.setattr(compiler_matrix.Build, "executable", lambda self: None)
    assert accuracy.main(["--suite", "compiled", "--json"]) == 2
    report = json.loads(capsys.readouterr().out)
    assert report["counts"]["missing"] == report["counts"]["total"] == 18 * 12
    assert len(report["configurations"]) == 18
    assert {row["status"] for row in report["configurations"]} == {"no_compiler"}
    assert report["metrics"]["unknown_rate"] == 1
    assert (
        accuracy.main(["--suite", "compiled", "--compiler", "gcc", "--bits", "64", "--profile", "release"]) == 2
    )
    assert "gcc/64/release no_compiler" in capsys.readouterr().out
    with pytest.raises(ValueError):
        compiler_matrix.matrix("unknown")


def test_compiler_selection_flags_and_banner_redaction(monkeypatch):
    build = compiler_matrix.Build("msvc", 32, "debug")
    assert "/Od" in build.flags() and "/Oy-" in build.flags()
    assert "-fno-inline" in compiler_matrix.Build("gcc", 64, "frame").flags()
    assert "-m32" in compiler_matrix.Build("clang", 32, "release").flags()
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: SimpleNamespace(stdout=b"private 1.2.3 text"))
    assert compiler_matrix._compiler_version("cl", "msvc") == "1.2.3"
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: SimpleNamespace(stdout=b"path only"))
    assert compiler_matrix._compiler_version("gcc", "gcc") is None


def test_matrix_build_failures_and_temporary_cleanup(monkeypatch):
    import sys

    monkeypatch.setitem(sys.modules, "idapro", SimpleNamespace(open_database=lambda path, wait: 1))
    build = compiler_matrix.Build("clang", 32, "release")
    directories = []

    def compile_object(command, *, cwd, **kw):
        directories.append(Path(cwd))
        assert command[0] == "compiler"
        assert (Path(cwd) / "callers.c").is_file()
        (Path(cwd) / "callers.obj").write_bytes(b"test")
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(subprocess, "run", compile_object)
    assert compiler_matrix._measure(build, "compiler") == ({}, "load_failed")
    assert directories and not directories[0].exists()
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=1))
    assert compiler_matrix._measure(build, "compiler") == ({}, "compile_failed")
    monkeypatch.setitem(sys.modules, "idapro", None)
    assert compiler_matrix._measure(build, "compiler") == ({}, "no_ida")


def test_multiple_calls_from_same_caller_are_ambiguous():
    call = SimpleNamespace(func_ea=0x100, caller_ea=0x200)
    ex = SimpleNamespace(extract_calls=lambda *a, **k: SimpleNamespace(call_sites=(call, call)))
    truth = {"caller": ((1,),)}
    assert not compiler_matrix.score_calls(ex, 0x100, None, {0x200: "caller"}, truth)
    with pytest.raises(ValueError):
        compiler_matrix.score_calls(ex, 0x100, None, {}, {})
