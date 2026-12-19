"""Offline checks of location, raw object bytes and typed decoding as separate questions."""

import json
from dataclasses import replace

import pytest

from benchmarks import interpretation as bench
from idanalysister import Concrete, MemoryLocation, Symbolic, Unknown, UnknownReason, ValueKind


def _alter(case, **changes):
    report = bench.observe(case)
    path, = report.paths
    return replace(report, paths=(replace(path, **changes),))


def test_offline_measurements_are_reproducible_and_keep_unknowns_separate(capsys):
    assert bench.main(["--fail-on-false-concrete", "--fail-on-regression"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result == bench.run()
    assert result["adapter"] == "simulated-x86-32"
    assert len(result["cases"]) == 14
    for field, known, withheld in (("address", 13, 1), ("bytes", 8, 6), ("typed", 6, 8)):
        assert result["totals"][field] == {
            "known_expected": known,
            "unknown_expected": withheld,
            "correct": known,
            "correct_unknown": withheld,
            "false_concrete": 0,
            "missed": 0,
            "missing": 0,
            "invalid": 0,
        }


def test_overlap_alias_and_contract_sources():
    stack = bench.observe("stack_overlap")
    assert stack.location == MemoryLocation("stack", -4)
    assert [s.data for s in stack.paths[0].spans] == [b"A", b"XY", b"\0"]
    assert [e.kind for e in stack.paths[0].history(1, 2)] == ["store", "store"]
    assert bench.observe("exact_alias").value == Concrete("few", ValueKind.STRING)
    assert bench.observe("possible_alias").paths[0].events[-1].kind == "possible_alias"
    declared = bench.observe("declared_output")
    assert declared.after_call and declared.assumptions == ("declared_call_summary",)
    assert [s.data for s in declared.paths[0].spans] == [b"sun", b"\0"]
    assert bench.observe("unspecified_output").paths[0].spans[0].data is None
    assert bench.observe("unknown_call").paths[0].events[-1].kind == "unknown_call"


def test_known_pointer_and_unknown_content_never_earn_proven():
    cases = bench.run()["cases"]
    for case in ("possible_alias", "unspecified_output", "unknown_call"):
        assert cases[case]["address"]["status"] == "correct"
        for field in ("typed", "bytes"):
            assert cases[case][field]["reason"] == "MUTATED_MEMORY_CONTENT"
        assert cases[case]["evidence"] != "PROVEN"
    assert cases["strict_snapshot"]["typed"]["reason"] == "UNVERIFIED_EVIDENCE"
    assert cases["snapshot"]["assumptions"] == cases["strict_snapshot"]["assumptions"] == [
        "static_memory_snapshot"
    ]
    assert cases["snapshot"]["evidence"] == "ASSUMPTION_BASED"
    assert cases["unresolved_pointer"]["address"]["status"] == "correct_unknown"


def test_length_units_encoding_and_independently_decodable_fields():
    cases = bench.run()["cases"]
    for name in ("string_limit", "byte_count"):
        assert cases[name]["typed"]["reason"] == "BUDGET_EXCEEDED"
        assert cases[name]["truncated"]
    assert cases["element_count"]["bytes"]["observed"] == "410042000000"
    assert cases["element_count"]["typed"]["observed"] == "AB"
    assert cases["byte_count"]["bytes"]["observed"] == "410042"
    assert not cases["invalid_encoding"]["truncated"]
    assert cases["invalid_encoding"]["typed"]["status"] == "correct_unknown"
    assert cases["partial_field"]["bytes"]["reason"] == "MEMORY_READ_FAILED"
    assert cases["partial_field"]["typed"]["observed"] == 0x1234
    assert cases["partial_field"]["evidence"] == "PARTIAL"


@pytest.mark.parametrize("case", ["possible_alias", "declared_output", "unknown_call", "strict_snapshot"])
def test_stale_snapshot_counts_as_two_false_answers_even_with_a_correct_address(case):
    stale = _alter(case, raw_value=Concrete(b"old\0", ValueKind.BYTES), value=Concrete("old", ValueKind.STRING))
    row = bench.measure(bench.REFERENCE[case], stale)
    assert row["address"]["status"] == "correct"
    assert row["bytes"]["status"] == row["typed"]["status"] == "false_concrete"


@pytest.mark.parametrize("case", ["stack_overlap", "unresolved_pointer"])
def test_invented_location_fails_only_the_address_score(case):
    wrong = _alter(case, location=MemoryLocation("absolute", 0xFFFFFFFC))
    row = bench.measure(bench.REFERENCE[case], wrong)
    assert row["address"]["status"] == "false_concrete"
    assert row["bytes"]["status"] == row["typed"]["status"] != "false_concrete"


def test_type_tag_and_payload_class_both_matter():
    wrong_kind = _alter("snapshot", value=Concrete("old", ValueKind.INT))
    assert bench.measure(bench.REFERENCE["snapshot"], wrong_kind)["typed"]["status"] == "false_concrete"
    wrong_type = _alter("partial_field", value=Concrete(True))
    ref = replace(bench.REFERENCE["partial_field"], typed=1)
    assert bench.measure(ref, wrong_type)["typed"]["status"] == "false_concrete"
    invalid = _alter("unknown_call", value=Symbolic("arg0"))
    assert bench.measure(bench.REFERENCE["unknown_call"], invalid)["typed"]["status"] == "invalid"


def test_missing_reports_are_never_treated_as_valid_unknowns(monkeypatch, capsys):
    monkeypatch.setattr(bench, "observe", lambda case: None)
    assert bench.main(["--fail-on-regression"]) == 1
    result = json.loads(capsys.readouterr().out)
    for counts in result["totals"].values():
        assert counts["missing"] == counts["unknown_expected"] + counts["known_expected"] == 14
        assert counts["correct_unknown"] == counts["false_concrete"] == 0


def test_cli_separates_lost_answer_from_false_certainty(monkeypatch, capsys):
    original = bench.observe
    lost = _alter("snapshot", value=Unknown(UnknownReason.MEMORY_READ_FAILED))
    monkeypatch.setattr(bench, "observe", lambda case: lost if case == "snapshot" else original(case))
    assert bench.main(["--fail-on-false-concrete"]) == 0
    assert json.loads(capsys.readouterr().out)["totals"]["typed"]["missed"] == 1
    assert bench.main(["--fail-on-regression"]) == 1
    capsys.readouterr()
    stale = _alter("unknown_call", value=Concrete("old", ValueKind.STRING))
    monkeypatch.setattr(bench, "observe", lambda case: stale if case == "unknown_call" else original(case))
    assert bench.main(["--fail-on-false-concrete"]) == 1
    assert json.loads(capsys.readouterr().out)["totals"]["typed"]["false_concrete"] == 1
    assert bench.main(["--fail-on-regression"]) == 1
