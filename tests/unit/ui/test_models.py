"""Offline tests for IDA's visible rows, diagnostics and parameter options."""

import json

import pytest

from idanalysister import (
    AggregateValue,
    ArgumentAccess,
    ArgumentResult,
    ArgumentTrace,
    ArgumentTrackingResult,
    CallRelation,
    CallSiteResult,
    Candidate,
    Concrete,
    DataType,
    EngineComparison,
    EntrySlot,
    EvidenceStep,
    ExtractionReport,
    FunctionSummary,
    MemoryRef,
    OriginPath,
    OriginResult,
    OriginStep,
    Symbolic,
    TrackedLocation,
    Unknown,
    UnknownReason,
    ValueKind,
    ValueRelation,
)
from idanalysister.api.results import BatchFailure, BatchReport
from idanalysister.core.values import MutatedRegion
from idanalysister.ui import models


def test_target_input_is_hexadecimal_ordered_and_unique():
    assert models.targets("1000, 0x2000,1000, 0") == (4096, 8192, 0)
    assert models.address(0) == "0x0"
    assert models.address(None) == ""


@pytest.mark.parametrize("bad", ["", "0x", "-1", "1000,", "1000;2000", "ffffffffffffffff", "10000000000000000"])
def test_invalid_targets(bad):
    with pytest.raises(ValueError, match="hexadecimal"):
        models.targets(bad)


@pytest.mark.parametrize(
    "bad", ["1:bogus", "-1:int", "2:hex", "0:int,0:wide_string", "0x0:int", "0:", "0:int,"]
)
def test_invalid_types(bad):
    with pytest.raises(ValueError):
        models.types(bad, 2)


def test_type_presets():
    result = models.types("0:c_string, 1:wide_string,2:int, 3:hex", None)
    assert [t.index for t in result.values()] == list(range(4))
    assert [t.type_name for t in result.values()] == ["c_string", "wide_string", "integer", "integer"]


@pytest.mark.parametrize("width", [8, 16, 32, 64, 128])
def test_integer_type_shortcuts_use_bits(width):
    signed, unsigned = models.types(f"0:i{width}, 1:u{width}", 2).values()
    assert signed.postprocessors.steps[0].data_type == DataType.integer(width // 8, signed=True)
    assert unsigned.postprocessors.steps[0].data_type == DataType.integer(width // 8)


def test_typed_shortcuts_keep_the_length_reference_and_named_type():
    result = models.types("0:buffer@6, 1:f32, 2:f64, 3:utf8, 4:utf16, 5:utf32, 6:named= ns::Size ", None)
    assert [spec.index for spec in result.values()] == list(range(7))
    assert [spec.postprocessors.steps[0].data_type for spec in result.values()] == [
        DataType.buffer(6),
        DataType.floating(4),
        DataType.floating(8),
        DataType.string("utf-8"),
        DataType.string("utf-16-le"),
        DataType.string("utf-32-le"),
        DataType.named("ns::Size"),
    ]


@pytest.mark.parametrize(
    "bad",
    ["buffer@", "buffer@0", "buffer@2", "buffer@-1", "buffer@0x1", "named=  ", "i24", "f16", "utf64"],
)
def test_reject_invalid_typed_shortcuts(bad):
    with pytest.raises(ValueError):
        models.types(f"0:{bad}", 2)


def test_one_row_per_argument_even_with_missing_callers_and_zero_arguments():
    missing = Unknown(UnknownReason.MEMORY_READ_FAILED, "bad\naddress")
    arg = ArgumentResult(0, MemoryRef(0, missing), missing)
    arg1 = ArgumentResult(1, Concrete(34), Concrete("hello"), type_name="c_string")
    sites = (
        CallSiteResult(1, 42, ()),
        CallSiteResult(2, 42, (arg, arg1), 0),
        CallSiteResult(3, 42, (arg,)),
        CallSiteResult(4, 42, ()),
    )
    report = BatchReport((ExtractionReport(42, sites),))
    rows = models.SiteRows(report)
    assert len(rows) == 5
    assert [rows.at(n)[0].call_ea for n in range(len(rows))] == [1, 2, 2, 3, 4]
    assert rows.cells(2, models.address) == [
        "0x2",
        "0x0",
        "0x2a",
        "partially resolved",
        "arg1 (c_string)",
        "0x22",
        "'hello'",
    ]
    assert rows.cells(1, models.address)[5] == "[0x0] → MEMORY_READ_FAILED (bad address)"
    assert rows.cells(4, models.address)[-3:] == ["—", "", ""]
    for n in (-1, 5):
        with pytest.raises(IndexError):
            rows.at(n)
    assert "MEMORY_READ_FAILED · 2" in models.summary(report)
    assert "arg1='hello'" in models.comment(sites[1])


def test_render_values_never_pass_malformed_codepoints_or_arbitrary_objects_to_ida():
    class Bad:
        def __repr__(self):
            raise AssertionError("unexpected object representation")

    assert models.display(Concrete(Bad())) == "Bad"
    malformed = AggregateValue("array", ((0, Concrete(Bad())),))
    assert models.display(Concrete(malformed, ValueKind.AGGREGATE)) == "Invalid aggregate"
    assert models.display(MutatedRegion("p", "add")) == "Mutated: p (add)"
    assert models.clean("\x01hello\ud800\n") == " hello  "
    assert models.clean("abcdef", 3) == "abc…"


def test_aggregate_cells_preserve_unicode_and_bound_long_or_invalid_payloads():
    nested = AggregateValue("array", ((0, Concrete(-0.0, ValueKind.FLOAT)), (1, Concrete(b"\x01"))))
    record = AggregateValue(
        "struct", (("类型", Concrete("测试\n\x01")), ("values", Concrete(nested, ValueKind.AGGREGATE)))
    )
    text = models.display(Concrete(record, ValueKind.AGGREGATE))
    assert json.loads(text) == record.to_dict()
    assert "测试" in text and "-0.0" in text and "\n" not in text and "\x01" not in text
    long = AggregateValue("array", ((0, Concrete("a" * 2048)),))
    truncated = models.display(Concrete(long, ValueKind.AGGREGATE))
    assert truncated.endswith("…") and len(truncated) == 2049
    invalid = AggregateValue("array", ((0, Concrete(float("inf"), ValueKind.FLOAT)),))
    assert models.display(Concrete(invalid, ValueKind.AGGREGATE)) == "Invalid aggregate"


def test_comparison_evidence_without_a_trace_preserves_both_engine_inputs():
    comparison = EngineComparison(MemoryRef(0x4000, Concrete(5)), Concrete(7))
    conflict = Unknown(UnknownReason.ENGINE_CONFLICT)
    arg = ArgumentResult(0, conflict, conflict, comparison=comparison)
    site = CallSiteResult(40, 80, (arg,))
    assert list(models.evidence(site, arg))[-3:] == [
        models.Detail(40, "Comparison", "conflict"),
        models.Detail(40, "Instructions", "[0x4000] → 0x5"),
        models.Detail(40, "Hex-Rays", "0x7"),
    ]


def test_evidence_rows_include_alternatives_assumptions_branch_and_data_address():
    trace = ArgumentTrace(
        (EvidenceStep("path", ea=10, detail="branch"), EvidenceStep("load", ea=20, address=0, width=4)),
        ("static",),
        (Candidate(Concrete(5), (1, 2)), Candidate(Symbolic("arg2"))),
        truncated=True,
    )
    arg = ArgumentResult(1, Unknown(UnknownReason.DIVERGENT_PATHS), Concrete("result"), trace=trace)
    site = CallSiteResult(40, 80, (arg,))
    rows = list(models.evidence(site, arg))
    assert "2 alternatives" in models.SiteRows(ExtractionReport(80, (site,))).cells(0, models.address)[4]
    assert [row.ea for row in rows if row.kind == "Candidate 1"] == [1, 2]
    assert models.Detail(None, "Candidate 2", "arg2") in rows
    assert models.Detail(None, "Assumption", "static") in rows
    assert models.Detail(10, "path", "branch") in rows
    assert models.Detail(20, "load", " (4 B)") in rows
    assert models.Detail(0, "Address", "0x0") in rows
    assert any("DIVERGENT_PATHS" in row.text for row in rows)
    assert any("truncated: True" in row.text for row in rows)
    branches = list(models.evidence(site, arg, branches_only=True))
    assert models.Detail(10, "path", "branch") in branches
    assert "load" not in {row.kind for row in branches}


def test_tracking_rows_show_subregisters_stack_accesses_and_conditional_last_use():
    low = TrackedLocation(Symbolic("arg0"), 1, reg=0, bit_offset=8)
    stack = TrackedLocation(Symbolic("arg0 + 1"), 4, space="stack", stack_offset=-4, is_original=False)
    result = ArgumentTrackingResult(
        1,
        0,
        10,
        EntrySlot(0, None, 4, 1),
        Concrete(0),
        live_locations=(low,),
        derived_values=(stack,),
        definitions=(ArgumentAccess(2, "mov", low, "write"),),
        uses=(ArgumentAccess(3, "add", low, "read"),),
        last_uses=(3,),
    )
    rows = list(models.tracking(result, lambda _: "eax"))
    assert models.Detail(10, "Copy", "eax bits 8..15 = arg0") in rows
    assert models.Detail(10, "Derived", "stack-0x4 (4 B) = arg0 + 1") in rows
    assert rows[-1].kind == "Possible last use"
    assert [r.kind for r in rows] == [
        "Entry",
        "Before cursor",
        "Incomplete",
        "Copy",
        "Derived",
        "write",
        "read",
        "Possible last use",
    ]
    bad = Unknown(UnknownReason.BUDGET_EXCEEDED)
    failed = ArgumentTrackingResult(1, 0, 10, None, bad, failure=bad)
    assert list(models.tracking(failed, str)) == [models.Detail(10, "Failed", "BUDGET_EXCEEDED")]


def test_cancelled_summary_includes_errors():
    failed = tuple(BatchFailure(i, "missing convention") for i in range(9))
    summary = models.summary(BatchReport((), failed, cancelled=True))
    assert "Failed targets · 9" in summary and "0x0 · missing convention" in summary
    assert "Cancelled" in summary and "Export" in summary


def test_function_summary_distinguishes_missing_slots_effects_and_calls():
    missing = Unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "no prototype")
    first = ValueRelation(Symbolic("arg0"), 2, arg_index=0)
    result = FunctionSummary(
        10,
        (EntrySlot(0, 1, None, 2), None, EntrySlot(2, None, 8, 4)),
        (
            CallRelation(12, 20, (ValueRelation(Concrete(5), 4), first)),
            CallRelation(13, None, (), failure=missing),
        ),
        first,
        return_sites=(14, 18),
        modified_arguments=(2,),
        unknown_effects=True,
    )
    rows = list(models.function_summary(result, lambda reg, size: {(1, 2): "cx"}[reg, size]))
    assert [r.text for r in rows if r.kind == "Entry"] == [
        "arg0 in cx (2 B)",
        "arg1 · unknown location",
        "arg2 in SP+0x8 (4 B)",
    ]
    assert [r.ea for r in rows if r.kind == "Exit"] == [14, 18]
    assert models.Detail(12, "Forward", "entry arg0 → target arg1") in rows
    assert models.Detail(12, "Target arg0", "0x5") in rows
    assert models.Detail(20, "Target", "0x14") in rows
    assert models.Detail(10, "Observed write", "To or through arg2") in rows
    assert any(r.kind == "Effects" for r in rows)
    assert models.Detail(13, "Unavailable", models.display(missing)) in rows
    failed = FunctionSummary(10, (), (), first, failure=missing, layout_failure=missing)
    assert [r.kind for r in models.function_summary(failed, None)] == ["Failed", "Layout"]


def test_origin_rows_show_each_source_and_keep_incomplete_values_visible():
    failure = Unknown(UnknownReason.LOOP_NON_CONVERGENT)
    start = OriginStep(10, 8, 20, 0, Symbolic("ret(0x9)"), 0)
    bound = OriginStep(9, 8, 30, None, Symbolic("arg0"), 1, tail_call=True)
    source = OriginStep(9, 8, 30, 0, Concrete(42), 1, tail_call=True)
    one = OriginPath(Concrete(42), (start, bound, source))
    two = OriginPath(failure, (start, OriginStep(14, None, None, 0, failure, 1)))
    result = OriginResult(10, 0, failure, (one, two), complete=False, truncated=False)
    rows = list(models.origins(result))
    assert rows[0] == models.Detail(10, "Argument 0", "LOOP_NON_CONVERGENT")
    assert "Incomplete" in rows[1].text
    assert models.Detail(9, "Path 1", "0x2a") in rows
    assert models.Detail(9, "Path 1 · depth 1", "tail jump 0x8 → 0x1e · return = arg0") in rows
    assert models.Detail(14, "Path 2", "LOOP_NON_CONVERGENT") in rows
    empty = OriginResult(10, None, failure, (), complete=False, truncated=False)
    assert [row.kind for row in models.origins(empty)] == ["Return", "Coverage"]


def test_overview_compacts_multiple_arguments_and_preserves_sparse_indices():
    unknown = Unknown(UnknownReason.DIVERGENT_PATHS)
    alternatives = ArgumentTrace((), (), (Candidate(Concrete(3)), Candidate(Concrete(8))), is_complete=True)
    args = (
        ArgumentResult(0, unknown, unknown, trace=alternatives),
        ArgumentResult(2, Concrete(5), Concrete("x" * 400)),
        ArgumentResult(4, Concrete(9), Concrete(10)),
        ArgumentResult(5, Concrete(0), Concrete(0)),
    )
    report = ExtractionReport(0x400, (CallSiteResult(16, 0x400, args), CallSiteResult(32, 0x400, ())))
    rows = models.OverviewRows(report)
    assert len(rows) == 2
    assert rows.at(0) == (report.call_sites[0], None)
    cells = rows.cells(0, models.address)
    assert cells[:4] == ["0x10", "", "0x400", "partially resolved"]
    assert "alternatives" in cells[5]
    assert cells[6] == cells[8] == "—"
    assert len(cells[7]) == 257 and cells[7].endswith("…")
    assert cells[-1] == "+2"
    assert rows.cells(1, models.address)[3:] == ["empty", "", "—", "—", "—", "—", ""]
    for invalid in (-1, 2):
        with pytest.raises(IndexError):
            rows.at(invalid)


def test_deep_or_cyclic_memory_refs_stop_before_rendering():
    slot = MemoryRef(0x1100, Concrete(10))
    assert models.display(MemoryRef(0x1200, slot)) == "[0x1200] → [0x1100] → 0xa"
    assert models.display(MemoryRef(-1, Concrete(10))) == "Invalid memory reference"
    object.__setattr__(slot, "value", slot)
    assert models.display(slot) == "Invalid memory reference"


def test_review_omits_proven_arguments_and_retains_multi_path_context():
    unknown = Unknown(UnknownReason.DIVERGENT_PATHS)
    candidates = ArgumentTrace((), (), (Candidate(Concrete(3)), Candidate(Concrete(5))), is_complete=True)
    incomplete = ArgumentTrace((), (), (), truncated=True)
    complete = ArgumentTrace((), (), (Candidate(Concrete(2)),), is_complete=True)
    args = (
        ArgumentResult(0, Concrete(2), Concrete(2), trace=complete),
        ArgumentResult(1, unknown, unknown, trace=candidates),
        ArgumentResult(2, Concrete(5), Concrete(5), trace=incomplete),
    )
    report = ExtractionReport(42, (CallSiteResult(10, 42, args),))
    review = models.ReviewRows(report)
    assert len(review) == 2
    assert review.cells(0, models.address)[-1] == "2 candidates"
    assert review.cells(1, models.address)[-1] == "Trace truncated"


def test_review_prioritizes_conflicts_and_keeps_order_within_reason():
    conflict = Unknown(UnknownReason.ENGINE_CONFLICT)
    missing = Unknown(UnknownReason.NO_DEFINITION_FOUND)
    trace = ArgumentTrace((), ("static_memory_snapshot",), (Candidate(Concrete(2)),), is_complete=True)
    uncertain = ArgumentResult(0, Concrete(2), Concrete(2), trace=trace)
    issue = ArgumentResult(1, missing, missing)
    compare = EngineComparison(Concrete(42), Concrete(43))
    disagreement = ArgumentResult(2, conflict, conflict, comparison=compare)
    first = CallSiteResult(8, 0xF, (uncertain, issue), 0)
    second = CallSiteResult(9, 0xF, (issue, disagreement))
    report = ExtractionReport(0xF, (first, second))
    rows = models.ReviewRows(report)
    assert len(rows) == 4
    assert rows.at(0) == (second, disagreement, "CONFLICT")
    cells = rows.cells(0, models.address)
    assert cells[:5] == ["0x9", "", "0xf", "arg2", "CONFLICT"]
    assert cells[-1] == "Instructions 0x2a · Hex-Rays 0x2b"
    assert rows.at(1)[:2] == (first, issue)
    assert rows.at(2)[:2] == (second, issue)
    assert rows.cells(3, models.address)[-1] == "static_memory_snapshot"
    assert "1 conflict" in models.OverviewRows(report).cells(1, models.address)[4]
    assert rows.cells(1, models.address)[-1] == "raw"
    for invalid in (-1, 4):
        with pytest.raises(IndexError):
            rows.at(invalid)
