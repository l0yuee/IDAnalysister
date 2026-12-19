"""Offline tests for IDA's visible rows, diagnostics and parameter options."""

import pytest

from idanalysister import (
    ArgumentAccess,
    ArgumentResult,
    ArgumentTrace,
    ArgumentTrackingResult,
    CallSiteResult,
    Candidate,
    Concrete,
    EntrySlot,
    EvidenceStep,
    ExtractionReport,
    MemoryRef,
    Symbolic,
    TrackedLocation,
    Unknown,
    UnknownReason,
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
    assert models.display(MutatedRegion("p", "add")) == "Mutated: p (add)"
    assert models.clean("\x01hello\ud800\n") == " hello  "
    assert models.clean("abcdef", 3) == "abc…"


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
