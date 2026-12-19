"""Snapshot queries apply to both single-target and multi-target results."""

from dataclasses import replace

import pytest

from idanalysister import ArgTypeSpec, ParamExtractor
from idanalysister.api.analysis import ReportDiff, ReportStatistics, ValueGroup, site_status, value_kind
from idanalysister.api.results import (
    ArgumentResult,
    BatchFailure,
    BatchReport,
    CallSiteResult,
    ExtractionReport,
)
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.evidence import ArgumentTrace
from idanalysister.core.values import (
    Concrete,
    MemoryRef,
    MutatedRegion,
    Symbolic,
    Unknown,
    ValueKind,
    ValueLattice,
)

from ..conftest import insn, mem_direct

TARGET = 0x402000
FAILED = Unknown(UnknownReason.MEMORY_READ_FAILED, "missing page")
NESTED = MemoryRef(0, MemoryRef(24, FAILED))


def site(ea, *values, caller=None, target=TARGET):
    args = tuple(ArgumentResult(i, value, value) for i, value in enumerate(values))
    return CallSiteResult(ea, target, args, caller_ea=caller)


@pytest.fixture
def report():
    return ExtractionReport(
        TARGET,
        (
            site(0x20, Concrete(10), MemoryRef(3, Concrete(12)), caller=0),
            site(0x30, Symbolic("ret(0xABC)"), caller=0),
            site(0x40, Concrete(10), NESTED, caller=0x35),
            site(0x50, NESTED, FAILED),
            site(0x60),
            site(0x70, MutatedRegion("arg0", "via-index"), Unknown(UnknownReason.DIVERGENT_PATHS)),
        ),
    )


def test_site_statistics_partition_calls_and_count_each_failed_argument(report):
    assert report.statistics() == ReportStatistics(
        total=6,
        fully_resolved=1,
        partially_resolved=3,
        unresolved=1,
        empty=1,
        concrete=3,
        symbolic=2,
        unknown=4,
        reasons={UnknownReason.MEMORY_READ_FAILED: 3, UnknownReason.DIVERGENT_PATHS: 1},
    )
    assert value_kind(NESTED) == "unknown"
    assert value_kind(MemoryRef(0, Symbolic("arg0"))) == "symbolic"
    assert [site_status(s) for s in report.call_sites] == [
        "fully_resolved",
        "partially_resolved",
        "partially_resolved",
        "unresolved",
        "empty",
        "partially_resolved",
    ]
    assert report.filter(status="empty").call_sites == (site(0x60),)
    assert report.filter(status="partially_resolved", kind="symbolic").statistics().total == 2
    assert report.filter(start_ea=0x100).statistics() == ReportStatistics(0, 0, 0, 0, 0, 0, 0, 0, {})


def test_known_is_consistent_with_argument_is_known_and_absent_arguments_are_skipped(report):
    concrete, symbol, mixed, failed, _, mutated = report.call_sites
    assert report.filter_known().call_sites == (concrete, symbol)
    assert report.filter_unknown().call_sites == (mixed, failed, mutated)
    assert report.filter_known(0).call_sites == (concrete, symbol, mixed, mutated)
    assert report.filter_known(1).call_sites == (concrete,)
    assert report.filter_unknown(0).call_sites == (failed,)
    assert report.filter_known(2).call_count == report.filter_unknown(2).call_count == 0
    assert report.filter().call_sites == report.call_sites


def test_group_by_caller_and_half_open_ranges_include_address_zero(report):
    a, b, c, *others = report.call_sites
    assert report.group_by_caller() == {0: (a, b), 0x35: (c,), None: tuple(others)}
    assert report.filter(caller_ea=0, start_ea=0x20, end_ea=0x30).call_sites == (a,)
    assert report.filter(end_ea=0x30).call_sites == (a,)
    assert report.filter(start_ea=0x20, end_ea=0x20).call_sites == ()
    assert report.filter(start_ea=0x30).filter(caller_ea=0).call_sites == (b,)


def test_argument_predicates_cannot_match_different_arguments_in_the_same_call(report):
    _, _, mixed, failed, *rest = report.call_sites
    assert report.filter(arg_index=0, reason="memory_read_failed").call_sites == (failed,)
    assert report.filter(reason=FAILED.reason).call_sites == (mixed, failed)
    assert not report.filter(reason=FAILED.reason, kind="concrete").call_sites
    first = replace(mixed.arguments[0], type_name="int", label="Straße")
    second = replace(mixed.arguments[1], type_name="c_string", label="文件名", source="hexrays_fallback")
    report = ExtractionReport(TARGET, (replace(mixed, arguments=(first, second)),))
    assert not report.filter(type_name="int", reason=FAILED.reason).call_sites
    assert not report.filter(arg_index=0, text="文件").call_sites
    assert report.filter(type_name="c_string", reason="MEMORY_READ_FAILED", text="文件") == report
    assert report.filter(type_name="int", text="STRASSE") == report
    assert report.filter(text="FALLBACK") == report


def test_failed_extraction_is_still_searchable_by_original_type_label_and_caller(port):
    class UnsupportedLayout:
        def slots(self, num_args, port):
            raise RuntimeError("slot extension unavailable")

    port.set_function(0, 70)
    port.add_instruction(insn(20, "call", 5, [mem_direct(0, TARGET)], written=(False,)))
    result = ParamExtractor(port=port).extract_batch(
        [TARGET], UnsupportedLayout(), 1, {0: ArgTypeSpec.c_string(0, label="path")}
    )
    assert result.call_count == 1
    assert (
        result.filter(caller_ea=0, reason=UnknownReason.INTERNAL_ERROR, type_name="c_string", text="PATH")
        == result
    )


@pytest.mark.parametrize(
    ("value", "query"),
    [
        (Concrete(0xAB), "171"),
        (Concrete(0xAB), "0xab"),
        (Concrete(1 << 20000), "0x1000"),
        (Concrete(True), "true"),
        (Concrete(None), "none"),
        (Concrete("Résumé", ValueKind.STRING), "résumé"),
        (Concrete(bytearray(b"ABC"), ValueKind.BYTES), "414243"),
        (Concrete(0x1234, ValueKind.POINTER), "pointer"),
        (MemoryRef(0, Symbolic("ret(0xABC)")), "ret(0xabc)"),
        (NESTED, "memory_read_failed"),
        (NESTED, "missing PAGE"),
        (MutatedRegion("original", "indexed"), "indexed"),
    ],
)
def test_text_search_uses_public_fields_only(value, query):
    report = ExtractionReport(TARGET, (site(1, value),))
    assert report.filter(text=query) == report
    assert not report.filter(text="not-a-public-field").call_sites


@pytest.mark.parametrize(
    "fields",
    [
        {"start_ea": -1},
        {"end_ea": True},
        {"caller_ea": 1 << 64},
        {"start_ea": 5, "end_ea": 1},
        {"arg_index": -1},
        {"arg_index": False},
        {"type_name": 1},
        {"reason": 1},
        {"reason": "MISSING"},
        {"kind": "partial"},
        {"status": "concrete"},
        {"text": 1},
    ],
)
def test_invalid_queries_rejected_even_on_empty_reports(fields):
    with pytest.raises(ValueError):
        ExtractionReport(TARGET, ()).filter(**fields)


def test_raw_switch_applies_to_queries_grouping_statistics_and_status():
    a = ArgumentResult(0, Concrete(20), FAILED)
    b = replace(a, processed_value=Concrete("file", ValueKind.STRING))
    first, second = CallSiteResult(1, TARGET, (a,)), CallSiteResult(2, TARGET, (b,))
    report = ExtractionReport(TARGET, (first, second))
    assert report.filter_unknown().call_sites == (first,)
    assert report.filter_unknown(raw=True).call_sites == ()
    assert report.filter_known(raw=True) == report
    assert report.filter(text="file", raw=True).call_sites == ()
    assert site_status(first, raw=True) == "fully_resolved"
    assert report.statistics().unknown == 1
    assert report.statistics(raw=True).concrete == 2
    assert report.unique_values(0) == (FAILED, b.processed_value)
    assert report.unique_values(0, raw=True) == (Concrete(20),)
    assert report.deduplicate().call_count == 2
    assert report.deduplicate(raw=True).call_sites == (first,)


def test_group_by_argument_includes_unknown_diagnostics_and_skips_missing_indices(report):
    first, _, third, fourth, _, sixth = report.call_sites
    unknown = Unknown(UnknownReason.DIVERGENT_PATHS)
    groups = report.group_by_argument(1)
    assert groups == (
        ValueGroup(Concrete(12), (first,)),
        ValueGroup(FAILED, (third, fourth)),
        ValueGroup(unknown, (sixth,)),
    )
    assert groups[1].count == 2
    assert report.unique_values(1) == (Concrete(12), FAILED, unknown)
    assert report.unique_values(3) == ()
    with pytest.raises(ValueError):
        report.group_by_argument(False)


def test_nested_payloads_typed_scalar_keys_and_memory_contents():
    values = [
        Concrete(1),
        Concrete(True),
        Concrete(1.0),
        Concrete(1, ValueKind.POINTER),
        Concrete(bytearray(b"a"), ValueKind.BYTES),
        Concrete({"a": [2, 3], "b": (4, 5)}),
        MemoryRef(20, MemoryRef(40, Concrete(1))),
        Concrete(bytearray(b"a"), ValueKind.BYTES),
        Concrete({"b": (4, 5), "a": [2, 3]}),
    ]
    report = ExtractionReport(TARGET, tuple(site(i, value) for i, value in enumerate(values)))
    assert report.unique_values(0) == tuple(values[:6])
    assert [group.count for group in report.group_by_argument(0)] == [2, 1, 1, 1, 2, 2]
    assert report.deduplicate().call_sites == report.call_sites[:6]


def test_unknown_objects_are_never_formatted_or_compared_during_queries():
    class Opaque:
        def __repr__(self):
            raise AssertionError

        def __hash__(self):
            raise AssertionError

        def __eq__(self, other):
            raise AssertionError

    opaque = Opaque()
    report = ExtractionReport(
        TARGET, tuple(site(i, Concrete(x)) for i, x in enumerate([opaque, opaque, Opaque()]))
    )
    assert report.filter(text="opaque").call_count == 0
    assert report.deduplicate().call_count == 2
    assert report.diff(report) == ReportDiff((), (), ())


def test_malformed_values_are_bounded():
    cycle = []
    cycle.append(cycle)
    with pytest.raises(ValueError, match="payload"):
        ExtractionReport(TARGET, (site(1, Concrete(cycle)),)).unique_values(0)
    read = MemoryRef(0, Concrete(99))
    object.__setattr__(read, "value", read)
    with pytest.raises(ValueError, match="cyclic"):
        value_kind(read)
    with pytest.raises(TypeError, match="unsupported"):
        value_kind(ValueLattice())
    with pytest.raises(TypeError, match="UnknownReason"):
        ExtractionReport(TARGET, (site(1, MemoryRef(0, Unknown("bad"))),)).statistics()


def test_truthy_strings_cannot_silently_select_raw_results(report):
    for method in (
        report.filter,
        report.filter_known,
        report.filter_unknown,
        report.statistics,
        report.deduplicate,
        lambda **kw: report.unique_values(0, **kw),
        lambda **kw: site_status(report.call_sites[0], **kw),
    ):
        with pytest.raises(ValueError, match="raw"):
            method(raw="False")


def test_manually_combined_reports_for_the_same_target_keep_their_original_rows():
    first = site(1, Concrete(1))
    second = site(2, Concrete(2))
    left = ExtractionReport(TARGET, (first,))
    right = ExtractionReport(TARGET, (first, second), cancelled=True)
    report = BatchReport((left, right), cancelled=True)
    assert report.filter() == report
    assert report.filter(start_ea=2).reports == (
        replace(left, call_sites=()),
        replace(right, call_sites=(second,)),
    )
    assert report.deduplicate().reports == (left, replace(right, call_sites=(second,)))
    assert report.filter(end_ea=2).call_count == 2


def test_batch_queries_do_not_merge_targets_or_lose_coverage_information():
    sites = (site(1, Concrete(10)), site(2, Concrete(10)), site(3, FAILED), site(4, FAILED), site(5), site(6))
    second = site(1, Concrete(10), target=0)
    batch = BatchReport(
        reports=(ExtractionReport(TARGET, sites), ExtractionReport(0, (second,), cancelled=True)),
        failures=(BatchFailure(10, "no prototype"),),
        cancelled=True,
        requested_targets=(TARGET, 10, 0, 12),
    )
    assert batch.deduplicate().call_sites == (sites[0], *sites[2:], second)
    assert batch.group_by_argument(0)[0].count == 3
    assert batch.statistics().total == 7
    only_unknown = batch.filter_unknown()
    assert only_unknown.statistics().total == 2
    assert only_unknown == replace(
        batch,
        reports=(
            ExtractionReport(TARGET, sites[2:4]),
            ExtractionReport(0, (), cancelled=True),
        ),
    )
    assert batch.call_count == 7


def test_diff_aligns_by_target_and_call_and_keeps_order():
    same = site(10, Concrete(1))
    changed = site(20, Concrete(2))
    later = site(20, Concrete(22))
    removed = site(30, Concrete(3))
    added = site(5, Concrete(4))
    before = ExtractionReport(TARGET, (same, changed, removed))
    extra = site(10, Concrete(1), target=0)
    after = BatchReport((ExtractionReport(0, (extra,)), ExtractionReport(TARGET, (added, later, same))))
    assert before.diff(after) == ReportDiff((extra, added), (removed,), ((changed, later),))
    assert after.diff(before) == ReportDiff((removed,), (extra, added), ((later, changed),))
    with pytest.raises(ValueError, match="duplicate"):
        before.diff(ExtractionReport(TARGET, (same, same)))


def test_diff_checks_metadata_and_both_values_but_skips_optional_traces():
    first = site(1, MemoryRef(12, Concrete(9)))
    report = ExtractionReport(TARGET, (first,))
    (arg,) = first.arguments
    traced = replace(first, arguments=(replace(arg, trace=ArgumentTrace()),))
    assert report.diff(ExtractionReport(TARGET, (traced,))) == ReportDiff((), (), ())
    for changed in [
        replace(first, caller_ea=0),
        replace(first, arguments=(replace(arg, raw_value=MemoryRef(13, Concrete(9))),)),
        replace(first, arguments=(replace(arg, processed_value=Concrete("9")),)),
        replace(first, arguments=(replace(arg, type_name="int"),)),
        replace(first, arguments=(replace(arg, label="new"),)),
        replace(first, arguments=(replace(arg, source="hexrays_fallback"),)),
    ]:
        assert report.diff(ExtractionReport(TARGET, (changed,))).changed == ((first, changed),)
