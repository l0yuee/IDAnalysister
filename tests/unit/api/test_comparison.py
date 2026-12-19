"""Independent engine answers, selection policy and report integration."""

import csv
import json
from dataclasses import replace
from unittest.mock import Mock

import pytest

from idanalysister import (
    FASTCALL,
    ArgTypeSpec,
    ComparisonStatus,
    Concrete,
    ConventionBuilder,
    DataType,
    EngineComparison,
    ExtractionReport,
    MemoryRef,
    ParamExtractor,
    Symbolic,
    Unknown,
    UnknownReason,
    ValueKind,
)
from idanalysister.adapters import hexrays_backend
from idanalysister.adapters.idb_events import TypeEvent
from idanalysister.api.comparison import backend_value

from ..conftest import blocks
from .test_single_call import CALLER, SITE, TARGET, setup_transfer

MISSING = Unknown(UnknownReason.NO_DEFINITION_FOUND)


@pytest.fixture
def comparison(port, monkeypatch):
    setup_transfer(port).close()
    monkeypatch.setattr(hexrays_backend, "available", lambda: True)
    with ParamExtractor(port=port, engine_mode="compare") as ex:
        ex._hexrays.resolve_call_args = Mock(return_value={0: Concrete(17), 1: Concrete(12), 2: Concrete(41)})
        yield ex


def test_one_decompilation_before_processing_and_no_override_on_conflict(comparison):
    types = {0: ArgTypeSpec.integer(0, hex_format=True), 1: ArgTypeSpec.integer(1, hex_format=True)}
    site = comparison.extract_call(SITE, TARGET, FASTCALL, 4, types, trace=True)
    comparison._hexrays.resolve_call_args.assert_called_once_with(SITE, 4)
    same, conflict, extra, neither = site.arguments
    assert same.comparison.status == "agreement" and same.source == "raw"
    assert same.raw_value == Concrete(17) and same.processed_value.value == "0x11"
    assert conflict.has_conflict and conflict.comparison.raw == Concrete(34)
    assert conflict.comparison.hexrays == Concrete(12) and conflict.source == "conflict"
    assert conflict.processed_value.reason is UnknownReason.ENGINE_CONFLICT
    assert not conflict.is_unique and not conflict.is_known
    assert conflict.candidates[0].value == Concrete(34)
    assert conflict.evidence[-1].kind == "engine_compare"
    assert extra.comparison.status is ComparisonStatus.HEXRAYS_ONLY and extra.source == "hexrays"
    assert not extra.comparison.raw.is_known and extra.raw_value == Concrete(41)
    assert neither.comparison.status == "unresolved" and not neither.is_known


@pytest.mark.parametrize(
    "first,second,status",
    [
        (Concrete(1), MemoryRef(0x20, Concrete(1, ValueKind.POINTER)), "agreement"),
        (MemoryRef(0x20, MISSING), Concrete(1), "hexrays_only"),
        (Symbolic("arg0"), Symbolic("arg0"), "agreement"),
        (Symbolic("arg0"), Symbolic("arg1"), "conflict"),
        (Concrete(0.0, ValueKind.FLOAT), Concrete(-0.0, ValueKind.FLOAT), "conflict"),
        (Concrete(0.5, ValueKind.FLOAT), Concrete(0.5, ValueKind.FLOAT), "agreement"),
        (Concrete(1), Concrete(1.0, ValueKind.FLOAT), "conflict"),
        (Concrete(1), Concrete(1, ValueKind.FLOAT), "conflict"),
        (Concrete(1.0, ValueKind.FLOAT), Concrete(1.0), "conflict"),
        (MISSING, MISSING, "unresolved"),
        (Concrete(1), MISSING, "raw_only"),
    ],
)
def test_comparison_classification(first, second, status):
    assert EngineComparison(first, second).status == status


@pytest.mark.parametrize("mode", ["compare", "fallback"])
@pytest.mark.parametrize(
    "width,fp,value,ok",
    [
        (1, False, Concrete(256), False),
        (1, False, Concrete(255), True),
        (1, False, Concrete(-129), False),
        (4, True, MemoryRef(17, Concrete(0x3F800000)), False),
        (4, True, Concrete(1e100, ValueKind.FLOAT), False),
        (4, True, Concrete(1.0 + 2**-25, ValueKind.FLOAT), False),
        (4, True, Concrete(1.5, ValueKind.FLOAT), True),
        (4, False, Concrete(1.5, ValueKind.FLOAT), False),
    ],
)
def test_decompiler_substitutions_fit_the_declared_slot(comparison, mode, width, fp, value, ok):
    abi = ConventionBuilder().reg(0, "eax", size=width, floating=fp).build()
    comparison._hexrays.resolve_call_args.return_value = {0: value}
    arg = comparison.extract_call(SITE, TARGET, abi, 1, engine_mode=mode).argument(0)
    assert arg.is_known is ok
    if ok:
        assert arg.raw_value == value
    if mode == "compare":
        assert arg.comparison.status == ("hexrays_only" if ok else "unresolved")


@pytest.mark.parametrize(
    "value",
    [
        {},
        object(),
        Concrete(object()),
        Concrete(float("inf"), ValueKind.FLOAT),
        Concrete(-1, ValueKind.POINTER),
        MemoryRef(-1, Concrete(1)),
    ],
)
def test_bad_backend_entries_degrade_locally(value, comparison):
    comparison._hexrays.resolve_call_args.return_value = {0: value, 1: Concrete(34)}
    a, b = comparison.extract_call(SITE, TARGET, FASTCALL, 2).arguments
    assert a.comparison.status == "raw_only" and a.raw_value == Concrete(17)
    assert a.comparison.hexrays.reason is UnknownReason.ADAPTER_ERROR
    assert b.comparison.status == "agreement" and b.trace is None
    assert b.to_dict()["comparison"]["hexrays"]["value"] == 34


def test_backend_failure_and_unavailability_are_distinct(comparison, port, monkeypatch):
    comparison._hexrays.resolve_call_args.side_effect = RuntimeError("private detail")
    failed = comparison.extract_call(SITE, TARGET, FASTCALL, 1).argument(0)
    assert "backend failure" in failed.comparison.hexrays.detail and "private detail" not in failed.to_json()
    monkeypatch.setattr(hexrays_backend, "available", lambda: False)
    with ParamExtractor(port=port, engine_mode="compare") as ex:
        a = ex.extract_call(SITE, TARGET, FASTCALL, 1).argument(0)
        assert a.comparison.status == "raw_only" and "unavailable" in a.comparison.hexrays.detail
    assert backend_value(None, "no result").reason is UnknownReason.NO_DEFINITION_FOUND


def test_explicit_query_override_is_scoped_and_batch_freezes_mode(comparison):
    job = comparison.start_batch([TARGET], FASTCALL, 2, engine_mode="raw")
    comparison.extract_call(SITE, TARGET, FASTCALL, 0)
    comparison.extract_calls(TARGET, FASTCALL, 2, engine_mode="fallback")
    raw = job.run().call_sites[0]
    assert raw.argument(1).comparison is None and "comparison" not in raw.argument(1).to_dict()
    comparison._hexrays.resolve_call_args.assert_not_called()
    assert comparison.extract_call(SITE, TARGET, FASTCALL, 2).argument(1).has_conflict
    comparison._hexrays.resolve_call_args.assert_called_once()


@pytest.mark.parametrize("mode", ["invalid", True, "", 1])
def test_invalid_modes_rejected(port, mode):
    with pytest.raises(ValueError):
        ParamExtractor(port=port, engine_mode=mode)
    with pytest.raises(ValueError):
        ParamExtractor(port=port, engine_mode="compare", use_hexrays_fallback=True)
    with ParamExtractor(port=port) as ex, pytest.raises(ValueError):
        ex.start_batch([], engine_mode=mode)


def test_filter_statistics_diff_and_exports_keep_both_answers(comparison, tmp_path):
    report = comparison.extract_batch([TARGET], FASTCALL, 3)
    assert report.filter_conflicts(1).call_count == 1 and not report.filter_conflicts(0).call_count
    assert report.filter(comparison="agreement", arg_index=1).call_count == 0
    assert report.filter(comparison=ComparisonStatus.HEXRAYS_ONLY).call_count == 1
    assert report.statistics().comparisons == {"agreement": 1, "conflict": 1, "hexrays_only": 1}
    with pytest.raises(ValueError):
        report.filter(comparison="agrees")
    comparison._hexrays.resolve_call_args.return_value[1] = Concrete(99)
    another = comparison.extract_batch([TARGET], FASTCALL, 3)
    assert len(report.diff(another).changed) == 1
    assert report.call_sites[0].argument(1).comparison.hexrays == Concrete(12)
    path = tmp_path / "values.csv"
    report.export_csv(path)
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        row = list(csv.DictReader(f))[1]
    assert row["comparison"] == "conflict"
    assert json.loads(row["hexrays_value"])["value"] == 12
    assert json.loads(row["instruction_value"])["value"] == 34
    assert row["reason"] == "ENGINE_CONFLICT"
    report.export_html(path)
    html = path.read_text("utf-8")
    assert "Engine comparisons" in html and "conflict" in html and "Hex-Rays" in html
    assert (
        json.loads(report.to_json())["reports"][0]["call_sites"][0]["arguments"][1]["comparison"]["status"]
        == "conflict"
    )


def test_dedup_does_not_hide_differences_in_verification(comparison):
    site = comparison.extract_call(SITE, TARGET, FASTCALL, 1)
    other = replace(
        site,
        call_ea=SITE + 8,
        arguments=(replace(site.argument(0), comparison=EngineComparison(Concrete(17), MISSING)),),
    )
    assert ExtractionReport(TARGET, (site, other)).deduplicate().call_count == 2
    with pytest.raises(TypeError):
        replace(site.argument(0), comparison=object()).to_json()


def test_backend_key_aliases_and_invalid_unicode_are_not_evidence(comparison):
    class InvalidKey:
        def __hash__(self):
            return 0

        def __eq__(self, other):
            raise AssertionError("unexpected comparison with extension key")

    for key in (False, 0.0, InvalidKey()):
        comparison._hexrays.resolve_call_args.return_value = {key: Concrete(1), 1: Symbolic("\udfff")}
        site = comparison.extract_call(SITE, TARGET, FASTCALL, 2)
        assert all(a.comparison.status == "raw_only" for a in site.arguments)
        assert site.to_json()
    assert not backend_value(Concrete(17, ValueKind.FLOAT), "").is_known
    assert not backend_value(Unknown(UnknownReason.ADAPTER_ERROR, "\udfff"), "").is_known


def test_unavailable_slots_still_compare_and_retain_diagnostic(comparison):
    class Broken:
        def slots(self, *args):
            raise RuntimeError("no layout")

    arg = comparison.extract_call(SITE, TARGET, Broken(), 1, trace=True).argument(0)
    assert arg.raw_value == Concrete(17) and arg.comparison.status == "hexrays_only"
    assert arg.comparison.raw.reason is UnknownReason.INTERNAL_ERROR
    assert not arg.is_complete


def test_change_during_comparison_discards_mixed_generation_data(comparison, port):
    port.set_memory(17, b"A" * 34)

    def changed(ea, n):
        port.set_memory(17, b"B" * 34)
        return {0: Concrete(17), 1: Concrete(34)}

    comparison._hexrays.resolve_call_args.side_effect = changed
    site = comparison.extract_call(SITE, TARGET, FASTCALL, 2, {0: ArgTypeSpec.buffer(0, 1)}, trace=True)
    for arg in site.arguments:
        assert arg.raw_value.reason is UnknownReason.ANALYSIS_CHANGED
        assert arg.processed_value == arg.raw_value and arg.comparison is None
        assert not arg.candidates


def test_conflicting_sibling_length_cannot_drive_a_static_read(comparison, port, monkeypatch):
    reader = Mock(side_effect=AssertionError("unverified length used for read"))
    monkeypatch.setattr(port, "read_bytes", reader)
    first, second = comparison.extract_call(SITE, TARGET, FASTCALL, 2, {0: ArgTypeSpec.buffer(0, 1)}).arguments
    assert second.has_conflict and not first.is_known
    assert first.processed_value.reason is UnknownReason.ENGINE_CONFLICT
    reader.assert_not_called()


@pytest.mark.parametrize("named", [True, False])
def test_batch_never_mixes_local_type_definitions_during_decompilation(port, monkeypatch, named):
    setup_transfer(port).close()
    for ea in (CALLER, SITE):
        port.add_instruction(replace(port.decode_at(ea), ea=ea + 0x100))
    port.set_function(CALLER + 0x100, SITE + 0x105, blocks((CALLER + 0x100, SITE + 0x105)))
    port.set_named_type("E", DataType.enum(1, {1: "old"}))
    port.set_memory(17, b"\x01")
    item = DataType.named("E") if named else DataType.integer(1)
    specs = {0: ArgTypeSpec.typed(0, DataType.struct({"state": (0, item)}))}
    observers = []
    monkeypatch.setattr(port, "watch_database", observers.append)
    monkeypatch.setattr(port, "database_revision", lambda: 0)
    monkeypatch.setattr(hexrays_backend, "available", lambda: True)

    def decompile(ea, count):
        if ea != SITE:
            port.set_named_type("E", DataType.enum(1, {1: "new"}))
        observers[0](TypeEvent.LOCAL_TYPES)
        return {0: Concrete(17)}

    with ParamExtractor(port=port, engine_mode="compare") as ex:
        ex._hexrays.resolve_call_args = decompile
        report = ex.extract_batch([TARGET], FASTCALL, 1, specs)
    assert report.cancelled is named
    assert report.call_count == (1 if named else 2)
    assert report.call_sites[0].argument(0).processed_value.value["state"].value == ("old" if named else 1)
