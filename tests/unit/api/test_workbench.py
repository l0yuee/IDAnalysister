"""Portable reports, isolated analyst notes, revision history and positive-list exports."""
import csv
import json
from dataclasses import replace
from pathlib import Path

import pytest

from idanalysister import (
    AggregateValue, ArgumentResult, ArgumentTrace, BatchFailure, BatchReport, CallSiteResult, Candidate, Concrete,
    EngineComparison, EvidenceStep, ExtractionReport, MemoryRef, MutatedRegion, QueryScope, ReturnStep, ReturnTrace,
    ReviewSession, SignaturePreset, Symbolic, Unknown, UnknownReason, ValueKind, load_report, read_report,
    redacted_preview,
)

SECRET = "private-marker-43"
EA = 0xABCDEF408
VALUE = Concrete(37)
ORIGIN = Symbolic(SECRET)
CHAIN = ReturnTrace(ORIGIN, VALUE, (ReturnStep(EA-3, EA-2, (VALUE,), SECRET, VALUE, 1, return_sites=(EA-1,)),))
TRACE = ArgumentTrace((EvidenceStep("definition", EA-1, SECRET),), (SECRET,), (Candidate(VALUE, (EA-1,)),), True)
ARG = ArgumentResult(0, VALUE, Concrete(SECRET, ValueKind.STRING), SECRET, "raw", TRACE, type_name=SECRET,
                     return_trace=CHAIN)
SITE = CallSiteResult(EA, EA+1, (ARG,), EA-4)
BASE = ExtractionReport(EA+1, (SITE, replace(SITE, call_ea=EA+2)), scope=QueryScope("known_references"))
KEY = (EA+1, EA, 0)


def test_old_report_and_pre_evidence_are_conservative(tmp_path):
    saved = json.loads((Path(__file__).resolve().parents[3] / "tests/contracts/report-v1.json").read_bytes())
    data = saved["report"]
    report = read_report(data)
    assert report.call_count == 1 and report.reports[0].scope is None
    assert report.call_sites[0].argument(0).evidence_level.name == "PROVEN"
    del data["reports"][0]["call_sites"][0]["arguments"][0]["evidence_level"]
    report = read_report(data)
    assert report.call_sites[0].argument(0).evidence_level.name == "PARTIAL"
    single = read_report(SITE.to_dict())
    assert single.scope.source == "single"
    path = tmp_path / "结果.json"
    BASE.export_json(path)
    assert load_report(path).to_dict() == BASE.to_dict()
    assert single.call_sites[0].arguments[0].return_trace == CHAIN


def test_frozen_controls_and_build_metadata_are_local_to_one_frame(tmp_path):
    from idanalysister import BuildIdentity, SiteFingerprint

    book = ReviewSession("local", architecture="x86")
    options = {"abi": "cdecl"}
    frame = book.record(BASE, request=("function", EA, options))
    options.clear()
    assert frame.request[2]["abi"] == "cdecl"
    for mapping in (frame.filters, frame.request[2], frame.sites, frame.profiles):
        with pytest.raises(TypeError):
            mapping["x"] = 17
    book.set_preset(SignaturePreset(EA+1, "cdecl", 1, return_size=4))
    build = BuildIdentity("module", "digest", 0, 1 << 64)
    profile = SiteFingerprint(SECRET, SECRET, ("call",), SECRET)
    book.set_build(build, {KEY[:2]: profile})
    book.record(BASE)
    assert book.current.build is None
    with pytest.raises(ValueError):
        book.compare_build(book)
    book.back()
    path = tmp_path / "client.json"
    book.save(path)
    previous = ReviewSession.open(path)
    assert previous.readonly and previous.presets[0].as_spec().return_size == 4
    assert previous.current.build == build and previous.current.fingerprints == ((KEY[:2], profile),)
    assert len(book.compare_build(previous).matches) == 2
    with pytest.raises(ValueError):
        previous.set_build(build)
    with pytest.raises(ValueError):
        book.set_build(build, {(1, 2): profile})
    for invalid in (3, True, -1, 16):
        with pytest.raises(ValueError):
            SignaturePreset(EA+1, "cdecl", 1, return_size=invalid)
    doc = book.to_dict()
    doc["history"][0]["fingerprints"] *= 2
    path.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(ValueError):
        ReviewSession.open(path)


@pytest.mark.parametrize("profile", (None, QueryScope(settings=("layout=opaque",))))
def test_unverified_settings_cannot_reuse_an_old_decision(profile):
    book = ReviewSession("local")
    book.record(replace(BASE, scope=profile))
    book.annotate(*KEY, decision="confirmed")
    book.record(replace(BASE, scope=profile))
    assert book.status(*KEY) == "needs_review"


@pytest.mark.parametrize("text", ["0x0000", "-0xword", "0x1000000000000001", "-0x20000000000000"])
def test_extension_hex_text_retains_its_original_type(text):
    arg = replace(ARG, processed_value=Concrete(text))
    report = replace(BASE, call_sites=(replace(SITE, arguments=(arg,)),))
    assert read_report(report.to_dict()) == report


def test_failed_read_at_all_ones_survives_report_roundtrip():
    address = 2**64 - 1
    event = EvidenceStep("memory", EA, address=address)
    value = MemoryRef(address, Unknown(UnknownReason.MEMORY_READ_FAILED))
    arg = ArgumentResult(0, value, value, trace=ArgumentTrace(evidence=(event,)))
    report = replace(BASE, call_sites=(replace(SITE, arguments=(arg,)),))
    assert read_report(report.to_dict()) == report


def test_changing_build_preserves_prior_identity_and_can_be_revisited():
    from idanalysister import BuildIdentity

    session = ReviewSession("example")
    session.record(BASE)
    first = BuildIdentity("widget", "first", 0)
    session.set_build(first)
    session.annotate(*KEY, decision="confirmed")
    session.set_build(BuildIdentity("widget", "second", 0))
    assert session.status(*KEY) == "needs_review"
    assert session.back().build == first
    assert session.status(*KEY) == "confirmed"


def test_revision_mismatch_allows_only_new_analysis_on_the_same_database(tmp_path):
    session = ReviewSession("test-database")
    session.record(BASE, revision_id="1")
    session.annotate(*KEY, decision="confirmed")
    path = tmp_path / "previous.json"
    session.save(path)
    assert ReviewSession.open(path, database_id="test-database").readonly
    assert not ReviewSession.open(path, database_id="test-database", revision_id="1").readonly
    old = ReviewSession.open(path, database_id="test-database", revision_id="2")
    assert old.readonly
    for fn in (lambda: old.annotate(*KEY), lambda: old.save(path), lambda: old.record(BASE)):
        with pytest.raises(ValueError, match="read-only"):
            fn()
    old.record(BASE, revision_id="2")
    assert not old.readonly and old.status(*KEY) == "needs_review"
    old.back()
    assert old.readonly
    foreign = ReviewSession.open(path, database_id="different", revision_id="1")
    with pytest.raises(ValueError, match="read-only"):
        foreign.record(BASE, revision_id="1")
    for invalid in ("", " ", 1, "a" * 1025):
        with pytest.raises(ValueError):
            ReviewSession.open(path, revision_id=invalid)


def test_extension_aggregate_storage_and_field_order_survive_json_key_sorting():
    record = AggregateValue("struct", (
        ("tag", Concrete("abc")),
        ("hex", Concrete("0x10")),
        ("arr", Concrete(AggregateValue("array", (
            (0, Concrete(1 << 60, ValueKind.UNKNOWN_KIND)), (1, Concrete(b"b", ValueKind.BYTES)),
        )), ValueKind.AGGREGATE)),
        ("count", Concrete(0x1000000000000001)),
    ))
    arg = replace(ARG, processed_value=Concrete(record, ValueKind.AGGREGATE))
    original = replace(BASE, call_sites=(replace(SITE, arguments=(arg,)),))
    data = json.loads(json.dumps(original.to_dict(), sort_keys=True))
    assert read_report(data) == original
    fields = data["call_sites"][0]["arguments"][0]["processed_value"]["field_kinds"]
    fields[0]["key"] = "count"
    with pytest.raises(ValueError):
        read_report(data)


@pytest.mark.parametrize("payload", [
    MemoryRef(EA, Unknown(UnknownReason.ADAPTER_ERROR, SECRET)),
    MutatedRegion(SECRET, SECRET), Symbolic(SECRET), Concrete(1 << 110), Concrete(-(1 << 63)),
    Concrete(0x100, ValueKind.POINTER), Concrete(-0., ValueKind.FLOAT), Concrete(b"\x00\xff", ValueKind.BYTES),
    Concrete(AggregateValue("struct", (
        ("p", Concrete(EA, ValueKind.POINTER)), ("u", Concrete(2**122)),
        ("s", Concrete("0x1000000000000000", ValueKind.STRING)),
        ("a", Concrete(AggregateValue("array", ((0, Concrete(b"blob", ValueKind.BYTES)),)), ValueKind.AGGREGATE)),
    )), ValueKind.AGGREGATE),
])
def test_round_trip_nested_argument_kinds(payload):
    arg = replace(ARG, processed_value=payload, comparison=EngineComparison(VALUE, VALUE))
    report = replace(BASE, call_sites=(replace(SITE, arguments=(arg,)),))
    batch = BatchReport((report,), (BatchFailure(0x42, SECRET),), True, (EA+1, 0x42))
    assert read_report(json.loads(batch.to_json())) == batch
    assert read_report(batch.to_dict()).to_dict() == batch.to_dict()


@pytest.mark.parametrize("change", [
    lambda d: d.update(schema_version=True), lambda d: d.update(schema_version=2),
    lambda d: d.update(call_count=True), lambda d: d.update(complete=False),
    lambda d: d.update(func_ea="0x22"), lambda d: d.update(func_ea="0x010"),
    lambda d: d["call_sites"][0].update(arguments=[ARG.to_dict()] * 2),
    lambda d: d["call_sites"][0]["arguments"][0]["processed_value"].update(type="ExtensionClass"),
    lambda d: d["call_sites"][0]["arguments"][0].update(trace=[]),
    lambda d: d.update(call_sites=[SITE.to_dict()] * 2),
    lambda d: d.update(scope={"source": "guessed"}),
])
def test_malformed_snapshot_rejected(change):
    data = BASE.to_dict()
    change(data)
    with pytest.raises(ValueError):
        read_report(data)


@pytest.mark.parametrize("text", ['{"a":1,"a":2}', '{"f":NaN}', '{"f":1e9999}', '{"f":true}', "[" * 2048])
def test_invalid_json_never_materializes_report(tmp_path, text):
    file = tmp_path / "bad.json"
    file.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError):
        load_report(file)


def test_session_history_navigation_review_and_presets(tmp_path):
    session = ReviewSession("db1", architecture="x86")
    session.record(BASE, request=("batch", EA, {"count": "1", "abi": "cdecl"}))
    selected = BASE.filter(end_ea=EA+1)
    session.select(selected, filters={"end_ea": hex(EA+1)}, position=KEY)
    note = session.annotate(*KEY, decision="confirmed", comment=SECRET, tags=("复查",))
    session.set_preset(SignaturePreset(EA+1, "fastcall", 2, "0:buffer@1"))
    assert session.targets([EA+1, 42], num_args=5)[0].num_args == 2
    assert session.targets([EA+1, 42], num_args=5)[1].num_args == 5
    session.record(replace(BASE, call_sites=(SITE,)))
    assert session.status(*KEY) == "confirmed"
    newer = replace(ARG, trace=replace(TRACE, assumptions=()))
    session.record(replace(BASE, call_sites=(replace(SITE, arguments=(newer,)),)))
    assert session.status(*KEY) == "needs_review"
    assert session.compare().changed
    assert session.note(*KEY) == note
    path = tmp_path / "work.json"
    session.save(path)
    loaded = ReviewSession.open(path, database_id="db1")
    assert session.to_dict() == loaded.to_dict()
    assert loaded.back().selection.call_sites == (SITE,)
    assert loaded.back().position == KEY
    assert loaded.current.selection.call_count == 1
    assert loaded.current.filters == {"end_ea": hex(EA+1)}
    assert loaded.status(*KEY) == "confirmed"
    assert loaded.note(*KEY).comment == SECRET and loaded.note(*KEY).tags == ("复查",)
    assert len(loaded.history) == 3 and loaded.current.request[2]["count"] == "1"
    with pytest.raises(ValueError):
        loaded.back()
    foreign = ReviewSession.open(path, database_id="another")
    assert foreign.readonly and foreign.current.report.call_count
    with pytest.raises(ValueError):
        foreign.annotate(*KEY)
    with pytest.raises(ValueError):
        foreign.save(path)
    assert ReviewSession.open(path).readonly


def test_transfer_skips_argument_outside_the_compared_snapshot():
    original, destination = ReviewSession("first"), ReviewSession("second")
    wide = replace(BASE, call_sites=(replace(SITE, arguments=(ARG, replace(ARG, index=1))),))
    original.record(wide)
    original.annotate(*KEY[:2], 1, decision="confirmed", comment="only on a previous signature")
    original.annotate(*KEY[:2], decision="confirmed", comment="whole call")
    original.record(BASE)
    assert original.status(*KEY[:2], 1) == "uncovered"
    destination.record(wide)
    assert destination.transfer_notes(original, {KEY[:2]: KEY[:2]}) == 1
    assert destination.note(*KEY[:2], 1) is None
    assert destination.note(*KEY[:2]).comment == "whole call"


def test_transfer_preserves_notes_and_forces_a_second_review():
    a, b = ReviewSession("a"), ReviewSession("b")
    a.record(BASE)
    a.annotate(*KEY, decision="confirmed", comment=SECRET)
    b.record(ExtractionReport(9, (replace(SITE, call_ea=8, func_ea=9),)))
    assert b.transfer_notes(a, {}) == 0
    assert b.transfer_notes(a, {KEY[:2]: (9, 8)}) == 1
    assert b.status(9, 8, 0) == "needs_review"
    assert b.notes[0].comment == SECRET
    with pytest.raises(ValueError):
        b.transfer_notes(a, {KEY[:2]: (9, 8)})
    with pytest.raises(ValueError):
        b.transfer_notes(a, {KEY[:2]: (9, 8), (7, 3): (9, 8)})


@pytest.mark.parametrize("extension", ("csv", "html", "json"))
def test_positive_projection_includes_no_payload_or_names(extension, tmp_path):
    fail = BatchFailure(0x1000, SECRET)
    report = BatchReport((BASE,), (fail,), True, (EA+1, 0x1000, 0x2000))
    session = ReviewSession("private-db")
    session.record(report)
    session.annotate(*KEY, decision="rejected", comment=SECRET, tags=(SECRET,))
    view = redacted_preview(report, session=session)
    output = tmp_path / ("review." + extension)
    view.export(output)
    data = output.read_text("utf-8-sig")
    assert all(needle not in data for needle in [SECRET, "private-db", hex(EA), str(EA), "0x1000", "0x2000"])
    assert "rejected" in data and "failed" in data and "pending" in data
    if extension == "json":
        assert json.loads(data) == view.to_dict()
    if extension == "csv":
        assert len(list(csv.DictReader(data.splitlines()))) == len(view.rows)
    assert report.call_sites[0].argument(0).label == SECRET


def test_bad_history_invalid_preset_and_visibility(tmp_path):
    session = ReviewSession("db")
    with pytest.raises(ValueError):
        session.save(tmp_path / "unsaved.json")
    session.record(BASE)
    with pytest.raises(ValueError):
        session.select(BASE.filter(start_ea=EA+2), position=KEY)
    with pytest.raises(ValueError):
        session.select(read_report(BASE.to_dict()))
    for preset in [(1, "unknown", 3), (1, "fastcall", None), (2, "Auto", 1, "0:buffer@1")]:
        with pytest.raises(ValueError):
            SignaturePreset(*preset)
    data = session.to_dict()
    data["history"][0]["parent"] = 0
    path = tmp_path / "invalid.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError):
        ReviewSession.open(path)
