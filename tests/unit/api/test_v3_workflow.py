"""Regression tests for target previews, immutable evidence and resumable human decisions."""
from __future__ import annotations

import json
import sys
from copy import deepcopy
from dataclasses import replace
from types import SimpleNamespace

import pytest

from idanalysister import (
    CDECL, FASTCALL, ArgumentResult, ArgumentTrace, Concrete, EvidenceStep, MemoryEffect, MemorySummary,
    ParamExtractor, ReviewSession, SignaturePreset, Unknown, UnknownReason, redacted_preview,
)
from idanalysister.adapters.ida_port_impl import IdaPortImpl
from idanalysister.api.memory_presets import decode_summary, encode_summary
from idanalysister.api.targets import preview_targets
from idanalysister.api.trials import preview_signature
from tests.unit.test_builds import A, B, C, NEW, OLD, X, Y, Z, _compare, _fingerprint, _report
from tests.unit.test_return_substitution import LEAF, SINK, caller, leaf


def test_mixed_target_preview_scans_names_once_and_never_selects_ambiguity(monkeypatch, port):
    table = [(1, "Face"), (2, "_Work@4"), (3, "_Work@8"), (4, "same"), (5, "same"), (0x600, "_Only@8")]
    seen = []

    def names():
        seen.append(True)
        return iter(table)

    monkeypatch.setitem(sys.modules, "idautils", SimpleNamespace(Names=names))
    monkeypatch.setattr(port, "name_matches", lambda keys: IdaPortImpl.name_matches(None, keys), raising=False)
    with ParamExtractor(port) as ex:
        preview = preview_targets(ex, "0xFace, name:Face, Face, _Work@4, Work, same, Only, 600, Missing")
        assert seen == [True]
        assert [row.status for row in preview.choices] == [
            "resolved", "resolved", "ambiguous", "resolved", "ambiguous", "ambiguous",
            "resolved", "duplicate", "missing"]
        assert preview.addresses == (0xFACE, 1, 2, 0x600)
        assert preview.choices[4].matches == ("_Work@4 (0x2)", "_Work@8 (0x3)")
        assert not preview.valid and preview.to_dict()["addresses"][0] == "0xface"
        with pytest.raises(ValueError, match="ambiguous"):
            preview.require()
        assert preview_targets(ex, [0, "0x0", "name:Face", "Only"]).require() == (0, 1, 0x600)


@pytest.mark.parametrize("target", [[], "", ",", "0x", -1, 2**64 - 1, "0xg", "name:", "a\0b", "z"*4097])
def test_invalid_target_never_turns_into_an_address(port, target):
    with ParamExtractor(port) as ex, pytest.raises(ValueError):
        preview_targets(ex, target).require()


def test_changed_database_aborts_preview_and_bad_input_type_is_not_a_number(port, monkeypatch):
    with ParamExtractor(port) as ex:
        with pytest.raises(TypeError):
            preview_targets(ex, [True])
        monkeypatch.setattr(port, "address_of_name", lambda name: port.set_memory(0, b"x"))
        with pytest.raises(ValueError, match="changed"):
            preview_targets(ex, "missing")


def _book():
    book = ReviewSession("notes", architecture="x86")
    report = _report(A, B)
    value = Unknown(UnknownReason.BUDGET_EXCEEDED, "max_steps")
    trace = ArgumentTrace((EvidenceStep("limit", 0x0800, "max_steps"),), ("guessed_prototype",))
    args = tuple(ArgumentResult(i, value, value, trace=trace) for i in range(2))
    book.record(replace(report, call_sites=tuple(replace(s, arguments=args) for s in report.call_sites)))
    return book


def test_count_distinct_affected_calls_keep_original_engine_level_and_reopen():
    book = _book()
    report = book.current.report
    causes = {item.kind: item for item in book.causes()}
    assert all(item.calls == 2 and len(item.positions) == 4 for item in causes.values())
    assert causes["budget"].detail == "max_steps"
    assert causes["stop"].to_dict()["ea"] == "0x800"
    assert causes["signature"].ea == A[0]
    assert book.next_pending() == (*A, 0)
    assert book.next_pending((*B, 1)) == (*A, 0)
    before = report.to_dict()
    book.annotate(*A, 0, decision="confirmed", tags=("packet",))
    book.annotate(*A, 1, decision="rejected")
    assert report.to_dict() == before
    assert book.queue() == ((*B, 0), (*B, 1))
    assert book.queue(status="confirmed", tag="packet") == ((*A, 0),)
    assert book.queue(status="rejected", tag="packet") == ()
    book.select(report.filter(start_ea=B[1]))
    assert all(item.calls == 1 for item in book.causes())
    book.record(replace(report, scope=replace(report.scope, analysis_mode="strict")))
    assert book.queue(status="needs_review") == ((*A, 0), (*A, 1))
    with pytest.raises(ValueError):
        book.queue(report=_report(A))
    with pytest.raises(ValueError):
        book.queue(status="obscure")


def test_note_history_undo_roundtrip_and_legacy_annotations(tmp_path):
    book = _book()
    first = book.annotate(*A, 0, decision="rejected", comment="earlier", tags=("review",))
    legacy = book.to_dict()
    assert "note_history" not in legacy
    assert ReviewSession.from_dict(legacy).to_dict() == legacy
    book.annotate(*A, 0, decision="confirmed", comment="later")
    assert book.undo_note() and book.note(*A, 0) == first
    path = tmp_path / "private.json"
    book.save(path)
    restored = ReviewSession.open(path, database_id="notes")
    assert restored.note_history == book.note_history
    assert restored.note_history[-1].action == "undo"
    assert restored.undo_note() and restored.notes == () and not restored.undo_note()
    assert len(ReviewSession.from_dict(restored.to_dict()).note_history) == 4
    with pytest.raises(ValueError):
        ReviewSession.open(path).undo_note()
    data = book.to_dict()
    data["note_history"][0]["note"]["comment"] = "tampered"
    with pytest.raises(ValueError):
        ReviewSession.from_dict(data)
    assert "earlier" not in str(redacted_preview(book.current.report, session=book).to_dict())


def test_helper_trial_only_affects_a_private_extractor(port, tmp_path):
    caller(port)
    leaf(port)
    port.set_function(SINK, SINK+1)
    preset = SignaturePreset(LEAF, "fastcall", 2, return_size=4)
    with ParamExtractor(port) as ex:
        trial = preview_signature(ex, 0x14, preset, convention=FASTCALL, num_args=1)
        assert trial.previous_source == "missing" and trial.candidate_source == "explicit"
        assert trial.before.call_sites[0].argument(0).return_trace.failure
        assert trial.after.call_sites[0].argument(0).raw_value == Concrete(13)
        assert trial.affected == (0,) and trial.difference.changed and ex.return_policy is None
        assert json.loads(json.dumps(trial.to_dict()))["type"] == "SignatureTrial"
        assert ex.extract_call(0x14, convention=FASTCALL, num_args=1).argument(0).return_trace is None
    book = ReviewSession("trial")
    book.record(trial.before, revision_id="r1")
    assert any(c.kind == "helper" and c.ea == LEAF for c in book.causes())
    book.set_preset(preset)
    book.set_preset(replace(preset, return_size=2))
    book.set_memory_preset(SINK, MemorySummary((MemoryEffect.write(0, 2, data=b"\xff\x00"),), CDECL))
    path = tmp_path / "trial.json"
    book.save(path)
    reopened = ReviewSession.open(path, database_id="trial", revision_id="r1")
    assert reopened.memory_presets == book.memory_presets
    assert reopened.undo_preset() and reopened.presets == (preset,)
    assert reopened.undo_preset() and not reopened.presets and not reopened.undo_preset()
    reopened.set_memory_preset(SINK, None)
    assert not reopened.memory_presets


@pytest.mark.parametrize("edit", [
    {"abi": "invalid"}, {"abi": "aapcs64"}, {"callable": "none"},
    {"effects": [{"kind": "write", "size": 2, "data": "ff", "argument": 0}]},
    {"effects": [{"kind": "fill", "size": 1, "value": 257, "argument": 0}]},
    {"effects": [{"kind": "copy", "size": 2, "argument": 0}]},
    {"effects": [{"kind": "read", "length_from_arg": 0, "argument": 0}]},
])
def test_memory_summary_validation_is_data_only(edit):
    doc = encode_summary(MemorySummary.memcpy(CDECL), "x86")
    with pytest.raises(ValueError):
        decode_summary(dict(doc, **edit), "x86")


def _comparison():
    first, different = _fingerprint("first"), _fingerprint("moved")
    return _compare(_report(A, B, C), _report(X, Y, Z), NEW,
                    before_fingerprints={A: first}, after_fingerprints={X: different})


def test_deferred_unique_suggestion_and_manual_decisions_resume_atomically(tmp_path):
    diff = _comparison()
    assert len(diff.candidates) == 1 and not diff.mapping
    reasons = diff.explain(A, X)
    assert reasons["oppose"] == ("caller",) and "context" in reasons["support"]
    assert len(diff.explain(A, Z)["missing"]) == 4
    diff.defer(A, X)
    assert not diff.candidates and diff.deferred and not diff.mapping
    diff.mark_added(Z, before_target=A[0])
    diff.mark_removed(C, after_target=X[0])
    diff.confirm(B, Y)
    file = tmp_path / "decisions.json"
    diff.save_progress(file)
    live = _comparison()
    live.restore_progress(file)
    assert live.to_dict() == diff.to_dict()
    live.confirm(A, X)
    assert not live.deferred and live.undo() and live.deferred
    live.reject(A, X)
    assert live.rejected and live.undo() and live.deferred
    for _ in range(4):
        assert live.undo()
    assert not live.undo() and live.candidates and not live.mapping
    bad = deepcopy(diff.progress())
    bad["actions"].append(["confirm", ["0x1", "0x2"], ["0x3", "0x4"]])
    with pytest.raises(ValueError):
        live.restore_progress(bad)
    assert not live.deferred and not live.mapping
    with pytest.raises(ValueError):
        _compare(_report(A, B), _report(X, Y, Z), NEW).restore_progress(file)


def test_transfer_previews_both_sides_preserves_provenance_and_never_overwrites():
    source, current = ReviewSession("old"), ReviewSession("new")
    source.record(_report(A, B))
    source.set_build(OLD)
    source.annotate(*A, 0, decision="confirmed", comment="old")
    source.annotate(*B, 0, decision="rejected")
    current.record(_report(X, Y))
    current.set_build(NEW)
    current.annotate(*X, 0, decision="rejected", comment="new")
    changes = {A: X, B: Y}
    conflict, ready = current.preview_transfer(source, changes)
    assert conflict.status == "conflict" and ready.status == "ready"
    assert conflict.existing.comment == "new" and conflict.source.comment == "old"
    with pytest.raises(ValueError):
        current.transfer_notes(source, changes)
    assert current.note(*Y, 0) is None
    current.transfer_notes(source, {B: Y})
    assert current.status(*Y, 0) == "needs_review"
    restored = ReviewSession.from_dict(current.to_dict(), database_id="new")
    assert restored.note_history[-1].source == ("old", "one", (*B, 0), 0)
    assert restored.undo_note() and restored.note(*Y, 0) is None


@pytest.mark.parametrize("mutation", ["undo", "origin", "snapshot", "action", "preset", "empty", "duplicate", "abi"])
def test_invalid_extension_data_cannot_silently_replace_a_legacy_snapshot(mutation):
    book = _book()
    for decision in ("confirmed", "rejected"):
        book.annotate(*A, 0, decision=decision)
    for width in (2, 4):
        book.set_preset(SignaturePreset(A[0], "cdecl", 1, return_size=width))
    book.set_memory_preset(A[0], MemorySummary.memmove(CDECL))
    data = book.to_dict()
    event = data["note_history"][0]
    if mutation == "undo":
        event["action"] = "undo"
    elif mutation == "origin":
        event["source"] = ["db", None, [hex(A[0]), hex(A[1]), 0], 0]
    elif mutation == "snapshot":
        event["note"]["snapshot"] = 1
    elif mutation == "action":
        event["action"] = "unknown"
    elif mutation == "preset":
        data["preset_history"][1][1]["func_ea"] = "0x1"
    elif mutation == "empty":
        data["preset_history"] = []
    elif mutation == "duplicate":
        data["memory_presets"] *= 2
    else:
        data["memory_presets"][0][1]["abi"] = "unknown"
    with pytest.raises(ValueError):
        ReviewSession.from_dict(data, database_id="notes")


def test_trial_keeps_guessed_prototypes_and_partial_signatures_explicit(port):
    from idanalysister import FunctionSpec, ReturnPolicy
    from idanalysister.conventions.inference import PrototypeConvention
    from idanalysister.core.ida_types import FunctionPrototype

    caller(port)
    leaf(port)
    port.set_function(SINK, SINK+1)
    guess = FunctionPrototype("fastcall", (), guessed=True, return_size=4)
    port.set_prototype(LEAF, guess)
    policy = ReturnPolicy({LEAF: FunctionSpec(PrototypeConvention(guess), 2, 4)})
    with ParamExtractor(port, return_policy=policy) as ex:
        trial = preview_signature(ex, 0x14, SignaturePreset(LEAF), convention=FASTCALL, num_args=1)
        assert trial.previous_source == "guessed" and trial.candidate_source == "partial + guessed"
        assert ex.return_policy is policy
        with pytest.raises(TypeError):
            preview_signature(ex, 0x14, object())
        with pytest.raises(TypeError):
            preview_signature(ex, 0x14, SignaturePreset(LEAF), policy="invalid")
        with pytest.raises(ValueError, match="helper"):
            preview_signature(ex, 0x14, SignaturePreset(LEAF, types="0:u8"))


def test_symbolic_helper_without_return_substitution_groups_both_calls(port):
    caller(port)
    caller(port, start=0x20)
    leaf(port)
    port.set_function(SINK, SINK+1)
    with ParamExtractor(port) as ex:
        book = ReviewSession("demo")
        book.record(ex.extract_calls(SINK, FASTCALL, 1, trace=True))
    causes = book.causes()
    assert any(item.kind == "helper" and item.ea == LEAF and item.calls == 2 for item in causes)


@pytest.mark.parametrize("bad", [False, [], {}, ["defer"], ["unknown", ["0x0", "0x0"], ["0x0", "0x0"]]])
def test_bad_decision_log_does_not_clear_existing_decisions(bad):
    progress = _comparison()
    progress.defer(A, X)
    original = progress.progress()
    with pytest.raises(ValueError):
        progress.restore_progress(dict(original, actions=[bad]))
    assert progress.progress() == original


def test_input_already_confirmed_never_becomes_deferred():
    progress = _comparison()
    progress.confirm(A, X)
    with pytest.raises(ValueError):
        progress.defer(A, X)
    assert progress.mapping == {A: X}


def test_unknown_wrong_shape_memory_preset_payloads_are_rejected():
    with pytest.raises(TypeError):
        encode_summary({}, "x86")
    data = dict(kind="write", argument=0, size=1)
    for extra in ({"extra": 3}, {"data": 3}, {"data": "ff "}, {"data": "ff  "}):
        with pytest.raises(ValueError):
            decode_summary({"effects": [dict(data, **extra)]}, "x86")


def test_hex_name_collision_import_stub_priority_and_invalid_name(port):
    port.name_matches = lambda keys: ((0x808, "_Func@4"), (0x900, "__imp__Func@4"))
    port.address_of_name = lambda name: 0x900 if name == "Func" else None
    with ParamExtractor(port) as ex:
        assert preview_targets(ex, "Func").require() == (0x900,)
        with pytest.raises(ValueError):
            preview_targets(ex, [0] * 65537)
