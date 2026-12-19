"""Additional offline regressions for report import and evidence comparison."""

from dataclasses import replace

import pytest

from idanalysister import (
    MS_X64, ArgumentResult, ArgumentTrace, BatchFailure, BatchReport, CallSiteResult, Candidate, Concrete,
    EvidenceLevel, EvidenceStep, ExtractionReport, ParamExtractor, QueryScope, ReturnStep, ReturnTrace,
    ReviewSession, SignaturePreset, Symbolic, Unknown, UnknownReason, ValueKind, migrate_config, read_report,
    redacted_preview,
)
from idanalysister.adapters.fake_port import FakeIdaPort
from idanalysister.core.insn_model import Operand, OperandKind

from ..conftest import RCX, blocks, insn, mem_direct, reg


def _report(*, value=Concrete(7), scope=QueryScope(), return_arg=None):
    trace = ArgumentTrace(candidates=(Candidate(value),), is_complete=True)
    ret = None
    if return_arg is not None:
        ret = ReturnTrace(Symbolic("ret(0x90)"), value, (ReturnStep(0x90, 0x200, (return_arg,), "7", value, 1),))
    arg = ArgumentResult(0, value, value, trace=trace, return_trace=ret)
    return ExtractionReport(0x20, (CallSiteResult(0x10, 0x20, (arg,)),), scope=scope)


@pytest.mark.parametrize("corrupt", [
    lambda arg: arg.update(evidence_level="PARTIAL"),
    lambda arg: arg.update(evidence_level="UNKNOWN"),
    lambda arg: arg.update(evidence_level=None),
    lambda arg: arg.update(is_known=False),
    lambda arg: arg["trace"]["candidates"][0]["value"].update(value=42),
])
def test_inconsistent_export_cannot_import_as_proven(corrupt):
    data = _report().to_dict()
    corrupt(data["call_sites"][0]["arguments"][0])
    try:
        imported = read_report(data)
    except ValueError:
        return
    assert imported.call_sites[0].argument(0).evidence_level is not EvidenceLevel.PROVEN


def test_all_ones_pointer_payload_round_trips_without_authorizing_a_bad_instruction_address():
    original = _report(value=Concrete((1 << 64) - 1, ValueKind.POINTER))
    assert read_report(original.to_dict()).to_dict() == original.to_dict()
    bad_site = original.to_dict()
    bad_site["call_sites"][0]["call_ea"] = "0xffffffffffffffff"
    with pytest.raises(ValueError):
        read_report(bad_site)


def test_failed_dereference_at_all_ones_can_be_reopened_for_review(port64):
    port64.set_function(0x100, 0x120, blocks((0x100, 0x120)))
    port64.add_instructions([
        insn(0x100, "mov", 4, [reg(0, RCX, 8), mem_direct(1, (1 << 64) - 1, size=8)]),
        insn(0x104, "call", 4, [Operand(OperandKind.NEAR, 0, addr=0x2000)], written=(False,)),
    ])
    with ParamExtractor(port64) as ex:
        original = ex.extract_calls(0x2000, MS_X64, 1, trace=True)
    arg = original.call_sites[0].argument(0)
    assert not arg.is_known and arg.raw_value.addr == (1 << 64) - 1
    assert any(step.address == arg.raw_value.addr for step in arg.evidence)
    assert read_report(original.to_dict()).to_dict() == original.to_dict()


@pytest.mark.parametrize("payload", ["0x0000", "0xyz", "0x1000000000000001", "-0x1000000000000001"])
def test_legacy_extension_text_keeps_its_type_when_exported_again(payload):
    original = _report(value=Concrete(payload))
    imported = read_report(original.to_dict())
    assert imported.call_sites[0].argument(0).processed_value.value == payload


def test_unknown_query_scope_cannot_reuse_prior_confirmation():
    session = ReviewSession("local")
    session.record(_report(scope=QueryScope("unknown")))
    session.annotate(0x20, 0x10, 0, decision="confirmed")
    session.record(_report(scope=QueryScope("unknown")))
    assert session.status(0x20, 0x10, 0) == "needs_review"


def test_return_evidence_hashes_supported_byte_payloads_and_distinguishes_signed_zero():
    report = _report(return_arg=Concrete(bytearray(b"abc"), ValueKind.BYTES))
    assert len(report.group_by_argument(0, evidence=True)) == 1
    assert report.deduplicate(evidence=True).call_count == 1
    before = _report(return_arg=Concrete(-0.0, ValueKind.FLOAT))
    after = _report(return_arg=Concrete(+0.0, ValueKind.FLOAT))
    assert before.diff_evidence(after).changed[0].arguments[0].fields == ("returns",)


def test_path_evidence_includes_all_three_conditional_forks():
    arg = _report().call_sites[0].argument(0)
    choices = tuple(EvidenceStep(kind, 0x8) for kind in ("conditional_move", "conditional_set", "conditional_carry"))
    trace = replace(arg.trace, evidence=(EvidenceStep("definition", 0x8), *choices))
    assert replace(arg, trace=trace).path_evidence == choices


@pytest.mark.parametrize(("arch", "abi"), [
    ("x86", "ms_x64"), ("x86", "sysv_x64"), ("x86_64", "aapcs64"),
    ("aarch64", "cdecl"), ("aarch64", "ms_x64"),
])
def test_auto_config_resolves_against_the_open_database_before_use(arch, abi):
    config = migrate_config({"convention": abi, "num_args": 4})
    port = FakeIdaPort(architecture=arch, pointer_size=4 if arch == "x86" else 8)
    with ParamExtractor(port) as ex, pytest.raises(ValueError):
        ex.build_from_config(config)


def test_session_cannot_load_an_incompatible_preset_or_copy_decisions_across_architectures(tmp_path):
    old, new = ReviewSession("old", architecture="x86"), ReviewSession("new", architecture="aarch64")
    old.record(_report())
    new.record(_report())
    old.annotate(0x20, 0x10, 0, decision="confirmed")
    with pytest.raises(ValueError):
        new.transfer_notes(old, {(0x20, 0x10): (0x20, 0x10)})
    assert not new.notes
    with pytest.raises(ValueError):
        new.set_preset(SignaturePreset(0x20, "ms_x64", 2))
    new.set_preset(SignaturePreset(0x20, "aapcs64", 2))
    path = tmp_path / "arm.json"
    new.save(path)
    assert ReviewSession.open(path).presets == new.presets


def test_redacted_view_keeps_call_and_argument_decisions_separate(tmp_path):
    book, report = ReviewSession("local"), _report()
    book.record(report)
    book.annotate(0x20, 0x10, decision="rejected", comment="private-call-comment")
    book.annotate(0x20, 0x10, 0, decision="confirmed", comment="private-arg-comment")
    view = redacted_preview(report, session=book)
    for ext in ("json", "csv", "html"):
        path = tmp_path / f"review.{ext}"
        view.export(path)
        text = path.read_text(encoding="utf-8-sig")
        assert "confirmed" in text and "rejected" in text
        assert "private-" not in text


def test_redaction_separates_uncollected_limits_and_unsolved_returns():
    report = _report()
    row, = redacted_preview(report).to_dict()["rows"]
    assert row["limit_count"] == 0 and row["return_status"] is None
    site, = report.call_sites
    failure = Unknown(UnknownReason.NO_DEFINITION_FOUND, "private-message")
    result = ReturnTrace(Symbolic("ret(private)"), failure)
    arg = ArgumentResult(0, result.original, result.original, return_trace=result)
    updated = replace(report, call_sites=(replace(site, arguments=(arg,)),))
    row, = redacted_preview(updated).to_dict()["rows"]
    assert row["return_status"] == "unresolved" and row["limit_count"] is None
    assert row["truncated"] is None and row["coverage"] == "uncollected" and "private" not in str(row)


def test_partial_and_failed_rows_share_one_redacted_target_identity():
    # A revision change during a target can produce a partial report and a failure for that same target.
    partial = replace(_report(), cancelled=True)
    batch = BatchReport((partial,), (BatchFailure(partial.func_ea, "private-revision-error"),),
                        cancelled=True, requested_targets=(partial.func_ea,))
    rows = redacted_preview(batch).to_dict()["rows"]
    assert any(row["coverage"] == "failed" for row in rows)
    assert any(row["index"] == 0 for row in rows)
    assert len({row["target"] for row in rows}) == 1


def test_review_snapshot_detaches_mutable_payloads_before_a_decision(tmp_path):
    raw, source = bytearray(b"before"), bytearray(b"original")
    report = _report(value=Concrete(raw, ValueKind.BYTES), return_arg=Concrete(source, ValueKind.BYTES))
    book = ReviewSession("local")
    book.record(report)
    book.annotate(0x20, 0x10, 0, decision="confirmed")
    raw[:] = b"after"
    source[:] = b"later"
    path = tmp_path / "history.json"
    book.save(path)
    for snapshot in (book.current, ReviewSession.open(path).current):
        arg = snapshot.report.call_sites[0].argument(0)
        assert arg.raw_value.value == arg.processed_value.value == arg.candidates[0].value.value == b"before"
        assert arg.return_trace.steps[0].arguments[0].value == b"original"
        assert type(arg.raw_value.value) is bytes
