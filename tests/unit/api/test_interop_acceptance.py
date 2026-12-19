"""Snapshots and live reports should agree after data-only normalization."""

import json
from dataclasses import replace

from idanalysister import (
    FASTCALL, MS_X64, SYSV_X64, ArgumentResult, CallSiteResult, Concrete, ExtractionReport, ParamExtractor,
    QueryScope, ReviewSession, Symbolic, ValueKind, read_report, redacted_preview,
)
from idanalysister.core.insn_model import Operand, OperandKind
from idanalysister.locators.base import Locator, LocatorOutcome

from ..conftest import ECX, RCX, RDI, blocks, imm, insn, reg


def test_legacy_nested_fields_preserve_payload_without_inventing_scalar_types():
    # Legacy aggregate fields have no declaration to distinguish formatted
    # hexadecimal text from an integer. Keep the data across the next export.
    encoded = {
        "kind": "struct",
        "items": {
            "values": {"kind": "array", "items": ["0x1000000000000001", 7]},
            "buffer": {"encoding": "hex", "data": "0041"},
        },
    }
    data = {
        "schema_version": 1, "type": "ExtractionReport", "func_ea": "0x200",
        "call_sites": [{
            "type": "CallSiteResult", "call_ea": "0x10", "func_ea": "0x200",
            "arguments": [{
                "type": "ArgumentResult", "index": 0,
                "raw_value": {"type": "Concrete", "kind": "INT", "value": 42},
                "processed_value": {"type": "Concrete", "kind": "AGGREGATE", "value": encoded},
            }],
        }],
    }
    old = read_report(data)
    assert old.scope is None
    fields = old.call_sites[0].argument(0).processed_value.value
    assert fields["values"].value[0] == Concrete("0x1000000000000001", ValueKind.UNKNOWN_KIND)
    assert fields["values"].value[1] == Concrete(7, ValueKind.UNKNOWN_KIND)
    assert fields["buffer"] == Concrete(b"\x00A", ValueKind.UNKNOWN_KIND)
    assert fields.to_dict() == encoded
    snapshot = read_report(json.loads(old.to_json()))
    assert not old.diff_evidence(snapshot).changed
    assert old.diff_evidence(snapshot).unknown_scope == (0x200,)


def test_freezing_extension_bytes_does_not_invalidate_the_evidence():
    decoded = bytearray(b"ABC")
    arg = ArgumentResult(0, Concrete(0x40), Concrete(decoded, ValueKind.BYTES))
    report = ExtractionReport(0x20, (CallSiteResult(0x10, 0x20, (arg,)),), scope=QueryScope())
    imported = read_report(json.loads(report.to_json()))
    frozen = ReviewSession("local").record(report).report

    for snapshot in (imported, frozen):
        assert snapshot.to_dict() == report.to_dict()
        assert type(snapshot.call_sites[0].argument(0).processed_value.value) is bytes
        assert not report.diff_evidence(snapshot).changed

    pair = replace(report, call_sites=(*report.call_sites, replace(imported.call_sites[0], call_ea=0x11)))
    assert len(pair.group_by_argument(0, evidence=True)) == 1
    assert pair.deduplicate(evidence=True).call_count == 1
    decoded[0] = ord("D")
    assert pair.deduplicate(evidence=True).call_count == 2
    for snapshot in (imported, frozen):
        delta = report.diff_evidence(snapshot)
        assert delta.changed[0].arguments[0].fields == ("processed",)


def test_call_only_export_does_not_authorize_reusing_an_unknown_configuration(port64):
    port64.set_function(0x100, 0x110, blocks((0x100, 0x110)))
    port64.add_instructions([
        insn(0x100, "mov", 5, [reg(0, RCX), imm(1, 7)]),
        insn(0x105, "mov", 5, [reg(0, RDI), imm(1, 7)]),
        insn(0x10A, "call", 5, [Operand(OperandKind.NEAR, 0, addr=0x2000)], written=(False,)),
    ])
    with ParamExtractor(port64) as ex:
        ms = ex.extract_call_report(0x10A, convention=MS_X64, num_args=1)
        sysv = ex.extract_call_report(0x10A, convention=SYSV_X64, num_args=1)
    assert ms.call_sites == sysv.call_sites
    assert ms.call_sites[0].argument(0).raw_value == Concrete(7)
    assert ms.diff_evidence(sysv).configuration_changed == (0x2000,)

    key = (0x2000, 0x10A, 0)
    scoped = ReviewSession("local")
    scoped.record(ms)
    scoped.annotate(*key, decision="confirmed")
    scoped.record(read_report(ms.to_dict()))
    assert scoped.status(*key) == "confirmed"
    scoped.record(read_report(sysv.to_dict()))
    assert scoped.status(*key) == "needs_review"

    # A CallSiteResult contains no signature, even if its payload matches.
    unscoped = ReviewSession("local")
    unscoped.record(read_report(ms.call_sites[0].to_dict()))
    unscoped.annotate(*key, decision="confirmed")
    unscoped.record(read_report(sysv.call_sites[0].to_dict()))
    assert unscoped.current.report.scope.source == "single"
    assert unscoped.status(*key) == "needs_review"


def test_locator_override_requires_review_even_if_trace_is_off(port):
    from ..test_return_transport import function, materialize, transfer

    class Literal(Locator):
        def matches(self, instr):
            return instr.mnem == "mov" and instr.operands[1].kind is OperandKind.IMMEDIATE

        def extract(self, instr, dest_operand, ctx):
            return LocatorOutcome.resolved(Concrete(instr.operands[1].imm_value))

    function(port, materialize(0x10, ECX, 7), transfer(0x11, 0x200))
    with ParamExtractor(port) as ex:
        before = ex.extract_call_report(0x11, convention=FASTCALL, num_args=1)
        ex.registry.register(Literal(), priority=90)
        after = ex.extract_call_report(0x11, convention=FASTCALL, num_args=1)
    assert before.call_sites == after.call_sites
    assert before.diff_evidence(after).configuration_changed == (0x200,)
    session = ReviewSession("local")
    session.record(after)
    session.annotate(0x200, 0x11, decision="confirmed")
    session.record(read_report(after.to_dict()))
    assert session.status(0x200, 0x11) == "needs_review"


def test_return_step_limit_remains_searchable_after_import(port, tmp_path):
    from ..test_return_substitution import caller, leaf, policy

    caller(port)
    leaf(port)
    with ParamExtractor(port, return_policy=policy(max_steps=0)) as ex:
        report = ex.extract_call_report(0x14, convention=FASTCALL, num_args=1, trace=True)

    for candidate in (report, read_report(json.loads(report.to_json()))):
        arg = candidate.call_sites[0].argument(0)
        assert arg.raw_value == Symbolic("ret(0x12)") and arg.return_trace.truncated
        assert arg.review.coverage == "complete" and arg.review.interpretation == "symbolic"
        assert arg.review.suggestion and arg.review.stop_ea == 0x14
        assert candidate.filter(limit="return step", stop_ea=0x14).call_count == 1
        preview = redacted_preview(candidate)
        row, = preview.to_dict()["rows"]
        assert row["coverage"] == "complete" and row["truncated"] is False
        assert row["return_status"] == "truncated" and row["limit_count"] == len(arg.review.limits) > 0
        for extension in ("json", "csv", "html"):
            path = tmp_path / f"redacted.{extension}"
            preview.export(path)
            data = path.read_text("utf-8-sig")
            assert "return_status" in data and "limit_count" in data
            assert "ret(0x12)" not in data and "return step" not in data.casefold()
