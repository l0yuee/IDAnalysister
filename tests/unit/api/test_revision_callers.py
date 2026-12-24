"""Boundary cases for v2.0.1 name resolution, transfers, evidence and secondary results."""

import json
from dataclasses import replace

import pytest

from idanalysister import (
    FASTCALL, ArgumentResult, CallSiteResult, Concrete, ExtractionReport, MemoryRef, MemoryRequest,
    ParamExtractor, ReviewSession, ValueKind, read_report, redacted_preview,
)
from idanalysister.adapters.hexrays_backend import CallArguments
from idanalysister.api.batch import BatchTarget
from idanalysister.api.relocation import BuildIdentity, Relocation
from idanalysister.conventions.base import ArgSlot, SlotKind
from idanalysister.core.bitslice import computed, origins_of, with_origins
from idanalysister.core.ida_types import FunctionPrototype
from idanalysister.core.insn_model import Operand, OperandKind
from idanalysister.core.x86_model import X86Instruction
from idanalysister.errors import WrongThreadError
from idanalysister.typespec import AggregateValue
from idanalysister.ui.models import evidence

from ..conftest import ECX, blocks, imm, insn, mem_direct, reg

START, SITE, TARGET, STUB, OTHER = 0x100, 0x104, 0x200, 0x300, 0x400
IDS = dict(database_id="demo", profile_id="A")


def transfer(at, dest, mnemonic="call"):
    return insn(at, mnemonic, 4, [Operand(OperandKind.NEAR, 0, addr=dest)], written=(False,))


def route(port, monkeypatch, via=TARGET):
    monkeypatch.setattr(port, "address_of_name", {"demo": TARGET}.get)
    port.add_instructions([insn(START, "mov", 4, [reg(0, ECX), imm(1, 7)]), transfer(SITE, via)])
    port.set_function(START, START + 8, blocks((START, START + 8)))
    for at in (STUB, OTHER):
        port.set_function(at, at + 4, blocks((at, at + 4)))
        port.add_instruction(transfer(at, TARGET, "jmp"))
    monkeypatch.setattr(port, "stubs_of", lambda ea: (STUB, OTHER) if ea == TARGET else ())


@pytest.mark.parametrize("dest,expected", [(TARGET, [SITE, STUB, OTHER]), (STUB, [SITE, OTHER])])
def test_uncalled_stubs_remain_visible_alongside_real_callers(port, monkeypatch, dest, expected):
    route(port, monkeypatch, dest)
    with ParamExtractor(port) as ex:
        report = ex.extract_calls(TARGET, FASTCALL, 1)
        assert [s.call_ea for s in report.call_sites] == expected
        assert ex.extract_batch([TARGET], FASTCALL, 1).reports == (report,)
        arg = ex.extract_call(SITE, TARGET, FASTCALL, 1, trace=True).argument(0)
        hops = [item.address for item in arg.evidence if item.kind == "jump_stub"]
        assert hops == ([] if dest == TARGET else [STUB])


def test_missing_revision_counter_also_invalidates_stubs(port, monkeypatch):
    route(port, monkeypatch, STUB)
    monkeypatch.setattr(port, "database_revision", lambda: None)
    with ParamExtractor(port) as ex:
        assert ex.extract_call(SITE, TARGET, FASTCALL, 1).argument(0).raw_value == Concrete(7)
        monkeypatch.setattr(port, "stubs_of", lambda ea: ())
        with pytest.raises(ValueError, match="conflicts"):
            ex.extract_call(SITE, TARGET, FASTCALL, 1)


@pytest.mark.parametrize("operation", ["batch", "incremental", "single_name", "paths", "memory"])
def test_named_requests_match_numeric_requests(port, monkeypatch, operation):
    route(port, monkeypatch)
    port.set_memory(7, b"a")
    with ParamExtractor(port) as ex:
        if operation == "paths":
            assert ex.extract_paths(SITE, "demo", "fastcall", 1) == ex.extract_paths(SITE, TARGET, FASTCALL, 1)
        elif operation == "memory":
            request = MemoryRequest.argument(0, size=1)
            assert ex.trace_memory(SITE, request, func_ea="demo", convention="fastcall") == ex.trace_memory(
                SITE, request, func_ea=TARGET, convention=FASTCALL)
        else:
            expected = ex.extract_batch([TARGET], FASTCALL, 1)
            if operation == "single_name":
                assert ex.extract_batch("demo", "fastcall", 1) == expected
                return
            items = ["demo", BatchTarget("demo", "fastcall", 1), BatchTarget(TARGET, FASTCALL, 1)]
            if operation == "batch":
                assert ex.extract_batch(items, "fastcall", 1) == expected
            else:
                job = ex.start_incremental(items, "fastcall", 1, **IDS)
                assert job.run() == expected
                resume = ex.start_incremental([TARGET], FASTCALL, 1, checkpoint=job.checkpoint(), **IDS)
                assert resume.run() == expected and resume.reused_sites == expected.call_count


def test_empty_prototype_keeps_extension_evidence(port, monkeypatch):
    route(port, monkeypatch)
    port.set_prototype(TARGET, FunctionPrototype("fastcall", (), guessed=True))
    with ParamExtractor(port) as ex:
        arg = ex.extract_call(SITE, num_args=1, trace=True).argument(0)
        assert arg.raw_value == Concrete(7)
        assert {"prototype_extension", "guessed_prototype"} <= set(arg.assumptions)
        assert "platform_convention" not in arg.assumptions


@pytest.mark.parametrize("method", [
    "database_revision", "code_refs_to", "decode_at", "prev_head", "get_func_start", "register_view", "read_int",
])
def test_thread_error_reaches_caller_instead_of_a_batch_result(port, monkeypatch, method):
    route(port, monkeypatch)

    def reject(*args):
        raise WrongThreadError("execute_sync")

    if method == "read_int":
        port.add_instruction(insn(START, "mov", 4, [reg(0, ECX), mem_direct(1, 0x500)]))
    monkeypatch.setattr(port, method, reject)
    with pytest.raises(WrongThreadError, match="execute_sync"), ParamExtractor(port) as ex:
        ex.extract_batch([TARGET], FASTCALL, 1)


def test_hexrays_rejects_ambiguous_or_differently_sized_arguments(port, monkeypatch):
    answers = CallArguments({0: Concrete(12)}, {("register", ECX): (4, Concrete(12))})
    with ParamExtractor(port) as ex:
        monkeypatch.setattr(ex, "_hexrays", type("Backend", (), {"resolve_call_args": lambda *_: answers})())
        for slot in [ArgSlot(0, SlotKind.REGISTER, reg=ECX, size=1),
                     ArgSlot(0, SlotKind.REGISTER, reg=ECX, size=8),
                     ArgSlot(0, SlotKind.COMPOSITE, size=4)]:
            assert ex._try_hexrays(SITE, 1, [slot])[0] == {}
        assert ex._try_hexrays(SITE, 1, FASTCALL.slots(1, port))[0] == {0: Concrete(12)}


def sourced(addr):
    value = computed(42, ValueKind.INT, MemoryRef(addr, Concrete(41)))
    arg = ArgumentResult(0, value, value)
    return ExtractionReport(TARGET, (CallSiteResult(SITE, TARGET, (arg,), START),))


def test_review_keeps_sources_out_of_value_equality():
    before = sourced(0x820)
    after = sourced(0x830)
    assert before == after
    assert not before.diff(after).changed
    assert before.diff_evidence(after).changed
    saved = read_report(before.to_dict())
    assert saved.call_sites[0].argument(0).raw_value.from_memory == 0x820
    assert not saved.diff_evidence(before).changed
    assert "0x820" not in str(redacted_preview(saved).to_dict())
    move = Relocation(BuildIdentity("demo", "test", 0), BuildIdentity("demo", "test", 0x1000))
    assert move.align(saved.call_sites[0]).argument(0).raw_value.from_memory == 0x1820


def test_memory_origins_survive_history_and_move_and_are_redacted(tmp_path):
    pointer = with_origins(Concrete(0x499, ValueKind.POINTER), (0, 0x987))
    value = Concrete(AggregateValue("struct", (("ptr", pointer),)), ValueKind.AGGREGATE)
    arg = ArgumentResult(0, pointer, value)
    site = CallSiteResult(SITE, TARGET, (arg,), START)
    report = ExtractionReport(TARGET, (site,))
    session = ReviewSession("example")
    session.record(report)
    session.save(tmp_path / "book.json")
    restored = ReviewSession.open(tmp_path / "book.json", database_id="example").current.report
    assert restored.to_dict() == report.to_dict()
    recovered = restored.call_sites[0].argument(0)
    assert origins_of(recovered.processed_value.value["ptr"]) == (0, 0x987)
    assert [d.ea for d in evidence(site, recovered) if d.kind == "Memory source"] == [0, 0x987]
    moved = Relocation(BuildIdentity("m", "b", 0), BuildIdentity("m", "b", 0x2000)).align(site)
    field = moved.argument(0).processed_value.value["ptr"]
    assert field.value == 0x2499 and origins_of(field) == (0x2000, 0x2987)
    alternate = replace(arg, raw_value=with_origins(pointer, (0x987, 0)))
    assert not report.diff_evidence(ExtractionReport(TARGET, (replace(site, arguments=(alternate,)),))).changed
    report.export_html(tmp_path / "full.html")
    assert "0x987" in (tmp_path / "full.html").read_text(encoding="utf-8")
    for ext in ("html", "csv", "json"):
        path = tmp_path / ("shared." + ext)
        redacted_preview(restored).export(path)
        assert "0x987" not in path.read_text(encoding="utf-8-sig")


@pytest.mark.parametrize("invalid", [None, [], ["-0x1"], [True], ["0x1", "0x1"], ["0x10000000000000000"]])
def test_memory_origins_require_canonical_unique_addresses(invalid):
    data = sourced(0x820).to_dict()
    data["call_sites"][0]["arguments"][0]["raw_value"]["memory_origins"] = invalid
    with pytest.raises(ValueError):
        read_report(data)


@pytest.mark.parametrize("trace", [False, True])
def test_incremental_result_preserves_computed_origin(port, trace):
    port.set_memory(0x500, b"\x05\x00\x00\x00")
    port.add_instructions([insn(START, "mov", 2, [reg(0, ECX), mem_direct(1, 0x500)]),
                           insn(START + 2, "add", 2, [reg(0, ECX), imm(1, 2)]), transfer(SITE, TARGET)])
    port.set_function(START, SITE + 4, blocks((START, SITE + 4)))
    with ParamExtractor(port) as ex:
        one = ex.start_incremental([TARGET], FASTCALL, 1, trace=trace, **IDS)
        initial = one.run()
        assert initial.call_sites[0].argument(0).raw_value.from_memory == 0x500
        checkpoint = json.loads(json.dumps(one.checkpoint()))
        two = ex.start_incremental([TARGET], "fastcall", 1, trace=trace, checkpoint=checkpoint, **IDS)
        again = two.run()
        assert two.reused_sites == 1
        assert again.call_sites[0].argument(0).raw_value.from_memory == 0x500
        assert again.to_dict() == initial.to_dict()


@pytest.mark.parametrize("mnemonic", ["jmp", "call"])
def test_self_jump_through_stub_is_not_a_recursive_call(port, monkeypatch, mnemonic):
    route(port, monkeypatch)
    port.set_function(TARGET, TARGET + 8, blocks((TARGET, TARGET + 8)))
    port.add_instructions([insn(TARGET, "mov", 4, [reg(0, ECX), imm(1, 9)]),
                           transfer(TARGET + 4, STUB, mnemonic)])
    with ParamExtractor(port) as ex:
        actual = {s.call_ea for s in ex.extract_calls(TARGET, FASTCALL, 1).call_sites}
        if mnemonic == "jmp":
            assert actual == {SITE, STUB, OTHER}
            with pytest.raises(ValueError, match="tail jump"):
                ex.extract_call(TARGET + 4, TARGET, FASTCALL, 1)
        else:
            assert actual == {SITE, TARGET + 4, OTHER}


def test_names_for_summary_origin_and_discovery(port, monkeypatch):
    route(port, monkeypatch)
    monkeypatch.setattr(port, "address_of_name", {"caller": START}.get)
    with ParamExtractor(port) as ex:
        assert ex.summarize_function("caller", "fastcall", 1) == ex.summarize_function(START, FASTCALL, 1)
        assert ex.discover_calls("caller") == ex.discover_calls(START)
        for method, args in ((ex.trace_origin, (SITE, 0)), (ex.trace_return, (SITE,))):
            assert method(*args, convention="fastcall", num_args=1) == method(*args, convention=FASTCALL, num_args=1)


@pytest.mark.parametrize("recognized", [True, False])
def test_changing_pc_thunk_invalidates_otherwise_unchanged_caller(port, monkeypatch, recognized):
    port.set_function(START, SITE + 4, blocks((START, SITE + 4)))
    port.set_function(OTHER, OTHER + 8, blocks((OTHER, OTHER + 8)))
    port.add_instructions([transfer(START, OTHER), transfer(SITE, TARGET)])
    base = port.decode_at

    def decode(ea):
        ins = base(ea)
        if ea == START and base(OTHER + 4).mnem == "ret":
            return X86Instruction(**vars(replace(ins, implicit_reg_writes=(ECX,))), call_results=((ECX, SITE),))
        return ins

    def toggle(active):
        port.add_instruction(insn(OTHER + 4, "ret" if active else "nop", 4, []))

    monkeypatch.setattr(port, "decode_at", decode)
    toggle(recognized)
    with ParamExtractor(port) as ex:
        first = ex.start_incremental([TARGET], FASTCALL, 1, trace=True, **IDS)
        original = first.run()
        snap = first.checkpoint()
        toggle(not recognized)
        job = ex.start_incremental([TARGET], FASTCALL, 1, trace=True, checkpoint=snap,
                                   changed_addresses=[OTHER + 4], **IDS)
        actual = job.run()
        fresh = ex.extract_batch([TARGET], FASTCALL, 1, trace=True)
        resolved = original if recognized else fresh
        assert resolved.call_sites[0].argument(0).raw_value == Concrete(SITE, ValueKind.POINTER)
        assert original != fresh
        assert actual.to_dict() == fresh.to_dict() and job.reused_sites == 0


def test_known_memory_source_invalidates_untraced_result_even_with_empty_user_dependencies(port):
    port.set_memory(0x500, b"\x05\x00\x00\x00")
    port.add_instructions([insn(START, "mov", 2, [reg(0, ECX), mem_direct(1, 0x500)]),
                           insn(START + 2, "add", 2, [reg(0, ECX), imm(1, 2)]), transfer(SITE, TARGET)])
    port.set_function(START, SITE + 4, blocks((START, SITE + 4)))
    with ParamExtractor(port) as ex:
        options = dict(dependencies={(TARGET, SITE): []}, **IDS)
        one = ex.start_incremental([TARGET], FASTCALL, 1, **options)
        assert one.run().call_sites[0].argument(0).raw_value == Concrete(7)
        checkpoint = one.checkpoint()
        port.set_memory(0x500, b"\x06")
        two = ex.start_incremental([TARGET], FASTCALL, 1, checkpoint=checkpoint, changed_addresses=[0x500], **options)
        assert two.run().call_sites[0].argument(0).raw_value == Concrete(8)
        assert two.reused_sites == 0
