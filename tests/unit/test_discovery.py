"""Known transfer targets, deliberately unknown slots and independent call scoring."""

from dataclasses import replace
import json

import pytest

from idanalysister import (
    ParamExtractor,
    UnknownReason,
)
from idanalysister.adapters.fake_port import FakeIdaPort
from idanalysister.core.insn_model import Operand, OperandKind
from idanalysister.discovery.models import DiscoveryReport

from .conftest import (
    EAX,
    EBX,
    ECX,
    EDX,
    ESP,
    blocks,
    imm,
    insn,
    mem_direct,
    mem_displ,
    mem_index,
    mem_phrase,
    reg,
)
from .test_return_transport import function, transfer


def indirect(ea, op=None, *, tail=False):
    return insn(ea, "jmp" if tail else "call", 1, [op or reg(0, EAX)], written=(False,))


def assign(ea, target, value, width=4):
    src = value if isinstance(value, Operand) else imm(1, value, width)
    return insn(ea, "mov", 1, [reg(0, target, width), src])


def leaves(port, *entries):
    for ea in entries:
        function(port, insn(ea, "ret", 1, []))


def addresses(site):
    return tuple(t.func_ea for t in site.targets)


def test_caller_scan_and_single_query(port, tmp_path):
    leaves(port, 0x200, 0x300)
    function(
        port,
        assign(0x100, EBX, 0x200),
        assign(0x101, EAX, reg(1, EBX)),
        indirect(0x102),
        transfer(0x103, 0x300),
        assign(0x104, EAX, 0x200),
        indirect(0x105, tail=True),
    )
    ex = ParamExtractor(port)
    report = ex.discover_calls(0x100)
    assert (
        report.complete and not report.truncated and report.target_count == 3 and report.unresolved_count == 0
    )
    reg_call, direct, tail = report.call_sites
    assert ex.discover_call(0x102) == reg_call
    assert ex.discover_calls(0x100, include_direct=False).call_sites == (reg_call, tail)
    assert direct.is_unique and not direct.indirect and not direct.is_tail and addresses(direct) == (0x300,)
    assert reg_call.indirect and reg_call.target(0x200).evidence[0].origin_eas == (0x102, 0x101, 0x100)
    assert reg_call.target(0x200).result is None and reg_call.target(0x300) is None
    assert not reg_call.is_tail and tail.is_tail and tail.indirect
    assert tail.target(0x200).evidence[0].verified
    score = report.score({0x102: 0x200, 0x103: (0x300, 0x300), 0x105: 0x200, 0x106: ()})
    assert score.precision == score.recall == 1 and score.false_positives == 0
    assert score.missed_calls == (0x106,) and score.unresolved_calls == ()
    for result in (report, reg_call, score):
        path = tmp_path / "分支.json"
        result.export_json(path, indent=None)
        assert json.loads(path.read_text("utf-8")) == result.to_dict() == json.loads(result.to_json())
        with pytest.raises(ValueError):
            result.export_json(path, indent=True)
        assert json.loads(path.read_text("utf-8")) == result.to_dict()
    assert report.to_dict()["call_sites"][0]["targets"][0]["func_ea"] == "0x200"


def test_score_all_reference_edges_even_if_no_site_was_found(port):
    leaves(port, 0x200)
    function(port, transfer(0x100, 0x200), indirect(0x101))
    report = ParamExtractor(port).discover_calls(0x100)
    score = report.score({0x100: [0x200, 0x300], 0x101: (), 0x102: (0x200,)})
    assert score.matched == ((0x100, 0x200),)
    assert score.missing == ((0x100, 0x300), (0x102, 0x200))
    assert score.missed_calls == (0x102,) and score.unresolved_calls == (0x101,)
    assert score.recall == pytest.approx(1 / 3) and score.precision == 1
    extra = report.score({0x100: 0x300})
    assert extra.unexpected == ((0x100, 0x200),) and extra.false_positives == 1
    assert extra.precision == 0 and extra.recall == 0
    empty = DiscoveryReport(0x100, ()).score({})
    assert empty.recall is None and empty.precision is None


@pytest.mark.parametrize("reference", [[], {1: "2"}, {1: b"1"}, {1: {}}, {1: True}, {1: [False]}, {-1: 0}])
def test_reject_malformed_reference_data(reference):
    with pytest.raises((TypeError, ValueError)):
        DiscoveryReport(1, ()).score(reference)


def test_database_change_drops_the_entire_snapshot(port, monkeypatch):
    leaves(port, 0x200)
    function(port, indirect(0x100, mem_direct(0, 0x800)))
    port.set_pointer_table(0x800, [0x200])
    actual_read = port.read_int

    def changed(slot, size):
        port.set_memory(0x900, b"x")
        return actual_read(slot, size)

    monkeypatch.setattr(port, "read_int", changed)
    ex = ParamExtractor(port)
    result = ex.discover_call(0x100)
    assert not result.targets and result.failure.reason is UnknownReason.ANALYSIS_CHANGED
    scan = ex.discover_calls(0x100)
    assert not scan.call_sites and scan.scan_failure.reason is UnknownReason.ANALYSIS_CHANGED


def test_writable_slot_and_import_never_read_numerically(port, monkeypatch):
    leaves(port, 0x200)
    port.set_pointer_table(0x800, [0x200], read_only=False)
    function(port, indirect(0x100, mem_direct(0, 0x800)))
    monkeypatch.setattr(port, "read_int", lambda *_: pytest.fail("mutable bytes must not be read"))
    ex = ParamExtractor(port)
    result = ex.discover_call(0x100)
    assert not result.complete and not result.targets
    assert result.failure.reason is UnknownReason.UNVERIFIED_EVIDENCE
    assert result.unresolved[0].slot_ea == 0x800
    port.set_import(0x800, "fixture_import")
    port.set_read_only(0x800, 4)
    result = ex.discover_call(0x100)
    assert not result.targets and result.unresolved[0].import_name == "fixture_import"
    assert result.to_dict()["unresolved"][0]["slot_ea"] == "0x800"


@pytest.mark.parametrize("bits", [32, 64])
def test_readonly_table_direct_and_known_index(bits):
    word = bits // 8
    port = FakeIdaPort(pointer_size=word)
    leaves(port, 0x200, 0x300)
    port.set_pointer_table(0x800, [0x200, 0x300])
    function(
        port,
        assign(0x100, EBX, 0x800, word),
        assign(0x101, EDX, 1),
        assign(0x102, EAX, mem_index(1, EBX, EDX, scale=word, size=word), word),
        indirect(0x103, reg(0, EAX, word)),
        indirect(0x104, mem_direct(0, 0x800, word)),
    )
    ex = ParamExtractor(port)
    sites = ex.discover_calls(0x100).call_sites
    assert addresses(sites[0]) == (0x300,) and addresses(sites[1]) == (0x200,)
    assert sites[0].target(0x300).evidence[0].slot_ea == 0x800 + word
    assert sites[1].target(0x200).evidence[0].kind == "pointer"
    port.set_read_only(0x800 + word * 2 - 1, 1, False)
    assert not ex.discover_call(0x103).targets
    assert ex.discover_call(0x104).complete


def table(port, entries, *, index=None, readonly=True, size=4):
    leaves(port, 0x200, 0x300)
    port.set_pointer_table(0x800, entries, read_only=readonly)
    code = [] if index is None else [assign(0x100, ECX, index)]
    op = replace(mem_direct(0, 0x800, size), index_reg=ECX, scale=4)
    function(port, *code, indirect(0x101, op))
    return ParamExtractor(port)


def test_table_bounds_unknown_index_partial_and_deduplicated(port):
    ex = table(port, [0x200, 0, 0x300, 0x300, 0x400])
    result = ex.discover_call(0x101)
    assert not result.complete and not result.is_unique and not result.truncated
    assert addresses(result) == (0x200, 0x300)
    assert [e.slot_ea for e in result.target(0x300).evidence] == [0x808, 0x80C]
    assert all(
        not proof.verified and proof.kind == "table" for target in result.targets for proof in target.evidence
    )
    assert [gap.slot_ea for gap in result.unresolved] == [0x800, 0x804, 0x810]
    partial = ex.discover_call(0x101, max_targets=1)
    assert partial.truncated and not partial.is_unique and addresses(partial) == (0x200,)


def test_unknown_index_cannot_promote_a_single_candidate(port):
    site = table(port, [0x200]).discover_call(0x101)
    assert not site.is_unique and not site.complete and addresses(site) == (0x200,)
    assert site.failure.reason is UnknownReason.NO_DEFINITION_FOUND


@pytest.mark.parametrize("index", [2, 3, -1, 0xFFF00000])
def test_no_guessing_past_table_bounds(port, index):
    ex = table(port, [0x200, 0x300], index=index)
    port.set_pointer_table(0x808, [0x200, 0x300])
    assert not ex.discover_call(0x101).targets


def test_table_enumeration_has_a_hard_limit(port):
    site = table(port, [0x200] * 257).discover_call(0x101)
    assert site.truncated and len(site.target(0x200).evidence) == 256


def test_no_array_metadata_unusable_index_remains_unknown(port):
    leaves(port, 0x200)
    port.set_memory(0x800, (0x200).to_bytes(4, "little"))
    port.set_read_only(0x800, 4)
    function(port, indirect(0x100, replace(mem_direct(0, 0x800), index_reg=ECX, scale=4)))
    result = ParamExtractor(port).discover_call(0x100)
    assert not result.complete and not result.targets


@pytest.mark.parametrize("store", [mem_direct(0, 0x7FF), mem_direct(0, 0x803), mem_phrase(0, EDX)])
def test_conflicting_store_beats_readonly_metadata(port, store):
    leaves(port, 0x200)
    port.set_pointer_table(0x800, [0x200])
    function(port, insn(0x100, "mov", 1, [store, imm(1, 1)]), indirect(0x101, mem_direct(0, 0x800)))
    result = ParamExtractor(port).discover_call(0x101)
    assert not result.targets and result.failure.reason is UnknownReason.MUTATED_MEMORY_CONTENT


def test_disjoint_store_and_pointer_loaded_before_mutation(port):
    leaves(port, 0x200)
    port.set_pointer_table(0x800, [0x200])
    function(
        port,
        insn(0x100, "mov", 1, [mem_direct(0, 0x804), imm(1, 1)]),
        insn(0x101, "mov", 1, [mem_displ(0, ESP, 4), imm(1, 3)]),
        assign(0x102, EAX, mem_direct(1, 0x800)),
        insn(0x103, "mov", 1, [mem_direct(0, 0x800), imm(1, 0)]),
        indirect(0x104),
    )
    assert ParamExtractor(port).discover_call(0x104).is_unique


@pytest.mark.parametrize(
    "op",
    [
        mem_direct(0, 0x800, 2),
        mem_direct(0, 0x800, segment_name="gs"),
        mem_direct(0, 0xFFFFFFFF),
        reg(0, EAX, 2),
        imm(0, 0x200),
        Operand(OperandKind.FAR, 0, addr=0x200),
        Operand(OperandKind.SPECIAL, 0),
    ],
)
def test_unsupported_targets_are_never_guessed(port, op):
    leaves(port, 0x200)
    port.set_pointer_table(0x800, [0x200])
    function(port, assign(0x100, EAX, 0x200), indirect(0x101, op))
    result = ParamExtractor(port).discover_call(0x101)
    assert not result.targets and not result.complete
    assert result.failure.reason is UnknownReason.UNSUPPORTED_OPERAND_SHAPE


@pytest.mark.parametrize(
    "clobber",
    [
        transfer(0x101, 0x300),
        insn(0x101, "mul", 1, [reg(0, ECX)], written=(False,), implicit_reg_writes=(EAX, EDX)),
        insn(0x101, "mov", 1, [reg(0, EAX, 1), imm(1, 0, 1)]),
        insn(0x101, "rol", 1, [reg(0, EAX), imm(1, 0)]),
        insn(0x101, "xchg", 1, [reg(0, EDX), reg(1, EAX)], written=(True, True), read=(True, True)),
    ],
)
def test_unknown_register_writes_stop_old_definitions(port, clobber):
    leaves(port, 0x200)
    function(port, assign(0x100, EAX, 0x200), clobber, indirect(0x102))
    assert not ParamExtractor(port).discover_call(0x102).targets


@pytest.mark.parametrize("operation", ["lea", "add", "sub"])
def test_simple_address_folding(port, operation):
    leaves(port, 0x200)
    if operation == "lea":
        update = insn(0x101, operation, 1, [reg(0, EAX), mem_displ(1, EBX, 4)])
        init = assign(0x100, EBX, 0x1FC)
    else:
        update = insn(0x101, operation, 1, [reg(0, EAX), imm(1, 4)], read=(True, True))
        init = assign(0x100, EAX, 0x1FC if operation == "add" else 0x204)
    function(port, init, update, indirect(0x102))
    assert addresses(ParamExtractor(port).discover_call(0x102)) == (0x200,)


def test_only_canonical_zero_extended_full_register(port64):
    leaves(port64, 0x200)
    function(port64, assign(0x100, EAX, 0x200), indirect(0x101, reg(0, EAX, 8)))
    assert ParamExtractor(port64).discover_call(0x101).is_unique


@pytest.mark.parametrize("target", [0, 0x201, 0x400, 0xFFFFFFFF])
def test_indirect_only_to_known_entry(port, target):
    function(port, insn(0x200, "nop", 1, []), insn(0x201, "ret", 1, []))
    function(port, assign(0x100, EAX, target), indirect(0x101))
    site = ParamExtractor(port).discover_call(0x101)
    assert not site.targets and site.unresolved[0].origin_eas == (0x101, 0x100)


def test_local_jump_switch_dispatch_and_unreachable_heads_are_skipped(port):
    leaves(port, 0x200)
    port.add_instructions(
        [
            transfer(0x100, 0x102, tail=True),
            transfer(0x101, 0x200),
            indirect(0x102, tail=True),
            transfer(0x103, 0x200),
        ]
    )
    port.set_function(
        0x100, 0x104, blocks((0x100, 0x101, 0x102), (0x101, 0x102), (0x102, 0x103, 0x103), (0x103, 0x104))
    )
    ex = ParamExtractor(port)
    assert [s.call_ea for s in ex.discover_calls(0x100).call_sites] == [0x103]
    for ea in (0x100, 0x102):
        with pytest.raises(ValueError):
            ex.discover_call(ea)


@pytest.mark.parametrize("use_frame", [False, True])
def test_stack_frame_store_is_ignored_only_with_verified_frame_origin(port, use_frame):
    from .conftest import EBP

    dest = EBP if use_frame else ESP
    leaves(port, 0x200)
    port.set_pointer_table(0x800, [0x200])
    function(
        port,
        assign(0x100, dest, reg(1, ESP)),
        insn(0x101, "mov", 1, [mem_phrase(0, dest), imm(1, 0)]),
        indirect(0x102, mem_direct(0, 0x800)),
    )
    ex = ParamExtractor(port)
    assert ex.discover_call(0x102).is_unique
    port.add_instruction(assign(0x100, dest, 0x800))
    assert ex.discover_call(0x102).failure.reason is UnknownReason.MUTATED_MEMORY_CONTENT


@pytest.mark.parametrize("absolute_sp", [True, False])
def test_prior_call_return_slot_must_not_overwrite_readonly_address(port, absolute_sp):
    leaves(port, 0x200, 0x300)
    port.set_pointer_table(0x800, [0x200])
    function(
        port,
        assign(0x100, ESP, 0x804 if absolute_sp else reg(1, ESP)),
        transfer(0x101, 0x300),
        indirect(0x102, mem_direct(0, 0x800)),
    )
    result = ParamExtractor(port).discover_call(0x102)
    if absolute_sp:
        assert not result.targets and result.failure.reason is UnknownReason.MUTATED_MEMORY_CONTENT
    else:
        assert result.is_unique and result.target(0x200)
