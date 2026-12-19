"""Function summaries over small x86 and x64 procedures, without IDA."""

import pytest

from idanalysister import Concrete, ParamExtractor, Symbolic, Unknown, UnknownReason
from idanalysister.conventions.custom_builder import ConventionBuilder
from idanalysister.conventions.templates import CDECL, FASTCALL, MS_X64, SYSV_X64
from idanalysister.core.ida_types import FunctionPrototype
from idanalysister.core.insn_model import Operand, OperandKind
from idanalysister.interproc.models import FunctionSpec

from ..conftest import (
    EAX,
    EBP,
    ECX,
    EDX,
    ESP,
    RAX,
    RDI,
    RSP,
    blocks,
    imm,
    insn,
    mem_direct,
    mem_displ,
    mem_index,
    reg,
)


def _transfer(ea, target=0x200, mnem="call"):
    op = reg(0, ECX) if target is None else Operand(OperandKind.NEAR, 0, addr=target)
    return insn(ea, mnem, 1, [op], written=(False,))


def _push(ea, source):
    return insn(ea, "push", 1, [source], written=(False,), implicit_reg_writes=(ESP,))


def _summarize(port, code, convention=FASTCALL, count=2, *, cfg=None, specs=None, size=None):
    end = code[-1].next_ea
    port.set_function(0x10, end, cfg or blocks((0x10, end)))
    port.add_instructions(code)
    with ParamExtractor(port) as ex:
        return ex.summarize_function(0x10, convention, count, signatures=specs, return_size=size)


def test_register_permutation_and_fixed_argument(port):
    summary = _summarize(
        port,
        [
            insn(0x10, "xchg", 1, [reg(0, ECX), reg(1, EDX)], written=(True, True), read=(True, True)),
            _push(0x11, imm(0, 42)),
            _transfer(0x12),
            insn(0x13, "retn", 1, []),
        ],
        specs={0x200: FunctionSpec(FASTCALL, 3)},
    )
    assert summary.failure is None
    assert summary.wrapper_target == 0x200
    assert summary.return_sites == (0x13,)
    assert summary.return_value.return_call_ea == 0x12
    assert summary.return_value.value == Symbolic("ret(0x12)")
    assert summary.unknown_effects and not summary.modified_arguments
    assert summary.call(0x12).forwarding == ((1, 0), (0, 1))
    assert summary.call(0x12).argument(2).value == Concrete(42)


def test_cdecl_frame_and_push_sequence_without_sp_deltas(port):
    summary = _summarize(
        port,
        [
            _push(0x10, reg(0, EBP)),
            insn(0x11, "mov", 1, [reg(0, EBP), reg(1, ESP)]),
            _push(0x12, mem_displ(0, EBP, 8)),
            _push(0x13, mem_displ(0, EBP, 12)),
            _transfer(0x14),
            insn(0x15, "leave", 1, [], implicit_reg_writes=(EBP, ESP)),
            insn(0x16, "ret", 1, []),
        ],
        CDECL,
        specs={0x200: FunctionSpec(CDECL, 2)},
    )
    assert summary.call(0x14).forwarding == ((1, 0), (0, 1))
    assert summary.is_wrapper


def test_return_token_as_next_argument_and_clobbered_registers(port):
    summary = _summarize(
        port,
        [
            _transfer(0x10),
            _push(0x11, reg(0, EAX)),
            _transfer(0x12, 0x300),
            insn(0x13, "ret", 1, []),
        ],
        specs={0x200: FunctionSpec(CDECL, 0), 0x300: FunctionSpec(FASTCALL, 3)},
    )
    assert not summary.is_wrapper
    first, second = summary.calls
    assert not first.arguments
    assert all(isinstance(arg.value, Unknown) for arg in second.arguments[:2])
    assert second.arguments[2].return_call_ea == first.call_ea
    assert summary.return_value.return_call_ea == second.call_ea


@pytest.mark.parametrize("cc,count,offset", [(SYSV_X64, 7, 0), (MS_X64, 5, 32)])
def test_stack_argument_for_call_vs_jump(port64, cc, count, offset):
    signatures = {0x200: FunctionSpec(cc, count)}
    direct = _summarize(
        port64,
        [
            insn(0x10, "mov", 1, [reg(0, RAX, 8), mem_displ(1, RSP, offset + 8, 8)]),
            insn(0x11, "sub", 1, [reg(0, RSP, 8), imm(1, offset + 8, 8)], read=(True, True)),
            insn(0x12, "mov", 1, [mem_displ(0, RSP, offset, 8), reg(1, RAX, 8)]),
            _transfer(0x13),
            insn(0x14, "add", 1, [reg(0, RSP, 8), imm(1, offset + 8, 8)], read=(True, True)),
            insn(0x15, "ret", 1, []),
        ],
        cc,
        count,
        specs=signatures,
    )
    assert direct.is_wrapper
    assert direct.call(0x13).forwarding == tuple((i, i) for i in range(count))
    # Use a fresh start sequence, hiding the rest of the previous code.
    tail = _summarize(
        port64,
        [_transfer(0x10, mnem="jmp")],
        cc,
        count,
        specs=signatures,
        cfg=blocks((0x10, 0x11, 0x200), (0x200, 0x200)),
    )
    assert tail.wrapper_target == 0x200
    assert tail.call(0x10).is_tail and tail.return_sites == (0x10,)
    assert tail.call(0x10).arguments == direct.call(0x13).arguments


def test_known_and_unknown_entry_layouts(port):
    with ParamExtractor(port) as ex:
        port.set_function(0x10, 0x11, blocks((0x10, 0x11)))
        port.add_instruction(_transfer(0x10, mnem="jmp"))
        thunk = ex.summarize_function(0x10)
        assert thunk.wrapper_target == 0x200 and thunk.layout_failure
        assert thunk.calls[0].failure and not thunk.calls[0].arguments
    summary = _summarize(
        port,
        [
            insn(0x10, "mov", 1, [reg(0, EAX), imm(1, 17)]),
            insn(0x11, "ret", 1, []),
        ],
        None,
        None,
    )
    assert summary.layout_failure and summary.failure is None
    assert summary.return_value.value == Concrete(17)


def test_effects_separate_register_reassignment_from_memory_writes(port):
    summary = _summarize(
        port,
        [
            insn(0x10, "mov", 1, [reg(0, EAX), reg(1, ECX)]),
            insn(0x11, "add", 1, [reg(0, EAX), imm(1, 4)], read=(True, True)),
            insn(0x12, "mov", 1, [mem_displ(0, EAX, 8), imm(1, 17)]),
            insn(0x13, "mov", 1, [mem_displ(0, ESP, 5, 1), reg(1, EDX, 1)]),
            insn(0x14, "mov", 1, [reg(0, EDX), imm(1, 7)]),
            insn(0x15, "ret", 1, []),
        ],
        count=3,
    )
    assert summary.modified_arguments == (0, 2)
    assert summary.unknown_effects and not summary.is_wrapper
    assert summary.return_value.arg_index == 0
    assert summary.return_value.apply(Concrete(4)) == Concrete(8)


def test_index_does_not_become_a_modified_pointer(port):
    summary = _summarize(
        port,
        [
            insn(0x10, "mov", 1, [mem_index(0, ECX, EDX), imm(1, 17)]),
            insn(0x11, "ret", 1, []),
        ],
    )
    assert summary.modified_arguments == (0,)
    assert summary.unknown_effects


def test_pop_memory_destination_uses_the_incremented_stack_pointer(port):
    for ea, delta in enumerate((0, -4, 0, 0), start=0x10):
        port.set_sp_delta(0x10, ea, delta)
    summary = _summarize(
        port,
        [
            _push(0x10, imm(0, 5)),
            insn(0x11, "pop", 1, [mem_displ(0, ESP, 4)], implicit_reg_writes=(ESP,)),
            insn(0x12, "mov", 1, [reg(0, EAX), mem_displ(1, ESP, 4)]),
            insn(0x13, "ret", 1, []),
        ],
        CDECL,
        1,
    )
    assert summary.modified_arguments == (0,)
    assert isinstance(summary.return_value.value, Unknown)
    with ParamExtractor(port) as ex:
        assert isinstance(ex.track_argument(0x10, 0, 0x13, CDECL, 1).value, Unknown)
        assert isinstance(ex.resolve_argument_at(0x10, 0, 0x13, CDECL, 1), Unknown)


@pytest.mark.parametrize("through_call", [True, False])
def test_frame_pointer_reused_as_an_argument_alias_cannot_cache_stale_memory(port, through_call):
    write = _transfer(0x13) if through_call else insn(0x13, "mov", 1, [mem_displ(0, ECX, 0), imm(1, 9)])
    summary = _summarize(
        port,
        [
            _push(0x10, reg(0, EBP)),
            insn(0x11, "mov", 1, [reg(0, EBP), reg(1, ECX)]),
            insn(0x12, "mov", 1, [mem_displ(0, EBP, 0), imm(1, 5)]),
            write,
            insn(0x14, "mov", 1, [reg(0, ECX), mem_displ(1, EBP, 0)]),
            insn(0x15, "mov", 1, [reg(0, EAX), reg(1, ECX)]),
            insn(0x16, "pop", 1, [reg(0, EBP)], implicit_reg_writes=(ESP,)),
            insn(0x17, "ret", 1, []),
        ],
        count=1,
        specs={0x200: FunctionSpec(FASTCALL, 1)},
    )
    assert summary.modified_arguments == (0,)
    assert isinstance(summary.return_value.value, Unknown)
    with ParamExtractor(port) as ex:
        assert isinstance(ex.track_argument(0x10, 0, 0x15, FASTCALL, 1).value, Unknown)
        assert isinstance(ex.resolve_argument_at(0x10, 0, 0x15, FASTCALL, 1), Unknown)


@pytest.mark.parametrize(
    "prefix",
    [
        insn(0x10, "mov", 1, [mem_direct(0, 0x500), reg(1, EDX)]),
        insn(0x10, "mov", 1, [mem_displ(0, ECX, 0), reg(1, EDX)]),
        insn(0x10, "unmodeled", 1, []),
    ],
)
def test_external_or_unsupported_side_effect_prevents_wrapper(port, prefix):
    summary = _summarize(
        port, [prefix, _transfer(0x11), insn(0x12, "ret", 1, [])], specs={0x200: FunctionSpec(FASTCALL, 2)}
    )
    assert not summary.is_wrapper and summary.unknown_effects
    assert summary.return_value.return_call_ea == 0x11


@pytest.mark.parametrize("mnem", ["call", "jmp"])
def test_indirect_transfer_never_reuses_a_prior_return(port, mnem):
    code = [insn(0x10, "mov", 1, [reg(0, EAX), imm(1, 9)]), _transfer(0x11, None, mnem)]
    if mnem == "call":
        code.append(insn(0x12, "ret", 1, []))
    summary = _summarize(port, code)
    assert not summary.is_wrapper and summary.unknown_effects
    assert summary.call(0x11).failure.reason is UnknownReason.INDIRECT_CONTROL_FLOW
    assert isinstance(summary.return_value.value, Unknown)


@pytest.mark.parametrize("same", [True, False])
def test_all_reachable_exits_must_agree(port, same):
    summary = _summarize(
        port,
        [
            _transfer(0x10, 0x30, "je"),
            insn(0x20, "mov", 1, [reg(0, EAX), reg(1, ECX)]),
            insn(0x21, "ret", 1, []),
            insn(0x30, "mov", 1, [reg(0, EAX), reg(1, ECX if same else EDX)]),
            insn(0x31, "ret", 1, []),
            _transfer(0x40),
        ],
        cfg=blocks((0x10, 0x11, 0x20, 0x30), (0x20, 0x22), (0x30, 0x32), (0x40, 0x41)),
    )
    assert not summary.calls and summary.return_sites == (0x21, 0x31)
    if same:
        assert summary.return_value.arg_index == 0 and not summary.unknown_effects
    else:
        assert summary.return_value.value.reason is UnknownReason.DIVERGENT_SYMBOLIC


def test_bypass_and_unresolved_exit_do_not_prove_wrappers(port):
    summary = _summarize(
        port,
        [
            _transfer(0x10, 0x30, "je"),
            _transfer(0x20),
            insn(0x21, "ret", 1, []),
            insn(0x30, "nop", 1, []),
        ],
        cfg=blocks((0x10, 0x11, 0x20, 0x30), (0x20, 0x22), (0x30, 0x31)),
        specs={0x200: FunctionSpec(FASTCALL, 2)},
    )
    assert not summary.is_wrapper
    assert summary.return_value.value.reason is UnknownReason.INDIRECT_CONTROL_FLOW


def test_loop_observation_is_replaced_after_fixpoint(port):
    summary = _summarize(
        port,
        [
            _transfer(0x10),
            _transfer(0x11, 0x10, "jne"),
            insn(0x12, "ret", 1, []),
        ],
        cfg=blocks((0x10, 0x12, 0x10, 0x12), (0x12, 0x13)),
        specs={0x200: FunctionSpec(FASTCALL, 1)},
    )
    assert not summary.is_wrapper
    assert isinstance(summary.calls[0].arguments[0].value, Unknown)


@pytest.mark.parametrize(
    "width,callee,forwarded,wrapper",
    [
        (1, 1, True, True),
        (4, 1, False, False),
        (1, 4, True, False),
        (0, 0, False, True),
        (4, 0, False, False),
    ],
)
def test_partial_and_void_returns(port, width, callee, forwarded, wrapper):
    summary = _summarize(
        port,
        [
            insn(0x10, "mov", 1, [reg(0, EAX), imm(1, 7)]),
            _transfer(0x11),
            insn(0x12, "ret", 1, []),
        ],
        specs={0x200: FunctionSpec(FASTCALL, 1, callee)},
        size=width,
    )
    assert summary.is_wrapper is wrapper
    assert (summary.return_value.return_call_ea == 0x11) is forwarded
    if not forwarded:
        assert isinstance(summary.return_value.value, Unknown)


@pytest.mark.parametrize("void", [False, True])
def test_unsupported_return_is_not_the_same_as_void(port, void):
    port.set_prototype(0x10, FunctionPrototype("cdecl", (), return_size=0, returns_void=void))
    summary = _summarize(
        port,
        [
            _transfer(0x10),
            insn(0x11, "mov", 1, [reg(0, EAX), imm(1, 7)]),
            insn(0x12, "ret", 1, []),
        ],
        CDECL,
        0,
        specs={0x200: FunctionSpec(CDECL, 0)},
    )
    assert isinstance(summary.return_value.value, Unknown)
    assert summary.is_wrapper is void


@pytest.mark.parametrize("width", [1, 2])
def test_narrow_constant_writes_only_define_their_own_width(port, width):
    code = [
        insn(0x10, "mov", 1, [reg(0, EAX, width), imm(1, 0xFFFE, width)]),
        insn(0x11, "ret", 1, []),
    ]
    value = _summarize(port, code, size=width).return_value
    assert value.value == Concrete(0xFE if width == 1 else 0xFFFE)
    assert value.arg_index is None and value.return_call_ea is None
    assert isinstance(_summarize(port, code, size=4).return_value.value, Unknown)


def test_sign_extended_narrow_argument_and_callee_return_are_distinct(port):
    summary = _summarize(
        port,
        [
            insn(0x10, "mov", 1, [reg(0, EAX, 1), imm(1, 0xFE, 1)]),
            insn(0x11, "movsx", 1, [reg(0, EDX), reg(1, EAX, 1)]),
            _transfer(0x12),
            insn(0x13, "ret", 1, []),
        ],
        specs={0x200: FunctionSpec(FASTCALL, 2)},
    )
    assert summary.calls[0].argument(1).value == Concrete(0xFFFFFFFE)
    assert summary.calls[0].forwarding == ((0, 0),)
    assert summary.return_value.return_call_ea == 0x12


def test_byte_constant_does_not_overwrite_the_other_argument_byte(port):
    split = ConventionBuilder().reg(0, "al").reg(1, "ah").build()
    summary = _summarize(
        port,
        [
            insn(0x10, "mov", 1, [reg(0, EAX, 1), imm(1, 88, 1)]),
            _transfer(0x11),
            insn(0x12, "ret", 1, []),
        ],
        split,
        specs={0x200: FunctionSpec(split, 2)},
    )
    assert summary.calls[0].argument(0).value == Concrete(88)
    assert summary.calls[0].forwarding == ((1, 1),)


@pytest.mark.parametrize("same", [True, False])
def test_multiple_narrow_definitions_across_a_loop(port, same):
    summary = _summarize(
        port,
        [
            insn(0x10, "mov", 1, [reg(0, EAX, 1), imm(1, 1, 1)]),
            _transfer(0x11, 0x13, "je"),
            insn(0x12, "mov", 1, [reg(0, EAX, 1), imm(1, 1 if same else 2, 1)]),
            insn(0x13, "ret", 1, []),
        ],
        cfg=blocks((0x10, 0x11, 0x11), (0x11, 0x12, 0x12, 0x13), (0x12, 0x13, 0x11), (0x13, 0x14)),
        size=1,
    )
    if same:
        assert summary.return_value.value == Concrete(1)
    else:
        assert isinstance(summary.return_value.value, Unknown)


@pytest.mark.parametrize("offset,unknown", [(0, True), (24, True), (32, True), (40, False)])
def test_ms_x64_home_and_stack_argument_space_do_not_survive_the_call(port64, offset, unknown):
    summary = _summarize(
        port64,
        [
            insn(0x10, "sub", 1, [reg(0, RSP, 8), imm(1, 48)], read=(True, True)),
            insn(0x11, "mov", 1, [mem_displ(0, RSP, offset, 8), imm(1, 21, 8)]),
            _transfer(0x12),
            insn(0x13, "mov", 1, [reg(0, RAX, 8), mem_displ(1, RSP, offset, 8)]),
            insn(0x14, "add", 1, [reg(0, RSP, 8), imm(1, 48)], read=(True, True)),
            insn(0x15, "ret", 1, []),
        ],
        MS_X64,
        4,
        specs={0x200: FunctionSpec(MS_X64, 5)},
    )
    if unknown:
        assert isinstance(summary.return_value.value, Unknown)
    else:
        assert summary.return_value.value == Concrete(21)


def test_unknown_callee_layout_invalidates_its_possible_stack_arguments(port):
    for ea in range(0x10, 0x15):
        port.set_sp_delta(0x10, ea, 0 if ea == 0x10 else -4)
    summary = _summarize(
        port,
        [
            _push(0x10, imm(0, 42)),
            _transfer(0x11),
            insn(0x12, "mov", 1, [reg(0, EAX), mem_displ(1, ESP, 0)]),
            insn(0x13, "ret", 1, []),
        ],
    )
    assert summary.calls[0].failure and not summary.is_wrapper
    assert isinstance(summary.return_value.value, Unknown)


def test_overlapping_entries_are_not_seeded_and_distinct_bytes_survive(port):
    code = [_transfer(0x10), insn(0x11, "ret", 1, [])]
    split = ConventionBuilder().reg(0, "al").reg(1, "ah").build()
    specs = {0x200: FunctionSpec(split, 2)}
    summary = _summarize(port, code, split, specs=specs)
    assert summary.calls[0].forwarding == ((0, 0), (1, 1))
    overlap = ConventionBuilder().reg(0, "eax").reg(1, "ah").build()
    summary = _summarize(port, code, overlap, specs=specs)
    assert summary.entries == (None, None)
    assert not summary.calls[0].forwarding and not summary.is_wrapper


def test_system_v_call_invalidates_rdi_even_in_ms_database(port64):
    port64.set_default_convention("ms_x64")
    summary = _summarize(
        port64,
        [
            _transfer(0x10),
            insn(0x11, "mov", 1, [reg(0, RAX, 8), reg(1, RDI, 8)]),
            insn(0x12, "ret", 1, []),
        ],
        SYSV_X64,
        1,
        specs={0x200: FunctionSpec(SYSV_X64, 0)},
    )
    assert isinstance(summary.return_value.value, Unknown)


@pytest.mark.parametrize("proto", [None, FunctionPrototype("unknown", ())])
def test_an_unknown_abi_does_not_preserve_rdi(port64, proto):
    if proto is not None:
        port64.set_prototype(0x200, proto)
    summary = _summarize(
        port64,
        [
            insn(0x10, "mov", 1, [reg(0, RDI, 8), imm(1, 42, 8)]),
            _transfer(0x11),
            _transfer(0x12, 0x300),
            insn(0x13, "ret", 1, []),
        ],
        SYSV_X64,
        0,
        specs={0x300: FunctionSpec(SYSV_X64, 1)},
    )
    assert isinstance(summary.call(0x12).arguments[0].value, Unknown)


def test_alias_comparison_budget_prevents_expensive_stack_scans(port, monkeypatch):
    monkeypatch.setattr("idanalysister.interproc.summary._MAX_ALIAS_CHECKS", 4)
    for ea in range(0x10, 0x17):
        port.set_sp_delta(0x10, ea, -4 * min(ea - 0x10, 2))
    summary = _summarize(
        port,
        [
            _push(0x10, imm(0, 5)),
            _push(0x11, imm(0, 6)),
            insn(0x12, "lea", 1, [reg(0, ECX), mem_displ(1, ESP, 0)]),
            _transfer(0x13),
            insn(0x14, "lea", 1, [reg(0, ECX), mem_displ(1, ESP, 4)]),
            _transfer(0x15),
            insn(0x16, "ret", 1, []),
        ],
        specs={0x200: FunctionSpec(FASTCALL, 1)},
    )
    assert summary.failure.reason is UnknownReason.BUDGET_EXCEEDED
    assert not summary.calls and not summary.return_sites


def test_merge_charges_missing_cells_to_the_alias_budget(port, monkeypatch):
    monkeypatch.setattr("idanalysister.interproc.summary._MAX_ALIAS_CHECKS", 1)
    for ea in (0x10, 0x20, 0x30, 0x40):
        port.set_sp_delta(0x10, ea, 0)
    summary = _summarize(
        port,
        [
            _transfer(0x10, 0x30, "je"),
            insn(0x20, "mov", 1, [mem_displ(0, ESP, -4), imm(1, 1)]),
            insn(0x30, "mov", 1, [mem_displ(0, ESP, -8), imm(1, 2)]),
            insn(0x40, "ret", 1, []),
        ],
        cfg=blocks((0x10, 0x11, 0x20, 0x30), (0x20, 0x21, 0x40), (0x30, 0x31, 0x40), (0x40, 0x41)),
    )
    assert summary.failure.reason is UnknownReason.BUDGET_EXCEEDED
    assert not summary.return_sites


@pytest.mark.parametrize("count,argc", [(1025, 0), (33, 256)])
def test_call_budgets_discard_all_partial_relations(port, count, argc):
    summary = _summarize(
        port, [_transfer(0x10 + i, 0x9000) for i in range(count)], specs={0x9000: FunctionSpec(CDECL, argc)}
    )
    assert summary.failure.reason is UnknownReason.BUDGET_EXCEEDED
    assert not summary.calls and not summary.return_sites


def test_missing_cfg_edge_discards_partial_answers(port):
    summary = _summarize(port, [_transfer(0x10)], cfg=blocks((0x10, 0x11, 0x30)))
    assert summary.failure.reason is UnknownReason.INDIRECT_CONTROL_FLOW
    assert not summary.calls


def test_unlisted_branch_target_cannot_be_ignored(port):
    summary = _summarize(
        port,
        [
            _transfer(0x10, 0x30, "je"),
            insn(0x11, "mov", 1, [reg(0, EAX), imm(1, 5)]),
            insn(0x12, "ret", 1, []),
        ],
        cfg=blocks((0x10, 0x11, 0x11), (0x11, 0x13)),
    )
    assert summary.failure.reason is UnknownReason.INDIRECT_CONTROL_FLOW
    assert isinstance(summary.return_value.value, Unknown)


def test_local_call_for_instruction_pointer_has_no_callee_return(port):
    summary = _summarize(
        port, [_transfer(0x10, 0x11), insn(0x11, "ret", 1, [])], specs={0x11: FunctionSpec(FASTCALL, 1)}
    )
    assert not summary.is_wrapper
    assert summary.calls[0].failure and isinstance(summary.return_value.value, Unknown)


def test_cfg_and_live_stack_limits(port):
    cfg = blocks((0x10, 0x11, *([0x10] * 16385)))
    huge = _summarize(port, [insn(0x10, "ret", 1, [])], cfg=cfg)
    assert huge.failure.reason is UnknownReason.BUDGET_EXCEEDED
    stack = _summarize(port, [_push(0x10 + i, imm(0, i)) for i in range(1026)])
    assert stack.failure.reason is UnknownReason.BUDGET_EXCEEDED
