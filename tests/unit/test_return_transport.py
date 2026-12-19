"""Whole, unchanged split/FP inputs are transportable without scalar entry seeds."""

import math

import pytest

from idanalysister import (
    ArgPart,
    Concrete,
    ConventionBuilder,
    FunctionSpec,
    ParamExtractor,
    Unknown,
    UnknownReason,
    ValueKind,
)
from idanalysister.core.insn_model import Operand, OperandKind

from .conftest import EAX, ECX, EDX, ESP, blocks, imm, insn, reg


def transfer(ea, target, *, tail=False):
    return insn(
        ea, "jmp" if tail else "call", 1, [Operand(OperandKind.NEAR, 0, addr=target)], written=(False,)
    )


def function(port, *code):
    low, high = code[0].ea, code[-1].next_ea
    port.set_function(low, high, blocks((low, high)))
    port.add_instructions(code)


def materialize(ea, dest, value, width=4):
    return insn(ea, "mov", 1, [reg(0, dest, width), imm(1, value, width)])


@pytest.mark.parametrize("tail", [True, False])
@pytest.mark.parametrize("floating", [False, True])
def test_pair_through_an_unmodified_wrapper(port, tail, floating):
    abi = ConventionBuilder().reg_pair(0, "eax", "edx", floating=floating).build()
    signatures = {ea: FunctionSpec(abi, 1, 4) for ea in (0x200, 0x300)}
    function(port, materialize(0x10, EAX, 0), materialize(0x11, EDX, 0x3FF80000), transfer(0x12, 0x200))
    end = [] if tail else [insn(0x202, "ret", 1, [])]
    function(port, insn(0x200, "nop", 1, []), transfer(0x201, 0x300, tail=tail), *end)
    with ParamExtractor(port) as ex:
        fact = ex.summarize_function(0x200, signatures=signatures)
        assert fact.entries == (None,)
        assert fact.call(0x201).forwarding == ((0, 0),)
        result = ex.trace_origin(0x201, 0, signatures=signatures)
        assert result.complete and result.is_unique
        assert [step.call_ea for step in result.paths[0].steps] == [0x201, 0x12]
        assert result.value == (Concrete(1.5, ValueKind.FLOAT) if floating else Concrete(0x3FF8000000000000))
        assert result.to_dict()["value"]["type"] == "Concrete"


def test_wide_register_pair_keeps_all_bits(port64):
    abi = ConventionBuilder().reg_pair(0, "rax", "rdx", part_size=8).build()
    specs = {ea: FunctionSpec(abi, 1, 8) for ea in (0x200, 0x300)}
    function(port64, materialize(0x10, EAX, 42, 8), materialize(0x11, EDX, 9, 8), transfer(0x12, 0x200))
    function(port64, transfer(0x200, 0x300, tail=True))
    result = ParamExtractor(port64).trace_origin(0x200, 0, signatures=specs)
    assert result.value == Concrete((9 << 64) | 42)
    assert result.to_dict()["value"]["value"] == hex((9 << 64) | 42)


def test_fp_through_an_unmodified_xmm_lane_and_sign_of_zero(port64):
    abi = ConventionBuilder().reg(0, "xmm0", size=4, floating=True).build()
    specs = {ea: FunctionSpec(abi, 1, 4) for ea in (0x200, 0x300)}
    x0 = port64.register_by_name("xmm0")
    for start, bits in ((0x10, 0), (0x20, 1 << 31)):
        function(
            port64,
            materialize(start, EAX, bits),
            insn(start + 1, "movd", 1, [reg(0, x0, 16), reg(1, EAX)]),
            transfer(start + 2, 0x200),
        )
    function(
        port64, insn(0x200, "sub", 1, [reg(0, ESP, 8), imm(1, 40)], read=(True, True)), transfer(0x201, 0x300)
    )
    result = ParamExtractor(port64).trace_origin(0x201, 0, signatures=specs)
    assert result.complete and result.value.reason is UnknownReason.DIVERGENT_PATHS
    assert {math.copysign(1, v.value) for v in result.candidates} == {-1, 1}


def test_mixed_stack_register_tail_transfer(port):
    abi = ConventionBuilder().split(0, ArgPart(0, 4, reg=ECX), ArgPart(4, 4, stack_offset=0)).build()
    specs = {ea: FunctionSpec(abi, 1, 4) for ea in (0x200, 0x300)}
    function(port, transfer(0x200, 0x300, tail=True))
    with ParamExtractor(port) as ex:
        assert ex.summarize_function(0x200, signatures=specs).call(0x200).forwarding == ((0, 0),)
        function(port, transfer(0x200, 0x300))
        assert not ex.summarize_function(0x200, signatures=specs).call(0x200).forwarding


@pytest.mark.parametrize("change", ["partial", "call", "implicit", "swapped", "coercion", "clash", "invalid"])
def test_pointer_layout_gaps_and_register_changes_cannot_justify_identity(port, change):
    abi = ConventionBuilder().reg_pair(0, "eax", "edx").build()
    destination = abi
    prefix = insn(0x200, "nop", 1, [])
    if change == "partial":
        prefix = materialize(0x200, port.register_by_name("ah"), 1, 1)
    elif change == "call":
        prefix = transfer(0x200, 0x400)
    elif change == "implicit":
        prefix = insn(0x200, "nop", 1, [], implicit_reg_writes=(EAX,))
    elif change == "swapped":
        destination = ConventionBuilder().reg_pair(0, "edx", "eax").build()
    elif change == "coercion":
        destination = ConventionBuilder().reg_pair(0, "eax", "edx", floating=True).build()
    elif change == "clash":
        destination = ConventionBuilder().reg_pair(0, "eax", "eax").build()
    elif change == "invalid":
        destination = ConventionBuilder().reg_pair(0, "eax", "unknown_reg").build()
    specs = {0x200: FunctionSpec(abi, 1, 4), 0x300: FunctionSpec(destination, 1, 4)}
    function(port, prefix, transfer(0x201, 0x300))
    with ParamExtractor(port) as ex:
        fact = ex.summarize_function(0x200, signatures=specs)
        assert fact.call(0x201).forwarding == ()
        result = ex.trace_origin(0x201, 0, signatures=specs)
        assert isinstance(result.value, Unknown)
        assert not result.complete


@pytest.mark.parametrize("kind", ["push", "offset", "explicit"])
def test_stack_float_constant_is_retained_across_a_tail_call(port, kind):
    builder = ConventionBuilder()
    if kind == "push":
        builder.stack_push(0, 0, size=4, floating=True)
    else:
        builder.stack_offset(
            0, 0, size=4, entry_stack_offset=4 if kind == "explicit" else None, floating=True
        )
    abi = builder.build()
    specs = {ea: FunctionSpec(abi, 1, 4) for ea in (0x200, 0x300)}
    port.set_sp_delta(0x10, 0x10, 0)
    port.set_sp_delta(0x10, 0x11, -4)
    function(
        port,
        insn(0x10, "push", 1, [imm(0, 0x3F800000)], written=(False,), implicit_reg_writes=(ESP,)),
        transfer(0x11, 0x200),
    )
    function(port, transfer(0x200, 0x300, tail=True))
    result = ParamExtractor(port).trace_origin(0x200, 0, signatures=specs)
    assert result.value == Concrete(1.0, ValueKind.FLOAT)


def test_overlap_between_scalar_and_special_disables_transport(port):
    abi = ConventionBuilder().reg_pair(0, "eax", "edx").reg(1, "eax").build()
    specs = {ea: FunctionSpec(abi, 2, 4) for ea in (0x200, 0x300)}
    function(port, transfer(0x200, 0x300, tail=True))
    with ParamExtractor(port) as ex:
        assert ex.summarize_function(0x200, signatures=specs).call(0x200).forwarding == ()


def test_invalid_special_layout_is_never_tagged_as_a_binding(port):
    from idanalysister.conventions.base import ArgSlot, SlotKind
    from idanalysister.interproc.transport import valid_specials

    for bad in (
        ArgSlot(0, SlotKind.REGISTER, reg=EAX, floating=True, size=1),
        ArgSlot(0, SlotKind.COMPOSITE, size=4),
        ArgSlot(0, SlotKind.COMPOSITE, size=4, parts=(ArgPart(0, 4, reg=EAX), ArgPart(4, 4, reg=EDX))),
        ArgSlot(0, SlotKind.STACK_PUSH, stack_push_position=1, floating=True, size=8),
        ArgSlot(0, SlotKind.STACK_OFFSET, stack_offset=-1, floating=True, size=4),
        ArgSlot(0, SlotKind.STACK_OFFSET, stack_offset=4, entry_stack_offset=8 * 2, floating=True, size=4),
        ArgSlot(0, SlotKind.STACK_OFFSET, stack_offset=1 << 32, floating=True, size=4),
    ):
        assert valid_specials(port, [bad], [None]) == set()


def test_interrupted_entry_block_cannot_forward_a_register_pair(port):
    abi = ConventionBuilder().reg_pair(0, "eax", "edx").build()
    specs = {ea: FunctionSpec(abi, 1, 4) for ea in (0x200, 0x300)}
    port.add_instructions([insn(0x200, "nop", 1, []), transfer(0x201, 0x300, tail=True)])
    port.set_function(0x200, 0x202, blocks((0x200, 0x201, 0x201), (0x201, 0x202)))
    assert not ParamExtractor(port).summarize_function(0x200, signatures=specs).call(0x201).forwarding
