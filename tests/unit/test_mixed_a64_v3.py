"""AAPCS64 fixed scalars, three extension modes, writeback and paired transport."""

from dataclasses import replace
import struct

import pytest

from idanalysister import AAPCS64, Concrete, ConventionError, FunctionSpec, MemoryRequest, ParamExtractor, ValueKind
from idanalysister.adapters.fake_port import FakeIdaPort
from idanalysister.conventions.aapcs64 import aapcs64_scalars
from idanalysister.core.aarch64_model import IndexedOperand
from idanalysister.core.ida_types import ArgLocation, FunctionPrototype
from idanalysister.core.insn_model import OperandKind

from .conftest import imm, insn, mem_displ
from .test_aarch64 import START, TARGET, code, move, near, r


@pytest.fixture
def arm():
    return FakeIdaPort(architecture="aarch64")


def fp(port, at, name, number):
    width = port.register_size_by_name(name)
    bits = int.from_bytes(struct.pack("<f" if width == 4 else "<d", number), "little")
    return insn(at, "fmov", 4, [r(port, 0, name), imm(1, bits, width)])


@pytest.mark.parametrize("tail", [False, True])
def test_scalar_banks_and_ninth_float_preserve_layout(arm, tail):
    abi = aapcs64_scalars("u32", "f32", "ptr", *("f64",) * 8)
    ops = [move(arm, START, "w0", 11), fp(arm, START + 4, "s0", -1.25), move(arm, START + 8, "x1", 72)]
    for i in range(1, 8):
        ops.append(fp(arm, START + 8 + i * 4, f"d{i}", i + 0.5))
    ops += [fp(arm, START + 40, "d17", 8.5),
            insn(START + 44, "str", 4, [r(arm, 0, "d17"), mem_displ(1, arm.stack_pointer_reg(), 0, 8)])]
    call = code(arm, ops, tail=tail)
    with ParamExtractor(arm) as ex:
        entries = ex.entry_layout(TARGET, abi, 11)
        assert entries[1].reg == arm.register_by_name("s0") and entries[-1].stack_offset == 0
        result = ex.extract_call(call, convention=abi, num_args=11)
        assert [a.raw_value.value for a in result.arguments] == [11, -1.25, 72] + [n + 0.5 for n in range(1, 9)]
        assert result.arguments[1].raw_value.kind is ValueKind.FLOAT
        with pytest.raises(ConventionError):
            ex.extract_call(call, convention=abi, num_args=12)


@pytest.mark.parametrize("bad", ["simd", "hfa", "f16", "variadic", "", 0, None])
def test_unclassified_arguments_do_not_fall_back_to_integers(bad):
    with pytest.raises(ConventionError):
        aapcs64_scalars(bad)


def test_variadic_tail_and_incorrect_float_location_are_unsupported(arm):
    call = code(arm, [move(arm, START, "x0", 3), move(arm, START + 4, "x1", 5)])
    arm.set_prototype(TARGET, FunctionPrototype("aapcs64", (
        ArgLocation(0, True, reg=arm.register_by_name("x0"), size=4, floating=True),
    ), is_variadic=True))
    with ParamExtractor(arm) as ex:
        args = ex.extract_call(call, num_args=2).arguments
        assert not any(a.raw_value.is_known for a in args)


def test_intermediate_call_destroys_volatile_fp_location(arm):
    site = code(arm, [fp(arm, START, "d0", 7.), insn(START + 4, "bl", 4, [near(addr=TARGET + 8)])])
    with ParamExtractor(arm) as ex:
        assert not ex.extract_call(site, convention=aapcs64_scalars("f64"), num_args=1).argument(0).raw_value.is_known


@pytest.mark.parametrize("extension,index,distance", [
    ("uxtw", 0x100000001, 8), ("sxtw", 0xFFFFFFFF, -8), ("sxtx", 0xFFFFFFFFFFFFFFFF, -8), ("lsl", 2, 16),
])
def test_indexed_writes_and_reads_select_the_same_bytes(arm, extension, index, distance):
    # An old value at offset zero must not become the selected value.
    arm.set_memory(0x4000, (0xBAD).to_bytes(8, "little"))
    ref = IndexedOperand(OperandKind.MEM_PHRASE, 1, reg=arm.register_by_name("x1"),
                         index_reg=arm.register_by_name("x3"), scale=8, dtype_size=8, extension=extension)
    call = code(arm, [
        move(arm, START, "x1", 0x4000), move(arm, START + 4, "x3", index), move(arm, START + 8, "x4", 77),
        insn(START + 12, "str", 4, [r(arm, 0, "x4"), ref]),
        insn(START + 16, "ldr", 4, [r(arm, 0, "x0"), ref]),
    ])
    with ParamExtractor(arm) as ex:
        memory = ex.trace_memory(call, MemoryRequest.absolute(0x4000 + distance, 8))
        assert memory.raw_value.value == (77).to_bytes(8, "little")
        assert ex.extract_call(call, convention=AAPCS64, num_args=1).argument(0).raw_value == Concrete(77)


@pytest.mark.parametrize("delta", [-16, 0, 16])
def test_pair_save_restore_consistent_in_both_directions(arm, delta):
    sp = arm.stack_pointer_reg()
    call = code(arm, [
        move(arm, START, "x2", 17), move(arm, START + 4, "x3", 21),
        insn(START + 8, "nop", 4, []),
        insn(START + 12, "ldp", 4, [r(arm, 0, "x0"), r(arm, 1, "x1"), mem_displ(2, sp, 0, 8)]),
    ])
    arm.add_instruction(insn(START + 8, "stp", 4, [r(arm, 0, "x2"), r(arm, 1, "x3"),
                                                     mem_displ(2, sp, delta, 8)]), pre=True)
    with ParamExtractor(arm) as ex:
        args = ex.extract_call(call, convention=AAPCS64, num_args=2).arguments
        assert [a.raw_value for a in args] == [Concrete(17), Concrete(21)]
        for i, number in enumerate((17, 21)):
            assert ex.resolve_argument_at(START, i, call, AAPCS64, 2) == Concrete(number)


def test_unknown_writeback_and_reused_base_stay_unresolved(arm):
    x2 = arm.register_by_name("x2")
    site = code(arm, [move(arm, START, "x2", 0x4100), insn(START + 4, "nop", 4, [])])
    load = insn(START + 4, "ldr", 4, [r(arm, 0, "x2"), mem_displ(1, x2, 8, 8)])
    arm.add_instruction(load, post=True)
    with ParamExtractor(arm) as ex:
        assert not ex.extract_call(site, convention=AAPCS64, num_args=3).argument(2).raw_value.is_known
    arm.add_instruction(replace(load, operands=(r(arm, 0, "x2"), mem_displ(1, arm.register_by_name("x0"), 8, 8))),
                        post=True)
    with ParamExtractor(arm) as ex:
        assert not ex.extract_call(site, convention=AAPCS64, num_args=3).argument(0).raw_value.is_known


def test_forwarding_a_float_does_not_imply_integer_transport(arm):
    site = code(arm, [], tail=True)
    with ParamExtractor(arm) as ex:
        same = {ea: FunctionSpec(aapcs64_scalars("f64"), 1, 0) for ea in (START, TARGET)}
        assert ex.summarize_function(START, signatures=same).call(site).forwarding == ((0, 0),)
        same[TARGET] = FunctionSpec(aapcs64_scalars("f32"), 1, 0)
        assert not ex.summarize_function(START, signatures=same).call(site).forwarding
