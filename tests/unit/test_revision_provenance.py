"""Regression cases for 2.0.1 memory origins and processor-specific instruction facts."""

import pytest

from idanalysister import (
    FASTCALL, MS_X64, ArgTypeSpec, Concrete, ConventionBuilder, DataType, MemoryRef,
    FunctionSpec, ParamExtractor, ReturnPolicy, Symbolic, Unknown, UnknownReason, ValueKind,
)
from idanalysister.adapters.fake_port import FakeIdaPort
from idanalysister.core.argument_slots import _floating
from idanalysister.core.bitslice import computed, int_of, origin_of, origins_of
from idanalysister.core.insn_model import OperandKind
from idanalysister.core.merge import join, join_all, join_registers, widen_register
from idanalysister.core.x86_model import X86Instruction, X86Operand
from idanalysister.interproc.models import Transform, ValueRelation
from idanalysister.memory import MemoryRequest, MemorySummary
from idanalysister.postproc.base import CallContext
from idanalysister.postproc.builtins import CStringDeref, StructFieldDeref, WideStringDeref
from idanalysister.postproc.typed import Interpret

from .conftest import EAX, EBP, EBX, ECX, EDX, ESI, RAX, RCX, RDX, imm, insn, mem_direct, mem_displ, mem_phrase, reg
from .core.test_overwritten_values import RMW, backward, in_frame
from .test_aarch64 import START, r, value
from .test_discovery import assign, function, indirect, leaves
from .test_object_memory import DATA, SITE, call, setup
from .test_return_substitution import LEAF, SINK, extract, mov, ret
from .test_return_transport import transfer


@pytest.mark.parametrize("readonly", [False, True])
def test_stack_alias_checks_both_operands_of_computed_pointer(port, readonly):
    port.set_memory(0x4000, (0x5000).to_bytes(4, "little"))
    port.set_read_only(0x4000, 4)
    port.set_memory(0x4010, (4).to_bytes(4, "little"))
    if readonly:
        port.set_read_only(0x4010, 4)
    end = in_frame(
        port,
        ("mov", [mem_displ(0, EBP, -8), imm(1, 7)]),
        ("lea", [reg(0, EAX), mem_displ(1, EBP, -8)]),
        ("mov", [reg(0, ESI), mem_direct(1, 0x4000)]),
        ("mov", [reg(0, EDX), mem_direct(1, 0x4010)]),
        ("add", [reg(0, ESI), reg(1, EDX)], RMW),
        ("mov", [mem_displ(0, ESI, -4), imm(1, 9)]),
        ("mov", [reg(0, EBX), mem_displ(1, EBP, -8)]),
    )
    assert int_of(backward(port, EBX, end)) == (7 if readonly else None)


@pytest.mark.parametrize("readonly", [False, True])
def test_pointer_chain_keeps_the_source_of_the_address(port, readonly):
    # The final table is read-only, but a mutable selector can point
    # anywhere, including at a cell holding the address of this local.
    port.set_memory(0x4000, (0x5000).to_bytes(4, "little"))
    port.set_memory(0x5000, (0x6000).to_bytes(4, "little"))
    port.set_read_only(0x5000, 4)
    if readonly:
        port.set_read_only(0x4000, 4)
    end = in_frame(
        port,
        ("mov", [mem_displ(0, EBP, -8), imm(1, 7)]),
        ("lea", [reg(0, EAX), mem_displ(1, EBP, -8)]),
        ("mov", [reg(0, ESI), mem_direct(1, 0x4000)]),
        ("mov", [reg(0, EDX), mem_phrase(1, ESI)]),
        ("mov", [mem_phrase(0, EDX), imm(1, 9)]),
        ("mov", [reg(0, EBX), mem_displ(1, EBP, -8)]),
    )
    assert origins_of(backward(port, EDX, end)) == (0x5000, 0x4000)
    assert int_of(backward(port, EBX, end)) == (7 if readonly else None)


def test_equal_bits_do_not_erase_origins_on_register_join_or_widening():
    plain = Concrete(19)
    source = computed(19, ValueKind.INT, MemoryRef(0x4000, Concrete(7)))
    assert plain == source
    assert origin_of(join_registers((plain, source))) == 0x4000
    assert origin_of(widen_register(source, plain, Unknown(UnknownReason.LOOP_NON_CONVERGENT))) == 0x4000


@pytest.mark.parametrize("merge", [join_all, join_registers])
def test_equal_constants_preserve_each_distinct_source(merge):
    a, b = (computed(21, ValueKind.INT, MemoryRef(addr, Concrete(10))) for addr in (0, 16))
    result = merge((Concrete(21), a, b, a))
    assert result == Concrete(21) and result.from_memory == 0
    assert origins_of(result) == (0, 16) and result.memory_origins == (16,)
    assert origins_of(join(b, a)) == (16, 0)
    assert origins_of(a) == (0,) and origins_of(b) == (16,)


def test_split_register_argument_keeps_sources_even_without_event_collection(port):
    port.set_memory(DATA, (5).to_bytes(4, "little") + (7).to_bytes(4, "little"))
    pair = ConventionBuilder().reg_pair(0, "eax", "edx").build()
    with setup(
        port,
        assign(0x1000, EAX, mem_direct(1, DATA)),
        assign(0x1001, EDX, mem_direct(1, DATA + 4)),
    ) as ex:
        arg = ex.extract_call(SITE, convention=pair, num_args=1).argument(0)
    assert arg.trace is None and arg.raw_value == Concrete((7 << 32) + 5)
    assert origins_of(arg.raw_value) == (DATA, DATA + 4)


def test_transforms_and_floating_conversion_keep_source_addresses():
    source = MemoryRef(0x4000, Concrete(7))
    transforms = (Transform("add", 4, 1), Transform("zext", 8))
    relation = ValueRelation(Symbolic("arg0"), 8, arg_index=0, transforms=transforms, source_size=4)
    result = relation.apply(source)
    assert result == Concrete(8)
    assert origin_of(result) == origin_of(_floating(result, 8)) == 0x4000


def test_short_address_prefix_precludes_a_full_width_indirect_target(port64):
    leaves(port64, 0x200)
    table = 0x100000800
    port64.set_pointer_table(table, [0x200])
    memory = X86Operand(OperandKind.MEM_PHRASE, 0, reg=RAX, index_reg=RCX, scale=8, dtype_size=8, address_size=4)
    function(port64, assign(0x100, RAX, table, 8), assign(0x101, RCX, 0, 8), indirect(0x102, memory))
    with ParamExtractor(port64) as ex:
        report = ex.discover_call(0x102)
    assert not report.complete and not report.targets


@pytest.mark.parametrize("override", [0, 4])
def test_short_address_lea_cannot_be_substituted_as_a_full_width_formula(port64, override):
    function(
        port64,
        assign(0x10, RCX, (1 << 32) + 5, 8),
        assign(0x11, RDX, 8, 8),
        transfer(0x12, LEAF),
        mov(0x13, RCX, RAX, 8),
        transfer(0x14, SINK),
        ret(0x15),
    )
    address = X86Operand(
        OperandKind.MEM_DISPL, 1, reg=RCX, index_reg=RDX, scale=2, disp=-3, dtype_size=8, address_size=override
    )
    function(port64, insn(LEAF, "lea", 1, [reg(0, RAX, 8), address]), ret(LEAF + 1))
    with ParamExtractor(port64, return_policy=ReturnPolicy({LEAF: FunctionSpec(MS_X64, 2, 8)})) as ex:
        arg = extract(ex, convention=MS_X64)
    assert arg.raw_value == (Symbolic("ret(0x12)") if override else Concrete((1 << 32) + 18))


def test_arm_and_zero_snapshot_is_not_an_independent_zero_constant():
    arm = FakeIdaPort(architecture="aarch64")
    arm.set_memory(DATA, bytes(8))
    arm.set_memory(DATA + 8, (3).to_bytes(8, "little"))
    result = value(arm, [
        insn(START, "ldr", 4, [r(arm, 0, "x1"), mem_direct(1, DATA, 8)]),
        insn(START + 4, "ldr", 4, [r(arm, 0, "x2"), mem_direct(1, DATA + 8, 8)]),
        insn(START + 8, "and", 4, [r(arm, 0, "x0"), r(arm, 1, "x1"), r(arm, 2, "x2")]),
    ])
    assert result == Concrete(0) and origins_of(result) == (DATA, DATA + 8)


def test_short_address_prefix_cannot_read_high_address_in_object_replay(port64):
    memory = X86Operand(OperandKind.MEM_PHRASE, 1, reg=RAX, index_reg=RCX, dtype_size=8, address_size=4)
    with setup(
        port64,
        insn(0x1000, "mov", 1, [mem_direct(0, DATA + (1 << 32)), imm(1, 7)]),
        assign(0x1001, RAX, DATA + (1 << 32), 8),
        assign(0x1002, RCX, 0, 8),
        insn(0x1003, "lea", 1, [reg(0, RCX, 8), memory]),
    ) as ex:
        report = ex.trace_memory(SITE, MemoryRequest.argument(0, 4), convention=MS_X64)
    assert not report.raw_value.is_known


def test_postprocessors_keep_computed_input_and_length_origins(port):
    port.set_memory(DATA, b"OK\0\0")
    pointer = computed(DATA, ValueKind.POINTER, MemoryRef(0x7000, Concrete(4)))
    length = MemoryRef(0x7004, Concrete(2))
    context = CallContext(SITE, 0x2000, 0, (pointer, length))
    read = Interpret(DataType.buffer(1)).process_context(pointer, port, context, None)
    assert read == Concrete(b"OK", ValueKind.BYTES)
    assert set(origins_of(read)) == {DATA, 0x7000, 0x7004}
    for reader in (CStringDeref(), WideStringDeref(), StructFieldDeref(0, 2), Interpret(DataType.string())):
        assert set(origins_of(reader.process(pointer, port))) == {DATA, 0x7000}
    for spec in (ArgTypeSpec.integer(0, hex_format=True), ArgTypeSpec.typed(0, DataType.integer(4))):
        assert origins_of(spec.postprocessors.run(pointer, port)) == (0x7000,)


def test_static_read_is_still_withheld_in_strict_mode(port):
    port.set_memory(DATA, b"OK\0")
    options = dict(convention=FASTCALL, num_args=1, arg_types={0: ArgTypeSpec.c_string(0)}, trace=True)
    with setup(port, assign(0x1000, ECX, DATA)) as ex:
        balanced = ex.extract_call(SITE, **options).argument(0)
    assert origin_of(balanced.processed_value) == DATA and "static_memory_snapshot" in balanced.assumptions
    with ParamExtractor(port, analysis_mode="strict") as ex:
        guarded = ex.extract_call(SITE, **options).argument(0)
    assert guarded.raw_value == Concrete(DATA)
    assert guarded.processed_value.reason is UnknownReason.UNVERIFIED_EVIDENCE


def test_object_query_allows_verified_stub_chain_but_rejects_other_entry(port, monkeypatch):
    port.set_memory(DATA, b"OK")
    stubs = {0x4000: (0x3000,), 0x3000: (0x2000,)}
    monkeypatch.setattr(port, "stubs_of", lambda address: stubs.get(address, ()))
    request = MemoryRequest.argument(0, 2)
    with setup(port, assign(0x1000, ECX, DATA)) as ex:
        report = ex.trace_memory(SITE, request, func_ea=0x4000, convention=FASTCALL)
        assert report.raw_value == Concrete(b"OK", ValueKind.BYTES)
        with pytest.raises(ValueError, match="conflicts"):
            ex.trace_memory(SITE, request, func_ea=0x5000, convention=FASTCALL)


def test_kernel_effect_flag_is_honored_for_hypervisor_entries(port):
    barrier = X86Instruction(**vars(insn(0x1001, "vmcall", 1, [])), enters_kernel=True)
    with setup(
        port,
        insn(0x1000, "mov", 1, [mem_direct(0, DATA), imm(1, 7)]),
        barrier,
    ) as ex:
        report = ex.trace_memory(SITE, MemoryRequest.absolute(DATA, 4))
    assert not report.raw_value.is_known


def test_call_next_then_pop_leaves_the_link_address_in_object_replay(port):
    push = X86Instruction(**vars(call(0x1000, 0x1001)), local_call_target=0x1001)
    with setup(
        port,
        push,
        insn(0x1001, "pop", 1, [reg(0, ECX)]),
        insn(0x1002, "mov", 1, [mem_direct(0, DATA), reg(1, ECX)]),
    ) as ex:
        first = ex.trace_memory(0x1000, MemoryRequest.stack(-4, 4), after_call=True)
        result = ex.trace_memory(SITE, MemoryRequest.absolute(DATA, 4))
    assert first.raw_value == result.raw_value == Concrete((0x1001).to_bytes(4, "little"), ValueKind.BYTES)


def test_return_address_thunk_preserves_the_declared_register_value_in_replay(port):
    thunk = X86Instruction(
        **vars(call(0x1000, 0x8000)),
        call_results=((EAX, 0x1001),),
    )
    with setup(
        port,
        thunk,
        insn(0x1001, "mov", 1, [mem_direct(0, DATA), reg(1, EAX)]),
    ) as ex:
        result = ex.trace_memory(SITE, MemoryRequest.absolute(DATA, 4))
    assert result.raw_value == Concrete((0x1001).to_bytes(4, "little"), ValueKind.BYTES)


@pytest.mark.parametrize("facts", [{"local_call_target": 0x1050}, {"moves_stack_pointer": True}])
def test_after_call_rejects_unmodeled_frames_even_with_a_declared_summary(port, facts):
    target = facts.get("local_call_target", 0x2000)
    instruction = X86Instruction(**vars(call(SITE, target)), **facts)
    summary = MemorySummary((), FASTCALL, 0)
    with setup(port, insn(0x1000, "mov", 1, [mem_direct(0, DATA), imm(1, 7)])) as ex:
        port.add_instruction(instruction)
        result = ex.trace_memory(SITE, MemoryRequest.absolute(DATA, 4), after_call=True, summaries={target: summary})
    assert not result.raw_value.is_known and not result.paths_complete
    assert result.failures[0].reason is UnknownReason.INDIRECT_CONTROL_FLOW
