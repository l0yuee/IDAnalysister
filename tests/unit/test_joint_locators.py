"""Compiler-independent variations of scalar and conditional instructions."""

from dataclasses import replace

import pytest

from idanalysister import FASTCALL, Concrete, ParamExtractor, Unknown, UnknownReason
from idanalysister.core.engine_backward import BackwardResolver
from idanalysister.core.evidence import TraceRecorder
from idanalysister.core.insn_cache import InstructionCache
from idanalysister.core.state import AbstractState
from idanalysister.locators.base import default_registry
from idanalysister.locators.scalar_locators import condition_code

from .conftest import EAX, EBX, ECX, EDX, blocks, imm, insn, mem_direct, mem_index, reg
from .test_joint_paths import CALL, TARGET, branch, compare, linear, mov, numbers


def raw(port, *code):
    linear(port, code)
    with ParamExtractor(port) as ex:
        return ex.extract_call(CALL, TARGET, FASTCALL, 1, trace=True).arguments[0]


@pytest.mark.parametrize(("operation", "left", "right", "expected"), [
    ("inc", 0xFFFFFFFF, None, 0), ("dec", 0, None, 0xFFFFFFFF), ("neg", 1, None, 0xFFFFFFFF),
    ("shl", 13, 1, 26), ("sal", 3, 36, 48), ("shr", 0x80000000, 1, 0x40000000),
    ("sar", 0x80000000, 1, 0xC0000000), ("sar", 0xF0000000, 35, 0xFE000000),
    ("and", 0x12345678, 0xFF, 0x78), ("or", 0x12340000, 0xAB, 0x123400AB),
    ("xor", 0xAAAA, 0x5555, 0xFFFF),
])
def test_integer_folding_matches_forward_and_backward(port, operation, left, right, expected):
    operands = [reg(0, ECX)] + ([] if right is None else [imm(1, right)])
    instruction = insn(0x101, operation, 1, operands, read=(True,) * len(operands))
    argument = raw(port, mov(0x100, ECX, left), instruction)
    assert argument.raw_value == Concrete(expected)
    state = AbstractState(register_view=port.register_view)
    state.set_register(ECX, Concrete(left), 4)
    default_registry().match(instruction).apply_forward(instruction, state)
    assert state.get_register(ECX, 4) == Concrete(expected)


@pytest.mark.parametrize(("op", "expected"), [("add", 56), ("sub", 18), ("and", 1), ("or", 55), ("xor", 54)])
def test_arithmetic_register_and_memory_operands(port, op, expected):
    port.set_memory(0xA00, (19).to_bytes(4, "little"))
    for other in [reg(1, EBX), mem_direct(1, 0xA00)]:
        instr = insn(0x103, op, 1, [reg(0, ECX), other], read=(True, True))
        arg = raw(port, mov(0x100, ECX, 37), mov(0x102, EBX, 19), instr)
        assert arg.raw_value == Concrete(expected)


def test_shift_reads_only_its_low_count_and_immediates_extend(port64):
    cl = port64.register_by_name("cl")
    r = BackwardResolver(port64, InstructionCache(port64), default_registry())
    linear(port64, [
        insn(0x100, "mov", 1, [reg(0, EAX, 8), imm(1, 0x1234567812345678, 8)]),
        insn(0x101, "and", 1, [reg(0, EAX, 8), imm(1, 0xF0, 1)], read=(True, True)),
        mov(0x102, ECX, 0x121), insn(0x103, "shr", 1, [reg(0, EAX, 8), reg(1, cl, 1)], read=(True, True)),
    ])
    assert r.resolve_register(EAX, 0x102, 8) == Concrete(0x1234567812345670)
    assert r.resolve_register(EAX, CALL, 8) == Concrete(0x1234567812345670 >> 33)


@pytest.mark.parametrize("width", [1, 2, 4, 8])
def test_sbb_self_supplies_zero_or_all_bits(port64, width):
    linear(port64, [
        compare(0x100, "cmp", other=imm(1, 1)),
        insn(0x101, "sbb", 1, [reg(0, ECX, width), reg(1, ECX, width)], read=(True, True)),
    ])
    r = BackwardResolver(port64, InstructionCache(port64), default_registry())
    recorder = TraceRecorder()
    result = r.trace_resolution(recorder, lambda: r.resolve_register(ECX, CALL, width))
    assert result.reason is UnknownReason.DIVERGENT_PATHS
    assert {c.value.value for c in recorder.finish().candidates} == {0, 2 ** (8 * width) - 1}


def test_carry_mask_keeps_the_final_values_only(port):
    arg = raw(
        port, compare(0x100, "cmp", other=imm(1, 1)),
        insn(0x101, "sbb", 1, [reg(0, ECX), reg(1, ECX)], read=(True, True)),
        insn(0x102, "and", 1, [reg(0, ECX), imm(1, 0x40)], read=(True, True)),
        insn(0x103, "add", 1, [reg(0, ECX), imm(1, 9)], read=(True, True)),
    )
    assert arg.raw_value.reason is UnknownReason.DIVERGENT_PATHS and arg.is_complete
    assert {c.value.value for c in arg.candidates} == {9, 73}
    assert {origin for c in arg.candidates for origin in c.origins} == {0x101, 0x102, 0x103}


def test_partial_set_and_scaled_lea_keep_upper_bits_and_displacement(port):
    al = port.register_by_name("al")
    target = replace(mem_direct(1, 0x11), index_reg=EAX, scale=4)
    arg = raw(
        port, mov(0x100, EAX, 0x3FF), compare(0x101, what=EDX),
        insn(0x102, "setne", 1, [reg(0, al, 1)]), insn(0x103, "lea", 1, [reg(0, ECX), target]),
    )
    assert {c.value.value for c in arg.candidates} == {0xC11, 0xC15}
    assert arg.is_complete and not arg.is_unique
    with ParamExtractor(port) as ex:
        report = ex.extract_paths(CALL, TARGET, FASTCALL, 1)
        assert numbers(report) == {(0xC11,), (0xC15,)}
        assert all(group.paths[0].decisions[0].condition_ea == 0x101 for group in report.combinations)


def test_byte_set_without_known_upper_bits_is_incomplete(port):
    arg = raw(port, insn(0x100, "sete", 1, [reg(0, port.register_by_name("cl"), 1)]))
    assert isinstance(arg.raw_value, Unknown) and not arg.candidates and not arg.is_complete


@pytest.mark.parametrize("scale", [1, 2, 4, 8])
def test_lea_same_index_is_scaled_and_wrapped_without_memory_read(port, scale):
    address = mem_index(1, EAX, EAX, scale=scale, disp=17)
    instr = insn(0x101, "lea", 1, [reg(0, ECX), address])
    expected = ((scale + 1) * 0xFFFFFFFA + 17) & 0xFFFFFFFF
    assert raw(port, mov(0x100, EAX, 0xFFFFFFFA), instr).raw_value.value == expected
    state = AbstractState(register_view=port.register_view)
    state.set_register(EAX, Concrete(0xFFFFFFFA), 4)
    default_registry().match(instr).apply_forward(instr, state)
    assert state.get_register(ECX, 4).value == expected


def test_ambiguous_inputs_and_unsupported_shapes_remain_unknown(port):
    assert not raw(port, insn(0x100, "shl", 1, [reg(0, ECX), imm(1, 1)])).is_known
    for operation in [
        insn(0x101, "sbb", 1, [reg(0, ECX), reg(1, EDX)]),
        insn(0x101, "setz", 1, [reg(0, ECX, 4)]),
        insn(0x101, "lea", 1, [reg(0, ECX), mem_index(1, EAX, EAX, scale=17)]),
        insn(0x101, "lea", 1, [reg(0, ECX), replace(mem_direct(1, 77), index_reg=EBX)]),
        insn(0x101, "or", 1, [reg(0, ECX), reg(1, EBX)]),
    ]:
        arg = raw(port, mov(0x100, ECX, 1), operation)
        assert not arg.is_known and not arg.candidates


@pytest.mark.parametrize(("code", "alias", "inverse"), [
    ("jz", "sete", "cmovne"), ("jb", "setc", "cmovae"), ("js", "sets", "cmovns"),
    ("jbe", "setna", "cmova"), ("jle", "setng", "cmovg"), ("jp", "setpe", "cmovpo"),
])
def test_condition_aliases_are_architecturally_consistent(code, alias, inverse):
    expected, positive = condition_code(code)
    assert condition_code(alias) == (expected, positive)
    assert condition_code(inverse) == (expected, not positive)


def test_refine_one_return_preserves_prior_origins_and_limits(port):
    recorder = TraceRecorder(max_evidence=2)
    recorder.record("definition", 1)
    recorder.explore(Concrete(9), lambda: None)
    assert not recorder.refine_return(Concrete(10), Concrete(12), (2,))
    assert recorder.refine_return(Concrete(9), Concrete(12), (2, 1, 3))
    trace = recorder.finish()
    assert trace.truncated and trace.candidates[0].value == Concrete(12) and trace.candidates[0].origins == (1, 2)
    assert not recorder.refine_return(Concrete(12), Concrete(13), (1,))


@pytest.mark.parametrize(("limit", "ea"), [(0, CALL), (1, 0x103), (2, 0x100)])
def test_failed_steps_include_the_actual_instruction_address(port, limit, ea):
    port.set_function(0x100, 0x140, blocks((0x100, 0x140)))
    port.add_instructions([mov(0x100, ECX, 1), mov(0x103, EBX, 2), branch(CALL, "call", TARGET)])
    with ParamExtractor(port, max_steps=limit) as ex:
        arg = ex.extract_call(CALL, TARGET, FASTCALL, 1, trace=True).arguments[0]
        assert arg.raw_value.reason is UnknownReason.BUDGET_EXCEEDED
        assert next(event.ea for event in arg.evidence if event.kind == "limit") == ea
