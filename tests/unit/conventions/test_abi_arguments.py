"""Known argument layouts and partial-definition regressions on a synthetic port."""

import json
import math
import struct

import pytest
from hypothesis import given, strategies as st

from idanalysister import (
    FASTCALL,
    ArgPart,
    Concrete,
    ConventionBuilder,
    FunctionSpec,
    MemoryRef,
    ParamExtractor,
    Unknown,
    UnknownReason,
    ValueKind,
)
from idanalysister.adapters.fake_port import FakeIdaPort
from idanalysister.conventions.base import ArgSlot, EntrySlot, SlotKind
from idanalysister.core.argument_slots import resolve_special_slot
from idanalysister.core.ida_types import ArgLocation, FunctionPrototype
from idanalysister.core.insn_model import Operand, OperandKind
from idanalysister.errors import ConventionError

from ..conftest import EAX, ECX, EDX, ESP, blocks, imm, insn, mem_direct, mem_displ, reg

CALL, TARGET = 0x10, 0x200
PAIR = ConventionBuilder().reg_pair(0, "eax", "edx").build()


def _transfer(ea=CALL, target=TARGET, mnem="call"):
    return insn(ea, mnem, 1, [Operand(OperandKind.NEAR, 0, addr=target)], written=(False,))


def _mov(ea, r, v, width=4):
    return insn(ea, "mov", 1, [reg(0, r, width), imm(1, v, width)])


@pytest.mark.parametrize(
    "abi",
    [
        ConventionBuilder().reg(0, "ecx").reg_pair(1, "edx", "ecx").build(),
        ConventionBuilder().reg(0, "ecx").reg(1, "ecx", size=4, floating=True).build(),
        ConventionBuilder().reg(0, "ecx").reg_pair(1, "ch", "al", part_size=1).build(),
    ],
)
def test_untracked_special_locations_cannot_be_forwarded_as_integer_aliases(port, abi):
    port.add_instructions([_transfer(), insn(CALL + 1, "ret", 1, [])])
    port.set_function(CALL, CALL + 2, blocks((CALL, CALL + 2)))
    with ParamExtractor(port) as ex:
        assert ex.entry_layout(CALL, abi, 2) == (None, None)
        assert isinstance(ex.resolve_argument_at(CALL, 0, CALL, abi, 2), Unknown)
        summary = ex.summarize_function(CALL, FASTCALL, 2, signatures={TARGET: FunctionSpec(abi, 2)})
        assert summary.failure is None
        assert summary.call(CALL).forwarding == ()
        assert isinstance(summary.call(CALL).argument(0).value, Unknown)


@pytest.mark.parametrize(
    "special",
    [
        ArgLocation(1, True, reg=ECX, size=4, floating=True),
        ArgLocation(1, False, size=8, parts=(ArgPart(0, 4, reg=EDX), ArgPart(4, 4, reg=ECX))),
    ],
)
def test_prototype_prefix_still_reserves_later_special_registers(port, special):
    prototype = FunctionPrototype("fastcall", (ArgLocation(0, True, reg=ECX, size=4), special))
    port.set_prototype(CALL, prototype)
    with ParamExtractor(port) as ex:
        assert ex.entry_layout(CALL, num_args=1) == (None,)
        assert isinstance(ex.resolve_argument_at(CALL, 0, CALL, num_args=1), Unknown)


def test_special_stack_ranges_only_hide_conflicting_entries(port):
    abi = (
        ConventionBuilder()
        .stack_offset(0, 0, entry_stack_offset=4)
        .stack_offset(1, 4, entry_stack_offset=8)
        .stack_offset(2, 8, entry_stack_offset=12)
        .split(3, ArgPart(0, 4, stack_offset=0), ArgPart(4, 4, reg=ECX))
        .stack_offset(4, 24, entry_stack_offset=8, size=4, floating=True)
        .build()
    )
    assert abi.entry_slots(5, port) == [None, None, EntrySlot(2, None, 12, 4), None, None]


def test_disjoint_byte_aliases_survive_split_reservations(port):
    abi = ConventionBuilder().reg(0, "al").reg_pair(1, "ah", "cl", part_size=1).build()
    with ParamExtractor(port) as ex:
        assert ex.entry_layout(CALL, abi, 2) == (EntrySlot(0, port.register_by_name("al"), None, 1), None)


def test_overlapping_pushes_hide_caller_values_despite_distinct_custom_entry_offsets(port):
    abi = (
        ConventionBuilder()
        .stack_push(0, 0, entry_stack_offset=4)
        .stack_push(1, 0, entry_stack_offset=8, size=4, floating=True)
        .build()
    )
    port.add_instructions(
        [
            insn(CALL - 1, "push", 1, [reg(0, ECX)], written=(False,), implicit_reg_writes=(ESP,)),
            _transfer(),
            insn(CALL + 1, "ret", 1, []),
        ]
    )
    port.set_function(CALL - 1, CALL + 2, blocks((CALL - 1, CALL + 2)))
    with ParamExtractor(port) as ex:
        assert ex.entry_layout(TARGET, abi, 2) == (EntrySlot(0, None, 4, 4), None)
        summary = ex.summarize_function(CALL - 1, FASTCALL, 2, signatures={TARGET: FunctionSpec(abi, 2)})
        assert summary.failure is None and summary.call(CALL).forwarding == ()
        assert isinstance(summary.call(CALL).argument(0).value, Unknown)


def _result(port, code, abi=None, *, n=1, mnem="call", cfg=None, steps=200):
    start = min(i.ea for i in code)
    port.add_instructions([*code, _transfer(mnem=mnem)])
    port.set_function(start, CALL + 1, cfg or blocks((start, CALL + 1)))
    with ParamExtractor(port, max_steps=steps) as ex:
        return ex.extract_call(CALL, convention=abi, num_args=n if abi is not None else None, trace=True)


def _fp(name, size):
    return ConventionBuilder().reg(0, name, size=size, floating=True).build()


@given(st.integers(0, 2**64 - 1), st.integers(0, 2**64 - 1))
def test_128_bit_register_pair_preserves_every_bit(lo, hi):
    port = FakeIdaPort(pointer_size=8)
    abi = ConventionBuilder().reg_pair(0, "rax", "rdx", part_size=8).build()
    arg = _result(port, [_mov(1, EAX, lo, 8), _mov(2, EDX, hi, 8)], abi).argument(0)
    expected = lo + (hi << 64)
    assert arg.raw_value == Concrete(expected)
    encoded = arg.to_dict()["raw_value"]["value"]
    assert encoded == (hex(expected) if expected >= 2**53 else expected)


def test_shared_register_different_byte_views_and_noncanonical_part_order(port):
    abi = ConventionBuilder().split(0, ArgPart(1, 1, reg_name="al"), ArgPart(0, 1, reg_name="ah")).build()
    arg = _result(port, [_mov(1, EAX, 0x12345678)], abi).argument(0)
    assert arg.raw_value == Concrete(0x7856)
    assert arg.is_unique and arg.candidates[0].origins == (1,)


@pytest.mark.parametrize("high", [None, _mov(2, EDX, 7, 2), _transfer(2, 0x500)])
def test_half_known_pair_and_independent_slot(port, high):
    code = [_mov(1, EAX, 9)] + ([high] if high else []) + [_mov(3, ECX, 1)]
    abi = ConventionBuilder().reg_pair(0, "eax", "edx").reg(1, "ecx").build()
    pair, other = _result(port, code, abi, n=2).arguments
    assert isinstance(pair.raw_value, Unknown) and not pair.candidates and not pair.is_unique
    assert other.raw_value == Concrete(1)


def test_argument_and_trace_budget_shared_by_fragments(port):
    result = _result(port, [_mov(1, EAX, 12), _mov(2, EDX, 34)], PAIR, steps=4)
    arg = result.argument(0)
    assert arg.raw_value.reason is UnknownReason.BUDGET_EXCEEDED
    assert arg.trace.steps_used > 4 and not arg.candidates


def test_branch_replay_cannot_mix_halves_from_different_paths(port):
    cfg = blocks((1, 2, 2, 4), (2, 4, CALL), (4, 6, CALL), (CALL, CALL + 1))
    code = [insn(1, "nop", 1, []), _mov(2, EAX, 11), _mov(3, EDX, 22), _mov(4, EAX, 33), _mov(5, EDX, 44)]
    arg = _result(port, code, PAIR, cfg=cfg).argument(0)
    assert arg.raw_value.reason is UnknownReason.DIVERGENT_PATHS
    assert {c.value.value for c in arg.candidates} == {11 + (22 << 32), 33 + (44 << 32)}
    assert not arg.is_unique and arg.is_complete


def test_mixed_stack_and_register_tail_skip_return_address(port):
    abi = ConventionBuilder().split(0, ArgPart(0, 4, stack_offset=0), ArgPart(4, 4, reg=EDX)).build()
    code = [
        _mov(1, EDX, 2),
        insn(2, "mov", 1, [mem_displ(0, ESP, 0), imm(1, 0xEA)]),
        insn(3, "mov", 1, [mem_displ(0, ESP, 4), imm(1, 0xF0)]),
    ]
    for ea in (1, 2, 3, CALL):
        port.set_sp_delta(1, ea, 0)
    assert _result(port, code, abi, mnem="jmp").argument(0).raw_value == Concrete(0x2000000F0)
    assert _result(port, code, abi).argument(0).raw_value == Concrete(0x2000000EA)


def test_wide_stack_requires_every_byte(port):
    abi = ConventionBuilder().stack_offset(0, 0, size=8).build()
    for ea in (1, 2, CALL):
        port.set_sp_delta(1, ea, 0)
    code = [insn(1, "mov", 1, [mem_displ(0, ESP, 0), imm(1, 0xFFFFFFFF)])]
    assert not _result(port, code, abi).argument(0).is_known
    code.append(insn(2, "mov", 1, [mem_displ(0, ESP, 4), imm(1, 0x12345678)]))
    assert _result(port, code, abi).argument(0).raw_value == Concrete(0x12345678FFFFFFFF)


def test_mixed_layout_with_a_two_word_stack_fragment(port):
    abi = ConventionBuilder().split(0, ArgPart(0, 4, reg=EAX), ArgPart(4, 8, stack_offset=0)).build()
    for ea in (1, 2, 3, CALL):
        port.set_sp_delta(1, ea, 0)
    code = [_mov(1, EAX, 1), insn(2, "mov", 1, [mem_displ(0, ESP, 0), imm(1, 2)])]
    assert not _result(port, code, abi).argument(0).is_known
    code.append(insn(3, "mov", 1, [mem_displ(0, ESP, 4), imm(1, 3)]))
    assert _result(port, code, abi).argument(0).raw_value == Concrete(1 | (2 << 32) | (3 << 64))


@pytest.mark.parametrize(
    "parts",
    [
        (),
        (ArgPart(0, 4, reg=EAX),),
        (ArgPart(0, 1, reg=EAX), ArgPart(1, 1, reg_name="   ")),
        (ArgPart(0, 4, reg=EAX), ArgPart(4, 4, reg=EDX, stack_offset=8)),
        (ArgPart(0, 4, reg=EAX), ArgPart(4, 4, stack_offset=-1)),
        (ArgPart(0, 4, reg=EAX), ArgPart(4, 4, reg=False)),
        (ArgPart(0, 4, reg=EAX), ArgPart(4, 4, reg=1 << 32)),
        (ArgPart(0, 4, reg=EAX), ArgPart(5, 4, reg=EDX)),
        (ArgPart(0, 4, reg=EAX), ArgPart(2, 4, reg=EDX)),
        (ArgPart(0, 4, reg=EAX), ArgPart(4, 0, reg=EDX)),
        (ArgPart(0, 4, reg=EAX), ArgPart(4, 4)),
        (ArgPart(0, 8, reg=EAX), ArgPart(8, 8, reg=EDX), ArgPart(16, 1, reg=ECX)),
    ],
)
def test_rejects_gaps_overlap_or_invalid_fragment_metadata(parts):
    with pytest.raises(ConventionError):
        ConventionBuilder().split(0, *parts)


@pytest.mark.parametrize(
    "part",
    [
        ArgPart(4, 4, reg_name="eax"),
        ArgPart(4, 4, reg_name="ah"),
        ArgPart(4, 4, reg_name="invalid"),
        ArgPart(4, 4, reg=0xFFFF),
        ArgPart(4, 4, stack_offset=1 << 32),
    ],
)
def test_overlapping_or_unknown_physical_location(port, part):
    abi = ConventionBuilder().split(0, ArgPart(0, 4, reg=EAX), part).build()
    arg = _result(port, [_mov(1, EAX, 3)], abi).argument(0)
    assert arg.raw_value.reason is UnknownReason.UNSUPPORTED_OPERAND_SHAPE


def test_partial_prototype_and_bad_parts_do_not_amputate_neighbor(port):
    for second in (ArgPart(4, 1, reg=EDX), ArgPart(3, 4, reg=EDX)):
        pieces = (ArgPart(0, 4, reg=EAX), second)
        proto = FunctionPrototype(
            "unknown", (ArgLocation(0, False, size=8, parts=pieces), ArgLocation(1, True, reg=EDX, size=4))
        )
        port.set_prototype(TARGET, proto)
        a, b = _result(port, [_mov(1, EAX, 1), _mov(2, EDX, 7)]).arguments
        assert not a.is_known and b.raw_value == Concrete(7)


@pytest.mark.parametrize("size", [None, 1, 2, 16, True])
def test_float_width_must_be_explicit(size):
    with pytest.raises(ConventionError):
        _fp("xmm0", size)


def test_reg_pair_can_encode_a_double(port):
    abi = ConventionBuilder().reg_pair(0, "eax", "edx", floating=True).build()
    assert _result(port, [_mov(1, EAX, 0), _mov(2, EDX, 0x3FF80000)], abi).argument(0).raw_value == Concrete(
        1.5, ValueKind.FLOAT
    )


@pytest.mark.parametrize("bits", [0x7F800000, 0xFF800000, 0x7FC12345])
def test_nonfinite_bits_are_not_exported_as_json_numbers(port, bits):
    result = _result(port, [_mov(1, EAX, bits)], _fp("eax", 4))
    assert result.argument(0).raw_value.reason is UnknownReason.UNSUPPORTED_OPERAND_SHAPE
    assert json.loads(result.to_json())["arguments"][0]["raw_value"]["type"] == "Unknown"


@pytest.mark.parametrize("value", [0.0, -0.0, -1.25, 1.25, 2**-149])
def test_float_stack_push_without_sp_metadata(port, value):
    bits = int.from_bytes(struct.pack("<f", value), "little")
    abi = ConventionBuilder().stack_push(0, 0, size=4, floating=True).build()
    arg = _result(port, [insn(1, "push", 1, [imm(0, bits)], written=(False,))], abi).argument(0)
    assert arg.raw_value == Concrete(value, ValueKind.FLOAT)
    assert math.copysign(1, arg.raw_value.value) == math.copysign(1, value)


def test_candidate_deduplication_preserves_signed_zero(port):
    cfg = blocks((1, 2, 2, 3), (2, 3, CALL), (3, 4, CALL), (CALL, CALL + 1))
    arg = _result(
        port, [insn(1, "nop", 1, []), _mov(2, EAX, 0), _mov(3, EAX, 1 << 31)], _fp("eax", 4), cfg=cfg
    ).argument(0)
    assert arg.raw_value.reason is UnknownReason.DIVERGENT_PATHS
    assert {math.copysign(1, c.value.value) for c in arg.candidates} == {-1, 1}


@pytest.mark.parametrize("size,mnem", [(4, "movss"), (8, "movsd"), (4, "vmovss"), (8, "vmovsd")])
def test_xmm_scalar_load_preserves_read_address_and_honors_missing_bytes(port64, size, mnem):
    xmm = port64.register_by_name("xmm0")
    abi = _fp("xmm0", size)
    code = [insn(1, mnem, 1, [reg(0, xmm, 16), mem_direct(1, 0x1234, size)])]
    unreadable = _result(port64, code, abi).argument(0)
    assert not unreadable.is_known and unreadable.raw_value.value.reason is UnknownReason.MEMORY_READ_FAILED
    port64.set_memory(0x1234, struct.pack("<f" if size == 4 else "<d", -1.25))
    arg = _result(port64, code, abi).argument(0)
    assert arg.raw_value == MemoryRef(0x1234, Concrete(-1.25, ValueKind.FLOAT))
    assert arg.is_unique


def test_short_register_copy_never_defines_a_double(port64):
    x0, x1 = (port64.register_by_name(n) for n in ("xmm0", "xmm1"))
    code = [
        _mov(1, EAX, 0x3FC00000),
        insn(2, "movd", 1, [reg(0, x1, 16), reg(1, EAX)]),
        insn(3, "movss", 1, [reg(0, x0, 16), reg(1, x1, 16)]),
    ]
    assert _result(port64, code, _fp("xmm0", 4)).argument(0).raw_value == Concrete(1.5, ValueKind.FLOAT)
    assert not _result(port64, code, _fp("xmm0", 8)).argument(0).is_known


def test_packed_copy_uses_requested_lane_width_in_cache(port64):
    x0, x1, x2, x3 = (port64.register_by_name(f"xmm{i}") for i in range(4))
    value = 0x1122334455667788
    code = [
        _mov(1, EAX, value, 8),
        insn(2, "movq", 1, [reg(0, x3, 16), reg(1, EAX, 8)]),
        insn(3, "movaps", 1, [reg(0, x2, 16), reg(1, x3, 16)]),
        insn(4, "movaps", 1, [reg(0, x0, 16), reg(1, x2, 16)]),
        insn(5, "movaps", 1, [reg(0, x1, 16), reg(1, x2, 16)]),
    ]
    abi = ConventionBuilder().split(0, ArgPart(0, 4, reg_name="xmm0"), ArgPart(4, 8, reg_name="xmm1")).build()
    arg = _result(port64, code, abi).argument(0)
    assert arg.raw_value == Concrete((value << 32) | (value & 0xFFFFFFFF))


def test_explicit_special_slot_failure_paths(port):
    with ParamExtractor(port) as ex:
        for slot in (
            ArgSlot(0, SlotKind.REGISTER, reg=EAX, floating=True, size=10),
            ArgSlot(0, SlotKind.REGISTER, reg=EAX, floating=True, size=8),
            ArgSlot(0, SlotKind.STACK_OFFSET, stack_offset=-1, floating=True, size=4),
            ArgSlot(0, SlotKind.STACK_OFFSET, stack_offset=1 << 32, floating=True, size=4),
            ArgSlot(0, SlotKind.STACK_PUSH, stack_push_position=-1, floating=True, size=4),
        ):
            assert isinstance(resolve_special_slot(ex.resolver, CALL, slot, False), Unknown)
        stack = ArgSlot(0, SlotKind.STACK_OFFSET, stack_offset=0, floating=True, size=4)
        assert resolve_special_slot(ex.resolver, CALL, stack, None).reason is UnknownReason.ADAPTER_ERROR
