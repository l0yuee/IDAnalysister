"""End-to-end AAPCS64 synthetic fixtures, executed without IDA."""

from dataclasses import replace

import pytest

from idanalysister import (
    AAPCS64, CDECL, FASTCALL, MS_X64, SYSV_X64, ArgPart, Concrete, ConventionBuilder,
    ConventionError, MemoryRef, ParamExtractor, Symbolic, Unknown, UnknownReason,
)
from idanalysister.adapters.fake_port import FakeIdaPort
from idanalysister.conventions.base import ArgSlot, EntrySlot, SlotKind, validate_entry_slots
from idanalysister.conventions.templates import by_name
from idanalysister.core.architecture import architecture_name, stack_return_size
from idanalysister.core.ida_types import ArgLocation, FunctionPrototype
from idanalysister.core.insn_model import Operand, OperandKind

from .conftest import blocks, imm, insn, mem_direct, mem_displ, mem_index, reg


START = 0x1000
TARGET = 0x2000


@pytest.fixture
def arm():
    return FakeIdaPort(architecture="aarch64")


def near(index=0, addr=TARGET):
    return Operand(OperandKind.NEAR, index, addr=addr)


def r(port, i, name):
    return reg(i, port.register_by_name(name), port.register_size_by_name(name))


def move(port, ea, dst, literal):
    return insn(ea, "mov", 4, [r(port, 0, dst), imm(1, literal, port.register_size_by_name(dst))])


def code(port, instructions, *, tail=False):
    ea = START + len(instructions) * 4
    port.set_function(START, ea + 4, blocks((START, ea + 4)))
    port.add_instructions([*instructions, insn(ea, "b" if tail else "bl", 4, [near()])])
    for address in range(START, ea + 4, 4):
        port.set_sp_delta(START, address, 0)
    return ea


def value(port, instructions, count=1):
    call_ea = code(port, instructions)
    with ParamExtractor(port) as ex:
        report = ex.extract_call(call_ea, TARGET, AAPCS64, count, trace=True)
    return report.arguments[count - 1].raw_value


def test_family_role_and_alias_mapping(arm, port64):
    assert by_name("aapcs64") is AAPCS64
    assert architecture_name(arm) == "aarch64" and stack_return_size(arm) == 0
    assert arm.register_by_name("X0") == arm.register_by_name("w0") == arm.return_value_reg()
    assert arm.return_value_reg() != port64.return_value_reg()
    assert arm.register_by_name("RAX") is None and port64.register_by_name("x0") is None
    assert arm.stack_pointer_reg() == arm.register_by_name("sp") == arm.register_by_name("wsp")
    assert arm.frame_pointer_reg() == arm.register_by_name("x29") == arm.register_by_name("fp")
    assert arm.register_by_name("lr") == arm.register_by_name("x30")
    assert arm.register_by_name("xzr") == arm.register_by_name("wzr") != arm.stack_pointer_reg()
    x0 = arm.return_value_reg()
    assert arm.register_view(x0, 4).write_defines_parent
    assert not arm.register_view(x0, 2).write_defines_parent
    assert arm.register_view(x0, 16) is None
    assert arm.register_size_by_name("w1") == 4 and arm.register_size_by_name("x1") == 8
    assert arm.default_convention() == "aapcs64"
    assert arm.call_clobbered_registers() == (
        {arm.register_by_name(f"x{i}") for i in (*range(19), 30)}
        | {arm.register_by_name(f"d{i}") for i in range(32) if not 8 <= i < 16}
    )


@pytest.mark.parametrize(("arch", "size"), [("aarch64", 4), ("arm", 8), ("x86", 8), ("x86_64", 4)])
def test_invalid_family_rejected_before_analysis(arch, size):
    with pytest.raises(ValueError, match="inconsistent"):
        FakeIdaPort(architecture=arch, pointer_size=size)


@pytest.mark.parametrize("incompatible", [CDECL, FASTCALL, MS_X64, SYSV_X64])
def test_conventions_do_not_cross_isa_families(arm, port64, incompatible):
    with pytest.raises(ConventionError):
        incompatible.slots(2, arm)
    with pytest.raises(ConventionError):
        AAPCS64.slots(2, port64)
    arm.set_prototype(TARGET, FunctionPrototype(incompatible.name, (ArgLocation(0, True, reg=0),)))
    with pytest.raises(ConventionError):
        with ParamExtractor(arm) as ex:
            ex.entry_layout(TARGET)


def test_old_port_without_architecture_keeps_the_x86_stack_layout():
    class Legacy:
        def pointer_size(self):
            return 4

    assert architecture_name(Legacy()) == "x86"
    assert stack_return_size(Legacy()) == 4
    assert CDECL.entry_slots(1, Legacy())[0] == EntrySlot(0, None, 4, 4)


@pytest.mark.parametrize("tail", [False, True])
def test_first_eight_registers_and_two_stack_arguments_without_return_bias(arm, tail):
    sp = arm.stack_pointer_reg()
    items = [move(arm, START + index * 4, f"x{index}", index + 1) for index in range(10)]
    items.append(insn(START + 40, "stp", 4, [
        r(arm, 0, "x8"), r(arm, 1, "x9"), mem_displ(2, sp, 0, 8),
    ]))
    call = code(arm, items, tail=tail)
    with ParamExtractor(arm) as ex:
        result = ex.extract_call(call, num_args=10, trace=True)
        assert [arg.raw_value for arg in result.arguments] == [Concrete(i) for i in range(1, 11)]
        assert result.arguments[8].assumptions == ("platform_convention",)
        assert ex.extract_calls(TARGET, num_args=10).call_count == 1
        entries = ex.entry_layout(TARGET, num_args=10)
        assert entries[8:] == (EntrySlot(8, None, 0, 8), EntrySlot(9, None, 8, 8))
        paths = ex.extract_paths(call, TARGET, AAPCS64, 10)
        assert paths.complete and paths.is_unique
        assert paths.combinations[0].values == tuple(Concrete(i) for i in range(1, 11))


def test_registered_prototype_may_extend_into_stack_and_recognize_zero_offset(arm):
    regs = tuple(ArgLocation(i, True, reg=arm.register_by_name(f"x{i}"), size=8) for i in range(8))
    ninth = ArgLocation(8, False, stack_offset=0, size=4)
    arm.set_prototype(TARGET, FunctionPrototype("aapcs64", (*regs, ninth)))
    with ParamExtractor(arm) as ex:
        layout = ex.entry_layout(TARGET, num_args=10)
        assert layout[8:] == (EntrySlot(8, None, 0, 4), EntrySlot(9, None, 8, 8))


def test_entry_overlap_checker_reserves_stack_fragments_from_sp_zero(arm):
    slots = [
        ArgSlot(0, SlotKind.STACK_OFFSET, stack_offset=0),
        ArgSlot(1, SlotKind.COMPOSITE, size=8, parts=(ArgPart(0, 4, stack_offset=0), ArgPart(4, 4, reg_name="x0"))),
    ]
    assert validate_entry_slots([EntrySlot(0, None, 0, 4), None], 2, arm, slots=slots) == [None, None]
    assert validate_entry_slots([EntrySlot(0, 0, None, 4)], 1, arm) == [None]


@pytest.mark.parametrize(("mnemonic", "literal", "shift", "expected"), [
    ("movz", 0xABCD, 32, 0xABCD00000000), ("movn", 0xABC, 16, 0xFFFFFFFFF543FFFF),
    ("movk", 0xFF01, 48, 0xFF01112233445566), ("movk", 0xBEEF, 16, 0x88991122BEEF5566),
])
def test_wide_immediates_preserve_unmodified_bits(arm, mnemonic, literal, shift, expected):
    result = value(arm, [
        move(arm, START, "x0", 0x8899112233445566),
        insn(START + 4, mnemonic, 4, [r(arm, 0, "x0"), imm(1, literal, 2), imm(2, shift, 1)]),
    ])
    assert result == Concrete(expected)


def test_movk_cannot_invent_unwritten_bits_or_accept_invalid_shifts(arm):
    assert isinstance(value(arm, [insn(START, "movk", 4, [r(arm, 0, "x0"), imm(1, 17)])]), Unknown)
    for bad in [1, 8, 32, 48, 64]:
        result = value(arm, [
            move(arm, START, "w0", 1),
            insn(START + 4, "movk", 4, [r(arm, 0, "w0"), imm(1, 0), imm(2, bad)]),
        ])
        assert result.reason is UnknownReason.UNSUPPORTED_OPERAND_SHAPE


@pytest.mark.parametrize(("mnemonic", "expected"), [
    ("add", 1), ("sub", 0xFFFFFFF9), ("mul", 0xFFFFFFF4), ("and", 4), ("orr", 0xFFFFFFFD),
    ("eor", 0xFFFFFFF9), ("lsl", 0xFFFFFFD0), ("lsr", 0x0FFFFFFF), ("asr", 0xFFFFFFFF),
])
def test_32_bit_alu_wraps_before_zero_extension_and_never_uses_x86_two_operand_rule(arm, mnemonic, expected):
    result = value(arm, [
        move(arm, START, "x0", 0xAA000000FFFFFFFD),
        move(arm, START + 4, "w1", 4),
        insn(START + 8, mnemonic, 4, [r(arm, 0, "w0"), r(arm, 1, "w0"), r(arm, 2, "w1")]),
    ])
    assert result == Concrete(expected)


def test_signed_and_unsigned_element_loads(arm):
    arm.set_memory(0x4000, bytes.fromhex("80 ff ff ff 00 00 00 00"))
    for op, width, expected in [
        ("ldrb", 4, 0x80), ("ldrh", 4, 0xFF80), ("ldrsb", 4, 0xFFFFFF80),
        ("ldursb", 8, 0xFFFFFFFFFFFFFF80), ("ldursh", 8, 0xFFFFFFFFFFFFFF80),
        ("ldrsw", 8, 0xFFFFFFFFFFFFFF80), ("ldur", 8, 0xFFFFFF80),
    ]:
        result = value(arm, [insn(START, op, 4, [
            r(arm, 0, "x0" if width == 8 else "w0"), mem_direct(1, 0x4000, 8),
        ])])
        assert result == MemoryRef(0x4000, Concrete(expected))


@pytest.mark.parametrize("kind", ["adr", "adrl", "adrp"])
def test_pc_relative_materialization_and_load(arm, kind):
    arm.set_memory(0x4120, (28).to_bytes(4, "little"))
    result = value(arm, [
        insn(START, kind, 4, [r(arm, 0, "x1"), imm(1, 0x4120, 8)]),
        insn(START + 4, "add", 4, [r(arm, 0, "x1"), r(arm, 1, "x1"), imm(2, 0x120 if kind == "adrp" else 0)]),
        insn(START + 8, "ldr", 4, [r(arm, 0, "w0"), mem_displ(1, arm.register_by_name("x1"), 0, 4)]),
    ])
    assert result == MemoryRef(0x4120, Concrete(28))


def test_zero_register_is_not_sp_and_writes_cannot_change_it(arm):
    result = value(arm, [
        move(arm, START, "xzr", 22),
        insn(START + 4, "add", 4, [r(arm, 0, "x0"), r(arm, 1, "xzr"), imm(2, 42, 8)]),
    ])
    assert result == Concrete(42)
    with ParamExtractor(arm) as ex:
        assert ex.resolver.resolve_register(arm.register_by_name("wzr"), START + 8, 4) == Concrete(0)
        assert ex.resolver.resolve_register(0, START + 8).reason is UnknownReason.UNSUPPORTED_OPERAND_SHAPE


@pytest.mark.parametrize("width", [1, 2, 4, 8])
def test_scalar_register_stores_and_matching_loads(arm, width):
    stores = {1: "strb", 2: "strh", 4: "str", 8: "stur"}
    loads = {1: "ldrb", 2: "ldrh", 4: "ldr", 8: "ldur"}
    literal = 0xABCDEF0012345678
    result = value(arm, [
        move(arm, START, "x1", literal),
        insn(START + 4, stores[width], 4, [
            r(arm, 0, "x1" if width == 8 else "w1"), mem_displ(1, arm.stack_pointer_reg(), 8, width),
        ]),
        insn(START + 8, loads[width], 4, [
            r(arm, 0, "x0" if width == 8 else "w0"), mem_displ(1, arm.stack_pointer_reg(), 8, width),
        ]),
    ])
    assert result == Concrete(literal & ((1 << (8 * width)) - 1))


def test_pair_load_uses_distinct_words_and_sign_extends_both(arm):
    arm.set_memory(0x4000, bytes.fromhex("ff ff ff ff 04 00 00 00"))
    call = code(arm, [
        move(arm, START, "x2", 0x4000),
        insn(START + 4, "ldpsw", 4, [
            r(arm, 0, "x0"), r(arm, 1, "x1"), mem_displ(2, arm.register_by_name("x2"), 0, 4),
        ]),
    ])
    with ParamExtractor(arm) as ex:
        args = ex.extract_call(call, TARGET, AAPCS64, 2).arguments
        assert args[0].raw_value == MemoryRef(0x4000, Concrete(0xFFFFFFFFFFFFFFFF))
        assert args[1].raw_value == MemoryRef(0x4004, Concrete(4))


@pytest.mark.parametrize("mode", ["pre", "post"])
def test_writeback_uses_preinstruction_address_and_updates_base(arm, mode):
    x2 = arm.register_by_name("x2")
    call = code(arm, [move(arm, START, "x2", 0x4000), insn(START + 4, "nop", 4, [])])
    arm.set_memory(0x4000, (23).to_bytes(8, "little") + (52).to_bytes(8, "little"))
    arm.add_instruction(insn(START + 4, "ldr", 4, [r(arm, 0, "x0"), mem_displ(1, x2, 8, 8)]), **{mode: True})
    instr = arm.decode_at(START + 4)
    assert instr.implicit_reg_writes == (x2,)
    assert instr.writeback == 8 and instr.operands[1].disp == (0 if mode == "post" else 8)
    with ParamExtractor(arm) as ex:
        args = ex.extract_call(call, TARGET, AAPCS64, 3).arguments
        expected = 23 if mode == "post" else 52
        assert args[0].raw_value.value == Concrete(expected)
        assert args[2].raw_value.value == 0x4008


def test_a_register_index_cannot_turn_into_a_constant_offset(arm):
    arm.set_memory(0x4100, (9).to_bytes(8, "little"))
    result = value(arm, [
        move(arm, START, "x1", 0x4100),
        insn(START + 4, "ldr", 4, [
            r(arm, 0, "x0"), mem_index(1, arm.register_by_name("x1"), arm.register_by_name("x3"), size=8),
        ]),
    ])
    assert result.reason is UnknownReason.UNSUPPORTED_OPERAND_SHAPE


def test_indirect_call_has_no_invented_direct_target_and_invalidates_callers(arm):
    call = code(arm, [
        move(arm, START, "x1", 10), move(arm, START + 4, "x19", 21),
        insn(START + 8, "blr", 4, [r(arm, 0, "x2")]),
    ])
    with ParamExtractor(arm) as ex:
        with pytest.raises(ValueError, match="required"):
            ex.extract_call(START + 8, convention=AAPCS64, num_args=2)
        args = ex.extract_call(START + 8, TARGET, AAPCS64, 2, trace=True).arguments
        assert args[1].raw_value == Concrete(10)
        assert "explicit_indirect_target" in args[1].assumptions
        args = ex.extract_call(call, TARGET, AAPCS64, 2).arguments
        assert isinstance(args[0].raw_value, Symbolic)
        assert args[1].raw_value.reason is UnknownReason.NO_DEFINITION_FOUND
        assert ex.resolver.resolve_register(arm.register_by_name("x19"), call) == Concrete(21)
        assert not ex.resolver.resolve_register(arm.register_by_name("lr"), call).is_known


@pytest.mark.parametrize(("mnem", "bit", "literal", "expected"), [
    ("cbz", None, 0, 22), ("cbnz", None, 0, 11), ("tbz", 3, 16, 22), ("tbnz", 3, 8, 22),
])
def test_arm_branch_predicates_preserve_pairs(arm, mnem, bit, literal, expected):
    arm.set_function(START, START + 0x40, blocks(
        (START, START + 8, START + 8, START + 16),
        (START + 8, START + 16, START + 24),
        (START + 16, START + 24, START + 24),
        (START + 24, START + 0x40),
    ))
    operands = [r(arm, 0, "w3")]
    if bit is not None:
        operands.append(imm(1, bit))
    operands.append(near(len(operands), START + 16))
    arm.add_instructions([
        move(arm, START, "w3", literal), insn(START + 4, mnem, 4, operands),
        move(arm, START + 8, "x0", 11), move(arm, START + 16, "x0", 22),
        insn(START + 24, "b", 4, [near()]),
    ])
    with ParamExtractor(arm) as ex:
        report = ex.extract_paths(START + 24, TARGET, AAPCS64, 1)
        assert report.is_unique and len(report.excluded) == 1
        assert report.combinations[0].values == (Concrete(expected),)
        assert report.combinations[0].paths[0].verified
        with pytest.raises(ValueError):
            ex.extract_call(START + 4, START + 16, AAPCS64, 1)


def test_entry_stack_tracking_includes_first_slot_and_zero_extension(arm):
    call = code(arm, [
        insn(START, "ldr", 4, [r(arm, 0, "x1"), mem_displ(1, arm.stack_pointer_reg(), 0, 8)]),
        insn(START + 4, "add", 4, [r(arm, 0, "x0"), r(arm, 1, "x0"), imm(2, 5, 8)]),
    ])
    with ParamExtractor(arm) as ex:
        assert ex.resolve_argument_at(START, 0, call, AAPCS64, 9).expr == "(arg0 + 0x5)"
        tracked = ex.track_argument(START, 8, call, AAPCS64, 9)
        assert tracked.entry.stack_offset == 0
        assert any(location.reg == arm.register_by_name("x1") for location in tracked.live_locations)


def test_bad_slot_and_missing_register_do_not_fall_back_to_other_identities(arm):
    call = code(arm, [move(arm, START, "x0", 999)])
    with ParamExtractor(arm) as ex:
        for name in ("eax", "x999", "v1"):
            custom = ConventionBuilder("custom").reg(0, name).build()
            assert not ex.extract_call(call, TARGET, custom, 1).arguments[0].is_known
    op = replace(r(arm, 0, "x0"), dtype_size=16)
    assert isinstance(value(arm, [insn(START, "add", 4, [op, op, op])]), Unknown)


def test_invalid_custom_arm_mapping_cannot_alias_sp_or_result_to_zero():
    with pytest.raises(ValueError, match="duplicate"):
        FakeIdaPort(architecture="aarch64", registers={"x0": 10, "xzr": 10})


@pytest.mark.parametrize(("mnem", "source", "bit", "expected"), [
    ("cbz", "xzr", None, 22), ("cbnz", "wzr", None, 11),
    ("tbz", "xzr", 63, 22), ("tbnz", "wzr", 31, 11),
    ("tbz", "x1", 63, 22), ("tbnz", "x1", 31, 22),
])
def test_static_zero_and_short_mov_immediate_have_the_correct_test_bits(arm, mnem, source, bit, expected):
    arm.set_function(START, START + 0x40, blocks(
        (START, START + 8, START + 8, START + 16),
        (START + 8, START + 16, START + 24),
        (START + 16, START + 24, START + 24),
        (START + 24, START + 0x40),
    ))
    operands = [r(arm, 0, source)]
    if bit is not None:
        operands.append(imm(1, bit))
    operands.append(near(len(operands), START + 16))
    arm.add_instructions([
        insn(START, "mov", 4, [r(arm, 0, source), imm(1, 0x80000000, 4)]),
        insn(START + 4, mnem, 4, operands),
        move(arm, START + 8, "x0", 11), move(arm, START + 16, "x0", 22),
        insn(START + 24, "bl", 4, [near()]),
    ])
    with ParamExtractor(arm) as ex:
        result = ex.extract_paths(START + 24, convention=AAPCS64, num_args=1)
        assert result.is_unique and result.combinations[0].values == (Concrete(expected),)
        assert len(result.excluded) == 1 and result.combinations[0].paths[0].verified


@pytest.mark.parametrize("mnemonic", ["sub", "eor", "and"])
def test_dependent_zero_identities_ignore_unresolved_registers(arm, mnemonic):
    rhs = r(arm, 2, "xzr" if mnemonic == "and" else "x3")
    assert value(arm, [insn(START, mnemonic, 4, [r(arm, 0, "x0"), r(arm, 1, "x3"), rhs])]) == Concrete(0)


@pytest.mark.parametrize(("mnemonic", "amount", "expected"), [
    ("add", 1, 0), ("mul", 2, (1 << 64) - 2), ("lsl", 63, 1 << 63), ("asr", 63, (1 << 64) - 1),
])
def test_full_width_wrap_and_shift(arm, mnemonic, amount, expected):
    assert value(arm, [
        move(arm, START, "x0", (1 << 64) - 1),
        move(arm, START + 4, "x1", amount),
        insn(START + 8, mnemonic, 4, [r(arm, 0, "x0"), r(arm, 1, "x0"), r(arm, 2, "x1")]),
    ]) == Concrete(expected)


def test_implicit_operations_and_unmodelled_shapes_never_preserve_an_older_value(arm):
    assert isinstance(value(arm, [move(arm, START, "x0", 9), insn(START + 4, "svc", 4, [imm(0, 0)])]), Unknown)
    assert isinstance(value(arm, [
        move(arm, START, "x0", 9), insn(START + 4, "neg", 4, [r(arm, 0, "x0"), r(arm, 1, "x0")]),
    ]), Unknown)
    call = code(arm, [move(arm, START, "x30", 42), insn(START + 4, "paciasp", 4, [])])
    with ParamExtractor(arm) as ex:
        assert isinstance(ex.resolver.resolve_register(arm.register_by_name("x30"), call), Unknown)
        assert ex.resolver.resolve_pushed_argument(0, call).reason is UnknownReason.UNSUPPORTED_OPERAND_SHAPE


def test_materialized_arm_literal_does_not_apply_the_x86_mov_rm64_imm32_rule(arm):
    assert value(arm, [insn(START, "mov", 4, [r(arm, 0, "x0"), imm(1, 0x80000000, 4)])]) == Concrete(0x80000000)
