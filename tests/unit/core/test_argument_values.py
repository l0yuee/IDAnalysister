"""Known-answer argument expressions through real forward transfer functions."""

import pytest

from idanalysister.core.bitslice import adjust_argument, extend_argument, sign_extend_value, slice_value
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.merge import join, join_registers, widen_register
from idanalysister.core.state import AbstractState
from idanalysister.core.values import ArgumentValue, Concrete, Symbolic, Unknown, argument_views
from idanalysister.locators.base import default_registry

from ..conftest import EAX, EBX, ECX, RAX, RBX, RCX, imm, insn, mem_displ, mem_index, reg


def apply(state, mnem, dst, src):
    instruction = insn(0x100, mnem, 3, [dst, src])
    locator = default_registry().match(instruction)
    assert locator is not None
    return locator.apply_forward(instruction, state)


@pytest.mark.parametrize("index,size", [(True, 4), (-1, 4), (0, None), (0, 0), (0, True)])
def test_seed_requires_a_valid_identity_and_width(index, size):
    with pytest.raises(ValueError):
        ArgumentValue.seed(index, size)


@pytest.mark.parametrize("size", [1, 2, 4, 8])
def test_seed_and_equal_width_copies_round_trip_through_stack(port64, size):
    original = ArgumentValue.seed(3, size)
    state = AbstractState(register_view=port64.register_view)
    state.seed_argument(RCX, original)
    apply(state, "mov", reg(0, RBX, size), reg(1, RCX, size))
    state.store_stack("stack", -16, size, state.get_register(RBX, size))
    state.set_register(RAX, state.load_stack("stack", -16, size), size)
    assert state.get_register(RAX, size) == original
    if size < 8:
        assert isinstance(state.get_register(RCX), Unknown)
    if size < 4:
        assert isinstance(state.get_register(RAX), Unknown)
    if size == 4:
        assert state.get_register(RAX).expr == "zext32(arg3)"
        assert not state.get_register(RAX).is_original


def test_high_byte_alias_keeps_identity_without_claiming_low_bits(port):
    ah, al, bl = (port.register_by_name(name) for name in ("ah", "al", "bl"))
    state = AbstractState(register_view=port.register_view)
    seed = ArgumentValue.seed(0, 1)
    state.seed_argument(ah, seed)
    assert state.registers[EAX].bit_offset == 8
    assert isinstance(state.get_register(al, 1), Unknown)
    assert isinstance(state.get_register(EAX), Unknown)
    apply(state, "mov", reg(0, al, 1), imm(1, 2, 1))
    assert state.has_argument_view(port.register_view(al, 1))
    assert state.get_register(ah, 1) == seed
    apply(state, "mov", reg(0, bl, 1), reg(1, ah, 1))
    assert state.registers[EBX] == seed
    assert state.get_register(bl, 1) == seed
    assert isinstance(state.get_register(EBX), Unknown)
    apply(state, "mov", reg(0, ah, 1), imm(1, 5, 1))
    assert isinstance(state.get_register(ah, 1), Unknown)


@pytest.mark.parametrize("source,destination", [("al", "ah"), ("ah", "al")])
def test_sibling_byte_copy_preserves_both_until_a_write(port, source, destination):
    src, dst = port.register_by_name(source), port.register_by_name(destination)
    state = AbstractState(register_view=port.register_view)
    seed = ArgumentValue.seed(0, 1)
    state.seed_argument(src, seed)
    apply(state, "mov", reg(0, dst, 1), reg(1, src, 1))
    assert state.get_register(src, 1) == state.get_register(dst, 1) == seed
    assert [v.bit_offset for v in argument_views(state.registers[EAX])] == [0, 8]
    assert isinstance(state.get_register(EAX, 2), Unknown)
    assert isinstance(state.get_register(EAX), Unknown)
    other_path = state.copy()
    apply(state, "mov", reg(0, src, 1), imm(1, 3, 1))
    assert isinstance(state.get_register(src, 1), Unknown)
    assert state.get_register(dst, 1) == seed
    assert other_path.get_register(src, 1) == seed
    other_path.invalidate_register(dst)
    assert other_path.get_register(src, 1) == seed
    assert isinstance(other_path.get_register(dst, 1), Unknown)
    state.invalidate_register(EAX)
    assert not argument_views(state.registers[EAX])


def test_sibling_exchange_uses_the_two_old_values(port):
    al, ah = port.register_by_name("al"), port.register_by_name("ah")
    state = AbstractState(register_view=port.register_view)
    seed = ArgumentValue.seed(0, 1)
    state.seed_argument(al, seed)
    state.set_register(ah, adjust_argument(seed, 4, 1), 1)
    apply(state, "xchg", reg(0, al, 1), reg(1, ah, 1))
    assert state.get_register(ah, 1) == seed
    assert state.get_register(al, 1).expr == "(arg0 + 0x4)"
    apply(state, "mov", reg(0, EAX, 2), imm(1, 3, 2))
    assert isinstance(state.get_register(al, 1), Unknown)
    assert isinstance(state.get_register(ah, 1), Unknown)


@pytest.mark.parametrize("stable", ["al", "ah"])
def test_join_and_widen_keep_only_the_stable_byte(port, stable):
    keep = port.register_by_name(stable)
    vary = port.register_by_name("ah" if stable == "al" else "al")
    state = AbstractState(register_view=port.register_view)
    seed = ArgumentValue.seed(0, 1)
    state.seed_argument(keep, seed)
    stable_only = state.registers[EAX]
    state.set_register(vary, seed, 1)
    before = state.registers[EAX]
    state.set_register(vary, adjust_argument(seed, 1, 1), 1)
    after = state.registers[EAX]
    widened = Unknown(UnknownReason.LOOP_NON_CONVERGENT)
    assert join_registers([before, after, stable_only]) == stable_only
    assert join_registers([stable_only, before, after]) == stable_only
    assert join_registers([before, before]) == before
    assert widen_register(before, after, widened) == stable_only
    assert widen_register(after, after, widened) == after
    assert widen_register(before, Concrete(0), widened) is widened
    assert isinstance(join_registers([before, Unknown(UnknownReason.NO_DEFINITION_FOUND)]), Unknown)


def test_writing_a_single_byte_of_an_extended_register_keeps_the_original(port64):
    state = AbstractState(register_view=port64.register_view)
    seed = ArgumentValue.seed(0, 1)
    state.seed_argument(port64.register_by_name("cl"), seed)
    apply(state, "movzx", reg(0, RAX, 4), reg(1, port64.register_by_name("cl"), 1))
    apply(state, "mov", reg(0, port64.register_by_name("ah"), 1), imm(1, 1, 1))
    assert state.get_register(port64.register_by_name("al"), 1) == seed
    assert isinstance(state.get_register(RAX, 2), Unknown)
    assert isinstance(state.get_register(RAX), Unknown)


def test_truncated_pointer_never_becomes_a_full_pointer_again(port64):
    state = AbstractState(register_view=port64.register_view)
    state.seed_argument(RCX, ArgumentValue.seed(0, 8))
    apply(state, "mov", reg(0, RAX, 4), reg(1, RCX, 4))
    truncated = state.get_register(RAX)
    assert truncated.expr == "zext32((arg0 & 0xffffffff))"
    assert not truncated.is_original
    assert state.get_register(RAX, 4).expr == "(arg0 & 0xffffffff)"
    assert slice_value(truncated, 32, 32) == Concrete(0)
    state.store_stack("stack", 8, 8, truncated)
    assert state.load_stack("stack", 8, 8) == truncated
    assert state.load_stack("stack", 12, 4) == Concrete(0)
    assert not state.load_stack("stack", 8, 4).is_original


@pytest.mark.parametrize(
    ("mnem", "src_size", "dst_size", "expr"),
    [
        ("movzx", 1, 4, "zext8(arg1)"),
        ("movzx", 2, 8, "zext16(arg1)"),
        ("movsx", 1, 4, "zext32(sext8(arg1))"),
        ("movsx", 2, 8, "sext16(arg1)"),
        ("movsxd", 4, 8, "sext32(arg1)"),
    ],
)
def test_signed_and_unsigned_extensions_preserve_the_low_part(port64, mnem, src_size, dst_size, expr):
    source = ArgumentValue.seed(1, src_size)
    state = AbstractState(register_view=port64.register_view)
    state.seed_argument(RCX, source)
    apply(state, mnem, reg(0, RAX, dst_size), reg(1, RCX, src_size))
    parent = state.get_register(RAX)
    assert parent.expr == expr and not parent.is_original
    assert parent.original_size == src_size and parent.size == 8
    assert state.get_register(RAX, src_size) == source


def test_derived_stack_view_tracks_actual_byte_offsets():
    state = AbstractState()
    state.store_stack("stack", -12, 4, ArgumentValue.seed(2, 4))
    high = state.load_stack("stack", -10, 2)
    assert high.expr == "((arg2 >> 16) & 0xffff)"
    assert slice_value(high, 8, 8) == state.load_stack("stack", -9, 1)
    assert slice_value(high, 8, 8).expr == "((arg2 >> 24) & 0xff)"
    assert isinstance(state.load_stack("stack", -12, 8), Unknown)
    state.store_stack("stack", -10, 2, Concrete(0))
    assert isinstance(state.load_stack("stack", -12, 4), Unknown)


@pytest.mark.parametrize("size", [1, 2, 4, 8])
def test_adjustments_fold_and_wrap_in_destination_width(port64, size):
    state = AbstractState(register_view=port64.register_view)
    original = ArgumentValue.seed(0, size)
    state.seed_argument(RCX, original)
    apply(state, "add", reg(0, RCX, size), imm(1, (1 << (size * 8)) - 1, size))
    assert state.get_register(RCX, size).expr == "(arg0 - 0x1)"
    apply(state, "sub", reg(0, RCX, size), imm(1, 5, size))
    assert state.get_register(RCX, size).expr == "(arg0 - 0x6)"
    apply(state, "add", reg(0, RCX, size), imm(1, 6, size))
    assert state.get_register(RCX, size) == original


@pytest.mark.parametrize("width", [1, 4])
def test_short_negative_immediate_is_sign_extended_before_arithmetic(port64, width):
    state = AbstractState(register_view=port64.register_view)
    state.seed_argument(RCX, ArgumentValue.seed(0, 8))
    state.set_register(RAX, Concrete(0))
    negative_one = imm(1, (1 << (width * 8)) - 1, width)
    apply(state, "add", reg(0, RCX, 8), negative_one)
    apply(state, "sub", reg(0, RAX, 8), negative_one)
    assert state.get_register(RCX).expr == "(arg0 - 0x1)"
    assert state.get_register(RAX) == Concrete(1)


def test_lea_only_derives_a_constant_displacement(port64):
    state = AbstractState(register_view=port64.register_view)
    state.seed_argument(RCX, ArgumentValue.seed(7, 8))
    apply(state, "lea", reg(0, RBX, 8), mem_displ(1, RCX, 16, 8))
    assert state.get_register(RBX).expr == "(arg7 + 0x10)"
    apply(state, "lea", reg(0, RAX, 8), mem_displ(1, RBX, -16, 8))
    assert state.get_register(RAX) == ArgumentValue.seed(7, 8)
    indexed = insn(0x104, "lea", 4, [reg(0, RBX, 8), mem_index(1, RCX, RAX, size=8)])
    assert default_registry().match(indexed) is None


def test_lea_with_narrow_destination_uses_only_low_address_bits(port64):
    state = AbstractState(register_view=port64.register_view)
    state.seed_argument(RCX, ArgumentValue.seed(0, 4))
    apply(state, "lea", reg(0, RBX, 4), mem_displ(1, RCX, 8, 4))
    assert state.get_register(RBX, 4).expr == "(arg0 + 0x8)"
    apply(state, "lea", reg(0, RAX, 8), mem_displ(1, RCX, 8, 8))
    assert isinstance(state.get_register(RAX), Unknown)


def test_arbitrary_symbolic_text_cannot_supply_argument_provenance(port):
    state = AbstractState(register_view=port.register_view)
    state.set_register(ECX, Symbolic("arg0"))
    apply(state, "add", reg(0, ECX), imm(1, 5))
    assert isinstance(state.get_register(ECX), Unknown)
    seed = ArgumentValue.seed(0, 4)
    assert isinstance(join(seed, Symbolic("arg0")), Unknown)
    assert isinstance(join(Symbolic("arg0"), seed), Unknown)


def test_register_join_never_invents_missing_high_bits():
    seed = ArgumentValue.seed(0, 4)
    wide = extend_argument(seed, 8)
    signed = sign_extend_value(seed, 32, 64)
    assert join_registers([seed, wide]) == seed
    assert join_registers([signed, wide]) == seed
    assert isinstance(join(signed, wide), Unknown)
    assert isinstance(join_registers([seed, ArgumentValue.seed(1, 4)]), Unknown)
    assert isinstance(join_registers([seed, ArgumentValue.seed(0, 8)]), Unknown)
    assert isinstance(join_registers([seed, seed.at(8)]), Unknown)
    assert isinstance(join_registers([]), Unknown)


def test_long_derived_chain_coalesces_constants_and_limits_unrelated_operations():
    result = ArgumentValue.seed(0, 8)
    for _ in range(1000):
        result = adjust_argument(result, 1, 8)
    assert result.expr == "(arg0 + 0x3e8)" and result.depth == 1
    for _ in range(30):
        if isinstance(result, Unknown):
            break
        narrowed = slice_value(result, 8, 32)
        if isinstance(narrowed, Unknown):
            result = narrowed
            break
        result = extend_argument(narrowed, 8, signed=True)
    assert isinstance(result, Unknown)
    assert result.reason is UnknownReason.BUDGET_EXCEEDED
