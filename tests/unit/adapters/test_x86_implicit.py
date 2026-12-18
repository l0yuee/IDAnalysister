"""Side-effect register writes IDA does not report as operands."""

import pytest

from idanalysister.adapters.x86_implicit import (
    has_unsized_store,
    implicit_register_writes,
    is_repeated,
    lowers_first_operand,
    popped_before_addressing,
    store_size,
    writes_unflagged_operand,
)


@pytest.mark.parametrize(
    "mnem, expected",
    [
        ("cpuid", {"ax", "bx", "cx", "dx"}),
        ("cdq", {"dx"}),
        ("cmpxchg", {"ax"}),
        ("setalc", {"ax"}),
        ("enter", {"sp", "bp"}),
        ("leave", {"sp", "bp"}),
        ("leavew", {"ax", "cx", "dx", "bx", "sp", "bp", "si", "di"}),
        ("pop", {"sp"}),
        ("popaw", {"ax", "cx", "dx", "bx", "sp", "bp", "si", "di"}),
        ("pushf", {"sp"}),
        ("retn", {"sp"}),
        ("movs", {"si", "di"}),
        ("mov", set()),
        ("add", set()),
    ],
)
def test_side_effects(mnem, expected):
    assert set(implicit_register_writes(mnem)) == expected


def test_multiplication_spills_into_dx_only_in_its_one_operand_form():
    assert set(implicit_register_writes("mul", source_size=4)) == {"ax", "dx"}
    assert set(implicit_register_writes("mul", source_size=1)) == {"ax"}
    assert set(implicit_register_writes("imul", hidden_accumulator=True, source_size=4)) == {"ax", "dx"}
    assert implicit_register_writes("imul", source_size=4) == ()


def test_repeat_prefix_consumes_the_counter_of_string_instructions_only():
    assert is_repeated("stos", 0x180A) and is_repeated("scas", 0x180C)
    assert not is_repeated("stos", 0x1808)
    assert not is_repeated("mov", 0x180A)  # xrelease / branch-hint reuse of the prefix
    assert "cx" in implicit_register_writes("stos", repeated=True)
    assert "cx" not in implicit_register_writes("stos")


def test_operands_written_without_ida_saying_so():
    assert writes_unflagged_operand("lar", 0) and writes_unflagged_operand("movdiri", 0)
    assert not writes_unflagged_operand("lar", 1)
    assert not writes_unflagged_operand("cmp", 0)


@pytest.mark.parametrize(
    "mnem, expected",
    [("fnstenv", 28), ("fstenv", 28), ("fnsave", 108), ("fxsave", 512), ("fxsave64", 512), ("sidt", 6), ("mov", 4)],
)
def test_size_of_stores_larger_than_ida_says(mnem, expected):
    assert store_size(mnem, reported=4, pointer_size=4) == expected


def test_stores_of_unknown_length():
    assert has_unsized_store("xsave") and has_unsized_store("xsaveopt64") and has_unsized_store("bndstx")
    assert not has_unsized_store("fxsave")


def test_pop_moves_the_stack_pointer_before_using_it_as_an_address():
    assert popped_before_addressing("pop")
    assert not popped_before_addressing("push")


def test_instructions_that_only_lower_a_pointer():
    assert lowers_first_operand("and", by_constant=True)
    assert lowers_first_operand("sub", by_constant=False)
    assert not lowers_first_operand("sub", by_constant=True)
    assert not lowers_first_operand("add", by_constant=False)
