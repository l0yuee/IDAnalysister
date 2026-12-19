"""Partial GPR writes combine only when every requested bit has a definition."""

import pytest

from idanalysister import Concrete, Unknown, UnknownReason

from ..conftest import EAX, blocks, imm, insn, reg
from .test_engine_backward import END, FUNC, linear_block, make_resolver


def mov(ea, dest, size, value):
    return insn(ea, "mov", 2, [reg(0, dest, size), imm(1, value, size)])


def test_partial_missing_upper_word_is_unknown_but_complete_ax_is_known(port):
    low, high = (port.register_by_name(k) for k in ("al", "ah"))
    port.add_instructions([mov(FUNC, low, 1, 0xEF), mov(FUNC + 2, high, 1, 0xBE)])
    linear_block(port)
    resolver = make_resolver(port)
    assert isinstance(resolver.resolve_register(EAX, FUNC + 4), Unknown)
    assert resolver.resolve_register(EAX, FUNC + 4, 2) == Concrete(0xBEEF)


@pytest.mark.parametrize("register,value", [("al", 0x112233AB), ("ah", 0x1122AB44)])
def test_latest_byte_wins_over_earlier_word_or_byte_writes(port, register, value):
    byte = port.register_by_name(register)
    port.add_instructions(
        [
            mov(FUNC, EAX, 4, 0x11220000),
            mov(FUNC + 2, EAX, 2, 0x3344),
            mov(FUNC + 4, byte, 1, 0x22),
            mov(FUNC + 6, byte, 1, 0xAB),
        ]
    )
    linear_block(port)
    assert make_resolver(port).resolve_register(EAX, FUNC + 8) == Concrete(value)


def test_upper_half_of_rax_is_cleared_before_merging_ah(port64):
    high = port64.register_by_name("ah")
    port64.add_instructions(
        [mov(FUNC, EAX, 8, 0x1234567800000000), mov(FUNC + 2, EAX, 4, 1), mov(FUNC + 4, high, 1, 0x12)]
    )
    linear_block(port64)
    assert make_resolver(port64).resolve_register(EAX, FUNC + 6, 8) == Concrete(0x1201)


def test_disagreement_across_paths_does_not_leak_a_byte_between_branches(port):
    low = port.register_by_name("al")
    port.add_instructions(
        [mov(FUNC, EAX, 4, 0x11223344), mov(FUNC + 8, low, 1, 0xFF), mov(FUNC + 16, low, 1, 0x01)]
    )
    port.set_function(
        FUNC,
        END,
        blocks(
            (FUNC, FUNC + 8, FUNC + 8, FUNC + 16),
            (FUNC + 8, FUNC + 16, FUNC + 24),
            (FUNC + 16, FUNC + 24, FUNC + 24),
            (FUNC + 24, END),
        ),
    )
    result = make_resolver(port).resolve_register(EAX, FUNC + 24)
    assert result.reason is UnknownReason.DIVERGENT_PATHS


def test_uncomputed_older_register_or_budget_exhaustion_is_not_treated_as_zero(port):
    low = port.register_by_name("al")
    port.add_instructions([insn(FUNC, "call", 5, [imm(0, 0x5000)], written=(False,)), mov(FUNC + 5, low, 1, 3)])
    linear_block(port)
    assert isinstance(make_resolver(port).resolve_register(EAX, FUNC + 7), Unknown)
    assert (
        make_resolver(port, max_steps=1).resolve_register(EAX, FUNC + 7).reason is UnknownReason.BUDGET_EXCEEDED
    )
