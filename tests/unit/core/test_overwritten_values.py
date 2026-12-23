"""Both engines, on short programs where an instruction changes the queried
value in a way that is easy to miss. Each case fails if one check is taken
out of the engines."""

import pytest

from idanalysister.core.bitslice import int_of, origin_of
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.engine_backward import BackwardResolver
from idanalysister.core.engine_forward import ForwardSymbolicEngine
from idanalysister.core.insn_cache import InstructionCache
from idanalysister.core.values import Concrete, MemoryRef, Symbolic, Unknown
from idanalysister.core.x86_model import X86Instruction, X86Operand
from idanalysister.locators.base import Locator, LocatorOutcome, default_registry

from ..conftest import (
    EAX,
    EBP,
    EBX,
    ECX,
    EDX,
    ESI,
    ESP,
    blocks,
    imm,
    insn,
    mem_direct,
    mem_displ,
    mem_index,
    mem_phrase,
    reg,
)

FUNC = 0x500000
RMW = {"read": (True, True)}


def call(target=0x600000, **facts):
    return ("call", [mem_direct(0, target)], {"written": (False,), **facts})


def program(port, *steps, edges=None):
    """Instructions of 4 bytes each from FUNC on, given as `(mnemonic,
    operands, facts)`. `edges` are blocks as `(first step, end step,
    *successors)`. Returns the address after the last one."""
    for number, (mnem, operands, *facts) in enumerate(steps):
        port.add_instruction(insn(FUNC + 4 * number, mnem, 4, operands, **(facts[0] if facts else {})))
    end = FUNC + 4 * len(steps)
    chart = [(FUNC, end + 0x100)]
    if edges:
        chart = [tuple(FUNC + 4 * n for n in edge) for edge in edges]
        chart[-1] = (chart[-1][0], end + 0x100, *chart[-1][2:])
    port.set_function(FUNC, end + 0x100, blocks=blocks(*chart))
    return end


def backward(port, register, ea, registry=None, **limits):
    resolver = BackwardResolver(port, InstructionCache(port), registry or default_registry(), **limits)
    return resolver.resolve_register(register, ea)


def forward(port, ea, start_in=ECX, registry=None):
    engine = ForwardSymbolicEngine(port, InstructionCache(port), registry or default_registry())
    return engine.resolve_at(FUNC, arg_index=0, target_ea=ea, initial_reg=start_in)


STORE_7 = ("mov", [mem_phrase(0, EBX), imm(1, 7)])
LOAD = ("mov", [reg(0, EAX), mem_phrase(1, EBX)])


# -- the base register of the queried location -------------------------------------------
@pytest.mark.parametrize(
    "change",
    [
        ("cpuid", [], {"implicit_reg_writes": frozenset({EBX})}),
        ("mov", [reg(0, EBX), reg(1, ESI)]),
        ("mov", [reg(0, EBX, 2), imm(1, 5, 2)]),
    ],
)
def test_store_through_a_base_register_that_has_changed_since(port, change):
    assert isinstance(backward(port, EAX, program(port, STORE_7, change, LOAD)), Unknown)


def test_store_through_a_base_register_that_a_call_has_changed_since(port):
    store = ("mov", [mem_phrase(0, EDX), imm(1, 7)])
    load = ("mov", [reg(0, EAX), mem_phrase(1, EDX)])
    assert isinstance(backward(port, EAX, program(port, store, call(), load)), Unknown)
    assert int_of(backward(port, EAX, program(port, store, ("nop", [], {"written": ()}), load))) == 7


@pytest.mark.parametrize(
    "store",
    [
        ("mov", [mem_index(0, EBX, ESI), imm(1, 9)]),
        ("stosd", [mem_phrase(0, EBX), reg(1, EAX)], {"is_repeated": True}),
    ],
)
def test_store_of_unknown_extent_through_the_same_base(port, store):
    assert isinstance(backward(port, EAX, program(port, STORE_7, store, LOAD)), Unknown)


def test_store_to_a_thread_local_is_another_location(port):
    other = ("mov", [mem_direct(0, 0x404000, segment_name="fs"), imm(1, 9)])
    end = program(port, ("mov", [mem_direct(0, 0x404000), imm(1, 7)]), other, ("mov", [reg(0, EAX), mem_direct(1, 0x404000)]))
    assert int_of(backward(port, EAX, end)) == 7


# -- edges of what a write covers ----------------------------------------------------------
def test_neighbouring_stores_do_not_overlap(port):
    steps = [STORE_7, ("mov", [mem_displ(0, EBX, 4), imm(1, 1)]), ("mov", [mem_displ(0, EBX, -4), imm(1, 2)]), LOAD]
    assert int_of(backward(port, EAX, program(port, *steps))) == 7


def test_store_one_byte_into_the_queried_location(port):
    steps = [STORE_7, ("mov", [mem_displ(0, EBX, 3, 1), imm(1, 1, 1)]), LOAD]
    assert isinstance(backward(port, EAX, program(port, *steps)), Unknown)


def test_address_arithmetic_wraps_at_the_pointer_size(port):
    port.set_memory(0x1000, (77).to_bytes(4, "little"))
    end = program(port, ("mov", [reg(0, EBX), imm(1, 0xFFFFFFF0)]), ("mov", [reg(0, EAX), mem_displ(1, EBX, 0x1010)]))
    assert int_of(backward(port, EAX, end)) == 77


def test_lea_wraps_at_the_register_size(port):
    end = program(port, ("mov", [reg(0, EBX), imm(1, 0xFFFFFFF0)]), ("lea", [reg(0, EAX), mem_displ(1, EBX, 0x20)]))
    assert int_of(backward(port, EAX, end)) == 0x10


# -- paths and limits ------------------------------------------------------------------------
def test_value_set_on_only_one_path(port):
    end = program(
        port,
        ("jz", [mem_direct(0, FUNC + 8)], {"written": (False,)}),
        ("mov", [reg(0, EBX), imm(1, 5)]),
        ("nop", []),
        edges=[(0, 1, 1, 2), (1, 2, 2), (2, 3)],
    )
    assert isinstance(backward(port, EBX, end), Unknown)


def long_chain(port, length):
    steps = [("mov", [reg(0, EBX), imm(1, 5)])] + [("nop", [], {"written": ()})] * length
    return program(port, *steps, edges=[(n, n + 1, n + 1) for n in range(length)] + [(length, length + 1)])


def test_limits_are_kept_to(port):
    end = long_chain(port, 30)
    assert int_of(backward(port, EBX, end)) == 5
    for limits in ({"max_steps": 10}, {"max_blocks": 10}):
        assert backward(port, EBX, end, **limits).reason is UnknownReason.BUDGET_EXCEEDED


# -- locators ----------------------------------------------------------------------------------
def test_xor_of_two_registers_is_not_zero(port):
    steps = [("mov", [reg(0, EAX), imm(1, 6)]), ("mov", [reg(0, EBX), imm(1, 3)]), ("xor", [reg(0, EAX), reg(1, EBX)], RMW)]
    assert int_of(backward(port, EAX, program(port, *steps))) == 5
    assert isinstance(backward(port, EAX, program(port, *steps[1:])), Unknown)


def test_exchange_sets_both_registers(port):
    end = program(
        port, ("mov", [reg(0, EBX), imm(1, 5)]), ("xchg", [reg(0, EBX), reg(1, ECX)], {"written": (True, True), **RMW})
    )
    assert forward(port, end) == Concrete(5)
    assert backward(port, ECX, end) == Concrete(5)


def test_conditional_move_may_not_happen(port):
    end = program(port, ("mov", [reg(0, EBX), imm(1, 5)]), ("cmovz", [reg(0, ECX), reg(1, EBX)], RMW))
    assert isinstance(forward(port, end), Unknown) and isinstance(backward(port, ECX, end), Unknown)


class Failing(Locator):
    def __init__(self, mnem, value=None):
        self.mnem, self.value = mnem, value

    def matches(self, instr):
        return instr.mnem == self.mnem

    def extract(self, instr, dest_operand, ctx):
        return self.answer()

    def apply_forward(self, instr, state):
        return self.answer()

    def answer(self):
        if self.value is None:
            raise ValueError("broken")
        return self.value


def test_failing_locator_leaves_no_outdated_value(port):
    registry = default_registry()
    registry.register(Failing("mov"), priority=1)
    end = program(port, ("mov", [reg(0, ECX), imm(1, 5)]))
    assert isinstance(forward(port, end, registry=registry), Unknown)
    assert isinstance(backward(port, ECX, end, registry=registry), Unknown)


def test_locator_that_answers_with_a_bare_number(port):
    registry = default_registry()
    registry.register(Failing("mov", LocatorOutcome.resolved(7)), priority=1)
    end = program(port, ("mov", [reg(0, ECX), imm(1, 5)]))
    assert isinstance(backward(port, ECX, end, registry=registry), Unknown)


# -- the stack, forward ----------------------------------------------------------------------------
SPILL = ("mov", [mem_displ(0, EBP, -8), reg(1, ECX)])
RELOAD = ("mov", [reg(0, ECX), mem_displ(1, EBP, -8)])


@pytest.mark.parametrize(
    "between",
    [
        ("mov", [mem_index(0, EBP, ESI, disp=-0x40), imm(1, 9)]),
        ("stosd", [mem_displ(0, EBP, -0x10), reg(1, EAX)], {"is_repeated": True}),
        ("mov", [reg(0, EBP), reg(1, ESI)]),
        ("mov", [mem_displ(0, EBP, -6, 1), imm(1, 9, 1)]),
    ],
)
def test_spilled_argument_that_may_have_been_overwritten(port, between):
    end = program(port, SPILL, between, ("mov", [reg(0, ECX), imm(1, 0)]), RELOAD)
    assert isinstance(forward(port, end), Unknown)


def test_spilled_argument_survives_a_store_elsewhere(port):
    steps = [
        SPILL,
        ("mov", [reg(0, EBX), imm(1, 0x404000)]),
        ("mov", [mem_phrase(0, EBX), imm(1, 9)]),
        ("mov", [reg(0, ECX), imm(1, 0)]),
        RELOAD,
    ]
    assert forward(port, program(port, *steps)) == Symbolic("arg0")


def test_stack_below_a_call_does_not_survive_it(port):
    below = mem_displ(0, ESP, -8), mem_displ(1, ESP, -8)
    steps = [
        ("mov", [below[0], reg(1, ECX)]),
        call(),
        ("mov", [reg(0, ECX), below[1]]),
    ]
    end = program(port, *steps)
    for ea in range(FUNC, end + 4, 4):
        port.set_sp_delta(FUNC, ea, 0)
    assert isinstance(forward(port, end), Unknown)


def test_loop_that_swaps_registers_terminates(port):
    # The labels of the two Unknown values would change places for ever.
    steps = [
        ("nop", []),
        ("xchg", [reg(0, EAX), reg(1, EBX)], {"written": (True, True), **RMW}),
        ("jnz", [mem_direct(0, FUNC + 4)], {"written": (False,)}),
        ("nop", []),
    ]
    end = program(port, *steps, edges=[(0, 1, 1), (1, 3, 1, 3), (3, 4)])
    assert forward(port, end) == Symbolic("arg0")


def test_write_to_the_high_byte_leaves_the_low_one(port):
    low, high = port.register_by_name("al"), port.register_by_name("ah")
    if low is None or high is None:
        pytest.skip("the fake port has no byte registers")
    end = program(port, ("mov", [reg(0, low, 1), imm(1, 5, 1)]), ("mov", [reg(0, high, 1), imm(1, 9, 1)]))
    assert int_of(backward(port, low, end)) == 5


@pytest.mark.parametrize("mnem, size", [("pusha", 32), ("pushf", 4)])
def test_stack_written_without_an_operand(port, mnem, size):
    steps = [
        ("mov", [mem_displ(0, ESP, -4), imm(1, 7)]),
        (mnem, [], {"written": (), "implicit_reg_writes": frozenset({ESP})}),
        ("mov", [reg(0, EAX), mem_displ(1, ESP, size - 4)]),
    ]
    end = program(port, *steps)
    for number, delta in enumerate((0, 0, -size, -size)):
        port.set_sp_delta(FUNC, FUNC + 4 * number, delta)
    assert isinstance(backward(port, EAX, end), Unknown)


@pytest.mark.parametrize("taken, survives", [(-0x10, False), (-8, True)])
def test_local_below_the_address_passed_on(port, taken, survives):
    # A callee may write upwards from the pointer it got, not below it.
    steps = [
        ("mov", [mem_displ(0, EBP, -0xC), imm(1, 7)]),
        ("lea", [reg(0, EAX), mem_displ(1, EBP, taken)]),
        call(),
        ("mov", [reg(0, EBX), mem_displ(1, EBP, -0xC)]),
    ]
    value = backward(port, EBX, program(port, *steps))
    assert int_of(value) == (7 if survives else None)


# -- facts only a few x86 instructions have ----------------------------------------------------------
PROLOGUE = [("push", [reg(0, EBP)], {"written": (False,)}), ("mov", [reg(0, EBP), reg(1, ESP)])]


def in_frame(port, *steps, edges=None):
    """`program` after the classic prologue, with ebp-relative locals known
    to be on the stack. Steps are numbered from 2."""
    end = program(port, *PROLOGUE, *steps, edges=edges)
    for number in range(len(steps) + 3):
        port.set_sp_delta(FUNC, FUNC + 4 * number, -4 if number else 0)
    return end


def with_facts(port, number, **facts):
    """Turn step `number` of `program` into one that has these facts."""
    ea = FUNC + 4 * number
    port.add_instruction(X86Instruction(**{**vars(port.decode_at(ea)), **facts}))


@pytest.mark.parametrize("taken, survives", [(True, False), (False, True)])
def test_kernel_may_write_through_a_pointer(port, taken, survives):
    address = ("lea", [reg(0, ECX), mem_displ(1, EBP, -8)]) if taken else ("nop", [])
    steps = [
        ("mov", [mem_displ(0, EBP, -8), imm(1, 7)]),
        address,
        ("int", [imm(0, 0x80)], {"written": (False,)}),
        ("mov", [reg(0, EAX), mem_displ(1, EBP, -8)]),
    ]
    end = program(port, *steps)
    with_facts(port, 2, enters_kernel=True)
    assert int_of(backward(port, EAX, end)) == (7 if survives else None)


def test_register_set_by_a_pc_thunk(port):
    end = program(port, ("mov", [reg(0, EBX), imm(1, 7)]), call(implicit_reg_writes=frozenset({EBX})))
    assert isinstance(backward(port, EBX, end), Unknown)
    with_facts(port, 1, call_results=((EBX, end),))
    assert int_of(backward(port, EBX, end)) == end
    assert int_of(forward(port, end, start_in=EBX)) == end


def test_call_into_the_same_function_shares_registers_and_locals(port):
    steps = [
        ("mov", [mem_displ(0, EBP, -8), imm(1, 7)]),
        ("mov", [reg(0, EBX), imm(1, 5)]),
        call(FUNC + 0x40),
        ("mov", [reg(0, ESI), mem_displ(1, EBP, -8)]),
    ]
    end = program(port, *steps)
    assert (int_of(backward(port, EBX, end)), int_of(backward(port, ESI, end))) == (5, 7)
    with_facts(port, 2, local_call_target=FUNC + 0x40)
    assert isinstance(backward(port, EBX, end), Unknown) and isinstance(backward(port, ESI, end), Unknown)
    assert isinstance(forward(port, end, start_in=EBX), Unknown)
    # `call $+5` only pushes its address.
    with_facts(port, 2, local_call_target=FUNC + 12)
    assert int_of(backward(port, EBX, end)) == 5
    assert forward(port, end, start_in=EBX) == Concrete(5)


def test_exception_is_not_what_the_call_returned(port):
    steps = [call(), ("nop", []), ("mov", [reg(0, EBX), reg(1, EAX)])]
    end = program(port, *steps, edges=[(0, 1, 1, 2), (1, 2), (2, 3)])
    assert backward(port, EAX, FUNC + 4) == Symbolic(f"ret({FUNC:#x})")
    assert backward(port, EBX, end).reason is UnknownReason.INDIRECT_CONTROL_FLOW


def test_address_of_which_only_a_part_counts(port64):
    cut_off = X86Operand(**{**vars(mem_displ(1, EBX, 4)), "address_size": 4})
    assert cut_off.has_index
    port64.set_memory(0x1004, (77).to_bytes(4, "little"))
    end = program(port64, ("mov", [reg(0, EBX, 8), imm(1, 0x1000, 8)]), ("mov", [reg(0, EAX), cut_off]))
    assert isinstance(backward(port64, EAX, end), Unknown)


# -- pointers that may be another name for the queried location --------------------------------------
def test_store_through_a_copy_of_the_pointer(port):
    steps = [
        call(),
        ("mov", [reg(0, EBX), reg(1, EAX)]),
        STORE_7,
        ("mov", [mem_phrase(0, EAX), imm(1, 9)]),
        LOAD,
    ]
    assert int_of(backward(port, EAX, program(port, *steps))) == 9


def test_store_into_a_table_at_an_unknown_index(port):
    port.set_memory(0x404000, bytes(16))
    steps = [
        ("mov", [mem_direct(0, 0x404004), imm(1, 7)]),
        ("mov", [mem_displ(0, ESI, 0x404000), imm(1, 9)]),
        ("mov", [reg(0, EAX), mem_direct(1, 0x404004)]),
    ]
    assert isinstance(backward(port, EAX, program(port, *steps)), Unknown)


@pytest.mark.parametrize("read_only", [False, True])
def test_content_of_a_variable_says_nothing_about_where_it_points(port, read_only):
    # `p = &local` can have happened since: `p` holds 0x404100 in the file only.
    port.set_memory(0x404000, (0x404100).to_bytes(4, "little"))
    if read_only:
        port.set_read_only(0x404000, 4)
    steps = [
        ("mov", [mem_displ(0, EBP, -8), imm(1, 7)]),
        ("lea", [reg(0, EAX), mem_displ(1, EBP, -8)]),
        ("mov", [reg(0, ESI), mem_direct(1, 0x404000)]),
        ("add", [reg(0, ESI), imm(1, 4)], RMW),
        ("mov", [mem_displ(0, ESI, -4), imm(1, 9)]),
        ("mov", [reg(0, EBX), mem_displ(1, EBP, -8)]),
    ]
    assert int_of(backward(port, EBX, in_frame(port, *steps))) == (7 if read_only else None)


def test_pointer_stepping_down_through_a_local_array(port):
    steps = [
        ("mov", [mem_displ(0, EBP, -0x20), imm(1, 3)]),
        ("lea", [reg(0, EAX), mem_displ(1, EBP, -8)]),
        ("sub", [reg(0, EAX), imm(1, 8)], RMW),
        ("mov", [mem_phrase(0, EAX), imm(1, 1)]),
        ("jnz", [mem_direct(0, FUNC + 8)], {"written": (False,)}),
        ("mov", [reg(0, EBX), mem_displ(1, EBP, -0x20)]),
    ]
    end = in_frame(port, *steps, edges=[(0, 4, 4), (4, 7, 4, 7), (7, 8)])
    assert isinstance(backward(port, EBX, end), Unknown)


def test_local_set_by_code_nothing_leads_to(port):
    # An exception handler: any call may end up there.
    steps = [
        ("mov", [mem_displ(0, EBP, -8), imm(1, 7)]),
        call(),
        ("mov", [reg(0, EBX), mem_displ(1, EBP, -8)]),
        ("mov", [mem_displ(0, EBP, -8), imm(1, 9)]),
        ("jmp", [mem_direct(0, FUNC + 8)], {"written": (False,)}),
    ]
    in_frame(port, *steps, edges=[(0, 5), (5, 7, 4)])
    assert isinstance(backward(port, EBX, FUNC + 20), Unknown)


# -- where a value comes from --------------------------------------------------------------------------
def test_value_computed_from_memory_stays_marked(port):
    port.set_memory(0x404000, (0x11).to_bytes(4, "little"))
    load = ("mov", [reg(0, EAX), mem_direct(1, 0x404000)])
    value = backward(port, EAX, program(port, load))
    assert isinstance(value, MemoryRef) and origin_of(value) == 0x404000
    for step in (
        ("add", [reg(0, EAX), imm(1, 4)], RMW),
        ("shl", [reg(0, EAX), imm(1, 4, 1)], RMW),
        ("lea", [reg(0, EAX), mem_displ(1, EAX, 4)]),
        ("inc", [reg(0, EAX)], {"read": (True,)}),
    ):
        value = backward(port, EAX, program(port, load, step))
        assert isinstance(value, Concrete) and value.from_memory == 0x404000 and "from_memory" in repr(value)
    assert backward(port, EAX, program(port, ("mov", [reg(0, EAX), imm(1, 4)]))).from_memory is None
    assert value == Concrete(value.value)  # it is no part of the value
