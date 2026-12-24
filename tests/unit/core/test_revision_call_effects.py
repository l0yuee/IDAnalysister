"""Small x86 procedures with special call effects, including both edges of an exception."""

import pytest

from idanalysister import FASTCALL, Concrete, FunctionSpec, ParamExtractor, Symbolic, Unknown, UnknownReason
from idanalysister.core.bitslice import int_of, origins_of
from idanalysister.core.engine_backward import BackwardResolver
from idanalysister.core.engine_forward import ForwardSymbolicEngine
from idanalysister.core.insn_cache import InstructionCache
from idanalysister.core.insn_model import Operand, OperandKind
from idanalysister.locators.base import default_registry

from ..conftest import EAX, EBP, EBX, ECX, ESP, blocks, imm, mem_direct, mem_displ, mem_phrase, reg
from .test_overwritten_values import FUNC, backward, call, forward, program, with_facts


def _summary(port, code, *, signatures=None):
    # Summaries require a real return instruction at the end of the block.
    end = FUNC + 4 * len(code)
    port.set_function(FUNC, end, blocks=blocks((FUNC, end)))
    with ParamExtractor(port) as ex:
        return ex.summarize_function(FUNC, FASTCALL, 1, signatures=signatures)


def _near(target):
    return "call", [Operand(OperandKind.NEAR, 0, addr=target)], {"written": (False,)}


def test_pc_thunk_in_the_return_register_overrides_the_generic_return(port):
    target = FUNC + 0x200
    steps = [_near(target), ("ret", [])]
    program(port, *steps)
    address = FUNC + 4
    with_facts(port, 0, call_results=((EAX, address),), implicit_reg_writes=(EAX,))
    assert int_of(backward(port, EAX, address)) == address
    assert int_of(forward(port, address, start_in=EAX)) == address
    result = _summary(port, steps, signatures={target: FunctionSpec(FASTCALL, 0)})
    assert int_of(result.return_value.value) == address
    assert result.return_value.return_call_ea is None


def test_local_handler_cannot_create_a_return_symbol(port):
    end = program(port, call(FUNC + 0x40))
    with_facts(port, 0, local_call_target=FUNC + 0x40)
    assert isinstance(backward(port, EAX, end), Unknown)
    assert isinstance(forward(port, end, start_in=EAX), Unknown)


def test_exceptional_successor_cannot_reuse_the_normal_return(port):
    steps = [call(), ("nop", []), ("mov", [reg(0, ECX), reg(1, EAX)])]
    end = program(port, *steps, edges=[(0, 1, 1, 2), (1, 2), (2, 3)])
    assert forward(port, FUNC + 4, start_in=EAX) == Symbolic(f"ret({FUNC:#x})")
    assert isinstance(forward(port, end), Unknown)
    assert backward(port, ECX, end).reason is UnknownReason.INDIRECT_CONTROL_FLOW


def test_overwrite_in_exception_handler_still_wins(port):
    end = program(port, call(), ("nop", []), ("mov", [reg(0, EAX), imm(1, 8)]),
                  edges=[(0, 1, 1, 2), (1, 2), (2, 3)])
    assert forward(port, end, start_in=EAX) == backward(port, EAX, end) == Concrete(8)


def test_hidden_handler_can_also_change_a_frame_relative_slot(port):
    # A fragment without the prologue uses frame-relative coordinates.
    steps = [
        ("mov", [mem_displ(0, EBP, -8), imm(1, 7)]),
        call(),
        ("mov", [reg(0, EBX), mem_displ(1, EBP, -8)]),
        ("nop", []),
        ("mov", [mem_displ(0, EBP, -8), imm(1, 9)]),
        ("ret", []),
    ]
    program(port, *steps, edges=[(0, 4), (4, 6)])
    assert isinstance(backward(port, EBX, FUNC + 12), Unknown)
    assert isinstance(forward(port, FUNC + 12, start_in=EBX), Unknown)


@pytest.mark.parametrize("handler", [
    ("mov", [mem_displ(0, ESP, 4), imm(1, 111)]),
    ("stosd", []),
])
def test_first_instruction_call_can_invoke_a_hidden_handler(port, handler):
    end = program(port, call(), ("nop", []), handler, ("ret", []), edges=[(0, 2), (2, 4)])
    for ea in range(FUNC, end + 4, 4):
        port.set_sp_delta(FUNC, ea, 0)
    engine = ForwardSymbolicEngine(port, InstructionCache(port), default_registry())
    assert isinstance(engine.resolve_at(FUNC, 0, FUNC + 4, None, 4, stack_offset=4), Unknown)


@pytest.mark.parametrize("delta", [0, -4])
def test_call_next_pushes_return_address_even_if_ida_did_not_move_sp(port, delta):
    steps = [
        ("mov", [mem_phrase(0, ESP), imm(1, 7)]),
        _near(FUNC + 8),
        ("mov", [reg(0, EAX), mem_phrase(1, ESP)]),
    ]
    end = program(port, *steps)
    with_facts(port, 1, local_call_target=FUNC + 8)
    for n, esp in enumerate((0, 0, delta, delta)):
        port.set_sp_delta(FUNC, FUNC + n * 4, esp)
    assert int_of(backward(port, EAX, end)) == FUNC + 8
    assert int_of(forward(port, end, start_in=EAX)) == FUNC + 8


def test_call_next_is_not_a_callee_and_does_not_change_other_locals(port):
    steps = [
        ("mov", [mem_displ(0, ESP, -8), imm(1, 9)]),
        _near(FUNC + 8),
        ("mov", [reg(0, EAX), mem_displ(1, ESP, -4)]),
        ("ret", []),
    ]
    program(port, *steps)
    with_facts(port, 1, local_call_target=FUNC + 8)
    for n, esp in enumerate((0, 0, -4, -4)):
        port.set_sp_delta(FUNC, FUNC + n * 4, esp)
    assert int_of(backward(port, EAX, FUNC + 12)) == 9
    assert int_of(forward(port, FUNC + 12, start_in=EAX)) == 9
    result = _summary(port, steps)
    assert not result.calls and result.return_value.value == Concrete(9)


def test_call_and_pop_into_a_register(port):
    steps = [
        _near(FUNC + 4),
        ("pop", [reg(0, EAX)], {"implicit_reg_writes": (ESP,)}),
        ("ret", []),
    ]
    program(port, *steps)
    with_facts(port, 0, local_call_target=FUNC + 4)
    for n, esp in enumerate((0, -4, 0)):
        port.set_sp_delta(FUNC, FUNC + n * 4, esp)
    assert int_of(backward(port, EAX, FUNC + 8)) == FUNC + 4
    assert int_of(forward(port, FUNC + 8, start_in=EAX)) == FUNC + 4
    assert int_of(_summary(port, steps).return_value.value) == FUNC + 4


def test_call_and_pop_with_flat_sp_deltas_recover_the_original_top(port):
    end = program(port,
                  ("mov", [mem_phrase(0, ESP), imm(1, 7)]),
                  _near(FUNC + 8),
                  ("pop", [reg(0, EAX)], {"implicit_reg_writes": (ESP,)}),
                  ("mov", [reg(0, EBX), mem_phrase(1, ESP)]))
    with_facts(port, 1, local_call_target=FUNC + 8)
    for ea in range(FUNC, end + 4, 4):
        port.set_sp_delta(FUNC, ea, 0)
    for regno, expected in ((EAX, FUNC + 8), (EBX, 7)):
        assert int_of(backward(port, regno, end)) == expected
        assert int_of(forward(port, end, start_in=regno)) == expected


def test_pc_thunk_replacing_ebp_discards_the_old_frame(port):
    end = program(port, ("mov", [mem_displ(0, EBP, -8), imm(1, 7)]), call(),
                  ("mov", [reg(0, EBX), mem_displ(1, EBP, -8)]))
    with_facts(port, 1, call_results=((EBP, FUNC + 8),), implicit_reg_writes=(EBP,))
    assert int_of(forward(port, end, start_in=EBX)) is None
    assert int_of(backward(port, EBX, end)) is None


def test_pop_does_not_reuse_older_stack_content_with_flat_push_delta(port):
    end = program(port,
                  ("mov", [mem_phrase(0, ESP), imm(1, 7)]),
                  ("push", [imm(0, 55)], {"written": (False,), "implicit_reg_writes": (ESP,)}),
                  ("pop", [reg(0, EAX)], {"implicit_reg_writes": (ESP,)}),
                  ("mov", [reg(0, EBX), mem_phrase(1, ESP)]))
    for ea in range(FUNC, end + 4, 4):
        port.set_sp_delta(FUNC, ea, 0)
    for regno, expected in ((EAX, 55), (EBX, 7)):
        assert int_of(backward(port, regno, end)) == expected
        assert int_of(forward(port, end, start_in=regno)) == expected


@pytest.mark.parametrize("missing", [1, 2])
def test_stack_probe_with_one_missing_delta_cannot_reuse_the_old_top(port, missing):
    end = program(port,
                  ("mov", [mem_phrase(0, ESP), imm(1, 7)]), call(), ("nop", []),
                  ("mov", [reg(0, EBX), mem_phrase(1, ESP)]))
    with_facts(port, 1, moves_stack_pointer=True)
    for i in range(5):
        if i != missing:
            port.set_sp_delta(FUNC, FUNC + 4 * i, 0)
    assert int_of(forward(port, end, start_in=EBX)) is None
    assert int_of(backward(port, EBX, end)) is None


@pytest.mark.parametrize("slot", [False, True])
def test_equal_partial_writes_in_a_diamond_retain_both_origins(port, slot):
    # The two paths become indistinguishable by bits alone before the
    # resolver revisits their common predecessor.
    def dest(size):
        return mem_displ(0, ESP, 0, size) if slot else reg(0, EAX, size)

    port.set_memory(0x4000, bytes([5, 5]))
    end = program(port, ("mov", [dest(4), imm(1, 0)]),
                  ("mov", [reg(0, ECX, 1), mem_direct(1, 0x4000, 1)]),
                  ("mov", [dest(1), reg(1, ECX, 1)]),
                  ("mov", [reg(0, ECX, 1), mem_direct(1, 0x4001, 1)]),
                  ("mov", [dest(1), reg(1, ECX, 1)]), ("nop", []),
                  edges=[(0, 1, 1, 3), (1, 3, 5), (3, 5, 5), (5, 6)])
    for ea in range(FUNC, end + 4, 4):
        port.set_sp_delta(FUNC, ea, 0)
    resolver = BackwardResolver(port, InstructionCache(port), default_registry())
    value = resolver.resolve_argument_slot(0, end, 4, allow_padding=False) if slot else backward(port, EAX, end)
    assert int_of(value) == 5
    assert set(origins_of(value)) == {0x4000, 0x4001}
