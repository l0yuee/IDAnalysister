"""Cross-engine regressions for x86 implicit and bit-string stores."""

import pytest

from idanalysister import CDECL, Concrete, ParamExtractor, Unknown
from idanalysister.core.insn_model import Operand, OperandKind

from .conftest import EAX, ECX, EDI, ESP, blocks, imm, insn, mem_direct, mem_displ, reg


def _fixture(port, code):
    port.set_function(0x1000, 0x1008, blocks((0x1000, 0x1008)))
    port.add_instructions([
        *code, insn(0x1006, "call", 1, [Operand(OperandKind.NEAR, 0, addr=0x2000)], written=(False,)),
    ])
    for address in range(0x1000, 0x1007):
        port.set_sp_delta(0x1000, address, 0)


@pytest.mark.parametrize("mnem", ["btc", "btr", "bts", "lock bts"])
@pytest.mark.parametrize("offset", [-32, 32])
def test_indexed_bit_string_can_change_a_word_beside_its_operand(port, mnem, offset):
    old = 1 if mnem == "btr" else 0
    _fixture(port, [
        insn(0x1000, "mov", 1, [mem_displ(0, ESP, 0), imm(1, old)]),
        insn(0x1001, "mov", 1, [reg(0, ECX), imm(1, offset & 0xFFFFFFFF)]),
        insn(0x1002, mnem, 1, [mem_displ(0, ESP, -(offset // 8)), reg(1, ECX)], read=(True, True)),
    ])
    with ParamExtractor(port) as ex:
        arg = ex.extract_call(0x1006, convention=CDECL, num_args=1, trace=True).argument(0)
        assert isinstance(arg.raw_value, Unknown) and arg.review.stop_ea == 0x1002
        assert not ex.extract_paths(0x1006, convention=CDECL, num_args=1).complete


@pytest.mark.parametrize("mnem", [
    "maskmovq", "maskmovdqu", "vmaskmovdqu", "stos", "stosb", "stosw", "stosd", "stosq",
    "movs", "movsb", "movsw", "movsd", "movsq", "ins", "insb", "insw", "insd", "rep stosd",
])
def test_hidden_destination_prevents_old_memory_from_being_reported(port, mnem):
    width = 8 if mnem == "maskmovq" else 16
    ops = [reg(0, 32, width), reg(1, 33, width)] if "maskmov" in mnem else []
    _fixture(port, [
        insn(0x1000, "mov", 1, [mem_direct(0, 0x4100), imm(1, 100)]),
        insn(0x1001, "mov", 1, [reg(0, EDI), imm(1, 0x4100)]),
        insn(0x1002, mnem, 1, ops, written=(False,) * len(ops)),
    ])
    with ParamExtractor(port) as ex:
        resolved = ex.resolver.resolve_memory(None, 0x4100, 0x1006, 4)
        assert isinstance(resolved, Unknown) and "alias" in resolved.detail


def test_implicit_masked_store_invalidates_forward_argument_at_entry_sp_plus_four(port):
    _fixture(port, [
        insn(0x1000, "lea", 1, [reg(0, EDI), mem_displ(1, ESP, 4)]),
        insn(0x1001, "maskmovdqu", 1, [reg(0, 32, 16), reg(1, 33, 16)], written=(False, False)),
    ])
    with ParamExtractor(port) as ex:
        assert ex.resolve_argument_at(0x1000, 0, 0x1001, CDECL, 1).expr == "arg0"
        assert isinstance(ex.resolve_argument_at(0x1000, 0, 0x1006, CDECL, 1), Unknown)


def test_explicit_scalar_movsd_and_register_or_immediate_bit_operations_are_local(port):
    instructions = [
        insn(0x1000, "mov", 1, [mem_direct(0, 0x4100), imm(1, 100)]),
        insn(0x1001, "movsd", 1, [reg(0, 32, 16), reg(1, 33, 16)]),
        insn(0x1002, "movsd", 1, [mem_direct(0, 0x4200, 8), reg(1, 32, 16)]),
        insn(0x1003, "bt", 1, [mem_direct(0, 0x40FC), reg(1, ECX)], written=(False, False)),
        insn(0x1004, "btr", 1, [reg(0, EAX), reg(1, ECX)], read=(True, True)),
        insn(0x1005, "btc", 1, [mem_direct(0, 0x40FC), imm(1, 0, 1)], read=(True, True)),
    ]
    _fixture(port, instructions)
    assert not any(instr.may_write_other_memory for instr in instructions)
    with ParamExtractor(port) as ex:
        assert ex.resolver.resolve_memory(None, 0x4100, 0x1006, 4) == Concrete(100)
