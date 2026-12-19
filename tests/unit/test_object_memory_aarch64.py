"""Object tracing under AAPCS64 uses the normalized scalar ARM operands."""

import pytest

from idanalysister import AAPCS64, Concrete, EvidenceLevel, ParamExtractor, UnknownReason, ValueKind
from idanalysister.adapters.fake_port import FakeIdaPort
from idanalysister.core.insn_model import Operand, OperandKind
from idanalysister.memory import MemoryLocation, MemoryRequest, MemorySummary

from .conftest import blocks, imm, insn, mem_displ, reg


def _arm(branch="bl"):
    port = FakeIdaPort(architecture="aarch64")
    port.set_function(0x1000, 0x1104, blocks((0x1000, 0x1104)))
    port.add_instruction(insn(0x1100, branch, 4, [Operand(OperandKind.NEAR, 0, addr=0x2000)]))
    return port


@pytest.mark.parametrize("branch", ["b", "bl"])
def test_arm_stack_argument_and_writeback_pairs(branch):
    port = _arm(branch)
    x0, x1, x2, x3, sp = [port.register_by_name(n) for n in ("x0", "x1", "x2", "x3", "sp")]
    port.add_instructions([
        insn(0x1000, "mov", 4, [reg(0, x2, 8), imm(1, 0x44434241, 8)]),
        insn(0x1004, "mov", 4, [reg(0, x3, 8), imm(1, 0x48474645, 8)]),
    ])
    port.add_instruction(insn(0x1008, "stp", 4, [reg(0, x2), reg(1, x3), mem_displ(2, sp, -32, 8)]), pre=True)
    port.add_instructions([
        insn(0x100c, "ldp", 4, [reg(0, x2), reg(1, x3), mem_displ(2, sp, 0)]),
        insn(0x1010, "stp", 4, [reg(0, x3), reg(1, x2), mem_displ(2, sp, 16)]),
        insn(0x1014, "add", 4, [reg(0, x0, 8), reg(1, sp, 8), imm(2, 16, 8)]),
        insn(0x1018, "mov", 4, [reg(0, x1), imm(1, 8)]),
        insn(0x101c, "str", 4, [reg(0, x1, 8), mem_displ(1, sp, 0, 8)]),
    ])
    report = ParamExtractor(port).trace_memory(
        0x1100, MemoryRequest.argument(0, length_from_arg=8), convention=AAPCS64,
    )
    assert report.location == MemoryLocation("stack", -16)
    assert report.value == Concrete(b"EFGHABCD", ValueKind.BYTES)
    assert report.evidence_level is EvidenceLevel.PROVEN


def test_arm_narrow_stores_postindex_and_zero_register():
    port = _arm()
    x0, x1, x2, zero = [port.register_by_name(n) for n in ("x0", "x1", "x2", "xzr")]
    port.add_instructions([
        insn(0x1000, "mov", 4, [reg(0, x2, 8), imm(1, 0x4000, 8)]),
        insn(0x1004, "mov", 4, [reg(0, x1), imm(1, 0x434241)]),
    ])
    port.add_instruction(insn(0x1008, "strh", 4, [reg(0, x1), mem_displ(1, x2, 2)]), post=True)
    port.add_instructions([
        insn(0x100c, "strb", 4, [reg(0, zero), mem_displ(1, x2, 0)]),
        insn(0x1010, "sub", 4, [reg(0, x0, 8), reg(1, x2, 8), imm(2, 2, 8)]),
    ])
    ex = ParamExtractor(port)
    request = MemoryRequest.argument(0, 3)
    result = ex.trace_memory(0x1100, request, convention=AAPCS64)
    assert result.value.value == b"AB\0"
    port.add_instruction(insn(0x1014, "stxr", 4, [reg(0, x1), mem_displ(1, x2, 0)]))
    assert ex.trace_memory(0x1100, request, convention=AAPCS64).value.reason is UnknownReason.MUTATED_MEMORY_CONTENT


def test_arm_callee_has_no_shadow_space():
    port = _arm()
    sp, x0 = port.stack_pointer_reg(), port.register_by_name("x0")
    port.add_instructions([
        insn(0x1000, "sub", 4, [reg(0, sp, 8), reg(1, sp, 8), imm(2, 16, 8)]),
        insn(0x1004, "mov", 4, [reg(0, x0), imm(1, 0x41414141)]),
        insn(0x1008, "str", 4, [reg(0, x0), mem_displ(1, sp, 4)]),
    ])
    report = ParamExtractor(port).trace_memory(
        0x1100, MemoryRequest.stack(-12, 4), after_call=True, summaries={0x2000: MemorySummary((), AAPCS64, 0)},
    )
    assert report.value.value == b"AAAA"
