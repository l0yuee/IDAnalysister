"""AAPCS64 links through LR. Registers and stack slots have Arm-specific roles."""

import pytest

from idanalysister import Concrete, FunctionSpec, MS_X64, ParamExtractor, ReturnPolicy, Unknown
from idanalysister.adapters.fake_port import FakeIdaPort
from idanalysister.conventions.templates import AAPCS64
from idanalysister.core.insn_model import Operand, OperandKind

from .conftest import imm, insn, mem_displ, reg
from .test_return_transport import function


def branch(at, target, *, tail=False):
    return insn(at, "b" if tail else "bl", 4, [Operand(OperandKind.NEAR, 0, addr=target)], written=(False,))


@pytest.mark.parametrize(
    "name,want",
    [("add", 16), ("sub", 2), ("and", 1), ("orr", 15), ("eor", 14), ("mul", 63)],
)
def test_three_operand_arm_return(name, want):
    port = FakeIdaPort(architecture="aarch64")
    x0, x1 = (port.register_by_name(n) for n in ("x0", "x1"))
    function(
        port,
        insn(0x10, "mov", 4, [reg(0, x0, 8), imm(1, 9, 8)]),
        insn(0x14, "mov", 4, [reg(0, x1, 8), imm(1, 7, 8)]),
        branch(0x18, 0x80),
        insn(0x1C, "ret", 4, []),
    )
    function(
        port, insn(0x80, name, 4, [reg(0, x0, 8), reg(1, x0, 8), reg(2, x1, 8)]), insn(0x84, "ret", 4, [])
    )
    configured = ReturnPolicy({0x80: FunctionSpec(AAPCS64, 2, 8)})
    with ParamExtractor(port) as ex:
        trace = configured.explain(ex, 0x18)
        assert trace.value == Concrete(want)
        assert trace.steps[0].arguments == (Concrete(9), Concrete(7))
        wrong = ReturnPolicy({0x80: FunctionSpec(MS_X64, 2, 8)})
        assert isinstance(wrong.explain(ex, 0x18).value, Unknown)


@pytest.mark.parametrize("tail", [True, False])
def test_arm_stack_inputs_are_not_shifted_by_a_synthetic_return_address(tail):
    port = FakeIdaPort(architecture="aarch64")
    x0, sp = (port.register_by_name(n) for n in ("x0", "sp"))
    function(port, branch(0x10, 0x80, tail=tail))
    function(port, insn(0x80, "ldr", 4, [reg(0, x0, 8), mem_displ(1, sp, 8, 8)]), insn(0x84, "ret", 4, []))
    specs = {ea: FunctionSpec(AAPCS64, 10, 8) for ea in (0x10, 0x80)}
    with ParamExtractor(port) as ex:
        site = ex.summarize_function(0x10, signatures=specs).call(0x10)
        assert site.forwarding == tuple((i, i) for i in range(10))
        ret = ex.summarize_function(0x80, signatures=specs).return_value
        assert ret.arg_index == 9
