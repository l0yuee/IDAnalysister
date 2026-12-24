"""AArch64 scalar and pair transfers over normalized instruction operands."""

from __future__ import annotations

from typing import Callable

from idanalysister.core.aarch64_model import AArch64Instruction
from idanalysister.core.bitslice import adjust_argument, computed, int_of, opaque, sign_extend_value
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.insn_model import Instruction, Operand, OperandKind
from idanalysister.core.state import AbstractState
from idanalysister.core.values import ArgumentValue, Concrete, ValueKind, ValueLattice, unknown
from idanalysister.locators._common import read_operand, wrap_to_width
from idanalysister.locators.base import Locator, LocatorOutcome, LocatorRegistry, ResolutionContext

_ALU = frozenset({"add", "sub", "mul", "lsl", "lsr", "asr", "and", "orr", "eor"})
_MATERIALIZE = frozenset({"movz", "movn", "movk", "adr", "adrl", "adrp"})


def _invalid() -> ValueLattice:
    return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "unsupported AArch64 scalar form")


def _wide(instr: Instruction, read: Callable[[Operand], ValueLattice]) -> ValueLattice:
    dst, literal, shift = instr.operand(0), instr.operand(1), instr.operand(2)
    if len(instr.operands) not in (2, 3) or literal is None or literal.kind is not OperandKind.IMMEDIATE:
        return _invalid()
    bits = literal.imm_value
    if type(bits) is not int or not 0 <= bits <= 0xFFFF:
        return _invalid()
    if shift is not None and shift.kind is not OperandKind.IMMEDIATE:
        return _invalid()
    amount = 0 if shift is None else shift.imm_value
    if type(amount) is not int or amount not in (0, 16, 32, 48) or amount >= dst.dtype_size * 8:
        return _invalid()
    value = bits << amount
    prior: ValueLattice = Concrete(0)
    if instr.mnem == "movn":
        value = ~value
    if instr.mnem == "movk":
        prior = read(dst)
        old = int_of(prior)
        if type(old) is not int:
            return opaque(prior, "MOVK requires the preserved register bits")
        value |= old & ~(0xFFFF << amount)
    return computed(wrap_to_width(value, dst.dtype_size), ValueKind.INT, prior)


def _arithmetic(instr: Instruction, read: Callable[[Operand], ValueLattice]) -> ValueLattice:
    dst, lhs, rhs = instr.operand(0), instr.operand(1), instr.operand(2)
    if len(instr.operands) != 3 or lhs is None or rhs is None:
        return _invalid()
    size = dst.dtype_size
    for operand in (lhs, rhs):
        if operand.kind is OperandKind.REG:
            if operand.dtype_size != size:
                return _invalid()
        elif operand.kind is not OperandKind.IMMEDIATE or type(operand.imm_value) is not int:
            return _invalid()
    if (
        instr.mnem in ("sub", "eor") and lhs.kind is rhs.kind is OperandKind.REG
        and lhs.reg is not None and lhs.reg == rhs.reg
    ):
        return Concrete(0)
    left = read(lhs)
    right = read(rhs)
    a, b = int_of(left), int_of(right)
    op = instr.mnem
    if op == "and" and (a == 0 or b == 0):
        # A zero register or immediate makes the result independent of
        # the other side. A zero read from memory need not stay zero.
        if any(isinstance(v, Concrete) and v.value == 0 and v.from_memory is None for v in (left, right)):
            return Concrete(0)
        return computed(0, ValueKind.INT, left, right)
    if op in ("add", "sub"):
        if isinstance(left, ArgumentValue) and type(b) is int:
            return adjust_argument(left, b if op == "add" else -b, size)
        if op == "add" and type(a) is int and isinstance(right, ArgumentValue):
            return adjust_argument(right, a, size)
    if type(a) is not int:
        return opaque(left)
    if type(b) is not int:
        return opaque(right)
    a, b = wrap_to_width(a, size), wrap_to_width(b, size)
    if op in ("lsl", "lsr", "asr"):
        if rhs.kind is OperandKind.IMMEDIATE and rhs.imm_value not in range(8 * size):
            return _invalid()
        amount = b & (8 * size - 1)
        if op == "asr" and a & (1 << (8 * size - 1)):
            a -= 1 << (8 * size)
        answer = a << amount if op == "lsl" else a >> amount
    else:
        answer = {
            "add": a + b, "sub": a - b, "mul": a * b,
            "and": a & b, "orr": a | b, "eor": a ^ b,
        }[op]
    return computed(wrap_to_width(answer, size), ValueKind.INT, left, right)


class AArch64Scalar(Locator):
    name = "aarch64_scalar"

    def matches(self, instr: Instruction) -> bool:
        return isinstance(instr, AArch64Instruction) and (instr.mnem in _ALU or instr.mnem in _MATERIALIZE)

    @staticmethod
    def _value(instr: Instruction, read: Callable[[Operand], ValueLattice]) -> ValueLattice:
        dst = instr.operand(0)
        if dst is None or dst.kind is not OperandKind.REG or dst.dtype_size not in (4, 8):
            return _invalid()
        if instr.mnem in ("adr", "adrl", "adrp"):
            src = instr.operand(1)
            if len(instr.operands) != 2 or src is None or src.has_index:
                return _invalid()
            if src.kind is OperandKind.IMMEDIATE:
                address = src.imm_value
            elif src.kind in (OperandKind.NEAR, OperandKind.MEM_DIRECT):
                address = src.addr
            else:
                return _invalid()
            if type(address) is not int or dst.dtype_size != 8:
                return _invalid()
            if instr.mnem == "adrp":
                address &= ~0xFFF
            return Concrete(wrap_to_width(address, dst.dtype_size), ValueKind.POINTER)
        if instr.mnem in _ALU:
            return _arithmetic(instr, read)
        return _wide(instr, read)

    def extract(self, instr: Instruction, dest_operand: int, ctx: ResolutionContext) -> LocatorOutcome:
        if dest_operand != 0:
            return LocatorOutcome.not_applicable()
        return LocatorOutcome.resolved(self._value(instr, lambda op: read_operand(op, ctx, instr.ea)))

    def apply_forward(self, instr: Instruction, state: AbstractState) -> AbstractState:
        def read(op: Operand) -> ValueLattice:
            if op.kind is OperandKind.IMMEDIATE:
                return Concrete(op.imm_value)
            return state.get_register(op.reg, op.dtype_size)

        dst = instr.operand(0)
        if dst and instr.is_written(0) and dst.kind is OperandKind.REG:
            state.set_register(dst.reg, self._value(instr, read), dst.dtype_size)
        return state


class AArch64Pair(Locator):
    """Resolve each half separately. Never copy the first word to both slots."""

    name = "aarch64_pair"

    def matches(self, instr: Instruction) -> bool:
        return (
            isinstance(instr, AArch64Instruction) and instr.mnem in ("stp", "ldp", "ldpsw", "stnp", "ldnp")
            and len(instr.operands) == 4
        )

    def extract(self, instr: Instruction, dest_operand: int, ctx: ResolutionContext) -> LocatorOutcome:
        if not instr.is_written(dest_operand):
            return LocatorOutcome.not_applicable()
        value = read_operand(instr.operand(dest_operand ^ 2), ctx, instr.ea)
        if instr.mnem == "ldpsw":
            value = sign_extend_value(value, 32, 64)
        return LocatorOutcome.resolved(value)


def register_builtins(registry: LocatorRegistry) -> None:
    # Default priority keeps extension precedence independent of the ISA.
    registry.register(AArch64Scalar())
    registry.register(AArch64Pair())
