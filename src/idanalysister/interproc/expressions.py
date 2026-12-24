"""Bounded integer formulas for the optional call-site return pass.

Regular function summaries expose one source per relationship. Here a
private, per-function table adds binary expressions to the same walk. The
register, stack, fixed-point and alias rules are therefore identical. Table
indices never become public argument indices or cached caller bindings.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from idanalysister.core.bitslice import computed, int_of
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.frame_model import STACK
from idanalysister.core.insn_model import Instruction, Operand, OperandKind
from idanalysister.core.state import AbstractState
from idanalysister.core.values import ArgumentValue, Concrete, Unknown, ValueKind, ValueLattice, unknown
from idanalysister.interproc.models import FunctionSummary, ValueRelation, relation
from idanalysister.interproc.session import AnalysisSession, failed_summary
from idanalysister.interproc.summary import _FunctionWalk
from idanalysister.locators.base import is_builtin_locator

if TYPE_CHECKING:
    from idanalysister.api.facade import ParamExtractor
    from idanalysister.api.returns import ReturnPolicy
    from idanalysister.interproc.models import FunctionSpec
    from idanalysister.interproc.session import Layout


# _FunctionWalk reserves one pair of tokens per code address, plus the
# argument prefix. These IDs lie outside its entire domain.
_FIRST_FORMULA = 1 << 66
_SYMBOLS = {"add": "+", "sub": "-", "xor": "^", "and": "&", "or": "|", "imul": "*", "lea": "+"}
_ARM_OPS = {"add": "add", "sub": "sub", "eor": "xor", "and": "and", "orr": "or", "mul": "imul"}


@dataclass(frozen=True)
class Formula:
    operation: str
    left: ValueRelation
    right: ValueRelation
    scale: int = 1
    displacement: int = 0

    def expression(self, left: str, right: str) -> str:
        if self.scale != 1:
            right = f"{right} * {self.scale}"
        if self.displacement:
            sign = "+" if self.displacement > 0 else "-"
            right += f" {sign} {abs(self.displacement)}"
        return f"({left} {_SYMBOLS[self.operation]} {right})"

    def apply(self, a: int, b: int, left: ValueLattice, right: ValueLattice) -> Concrete:
        if self.operation == "lea":
            result = a + b * self.scale + self.displacement
        else:
            result = {
                "add": a + b,
                "sub": a - b,
                "xor": a ^ b,
                "and": a & b,
                "or": a | b,
                "imul": a * b,
            }[self.operation]
        return computed(result & ((1 << (8 * self.left.size)) - 1), ValueKind.INT, left, right)


@dataclass(frozen=True)
class Details:
    formulas: dict[int, Formula]
    external_write: bool
    untrusted: bool


class ExpressionSession(AnalysisSession):
    """Budgets and context-free formulas live only for one extraction."""

    def __init__(self, ex: ParamExtractor, specs: dict[int, FunctionSpec], policy: ReturnPolicy):
        super().__init__(ex, specs, max_functions=policy.max_functions)
        self.policy = policy
        self.remaining = policy.max_steps
        self.paths = policy.max_paths
        self.details: dict[int, Details] = {}

    def _analyze(self, func_ea: int) -> FunctionSummary:
        if self.remaining <= 0:
            return failed_summary(func_ea, unknown(UnknownReason.BUDGET_EXCEEDED, "return step limit"), 0)
        walk = _ExpressionWalk(self, func_ea, self.layout(func_ea))
        summary = walk.run()
        self.details[func_ea] = Details(walk.formulas, walk.external_write, walk.untrusted)
        return summary

    def signature_failure(self, ea: int) -> Unknown | None:
        """A default word-sized or guessed return is insufficient for refinement."""
        from idanalysister.conventions.inference import PrototypeConvention

        spec = self._specs.get(ea)
        layout = self.layout(ea)
        if layout.failure:
            return layout.failure
        if not layout.return_supported or layout.returns_void:
            return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "no supported integer return")
        convention = spec.convention if spec else None
        if isinstance(convention, PrototypeConvention):
            prototype = convention.prototype
        elif spec and convention is not None and spec.num_args is not None and spec.return_size is not None:
            return None
        else:
            prototype = self.extractor.port.get_prototype(ea)
        if prototype is None or prototype.guessed:
            return unknown(UnknownReason.UNVERIFIED_EVIDENCE, "missing or guessed function signature")
        if prototype.is_variadic or (
            spec and spec.num_args is not None and spec.num_args != prototype.arg_count
        ):
            return unknown(UnknownReason.UNVERIFIED_EVIDENCE, "incomplete argument declaration")
        if (not spec or spec.return_size is None) and prototype.return_size is None:
            return unknown(UnknownReason.UNVERIFIED_EVIDENCE, "undeclared return width")
        return None


class _ExpressionWalk(_FunctionWalk):
    """Build typed operations only for verified scalar register destinations."""

    def __init__(self, session: ExpressionSession, func_ea: int, layout: Layout):
        super().__init__(session, func_ea, layout)
        self.formulas: dict[int, Formula] = {}
        self.tokens: dict[Formula, int] = {}
        self.untrusted = False

    def _observe_writes(self, instr: Instruction, state: AbstractState) -> None:
        # MS x64 reserves the four home slots exclusively for the callee.
        # Spilling there is local to this invocation, just like a spill
        # below SP. Other visible writes still block all substitutions.
        if self.layout.has_home_space and not instr.is_repeated:
            for op in instr.operands:
                if op.is_memory and instr.is_written(op.number):
                    at = self._frame.locate(op.reg, op.disp, instr.ea)
                    if (
                        not at
                        or at[0] != STACK
                        or op.has_index
                        or op.segment_name
                        or op.dtype_size not in (1, 2, 4, 8)
                        or not 8 <= at[1] <= 40 - op.dtype_size
                    ):
                        break
            else:
                return
        super()._observe_writes(instr, state)

    def _component(self, value: ValueLattice, size: int) -> ValueRelation | None:
        value = self._fold_literal(value, size)
        if not isinstance(value, ArgumentValue) and not (
            type(value) is Concrete and type(value.value) is int
        ):
            return None
        fact = relation(value, size, self.returns)
        return fact if fact.value.is_known else None

    def _arm_binary(self, instr: Instruction, state: AbstractState) -> tuple[Operand, ValueLattice] | None:
        """AArch64 has an explicit first source and no x86 read-modify-write operand."""
        if (
            instr.mnem not in _ARM_OPS
            or len(instr.operands) != 3
            or instr.implicit_reg_writes
            or instr.is_control_transfer
            or not instr.is_pure_definition_of(0)
            or not instr.is_read(1)
            or not instr.is_read(2)
            or instr.is_written(1)
            or instr.is_written(2)
        ):
            return None
        dst, lhs, rhs = instr.operands
        size = dst.dtype_size
        if (
            dst.kind is not OperandKind.REG
            or dst.reg is None
            or dst.reg == self.port.stack_pointer_reg()
            or lhs.kind is not OperandKind.REG
            or lhs.reg is None
            or size not in (4, 8)
            or lhs.dtype_size != size
        ):
            return None
        left = state.get_register(lhs.reg, size)
        if rhs.kind is OperandKind.REG and rhs.reg is not None and rhs.dtype_size == size:
            right = state.get_register(rhs.reg, size)
        elif rhs.kind is OperandKind.IMMEDIATE and type(rhs.imm_value) is int and instr.mnem != "mul":
            right = Concrete(rhs.imm_value)
        else:
            return None
        return self._operation(dst, _ARM_OPS[instr.mnem], left, right)

    def _binary(self, instr: Instruction, state: AbstractState) -> tuple[Operand, ValueLattice] | None:
        if self.arm:
            return self._arm_binary(instr, state)
        if (
            instr.mnem not in _SYMBOLS
            or len(instr.operands) != 2
            or instr.is_repeated
            or instr.implicit_reg_writes
            or instr.is_control_transfer
            or not instr.is_written(0)
            or instr.is_written(1)
            or not instr.is_read(1)
        ):
            return None
        dst, src = instr.operands
        size = dst.dtype_size
        if (
            dst.kind is not OperandKind.REG
            or dst.reg is None
            or size not in (1, 2, 4, 8)
            or size > self.word
            or dst.reg == self.port.stack_pointer_reg()
        ):
            return None
        scale, disp = 1, 0
        if instr.mnem == "lea":
            if (
                not instr.is_pure_definition_of(0)
                or src.segment_name
                or src.address_size
                or size == 1
                or src.kind not in (OperandKind.MEM_PHRASE, OperandKind.MEM_DISPL)
                or src.reg is None
                or src.index_reg is None
                or src.scale not in (1, 2, 4, 8)
                or type(src.disp) is not int
                or src.disp.bit_length() > 64
            ):
                return None
            a, b = state.get_register(src.reg, size), state.get_register(src.index_reg, size)
            scale, disp = src.scale, src.disp
        else:
            if (
                not instr.is_read(0)
                or src.dtype_size != size
                or src.segment_name
                or (src.kind is not OperandKind.REG and not src.is_memory)
                or (instr.mnem == "imul" and size == 1)
            ):
                return None
            if instr.mnem in ("xor", "sub") and src.kind is OperandKind.REG and src.reg == dst.reg:
                return None  # already recognized as an unconditional zero
            a = state.get_register(dst.reg, size)
            b = self._read(instr, src, state, self.ea)
        return self._operation(dst, instr.mnem, a, b, scale, disp)

    def _operation(
        self,
        dst: Operand,
        name: str,
        a: ValueLattice,
        b: ValueLattice,
        scale: int = 1,
        disp: int = 0,
    ) -> tuple[Operand, ValueLattice] | None:
        size = dst.dtype_size
        left, right = self._component(a, size), self._component(b, size)
        if left is None or right is None:
            return None
        op = Formula(name, left, right, scale, disp)
        x, y = int_of(left.value), int_of(right.value)
        if type(x) is int and type(y) is int:
            return dst, op.apply(x, y, left.value, right.value)
        # Intern to let the existing fixpoint compare repeated expressions
        # without recursively expanding their potentially shared children.
        token = self.tokens.get(op)
        if token is None:
            if len(self.tokens) >= 1024:
                self.failure = unknown(UnknownReason.BUDGET_EXCEEDED, "return expression limit")
                return None
            token = _FIRST_FORMULA + len(self.tokens)
            self.tokens[op] = token
            self.formulas[token] = op
        return dst, ArgumentValue("expression", token, size, size)

    def _step(self, instr: Instruction, state: AbstractState, func_ea: int) -> AbstractState:
        self.session.remaining -= 1
        if self.session.remaining < 0:
            self.failure = unknown(UnknownReason.BUDGET_EXCEEDED, "return instruction limit")
            return state
        if len(instr.operand_written) != len(instr.operands):
            self.untrusted = True
        if instr.may_write_other_memory or instr.enters_kernel:
            self.external_write = True
        if not self.arm and (instr.is_push or instr.is_call):
            # Both operations store below the *current* SP. A pivot or
            # positive adjustment can redirect this implicit write into
            # the caller's arguments or an unrelated object.
            top = self._frame.locate(self.port.stack_pointer_reg(), 0, instr.ea)
            if not top or top[0] != STACK or top[1] > 0:
                self.external_write = True
        for op in instr.operands:
            if not op.is_memory:
                continue
            # POP [SP+disp] addresses memory after incrementing SP.
            # An unnamed segment override also breaks a flat stack alias.
            if instr.is_written(op.number) and (
                instr.mnem == "pop" or op.segment_reg is not None or not op.dtype_size
            ):
                self.external_write = True
            if instr.is_read(op.number) and op.segment_reg is not None and not op.segment_name:
                self.untrusted = True
        if instr.is_control_transfer and not instr.is_call and instr.mnem not in ("ret", "retn", "jmp"):
            # An omitted fallthrough arm could hide a different return.
            block = self.cfg.block_containing(instr.ea)
            targets = [op.addr for op in instr.operands if op.kind is OperandKind.NEAR]
            if (
                block is None
                or len(targets) != 1
                or targets[0] not in block.succ_starts
                or (targets[0] != instr.next_ea and len(set(block.succ_starts)) < 2)
            ):
                self.failure = unknown(UnknownReason.INDIRECT_CONTROL_FLOW, "incomplete conditional edge")
                return state
        locator = self.registry.match(instr)
        if locator is not None and not is_builtin_locator(locator):
            self.untrusted = True
        binary = self._binary(instr, state) if not self.untrusted else None
        previous_write = self.external_write
        state = super()._step(instr, state, func_ea)
        if binary is not None and self.failure is None:
            operand, result = binary
            state.set_register(operand.reg, result, operand.dtype_size)
            self.external_write = previous_write  # verified register-only instruction
        return state
