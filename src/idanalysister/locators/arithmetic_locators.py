"""Simple constant-foldable arithmetic on registers.

Not explicitly named in requirement 3.1's form list, but `lea reg,
[base+disp]` (address computation) and `add/sub reg, imm` (pointer/index
adjustment) are extremely common between a register's initial load and its
use as an argument — without folding them, the backward resolver would
report `Unknown` for a large fraction of real-world register-indirect and
pointer-arithmetic call sites. Folding is intentionally limited to
compile-time-constant operands (including a constant read from memory);
anything else yields `Unknown`, never the operand's own value with the
arithmetic left out, matching the "constant-fold simple
arithmetic, don't guess" requirement from 3.3 (this module is shared by
both the backward resolver and, via `apply_forward`, the forward engine).
The forward engine also keeps fixed displacements from an argument as
width-aware expressions when their source is known.
"""

from __future__ import annotations

from idanalysister.core.bitslice import adjust_argument, computed, int_of, opaque, sign_extend_value
from idanalysister.core.insn_model import Instruction, OperandKind
from idanalysister.core.state import AbstractState
from idanalysister.core.values import ArgumentValue, Concrete, ValueKind, ValueLattice
from idanalysister.locators._common import wrap_to_width
from idanalysister.locators.base import Locator, LocatorOutcome, LocatorRegistry, ResolutionContext


class LeaRegDisplLocator(Locator):
    """`lea reg, [base+disp]` — address computation, not a dereference."""

    name = "lea_reg_displ"

    def matches(self, instr: Instruction) -> bool:
        if instr.mnem != "lea":
            return False
        dst, src = instr.operand(0), instr.operand(1)
        return (
            dst is not None
            and src is not None
            and dst.kind is OperandKind.REG
            and src.kind in (OperandKind.MEM_DISPL, OperandKind.MEM_PHRASE)
            and src.reg is not None
            # `lea eax, [ebx+ecx*4]` depends on a runtime index; folding it
            # as `ebx+0` would fabricate a pointer to the wrong element.
            and not src.has_index
        )

    def extract(self, instr: Instruction, dest_operand: int, ctx: ResolutionContext) -> LocatorOutcome:
        return LocatorOutcome.resolved(self._fold(instr, ctx.resolve_register(instr.operand(1).reg, instr.ea)))

    def apply_forward(self, instr: Instruction, state: AbstractState) -> AbstractState:
        dst, src = instr.operand(0), instr.operand(1)
        # A narrow destination reads only the corresponding low address bits.
        base = state.get_register(src.reg, dst.dtype_size)
        state.set_register(dst.reg, self._fold(instr, base), dst.dtype_size)
        return state

    @staticmethod
    def _fold(instr: Instruction, base: ValueLattice) -> ValueLattice:
        dst, src = instr.operand(0), instr.operand(1)
        if isinstance(base, ArgumentValue):
            return adjust_argument(base, src.disp, dst.dtype_size)
        base_int = int_of(base)
        if base_int is None:
            return opaque(base)
        return computed(wrap_to_width(base_int + src.disp, dst.dtype_size), ValueKind.POINTER, base)


class AddSubRegImmLocator(Locator):
    """`add reg, imm` / `sub reg, imm` — in-place adjustment by a constant."""

    name = "add_sub_reg_imm"

    def matches(self, instr: Instruction) -> bool:
        if instr.mnem not in ("add", "sub"):
            return False
        dst, src = instr.operand(0), instr.operand(1)
        return dst is not None and src is not None and dst.kind is OperandKind.REG and src.kind is OperandKind.IMMEDIATE

    def extract(self, instr: Instruction, dest_operand: int, ctx: ResolutionContext) -> LocatorOutcome:
        dst = instr.operand(0)
        return LocatorOutcome.resolved(self._fold(instr, ctx.resolve_register(dst.reg, instr.ea, dst.dtype_size)))

    def apply_forward(self, instr: Instruction, state: AbstractState) -> AbstractState:
        dst = instr.operand(0)
        state.set_register(dst.reg, self._fold(instr, state.get_register(dst.reg, dst.dtype_size)), dst.dtype_size)
        return state

    @staticmethod
    def _fold(instr: Instruction, prior: ValueLattice) -> ValueLattice:
        dst, src = instr.operand(0), instr.operand(1)
        # x86 adds/subtracts a sign-extended immediate when the encoding
        # uses fewer bits than the destination (e.g. imm8 = 0xff is -1).
        immediate = src.imm_value
        if src.dtype_size in (1, 4) and src.dtype_size < dst.dtype_size <= 8:
            immediate = int_of(sign_extend_value(Concrete(immediate), src.dtype_size * 8, dst.dtype_size * 8))
        delta = immediate if instr.mnem == "add" else -immediate
        if isinstance(prior, ArgumentValue):
            return adjust_argument(prior, delta, dst.dtype_size)
        prior_int = int_of(prior)
        if prior_int is None:
            return opaque(prior)
        return computed(wrap_to_width(prior_int + delta, dst.dtype_size), ValueKind.INT, prior)


class ZeroIdiomLocator(Locator):
    """`xor reg, reg` / `sub reg, reg` — the standard way every compiler
    materializes 0 (and therefore `NULL`), far more common in real code
    than `mov reg, 0`.

    This is a fold, not a guess: the result is 0 for every possible prior
    value of the register, so it needs no backward recursion at all."""

    name = "zero_idiom"

    def matches(self, instr: Instruction) -> bool:
        # Three-operand SUB compares its two sources, never its destination.
        if instr.mnem not in ("xor", "sub") or len(instr.operands) != 2:
            return False
        dst, src = instr.operand(0), instr.operand(1)
        return (
            dst is not None
            and src is not None
            and dst.kind is OperandKind.REG
            and src.kind is OperandKind.REG
            and dst.reg == src.reg
        )

    def extract(self, instr: Instruction, dest_operand: int, ctx: ResolutionContext) -> LocatorOutcome:
        return LocatorOutcome.resolved(Concrete(0, ValueKind.INT))

    def apply_forward(self, instr: Instruction, state: AbstractState) -> AbstractState:
        dst = instr.operand(0)
        state.set_register(dst.reg, Concrete(0, ValueKind.INT), dst.dtype_size)
        return state


def register_builtins(registry: LocatorRegistry) -> None:
    registry.register(LeaRegDisplLocator())
    registry.register(AddSubRegImmLocator())
    # Higher priority than AddSubRegImmLocator so `sub reg, reg` is folded
    # to 0 rather than falling through to the immediate-operand form (which
    # would not match it anyway, but the ordering states the intent).
    registry.register(ZeroIdiomLocator(), priority=1)
