"""Low scalar lanes of common x86 SIMD moves, represented as raw bits."""

from __future__ import annotations

from dataclasses import replace

from idanalysister.core.insn_model import Instruction, OperandKind
from idanalysister.core.values import Concrete
from idanalysister.locators._common import read_operand
from idanalysister.locators.base import Locator, LocatorOutcome, LocatorRegistry, ResolutionContext

_WIDTHS = {
    "movss": 4,
    "vmovss": 4,
    "movd": 4,
    "vmovd": 4,
    "movsd": 8,
    "vmovsd": 8,
    "movq": 8,
    "vmovq": 8,
}
_ZERO = ("xorps", "xorpd", "pxor", "vxorps", "vxorpd", "vpxor", "vpxord", "vpxorq")
_PACKED = frozenset(
    prefix + move
    for prefix in ("", "v")
    for move in ("movaps", "movapd", "movups", "movupd", "movdqa", "movdqu")
)


class ScalarMoveLocator(Locator):
    """MOVSS/MOVSD and MOVD/MOVQ transfer low bits without converting them.

    IDA sizes XMM operands at 16 bytes even when only one scalar is
    transferred. A VEX three-register move takes low bits from its last
    source. The higher lanes might come from a different register.
    """

    name = "scalar_vector_move"

    def matches(self, instr: Instruction) -> bool:
        if instr.mnem in _PACKED:
            dst, src = instr.operand(0), instr.operand(1)
            return (
                len(instr.operands) == 2
                and dst is not None
                and src is not None
                and dst.kind is OperandKind.REG
                and (src.is_memory or src.kind is OperandKind.REG)
                and dst.dtype_size == src.dtype_size
                and dst.dtype_size in (16, 32, 64)
            )
        width = _WIDTHS.get(instr.mnem)
        if width is None or instr.is_repeated:
            return False
        ops = instr.operands
        if len(ops) == 3:
            if instr.mnem not in ("vmovss", "vmovsd") or any(op.kind is not OperandKind.REG for op in ops):
                return False
        elif len(ops) != 2 or not any(op.kind is OperandKind.REG for op in ops):
            return False  # Also excludes the unrelated MOVSD string operation.
        return all(
            (op.kind is OperandKind.REG and op.dtype_size in (width, 16))
            or (op.is_memory and op.dtype_size == width)
            for op in ops
        )

    def extract(self, instr: Instruction, dest_operand: int, ctx: ResolutionContext) -> LocatorOutcome:
        if dest_operand != 0:
            return LocatorOutcome.not_applicable()
        width = _WIDTHS.get(instr.mnem, ctx.vector_lane_size)
        if width not in (1, 2, 4, 8) or (ctx.vector_lane_size or 0) > width:
            return LocatorOutcome.not_applicable()
        src = replace(instr.operands[-1], dtype_size=width)
        return LocatorOutcome.resolved(read_operand(src, ctx, instr.ea))


class VectorZeroLocator(Locator):
    """XOR of identical vector sources is zero even if both inputs are unknown."""

    name = "vector_zero"

    def matches(self, instr: Instruction) -> bool:
        if instr.mnem not in _ZERO or len(instr.operands) != (3 if instr.mnem.startswith("v") else 2):
            return False
        if not all(op.kind is OperandKind.REG and op.reg is not None for op in instr.operands):
            return False
        return instr.operands[-1].reg == instr.operands[-2].reg

    def extract(self, instr: Instruction, dest_operand: int, ctx: ResolutionContext) -> LocatorOutcome:
        return LocatorOutcome.resolved(Concrete(0)) if not dest_operand else LocatorOutcome.not_applicable()


def register_builtins(registry: LocatorRegistry) -> None:
    registry.register(ScalarMoveLocator())
    registry.register(VectorZeroLocator())
