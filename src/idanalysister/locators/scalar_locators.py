"""Width-limited integer and conditional forms emitted for local computations.

A condition is always a fork. Even an instruction producing zero or one must
be replayed through each consuming operation before it becomes an argument.
"""

from __future__ import annotations

from idanalysister.core.bitslice import computed, int_of, opaque
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.insn_model import Instruction, OperandKind
from idanalysister.core.state import AbstractState
from idanalysister.core.values import Concrete, ValueKind, ValueLattice, unknown
from idanalysister.locators._common import immediate_bits, read_operand, wrap_to_width
from idanalysister.locators.base import Locator, LocatorOutcome, LocatorRegistry, ResolutionContext

# Positive and inverse spellings of the same x86 condition. Keep positive
# names canonical so operations sharing flags agree, even across aliases.
_CONDITIONS = (
    ("z e", "nz ne"),
    ("b c nae", "ae nb nc"),
    ("be na", "a nbe"),
    ("l nge", "ge nl"),
    ("le ng", "g nle"),
    ("s", "ns"),
    ("o", "no"),
    ("p pe", "np po"),
)
_CC = {
    name: (positive.split()[0], selected)
    for positive, inverse in _CONDITIONS
    for selected, aliases in ((True, positive), (False, inverse))
    for name in aliases.split()
}


def condition_code(mnem: str) -> tuple[str, bool] | None:
    """The canonical condition and polarity, or None for another operation."""
    if mnem == "sbb":
        return "b", True
    for prefix in ("j", "set", "cmov"):
        if mnem.startswith(prefix):
            return _CC.get(mnem[len(prefix):])
    return None


def is_byte_set(instr: Instruction) -> bool:
    return (
        instr.mnem.startswith("set") and condition_code(instr.mnem) is not None
        and len(instr.operands) == 1 and instr.operands[0].dtype_size == 1
    )


class ConditionalBitsLocator(Locator):
    """SETcc writes a byte. SBB r,r materializes -CF at register width."""

    name = "conditional_bits"

    def matches(self, instr: Instruction) -> bool:
        if instr.is_repeated:
            return False
        if is_byte_set(instr):
            op = instr.operands[0]
            return op.kind is OperandKind.REG or op.is_memory
        if instr.mnem != "sbb" or len(instr.operands) != 2:
            return False
        dst, src = instr.operands
        return (
            dst.kind is src.kind is OperandKind.REG and dst.reg is not None and dst.reg == src.reg
            and dst.dtype_size == src.dtype_size and dst.dtype_size in (1, 2, 4, 8)
        )

    def extract(self, instr: Instruction, dest_operand: int, ctx: ResolutionContext) -> LocatorOutcome:
        if dest_operand != 0:
            return LocatorOutcome.not_applicable()
        carry = instr.mnem == "sbb"
        if ctx.choose:
            kind = "conditional_carry" if carry else "conditional_set"
            selected = ctx.choose(kind, instr.ea, (0, 1))
            if selected is not None:
                bits = wrap_to_width(-selected, instr.operands[0].dtype_size) if carry else selected
                return LocatorOutcome.resolved(Concrete(bits))
        return LocatorOutcome.resolved(unknown(
            UnknownReason.DIVERGENT_PATHS, f"{instr.mnem} at {instr.ea:#x} depends on incoming flags"
        ))


class ScaledLeaLocator(Locator):
    """One scaled register and a displacement, including LEA [eax+eax]."""

    name = "scaled_lea"

    def matches(self, instr: Instruction) -> bool:
        if instr.mnem != "lea" or len(instr.operands) != 2 or instr.is_repeated:
            return False
        dst, src = instr.operands
        if dst.kind is not OperandKind.REG or dst.dtype_size not in (2, 4, 8):
            return False
        if src.index_reg is None or src.address_size or src.scale not in (1, 2, 4, 8):
            return False
        if src.kind is OperandKind.MEM_DIRECT:
            return src.reg is None and type(src.addr) is int
        return src.kind in (OperandKind.MEM_DISPL, OperandKind.MEM_PHRASE) and src.reg == src.index_reg

    def extract(self, instr: Instruction, dest_operand: int, ctx: ResolutionContext) -> LocatorOutcome:
        dst, src = instr.operands
        index = ctx.resolve_register(src.index_reg, instr.ea, dst.dtype_size)
        return LocatorOutcome.resolved(self._fold(instr, index))

    def apply_forward(self, instr: Instruction, state: AbstractState) -> AbstractState:
        dst, src = instr.operands
        index = state.get_register(src.index_reg, dst.dtype_size)
        state.set_register(dst.reg, self._fold(instr, index), dst.dtype_size)
        return state

    @staticmethod
    def _fold(instr: Instruction, index: ValueLattice) -> ValueLattice:
        dst, src = instr.operands
        bits = int_of(index)
        if type(bits) is not int:
            return opaque(index, "unknown LEA index")
        direct = src.kind is OperandKind.MEM_DIRECT
        displacement = src.addr if direct else src.disp
        scale = src.scale if direct else 1 + src.scale
        return computed(wrap_to_width(displacement + bits * scale, dst.dtype_size), ValueKind.POINTER, index)


_UNARY = frozenset({"inc", "dec", "neg"})
_SHIFTS = frozenset({"shl", "sal", "shr", "sar"})
_LOGICAL = frozenset({"and", "or", "xor"})


class ScalarRegLocator(Locator):
    """Fold unary arithmetic, shifts and binary integer operations on constants."""

    name = "scalar_register"

    def matches(self, instr: Instruction) -> bool:
        mnem = instr.mnem
        if not instr.operands or instr.is_repeated:
            return False
        dst = instr.operands[0]
        if dst.kind is not OperandKind.REG or dst.dtype_size not in (1, 2, 4, 8):
            return False
        if mnem in _UNARY:
            return len(instr.operands) == 1
        if len(instr.operands) != 2:
            return False
        src = instr.operands[1]
        literal = src.kind is OperandKind.IMMEDIATE and type(src.imm_value) is int
        if mnem in _SHIFTS:
            return (literal and src.dtype_size in (1, 2, 4, 8)) or (
                src.kind is OperandKind.REG and src.dtype_size == 1
            )
        if mnem not in _LOGICAL and mnem not in ("add", "sub"):
            return False
        if literal:
            return mnem in _LOGICAL and src.dtype_size in (1, 2, 4, 8) and src.dtype_size <= dst.dtype_size
        return (src.kind is OperandKind.REG or src.is_memory) and src.dtype_size == dst.dtype_size

    def extract(self, instr: Instruction, dest_operand: int, ctx: ResolutionContext) -> LocatorOutcome:
        if dest_operand != 0:
            return LocatorOutcome.not_applicable()
        return LocatorOutcome.resolved(self._fold(instr, lambda op: read_operand(op, ctx, instr.ea)))

    def apply_forward(self, instr: Instruction, state: AbstractState) -> AbstractState:
        if any(op.is_memory for op in instr.operands):
            return super().apply_forward(instr, state)
        dst = instr.operands[0]
        value = self._fold(instr, lambda op: state.get_register(op.reg, op.dtype_size))
        state.set_register(dst.reg, value, dst.dtype_size)
        return state

    @staticmethod
    def _fold(instr: Instruction, read) -> ValueLattice:
        dst = instr.operands[0]
        width, mnem = dst.dtype_size, instr.mnem
        left = read(dst)
        a = int_of(left)
        if type(a) is not int:
            return opaque(left)
        a = wrap_to_width(a, width)
        if mnem in _UNARY:
            return computed(wrap_to_width({"inc": a + 1, "dec": a - 1, "neg": -a}[mnem], width), ValueKind.INT, left)
        src = instr.operands[1]
        if src.kind is OperandKind.IMMEDIATE:
            b, right = immediate_bits(src, width), left
        else:
            right = read(src)
            b = int_of(right)
            if type(b) is not int:
                return opaque(right)
        if mnem in _SHIFTS:
            b &= 63 if width == 8 else 31
            if mnem == "sar" and a & (1 << (8 * width - 1)):
                a -= 1 << (8 * width)
            answer = a << b if mnem in ("shl", "sal") else a >> b
        else:
            answer = {"and": a & b, "or": a | b, "xor": a ^ b, "add": a + b, "sub": a - b}[mnem]
        return computed(wrap_to_width(answer, width), ValueKind.INT, left, right)


def register_builtins(registry: LocatorRegistry) -> None:
    registry.register(ConditionalBitsLocator())
    registry.register(ScaledLeaLocator())
    registry.register(ScalarRegLocator())
