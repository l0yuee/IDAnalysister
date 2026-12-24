"""Extra provenance for instructions normalized by the AArch64 adapter."""

from __future__ import annotations

from dataclasses import dataclass

from idanalysister.core.bitslice import adjust_argument, computed, int_of, opaque
from idanalysister.core.insn_model import Instruction, Operand
from idanalysister.core.values import ArgumentValue, ValueKind, ValueLattice


def adjusted_base(old: ValueLattice, delta: int) -> ValueLattice:
    if isinstance(old, ArgumentValue):
        return adjust_argument(old, delta, 8)
    bits = int_of(old)
    if type(bits) is not int or not 0 <= bits + delta < 1 << 64:
        return opaque(old, "unknown or wrapped writeback")
    return computed(bits + delta, ValueKind.POINTER, old)


@dataclass(frozen=True)
class IndexedOperand(Operand):
    """AArch64 register-offset load/store. Extension precedes scaling."""

    extension: str = "lsl"


def index_value(op: Operand, value: int) -> int | None:
    extension = getattr(op, "extension", "lsl")
    if extension not in ("uxtw", "sxtw", "lsl", "sxtx") or type(value) is not int:
        return None
    width = 32 if extension in ("uxtw", "sxtw") else 64
    value &= (1 << width) - 1
    if extension.startswith("s") and value & (1 << (width - 1)):
        value -= 1 << width
    return value


@dataclass(frozen=True)
class AArch64Instruction(Instruction):
    """Keep the original mnemonic alongside shared move and transfer forms.

    Memory operands always use the base *before* this instruction. A non-None
    writeback gives its signed byte adjustment, also recorded as an implicit
    base-register write. A zero writeback still counts as a write.
    """

    native_mnem: str = ""
    writeback: int | None = None
