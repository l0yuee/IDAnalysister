"""Extra provenance for instructions normalized by the AArch64 adapter."""

from __future__ import annotations

from dataclasses import dataclass

from idanalysister.core.insn_model import Instruction


@dataclass(frozen=True)
class AArch64Instruction(Instruction):
    """Keep the original mnemonic alongside shared move and transfer forms.

    Memory operands always use the base *before* this instruction. A non-None
    writeback gives its signed byte adjustment, also recorded as an implicit
    base-register write. A zero writeback still counts as a write.
    """

    native_mnem: str = ""
    writeback: int | None = None
