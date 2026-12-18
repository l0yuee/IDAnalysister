"""Abstract-interpreter state for `core.engine_forward.ForwardSymbolicEngine`.

Lives in `core/` (rather than next to the forward engine) purely to break an
import cycle: `locators.base.Locator.apply_forward` needs this type, and
`locators` must not depend on `core.engine_forward` (which depends on
`locators` for registry dispatch).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from idanalysister.core.bitslice import slice_value
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.ida_types import RegisterView
from idanalysister.core.values import Unknown, ValueLattice, unknown

#: One tracked stack cell: (address space, offset within it, size in bytes).
#: See `core.frame_model` for the spaces.
StackCell = tuple[str, int, int]


@dataclass
class AbstractState:
    """A snapshot of tracked register and stack-slot values at one point in
    a forward walk. Untracked locations implicitly read as `Unknown` rather
    than requiring every register to be pre-populated.

    Registers are stored under their canonical parent, so `cl`, `cx` and
    `ecx` are views of one value rather than three unrelated ones. That
    needs `register_view` (normally `IdaPort.register_view`, filled in by
    the engine); without it, register numbers are compared as they are."""

    registers: dict[int, ValueLattice] = field(default_factory=dict)
    stack: dict[StackCell, ValueLattice] = field(default_factory=dict)
    register_view: Callable[[int, int], RegisterView | None] | None = field(
        default=None, repr=False, compare=False
    )

    def copy(self) -> AbstractState:
        return AbstractState(dict(self.registers), dict(self.stack), self.register_view)

    # -- registers ------------------------------------------------------------------
    def _view(self, reg: int, size: int) -> RegisterView | None:
        return self.register_view(reg, size) if self.register_view is not None else None

    def get_register(self, reg: int, size: int = 0) -> ValueLattice:
        """The value of `reg`. Pass the operand's `size` in bytes to read
        `cx` rather than `ecx`: the two share one register number."""
        view = self._view(reg, size)
        if view is None:
            return self.registers.get(reg, Unknown(UnknownReason.NO_DEFINITION_FOUND))
        value = self.registers.get(view.parent, Unknown(UnknownReason.NO_DEFINITION_FOUND))
        return value if view.is_whole_parent else slice_value(value, view.bit_offset, view.bit_size)

    def set_register(self, reg: int, value: ValueLattice, size: int = 0) -> None:
        view = self._view(reg, size)
        if view is None:
            self.registers[reg] = value
        elif view.write_defines_parent:
            self.registers[view.parent] = value
        else:
            # The rest of the register keeps its old bits; the combination
            # is not tracked.
            self.invalidate_register(reg, UnknownReason.UNSUPPORTED_OPERAND_SHAPE)

    def invalidate_register(
        self, reg: int, reason: UnknownReason = UnknownReason.UNSUPPORTED_INSTRUCTION
    ) -> None:
        view = self._view(reg, 0)
        self.registers[reg if view is None else view.parent] = Unknown(reason)

    # -- stack cells ----------------------------------------------------------------
    def load_stack(self, space: str, offset: int, size: int) -> ValueLattice:
        for (cell_space, start, width), value in self.stack.items():
            if cell_space == space and start <= offset and offset + size <= start + width:
                return slice_value(value, (offset - start) * 8, size * 8)
        return unknown(UnknownReason.NO_DEFINITION_FOUND)

    def store_stack(self, space: str, offset: int, size: int, value: ValueLattice) -> None:
        self.forget_stack(space, offset, offset + size)
        self.stack[(space, offset, size)] = value

    def forget_stack(self, space: str, low: int, high: int) -> None:
        """Drop every cell that overlaps `[low, high)`, including one only
        partly overwritten: what it now holds is a mix of two values."""
        for cell in [c for c in self.stack if c[0] == space and c[1] < high and low < c[1] + c[2]]:
            del self.stack[cell]
