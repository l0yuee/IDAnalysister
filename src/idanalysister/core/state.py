"""Abstract-interpreter state for `core.engine_forward.ForwardSymbolicEngine`.

Lives in `core/` (rather than next to the forward engine) purely to break an
import cycle: `locators.base.Locator.apply_forward` needs this type, and
`locators` must not depend on `core.engine_forward` (which depends on
`locators` for registry dispatch).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from idanalysister.core.bitslice import extend_argument, read_argument_view, slice_value
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.ida_types import RegisterView
from idanalysister.core.values import ArgumentValue, SplitRegister, Unknown, ValueLattice, argument_views, unknown

#: One tracked stack cell: (address space, offset within it, size in bytes).
#: See `core.frame_model` for the spaces.
StackCell = tuple[str, int, int]


def _disjoint(argument: ArgumentValue, view: RegisterView) -> bool:
    return (
        argument.bit_offset + argument.size * 8 <= view.bit_offset
        or view.bit_offset + view.bit_size <= argument.bit_offset
    )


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

    def seed_argument(self, reg: int, argument: ArgumentValue) -> None:
        """Only the declared view is known. Entry is not a zero-extending write."""
        view = self._view(reg, argument.size)
        if view is None:
            self.registers[reg] = argument
        elif view.bit_size == argument.size * 8:
            self.registers[view.parent] = argument.at(view.bit_offset)
        else:
            self.registers[view.parent] = unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE)

    def has_argument_view(self, view: RegisterView) -> bool:
        """Can a partial write leave this argument view alone?

        The locator either set exactly the destination view or left an
        independent byte untouched (for example AL while AH was written).
        """
        parts = argument_views(self.registers.get(view.parent))
        return bool(parts) and all(
            (part.bit_offset == view.bit_offset and part.size * 8 == view.bit_size) or _disjoint(part, view)
            for part in parts
        )

    def _write_view(self, view: RegisterView, value: ValueLattice) -> None:
        """A write to AL preserves AH, and vice versa, even on xchg."""
        old = self.registers.get(view.parent)
        if view.bit_size == 8 and view.bit_offset in (0, 8) and isinstance(old, (ArgumentValue, SplitRegister)):
            other_offset = 8 - view.bit_offset
            other = read_argument_view(old, other_offset, 8)
            if isinstance(other, ArgumentValue):
                other = other.at(other_offset)
                if isinstance(value, ArgumentValue):
                    value = SplitRegister(other, value) if view.bit_offset else SplitRegister(value, other)
                else:
                    value = other
        self.registers[view.parent] = value

    def get_register(self, reg: int, size: int = 0) -> ValueLattice:
        """The value of `reg`. Pass the operand's `size` in bytes to read
        `cx` rather than `ecx`: the two share one register number."""
        view = self._view(reg, size)
        parent = reg if view is None else view.parent
        value = self.registers.get(parent, Unknown(UnknownReason.NO_DEFINITION_FOUND))
        if isinstance(value, (ArgumentValue, SplitRegister)):
            if view is None:
                if not size:
                    return value if isinstance(value, ArgumentValue) and not value.bit_offset else unknown(
                        UnknownReason.UNSUPPORTED_OPERAND_SHAPE
                    )
                return read_argument_view(value, 0, size * 8)
            return read_argument_view(value, view.bit_offset, view.bit_size)
        return value if view is None or view.is_whole_parent else slice_value(value, view.bit_offset, view.bit_size)

    def set_register(self, reg: int, value: ValueLattice, size: int = 0) -> None:
        view = self._view(reg, size)
        if view is None:
            self.registers[reg] = slice_value(value, 0, size * 8) if size and isinstance(value, ArgumentValue) else value
        elif isinstance(value, ArgumentValue):
            # Partial argument copies stay available through that view,
            # without making the whole parent appear to be known. A
            # 32-bit write in long mode *also* defines the upper 32 bits.
            written = slice_value(value, 0, view.bit_size)
            if isinstance(written, ArgumentValue):
                if view.write_defines_parent and not view.is_whole_parent:
                    written = extend_argument(written, view.parent_bit_size // 8)
                else:
                    written = written.at(view.bit_offset)
            self._write_view(view, written)
        elif view.write_defines_parent:
            # Writes such as `lea ecx, [global]` in long mode clear the
            # upper half of rcx even when the address is wider than ecx.
            self.registers[view.parent] = value if view.is_whole_parent else slice_value(value, 0, view.bit_size)
        else:
            # A disjoint byte remains intact. Do not combine old and new
            # bits to manufacture a whole-parent value.
            self._write_view(view, unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE))

    def invalidate_register(
        self, reg: int, reason: UnknownReason = UnknownReason.UNSUPPORTED_INSTRUCTION
    ) -> None:
        view = self._view(reg, 0)
        if view is None:
            self.registers[reg] = Unknown(reason)
        else:
            self._write_view(view, Unknown(reason))

    # -- stack cells ----------------------------------------------------------------
    def load_stack(self, space: str, offset: int, size: int) -> ValueLattice:
        exact = self.stack.get((space, offset, size))
        if exact is not None:
            return slice_value(exact, 0, size * 8)
        # A merge can keep both an unknown wide cell and a narrower cell
        # on which every path agreed. Prefer the most specific covering
        # cell, independently of the iteration order of merged keys.
        candidates = (
            (width, start)
            for cell_space, start, width in self.stack
            if cell_space == space and start <= offset and offset + size <= start + width
        )
        covering = min(candidates, default=None)
        if covering is None:
            return unknown(UnknownReason.NO_DEFINITION_FOUND)
        width, start = covering
        return slice_value(self.stack[(space, start, width)], (offset - start) * 8, size * 8)

    def store_stack(self, space: str, offset: int, size: int, value: ValueLattice) -> None:
        self.forget_stack(space, offset, offset + size)
        if isinstance(value, ArgumentValue):
            value = slice_value(value, 0, size * 8)
        self.stack[(space, offset, size)] = value

    def forget_stack(self, space: str, low: int, high: int) -> None:
        """Drop every cell that overlaps `[low, high)`, including one only
        partly overwritten: what it now holds is a mix of two values."""
        for cell in [c for c in self.stack if c[0] == space and c[1] < high and low < c[1] + c[2]]:
            del self.stack[cell]
