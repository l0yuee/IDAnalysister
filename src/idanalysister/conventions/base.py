"""Caller and callee layouts for one calling convention.

A `CallingConvention` is deliberately just a mapping from argument index to
*where the value lives* — resolving that location to an actual value is
`core.engine_backward.BackwardResolver`'s job. This keeps conventions pure
declarative data (or a small function of `num_args`/`port`), which is what
lets users "combine argument locating strategies" (per the requirement)
without writing resolver code.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import Enum, auto
from typing import TYPE_CHECKING, Sequence

from idanalysister.errors import ConventionError

if TYPE_CHECKING:
    from idanalysister.adapters.ida_port import IdaPort


class SlotKind(Enum):
    #: Value lives in a fixed register at call time.
    REGISTER = auto()
    #: Value is where the Nth most recent `push` before the call leaves it
    #: (0 = the topmost stack value, i.e. the leftmost argument that is not
    #: in a register, arguments being pushed right to left). That is a stack
    #: slot, and whatever was last written to it is the argument, `push` or
    #: not. Only where IDA has no stack depths are the pushes themselves
    #: counted.
    STACK_PUSH = auto()
    #: Value lives at a fixed byte offset from the stack pointer at the
    #: moment of the call (written via `mov [esp+N], ...` rather than a
    #: `push`, or reported directly by IDA's type system).
    STACK_OFFSET = auto()


@dataclass(frozen=True)
class ArgSlot:
    index: int
    kind: SlotKind
    reg: int | None = None  # for SlotKind.REGISTER
    stack_push_position: int | None = None  # for SlotKind.STACK_PUSH — see SlotKind docstring
    stack_offset: int | None = None  # for SlotKind.STACK_OFFSET
    #: Declared argument width in bytes. It can differ from the width of
    #: its enclosing register or reserved stack slot.
    size: int | None = None
    #: For custom conventions only. Bytes above SP just inside the callee,
    #: already including any return address. None leaves the entry unknown.
    entry_stack_offset: int | None = None


@dataclass(frozen=True)
class EntrySlot:
    """One scalar at function entry, before the first instruction.

    Exactly one of `reg` and `stack_offset` holds a location. Offset zero
    at the entry SP names the return address. Width is measured in bytes.
    """

    index: int
    reg: int | None
    stack_offset: int | None
    size: int


def validate_entry_slots(
    entries: Sequence[EntrySlot | None], num_args: int, port: "IdaPort"
) -> list[EntrySlot | None]:
    """Check an extension's callee layout and discard ambiguous entries.

    A missing slot is an explicit None. Reject malformed metadata before it
    can become a register query, stack offset or bit-mask size.
    """
    if type(num_args) is not int or num_args < 0:
        raise ConventionError("num_args must be a non-negative integer")
    if not isinstance(entries, (list, tuple)) or len(entries) != num_args:
        raise ConventionError("expected one ordered entry slot per argument")
    result = list(entries)
    word = port.pointer_size()
    if type(word) is not int or word not in (4, 8):
        return [None] * num_args
    ranges = []
    for index, entry in enumerate(entries):
        if entry is None:
            continue
        if not isinstance(entry, EntrySlot) or type(entry.index) is not int or entry.index != index:
            raise ConventionError(f"invalid entry slot for argument {index}")
        if type(entry.size) is not int or entry.size not in (1, 2, 4, 8):
            raise ConventionError(f"invalid entry size for argument {index}")
        if entry.reg is None:
            offset = entry.stack_offset
            if type(offset) is not int or offset < word or offset + entry.size > 1 << (8 * word):
                raise ConventionError(f"invalid entry stack offset for argument {index}")
            # A separate namespace from all nonnegative register numbers.
            parent, start = -1, offset * 8
        else:
            if (
                type(entry.reg) is not int
                or not 0 <= entry.reg < 1 << 32
                or entry.stack_offset is not None
                or entry.size > word
            ):
                raise ConventionError(f"invalid entry register for argument {index}")
            view = port.register_view(entry.reg, entry.size)
            parent, start = (entry.reg, 0) if view is None else (view.parent, view.bit_offset)
            if view is not None and (
                view.bit_size != entry.size * 8 or start + view.bit_size > view.parent_bit_size
            ):
                result[index] = None
                continue
        ranges.append((parent, start, start + entry.size * 8, index))
    # Compare each range to the furthest end seen in the current space.
    # Even a range already rejected for overlap can obscure another slot.
    last_parent, furthest, last_index = None, 0, 0
    for parent, start, end, index in sorted(ranges):
        if parent == last_parent and start < furthest:
            result[last_index] = result[index] = None
        if parent != last_parent or end > furthest:
            last_parent, furthest, last_index = parent, end, index
    return result


class CallingConvention(ABC):
    """A named strategy for locating each argument of a call."""

    name: str = "convention"

    @abstractmethod
    def slots(self, num_args: int, port: "IdaPort") -> list[ArgSlot]:
        """The `ArgSlot` for each argument index `0..num_args-1`. `port` is
        available for translating register names to processor-specific
        register numbers; implementations that already carry concrete
        `ArgSlot`s (e.g. built from an inferred prototype) may ignore it."""

    def entry_slots(self, num_args: int, port: "IdaPort") -> list[EntrySlot | None]:
        """Locate each argument at the callee's entry SP or in a register.

        Legacy extensions can continue to implement only `slots`. Registers
        survive the call instruction. Stack placement requires an explicit
        entry offset or an ABI-specific translation.
        """
        if type(num_args) is not int or num_args < 0:
            raise ConventionError("num_args must be a non-negative integer")
        slots = self.slots(num_args, port)
        if len(slots) != num_args or any(
            type(slot.index) is not int or slot.index != i for i, slot in enumerate(slots)
        ):
            raise ConventionError("expected one ordered slot per argument")
        word = port.pointer_size()
        entries: list[EntrySlot | None] = [None] * num_args
        if type(word) is not int or word not in (4, 8):
            return entries
        # The facade can call this default implementation on a legacy
        # duck-typed convention which has no ABI translation hook.
        translate = getattr(self, "_entry_stack_offset", None)
        for slot in slots:
            size = slot.size if slot.size is not None else word
            if type(size) is not int or size not in (1, 2, 4, 8):
                continue
            if slot.kind is SlotKind.REGISTER:
                if type(slot.reg) is int and slot.reg >= 0 and size <= word:
                    if slot.size is None:
                        view = port.register_view(slot.reg)
                        if view and view.bit_size in (8, 16, 32) and view.bit_size < word * 8:
                            size = view.bit_size // 8
                    entries[slot.index] = EntrySlot(slot.index, slot.reg, None, size)
            elif slot.kind in (SlotKind.STACK_OFFSET, SlotKind.STACK_PUSH):
                offset = (
                    translate(slot, port) if translate is not None else getattr(slot, "entry_stack_offset", None)
                )
                if type(offset) is int and word <= offset and offset + size <= 1 << (8 * word):
                    entries[slot.index] = EntrySlot(slot.index, None, offset, size)
        return validate_entry_slots(entries, num_args, port)

    def _entry_stack_offset(self, slot: ArgSlot, port: "IdaPort") -> int | None:
        return slot.entry_stack_offset

    def __repr__(self) -> str:  # pragma: no cover - cosmetic
        return f"<CallingConvention {self.name}>"
