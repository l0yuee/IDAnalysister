"""Fluent builder for user-declared calling conventions.

Satisfies "users may freely combine argument locating strategies to
describe any custom calling convention" — purely declarative, no new
resolver code required:

    convention = (
        ConventionBuilder("my_convention")
        .reg(0, "rcx")
        .reg(1, "rdx")
        .stack_offset(2, 0x28, entry_stack_offset=0x30, size=4)
        .build()
    )

Declaring an index again replaces its earlier location. The optional
`entry_stack_offset` is relative to SP before the callee's first
instruction, independently of the caller's offset or push position.
"""

from __future__ import annotations

from dataclasses import replace
from typing import TYPE_CHECKING

from idanalysister.conventions.base import ArgSlot, CallingConvention, SlotKind, split_size
from idanalysister.core.ida_types import ArgPart
from idanalysister.errors import ConventionError

if TYPE_CHECKING:
    from idanalysister.adapters.ida_port import IdaPort


class _CustomConvention(CallingConvention):
    def __init__(self, name: str, slot_specs: dict[int, ArgSlot], register_names: dict[int, str]):
        self.name = name
        self._slot_specs = slot_specs
        self._register_names = register_names

    def slots(self, num_args: int, port: "IdaPort") -> list[ArgSlot]:
        result: list[ArgSlot] = []
        size_by_name = getattr(port, "register_size_by_name", None)
        for index in range(num_args):
            slot = self._slot_specs.get(index)
            if slot is None:
                raise ConventionError(f"convention {self.name!r} has no slot declared for argument index {index}")
            if slot.kind is SlotKind.REGISTER:
                name = self._register_names[index]
                reg = port.register_by_name(name)
                width = size_by_name(name) if size_by_name is not None else None
                if slot.size is not None and width is not None and slot.size > width:
                    raise ConventionError(f"argument {index} is wider than register {name}")
                slot = replace(slot, reg=reg, size=slot.size or width)
            elif slot.kind is SlotKind.STACK_PUSH and slot.size is not None and slot.size > port.pointer_size():
                raise ConventionError(f"argument {index} is wider than one push, use stack_offset")
            result.append(slot)
        return result


class ConventionBuilder:
    def __init__(self, name: str = "custom"):
        self._name = name
        self._slot_specs: dict[int, ArgSlot] = {}
        self._register_names: dict[int, str] = {}

    @staticmethod
    def _validate(index: int, size: int | None, entry_stack_offset: int | None = None) -> None:
        if type(index) is not int or index < 0:
            raise ConventionError("index must be a non-negative integer")
        if size is not None and (type(size) is not int or size not in (1, 2, 4, 8)):
            raise ConventionError("size must be 1, 2, 4 or 8 bytes")
        if entry_stack_offset is not None and (type(entry_stack_offset) is not int or entry_stack_offset < 0):
            raise ConventionError("entry_stack_offset must be a non-negative byte offset")

    @staticmethod
    def _validate_float(size: int | None, floating: bool) -> None:
        if type(floating) is not bool or (floating and size not in (4, 8)):
            raise ConventionError("floating must be a boolean and floating arguments require size 4 or 8")

    def split(self, index: int, *parts: ArgPart, floating: bool = False) -> "ConventionBuilder":
        """Combine register and/or stack fragments by logical byte offset."""
        self._validate(index, None)
        size = split_size(parts)
        self._validate_float(size, floating)
        self._register_names.pop(index, None)
        self._slot_specs[index] = ArgSlot(index, SlotKind.COMPOSITE, size=size, parts=parts, floating=floating)
        return self

    def reg_pair(
        self, index: int, low: str, high: str, *, part_size: int = 4, floating: bool = False
    ) -> "ConventionBuilder":
        """A two-register value, least significant register first."""
        return self.split(
            index,
            ArgPart(0, part_size, reg_name=low),
            ArgPart(part_size, part_size, reg_name=high),
            floating=floating,
        )

    def reg(
        self, index: int, register_name: str, *, size: int | None = None, floating: bool = False
    ) -> "ConventionBuilder":
        self._validate(index, size)
        self._validate_float(size, floating)
        if not isinstance(register_name, str) or not register_name.strip():
            raise ConventionError("reg must be a register name")
        self._slot_specs[index] = ArgSlot(index=index, kind=SlotKind.REGISTER, size=size, floating=floating)
        self._register_names[index] = register_name
        return self

    def stack_offset(
        self,
        index: int,
        offset: int,
        *,
        entry_stack_offset: int | None = None,
        size: int | None = None,
        floating: bool = False,
    ) -> "ConventionBuilder":
        self._validate(index, size, entry_stack_offset)
        self._validate_float(size, floating)
        if type(offset) is not int:
            raise ConventionError("stack_offset must be a byte offset")
        self._register_names.pop(index, None)
        self._slot_specs[index] = ArgSlot(
            index=index,
            kind=SlotKind.STACK_OFFSET,
            stack_offset=offset,
            entry_stack_offset=entry_stack_offset,
            size=size,
            floating=floating,
        )
        return self

    def stack_push(
        self,
        index: int,
        position: int,
        *,
        entry_stack_offset: int | None = None,
        size: int | None = None,
        floating: bool = False,
    ) -> "ConventionBuilder":
        """`position` counts from the top of the (non-register) push
        sequence at call time: 0 = the first stack argument (the last one
        pushed, i.e. closest to the call instruction)."""
        self._validate(index, size, entry_stack_offset)
        self._validate_float(size, floating)
        if type(position) is not int or position < 0:
            raise ConventionError("stack_push must be a non-negative position")
        self._register_names.pop(index, None)
        self._slot_specs[index] = ArgSlot(
            index=index,
            kind=SlotKind.STACK_PUSH,
            stack_push_position=position,
            entry_stack_offset=entry_stack_offset,
            size=size,
            floating=floating,
        )
        return self

    def build(self) -> CallingConvention:
        return _CustomConvention(self._name, dict(self._slot_specs), dict(self._register_names))
