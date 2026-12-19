"""Built-in calling-convention templates.

Each is a small declarative `RegisterThenStackConvention`: a fixed list of
register names for the first N arguments, then either a `push` sequence
(cdecl/stdcall/fastcall/thiscall on x86) or a fixed stack-pointer offset per
remaining argument (`[rsp+K]` on x86-64 and `[sp+K]` on AArch64).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from idanalysister.conventions.base import ArgSlot, CallingConvention, EntrySlot, SlotKind
from idanalysister.core.architecture import architecture_name, stack_return_size
from idanalysister.errors import ConventionError

if TYPE_CHECKING:
    from idanalysister.adapters.ida_port import IdaPort


@dataclass(frozen=True)
class RegisterThenStackConvention(CallingConvention):
    name: str
    register_names: tuple[str, ...] = ()
    stack_mode: str = "push"  # "push" or "offset"
    #: For stack_mode == "offset": byte offset of the *first* stack
    #: argument relative to the stack pointer at call time (e.g. 0x20 for
    #: the Microsoft x64 ABI's shadow space).
    stack_base_offset: int = 0
    #: For stack_mode == "offset": byte increment per stack argument.
    stack_arg_size: int = 4
    #: Whether an argument uses up the register at its own position even if
    #: it is passed elsewhere: on Windows x64, the argument after a `double`
    #: in xmm0 is in rdx. Otherwise it is in the first register still free.
    positional: bool = False

    def slots(self, num_args: int, port: "IdaPort") -> list[ArgSlot]:
        validate_architecture(self.name, port)
        result: list[ArgSlot] = []
        for index in range(num_args):
            if index < len(self.register_names):
                reg = port.register_by_name(self.register_names[index])
                result.append(ArgSlot(index=index, kind=SlotKind.REGISTER, reg=reg))
                continue
            stack_index = index - len(self.register_names)
            if self.stack_mode == "push":
                result.append(
                    ArgSlot(index=index, kind=SlotKind.STACK_PUSH, stack_push_position=stack_index)
                )
            else:
                offset = self.stack_base_offset + stack_index * self.stack_arg_size
                result.append(ArgSlot(index=index, kind=SlotKind.STACK_OFFSET, stack_offset=offset))
        return result

    def entry_slots(self, num_args: int, port: "IdaPort") -> list[EntrySlot | None]:
        entries = super().entry_slots(num_args, port)
        if self.stack_arg_size != port.pointer_size():
            return [None] * num_args
        return entries

    def _entry_stack_offset(self, slot: ArgSlot, port: "IdaPort") -> int | None:
        """A near x86 call pushes the return address. AArch64 stores it in LR.

        Explicit argument-area offsets already account for any shadow space.
        An inferred layout pointing into that space is unsafe to seed.
        """
        word = port.pointer_size()
        if word != self.stack_arg_size:
            return None
        if slot.kind is SlotKind.STACK_PUSH:
            position = slot.stack_push_position
            if self.stack_mode == "push" and type(position) is int and position >= 0:
                return word * (1 + position)
        elif slot.kind is SlotKind.STACK_OFFSET:
            offset = slot.stack_offset
            if type(offset) is int and offset >= self.stack_base_offset:
                return stack_return_size(port) + offset
        return None

    def slots_after(self, known: list[ArgSlot], num_args: int, port: "IdaPort") -> list[ArgSlot] | None:
        """Slots for the arguments from `len(known)` up to `num_args`, each
        of pointer size, given where the ones before them are. `None` if
        `known` isn't a list this convention would produce."""
        validate_architecture(self.name, port)
        size = port.pointer_size()
        registers = [port.register_by_name(name) for name in self.register_names]
        taken = []
        next_offset = self.stack_base_offset
        for index, slot in enumerate(known):
            if slot.kind is SlotKind.COMPOSITE:
                return None  # No template can place the next argument with certainty.
            if slot.index != index or (slot.size is not None and (type(slot.size) is not int or slot.size <= 0)):
                return None
            if slot.kind is SlotKind.REGISTER:
                if slot.reg is None or (self.positional and index >= len(registers)):
                    return None
                # An argument in cl has used up ecx. The x64 conventions
                # can also pass arguments in a separate floating-point bank.
                view = port.register_view(slot.reg, slot.size or 0)
                reg = view.parent if view is not None else slot.reg
                if reg in registers:
                    taken.append((index, reg))
                elif self.stack_mode == "push":
                    return None
                continue
            if self.positional and index < len(registers):
                return None
            if slot.kind is SlotKind.STACK_PUSH:
                if self.stack_mode != "push" or slot.stack_push_position is None:
                    return None
                offset = slot.stack_push_position * size
            else:
                offset = slot.stack_offset
            if type(offset) is not int or offset < next_offset:
                return None
            width = slot.size or size
            next_offset = offset + (width + size - 1) // size * size
        if self.positional:
            if any(registers[index : index + 1] != [reg] for index, reg in taken):
                return None
            free = dict(enumerate(registers))
        else:
            if [reg for _index, reg in taken] != registers[: len(taken)]:
                return None
            free = {len(known) + offset: reg for offset, reg in enumerate(registers[len(taken) :])}
        result: list[ArgSlot] = []
        for index in range(len(known), num_args):
            if index in free:
                result.append(ArgSlot(index=index, kind=SlotKind.REGISTER, reg=free[index]))
            else:
                result.append(ArgSlot(index=index, kind=SlotKind.STACK_OFFSET, stack_offset=next_offset))
                next_offset += size
        return result


#: All arguments pushed right-to-left; caller cleans the stack.
CDECL = RegisterThenStackConvention(name="cdecl", register_names=(), stack_mode="push")

#: All arguments pushed right-to-left; callee cleans the stack. Identical to
#: cdecl at the call site and at the callee's entry.
STDCALL = RegisterThenStackConvention(name="stdcall", register_names=(), stack_mode="push")

#: MSVC `__fastcall`: first two integer/pointer args in ecx, edx; rest pushed.
FASTCALL = RegisterThenStackConvention(name="fastcall", register_names=("ecx", "edx"), stack_mode="push")

#: MSVC `__thiscall`: `this` in ecx; rest pushed.
THISCALL = RegisterThenStackConvention(name="thiscall", register_names=("ecx",), stack_mode="push")

#: Microsoft x64 ABI: first four integer/pointer args in rcx, rdx, r8, r9;
#: remaining args at [rsp+0x20], [rsp+0x28], ... (past the 0x20-byte shadow
#: space the caller reserves for the first four).
MS_X64 = RegisterThenStackConvention(
    name="ms_x64",
    register_names=("rcx", "rdx", "r8", "r9"),
    stack_mode="offset",
    stack_base_offset=0x20,
    stack_arg_size=8,
    positional=True,
)

#: System V AMD64 ABI (Linux/macOS): first six integer/pointer args in rdi,
#: rsi, rdx, rcx, r8, r9; remaining args at [rsp+0], [rsp+8], ...
SYSV_X64 = RegisterThenStackConvention(
    name="sysv_x64",
    register_names=("rdi", "rsi", "rdx", "rcx", "r8", "r9"),
    stack_mode="offset",
    stack_base_offset=0x0,
    stack_arg_size=8,
)

#: AAPCS64 scalar integer and pointer layout. BL writes LR without pushing.
AAPCS64 = RegisterThenStackConvention(
    name="aapcs64",
    register_names=tuple(f"x{i}" for i in range(8)),
    stack_mode="offset",
    stack_arg_size=8,
)

BUILTIN_TEMPLATES: dict[str, CallingConvention] = {
    "aapcs64": AAPCS64,
    "cdecl": CDECL,
    "stdcall": STDCALL,
    "fastcall": FASTCALL,
    "thiscall": THISCALL,
    "ms_x64": MS_X64,
    "sysv_x64": SYSV_X64,
}


def validate_architecture(name: str, port: "IdaPort") -> None:
    """Keep built-in ABI families separate even when register numbers overlap."""
    if name not in BUILTIN_TEMPLATES:
        return
    arch = architecture_name(port)
    if name == "aapcs64":
        if arch != "aarch64" or port.pointer_size() != 8:
            raise ConventionError("aapcs64 requires a 64-bit AArch64 database")
    elif arch not in ("x86", "x86_64"):
        raise ConventionError(f"{name} requires an x86 or x64 database")


def by_name(name: str) -> CallingConvention:
    try:
        return BUILTIN_TEMPLATES[name]
    except KeyError as exc:
        raise KeyError(
            f"Unknown calling convention template {name!r}; available: {sorted(BUILTIN_TEMPLATES)}"
        ) from exc
