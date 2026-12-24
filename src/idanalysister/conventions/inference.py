"""Calling-convention inference from a recognized IDA prototype.

If IDA already knows a function's prototype (`ida_typeinf.tinfo_t`), its
per-argument `argloc_t` locations are authoritative for that specific
function — this turns that into a `CallingConvention` directly, skipping
template guessing entirely and correctly handling mixed register+stack
conventions with no extra code, per the requirement's "if IDA has already
recognized a function prototype, automatically infer the calling
convention" clause.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from idanalysister.conventions.base import ArgSlot, CallingConvention, EntrySlot, SlotKind
from idanalysister.conventions.templates import BUILTIN_TEMPLATES, RegisterThenStackConvention, validate_architecture

if TYPE_CHECKING:
    from idanalysister.adapters.ida_port import IdaPort
    from idanalysister.core.ida_types import FunctionPrototype


class PrototypeConvention(CallingConvention):
    """A `CallingConvention` built once from a `FunctionPrototype`'s
    already-resolved argument locations.

    For ordinary x86 near calls, `ArgLocation.stack_offset` is measured
    from the argument area. The matching template translates that to the
    callee's entry stack pointer. Unknown conventions still expose the
    caller's locations but do not assert an entry stack layout.
    """

    def __init__(self, prototype: "FunctionPrototype"):
        self.name = f"inferred:{prototype.calling_convention}"
        self._prototype = prototype

    @property
    def arg_count(self) -> int:
        return self._prototype.arg_count

    @property
    def guessed(self) -> bool:
        return self._prototype.guessed

    @property
    def prototype(self) -> FunctionPrototype:
        """The complete declaration, including the return layout."""
        return self._prototype

    def slots(self, num_args: int, port: "IdaPort") -> list[ArgSlot]:
        validate_architecture(self._prototype.calling_convention, port)
        by_index = {}
        for loc in self._prototype.arg_locations:
            if type(loc.index) is int:
                # A repeated index can represent a split argument. Choosing
                # either piece would incorrectly label it as the whole.
                by_index[loc.index] = None if loc.index in by_index else loc
        declared: list[ArgSlot] = []
        for index in range(self.arg_count):
            loc = by_index.get(index)
            if loc is None:
                # No supported, unambiguous layout for this parameter.
                declared.append(_nowhere(index))
            elif loc.parts:
                declared.append(
                    ArgSlot(index, SlotKind.COMPOSITE, size=loc.size, parts=loc.parts, floating=loc.floating)
                )
            elif loc.is_register:
                declared.append(
                    ArgSlot(index, SlotKind.REGISTER, reg=loc.reg, size=loc.size, floating=loc.floating)
                )
            else:
                declared.append(
                    ArgSlot(
                        index,
                        SlotKind.STACK_OFFSET,
                        stack_offset=loc.stack_offset,
                        size=loc.size,
                        floating=loc.floating,
                    )
                )
        if num_args <= len(declared):
            return declared[:num_args]
        if self._prototype.calling_convention == "aapcs64" and self._prototype.is_variadic:
            # The platform may assign unnamed arguments to different
            # banks or stack slots. A plain integer extension is unsafe.
            return declared + [_nowhere(i) for i in range(len(declared), num_args)]
        # More arguments than the prototype has: the variable part of a
        # `printf`, or IDA guessed the prototype and saw fewer than the
        # caller knows of. They go where the function's convention puts the
        # next ones.
        template = self._template(port)
        if not declared and template is not None:
            # Use the ABI's normal push/register layout. Keep this wrapper
            # so callers can still see that the declaration was extended.
            return template.slots(num_args, port)
        further = None if template is None else template.slots_after(declared, num_args, port)
        return declared + (further or [_nowhere(index) for index in range(len(declared), num_args)])

    def entry_slots(self, num_args: int, port: "IdaPort") -> list[EntrySlot | None]:
        # A caller requesting only a prefix must still see conflicts with
        # later parameters of the declared prototype.
        count = max(num_args, self.arg_count) if type(num_args) is int and num_args >= 0 else num_args
        return super().entry_slots(count, port)[:num_args]

    def _entry_stack_offset(self, slot: ArgSlot, port: "IdaPort") -> int | None:
        template = self._template(port)
        return None if template is None else template._entry_stack_offset(slot, port)

    def _template(self, port: "IdaPort") -> RegisterThenStackConvention | None:
        # `calling_convention` tells the 32-bit ones apart. The 64-bit ABI
        # follows from the file type instead.
        name = self._prototype.calling_convention
        if name not in BUILTIN_TEMPLATES:
            return None
        if port.pointer_size() == 8 and name not in ("ms_x64", "sysv_x64", "aapcs64"):
            name = port.default_convention()
        template = BUILTIN_TEMPLATES.get(name) if name is not None else None
        if isinstance(template, RegisterThenStackConvention) and template.stack_arg_size == port.pointer_size():
            return template
        return None


def _nowhere(index: int) -> ArgSlot:
    return ArgSlot(index=index, kind=SlotKind.REGISTER, reg=None)


def infer(func_ea: int, port: "IdaPort") -> PrototypeConvention | None:
    """Build a `CallingConvention` from IDA's own recognized prototype for
    `func_ea`, or `None` if IDA has no prototype (caller should fall back
    to a built-in template). A prototype without arguments is still a
    prototype: its `arg_count` is 0."""
    prototype = port.get_prototype(func_ea)
    if prototype is None:
        return None
    return PrototypeConvention(prototype)
