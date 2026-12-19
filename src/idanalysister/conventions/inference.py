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

from idanalysister.conventions.base import ArgSlot, CallingConvention, SlotKind
from idanalysister.conventions.templates import BUILTIN_TEMPLATES, RegisterThenStackConvention

if TYPE_CHECKING:
    from idanalysister.adapters.ida_port import IdaPort
    from idanalysister.core.ida_types import FunctionPrototype


class PrototypeConvention(CallingConvention):
    """A `CallingConvention` built once from a `FunctionPrototype`'s
    already-resolved argument locations.

    Note: `ArgLocation.stack_offset` (from `argloc_t.stkoff()`) is IDA's
    callee-frame-relative stack offset, used here directly as the
    caller-side offset from the stack pointer at call time. These usually
    coincide but are not guaranteed identical in every ABI edge case; this
    is a documented best-effort approximation rather than a fully general
    frame translation.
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

    def slots(self, num_args: int, port: "IdaPort") -> list[ArgSlot]:
        by_index = {loc.index: loc for loc in self._prototype.arg_locations}
        declared: list[ArgSlot] = []
        for index in range(self.arg_count):
            loc = by_index.get(index)
            if loc is None:
                # Split over several registers or stack slots. An unresolved
                # register slot makes it `Unknown` rather than a guess.
                declared.append(_nowhere(index))
            elif loc.is_register:
                declared.append(ArgSlot(index=index, kind=SlotKind.REGISTER, reg=loc.reg, size=loc.size))
            else:
                declared.append(
                    ArgSlot(index=index, kind=SlotKind.STACK_OFFSET, stack_offset=loc.stack_offset, size=loc.size)
                )
        if num_args <= len(declared):
            return declared[:num_args]
        # More arguments than the prototype has: the variable part of a
        # `printf`, or IDA guessed the prototype and saw fewer than the
        # caller knows of. They go where the function's convention puts the
        # next ones.
        template = self._template(port)
        further = None if template is None else template.slots_after(declared, num_args, port)
        return declared + (further or [_nowhere(index) for index in range(len(declared), num_args)])

    def _template(self, port: "IdaPort") -> RegisterThenStackConvention | None:
        # `calling_convention` tells the 32-bit ones apart. The 64-bit ABI
        # follows from the file type instead.
        name = self._prototype.calling_convention if port.pointer_size() == 4 else port.default_convention()
        template = BUILTIN_TEMPLATES.get(name) if name is not None else None
        return template if isinstance(template, RegisterThenStackConvention) else None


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
