"""Explicit, non-variadic scalar layouts for little-endian AAPCS64."""

from __future__ import annotations

from dataclasses import dataclass

from idanalysister.conventions.base import ArgSlot, CallingConvention, SlotKind
from idanalysister.conventions.templates import validate_architecture
from idanalysister.errors import ConventionError

_WIDTHS = {**{f"{prefix}{n}": n // 8 for prefix in "iu" for n in (8, 16, 32, 64)},
           "ptr": 8, "f32": 4, "f64": 8}


@dataclass(frozen=True)
class _Scalars(CallingConvention):
    kinds: tuple[str, ...]
    name = "aapcs64"

    def slots(self, num_args, port):
        validate_architecture(self.name, port)
        if type(num_args) is not int or not 0 <= num_args <= len(self.kinds):
            raise ConventionError("explicit scalar layouts cannot be extended")
        result = []
        used = {True: 0, False: 0}
        offset = 0
        for index, kind in enumerate(self.kinds[:num_args]):
            size = _WIDTHS[kind]
            floating = kind in ("f32", "f64")
            bank = "s" if kind == "f32" else "d" if floating else "x"
            n = used[floating]
            used[floating] += 1
            if n < 8:
                register = port.register_by_name(f"{bank}{n}")
                if register is None or port.register_view(register, size) is None:
                    raise ConventionError(f"unavailable AAPCS64 register {bank}{n}")
                result.append(ArgSlot(index, SlotKind.REGISTER, reg=register, size=size, floating=floating))
            else:
                result.append(ArgSlot(index, SlotKind.STACK_OFFSET, stack_offset=offset,
                                      entry_stack_offset=offset, size=size, floating=floating))
                offset += 8
        return result


def aapcs64_scalars(*kinds: str) -> CallingConvention:
    """Declare ordered i/u8/16/32/64, ptr, f32 or f64 arguments. No variadic or aggregate inference."""
    if len(kinds) > 4096 or any(type(k) is not str or k not in _WIDTHS for k in kinds):
        raise ConventionError("expected at most 4096 explicit AAPCS64 scalar arguments")
    return _Scalars(kinds)
