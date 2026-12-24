"""The value lattice used throughout the framework.

Every resolution result — a call-site argument, an intra-function forward
query, a dereferenced memory read — is one of these four shapes. Downstream
code (post-processors, merge logic, the public API) pattern-matches on type
instead of guessing what a bare `None` meant, and every "could not resolve"
outcome carries an explicit reason (see `core.diagnostics.UnknownReason`).
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from enum import Enum, auto
from typing import Any

from idanalysister.core.diagnostics import UnknownReason


class ValueKind(Enum):
    """A coarse hint about what a `Concrete.value` represents, used by
    post-processors and formatting — not a full type system."""

    INT = auto()
    POINTER = auto()
    STRING = auto()
    BYTES = auto()
    UNKNOWN_KIND = auto()
    FLOAT = auto()
    AGGREGATE = auto()


class ValueLattice:
    """Base class for the value lattice: `Unknown`, `Concrete`, `MemoryRef`,
    `Symbolic`, `MutatedRegion`. Never instantiated directly."""

    __slots__ = ()

    @property
    def is_known(self) -> bool:
        return not isinstance(self, Unknown)


@dataclass(frozen=True)
class Unknown(ValueLattice):
    """The value could not be statically determined. `reason` is always
    present so failures are auditable rather than a silent black box."""

    reason: UnknownReason
    detail: str = ""

    def __repr__(self) -> str:  # pragma: no cover - cosmetic
        suffix = f": {self.detail}" if self.detail else ""
        return f"Unknown({self.reason.name}{suffix})"


@dataclass(frozen=True)
class Concrete(ValueLattice):
    """A fully resolved compile-time value: an immediate, a folded
    arithmetic result, or the content read from memory."""

    value: Any
    kind: ValueKind = ValueKind.INT
    #: If the value was *computed* from something read at run time (`mov
    #: eax, [g]; add eax, 4`): the address `g`. It is then only right as
    #: long as the memory still holds what the database has for it, exactly
    #: like a `MemoryRef`. Set by `core.bitslice.computed`; two values are
    #: equal whatever this says.
    from_memory: int | None = field(default=None, init=False, compare=False)
    #: Other distinct reads in the same expression or incoming paths.
    #: Keep the original first-address attribute and value equality stable.
    memory_origins: tuple[int, ...] = field(default=(), init=False, compare=False)

    def __repr__(self) -> str:  # pragma: no cover - cosmetic
        source = "" if self.from_memory is None else f", from_memory={self.from_memory:#x}"
        if self.memory_origins:
            source += f", memory_origins={self.memory_origins!r}"
        return f"Concrete({self.value!r}, {self.kind.name}{source})"


@dataclass(frozen=True)
class MemoryRef(ValueLattice):
    """A resolved memory dereference. `addr` is where the value was read
    from; `value` is what was found there (usually `Concrete`, but `Unknown`
    if the read failed). Both are retained — if `value` is itself a pointer
    (e.g. to a string), post-processors can dereference it further without
    the original address having been discarded.

    `is_known` follows `value`: knowing where an argument was read from is
    not the same as knowing the argument."""

    addr: int
    value: ValueLattice

    @property
    def is_known(self) -> bool:
        return self.value.is_known

    def __repr__(self) -> str:  # pragma: no cover - cosmetic
        return f"MemoryRef(addr={self.addr:#x}, value={self.value!r})"


@dataclass(frozen=True)
class Symbolic(ValueLattice):
    """A value that is provably tracked through data flow but not reducible
    to a compile-time constant, e.g. ``"arg0"`` (the incoming value of
    argument 0, unmodified so far) or ``"ret(0x4010a0)"`` (the return value
    of a specific call site)."""

    expr: str

    def __repr__(self) -> str:  # pragma: no cover - cosmetic
        return f"Symbolic({self.expr!r})"


@dataclass(frozen=True)
class ArgumentValue(Symbolic):
    """Internal, width-aware provenance for a single forward argument.

    The source chain identifies the transformations without interpreting
    display text. Sizes are in bytes. Only stored register views have a
    non-zero bit_offset (e.g. a copy in AH). The expression itself always
    describes the unshifted scalar.
    """

    arg_index: int
    original_size: int
    size: int
    bit_offset: int = 0
    source: ArgumentValue | None = None
    operation: str = "entry"
    operand: int = 0
    depth: int = 0

    @classmethod
    def seed(cls, arg_index: int, size: int) -> ArgumentValue:
        if type(arg_index) is not int or arg_index < 0 or type(size) is not int or size <= 0:
            raise ValueError("expected a non-negative argument index and positive width")
        return cls(f"arg{arg_index}", arg_index, size, size)

    @property
    def is_original(self) -> bool:
        return self.source is None

    def at(self, bit_offset: int) -> ArgumentValue:
        return self if self.bit_offset == bit_offset else replace(self, bit_offset=bit_offset)

    def derive(self, operation: str, size: int, expr: str, operand: int = 0) -> ValueLattice:
        # Bound both display growth and recursive equality comparisons even
        # along a long, straight-line chain of alternating transformations.
        if self.depth >= 24:
            return Unknown(UnknownReason.BUDGET_EXCEEDED, "argument expression depth limit")
        return ArgumentValue(
            expr,
            self.arg_index,
            self.original_size,
            size,
            source=self.at(0),
            operation=operation,
            operand=operand,
            depth=self.depth + 1,
        )


@dataclass(frozen=True)
class SplitRegister(ValueLattice):
    """Two known byte views. This internal container is never a scalar read."""

    low: ArgumentValue
    high: ArgumentValue


def argument_views(value: ValueLattice | None) -> tuple[ArgumentValue, ...]:
    if isinstance(value, SplitRegister):
        return value.low, value.high
    return (value,) if isinstance(value, ArgumentValue) else ()


@dataclass(frozen=True)
class MutatedRegion(ValueLattice):
    """Memory relative to a symbolic base pointer was written through a
    non-constant offset/index (typically inside a loop, e.g. a decryption
    loop indexed by a counter). Distinct from `Unknown`: the *pointer* that
    identifies this region may still be fully known even though its
    contents are not tracked precisely. Decrypting/interpreting the content
    is the documented job of a user-supplied post-processor, not the
    generic engine."""

    base_expr: str
    via: str = ""

    def __repr__(self) -> str:  # pragma: no cover - cosmetic
        return f"MutatedRegion(base={self.base_expr!r}, via={self.via!r})"


def unknown(reason: UnknownReason, detail: str = "") -> Unknown:
    """Convenience constructor mirroring the common call pattern."""
    return Unknown(reason=reason, detail=detail)
