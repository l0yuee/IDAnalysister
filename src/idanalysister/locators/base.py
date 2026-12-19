"""The extension mechanism: `Locator` interface + `LocatorRegistry`.

Every argument-passing / value-producing instruction form (register moves,
pushes, memory dereferences, `cmov`, `xchg`, ...) is a `Locator`. The
resolver core (`core.engine_backward.BackwardResolver`,
`core.engine_forward.ForwardSymbolicEngine`) never special-cases a mnemonic
— it asks a `LocatorRegistry` "which locator matches this instruction?" and
delegates. Adding support for a new form never requires touching resolver
code: write one `Locator` subclass and register it (see
`locators.extension_points` for a worked example).
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import Enum, auto
from typing import TYPE_CHECKING, Callable

from idanalysister.core.insn_model import Instruction, Operand
from idanalysister.core.values import ValueLattice

if TYPE_CHECKING:
    from idanalysister.adapters.ida_port import IdaPort
    from idanalysister.core.insn_cache import InstructionCache
    from idanalysister.core.state import AbstractState


class ResolutionContext:
    """Everything a `Locator.extract` needs beyond the instruction itself.

    Rather than a data-only "defer to this register" signal, locators call
    back into the active resolver directly through `resolve_register` /
    `resolve_memory` / `dereference` — this lets a locator perform genuinely
    multi-step resolution (e.g. "chase the base register, add the
    displacement, then read whatever most recently wrote there" for
    register-indirect addressing) without the resolver core having to
    understand any particular instruction shape. All three callbacks share
    the resolver's step/recursion budget, so a chain of locators calling
    back in cannot run unbounded.

    `resolve_register(reg, before_ea, size=0)` is the value `reg` holds just
    before `before_ea`. Pass the operand's `size` in bytes whenever there is
    one: `cx` and `ecx` share a register number, and only the size says that
    the instruction reads 16 bits. `locators._common.read_operand` does this
    for any operand kind.

    `resolve_memory(base_reg, disp, before_ea, size)` is the workhorse for
    every memory-indirect form (global, stack, register-indirect
    struct/array access): it searches backward for the nearest prior write
    to the same effective location — stack- and frame-pointer-relative
    displacements are converted to one frame offset, a base register with a
    known value to an absolute address, and anything else is matched by
    literal `(base_reg, disp)` identity for as long as the register is not
    reassigned — and only falls back to reading
    the IDB's static byte content when no such local write is found. Pass
    `base_reg=None` for an absolute address (a plain global). `dereference`
    is the lower-level primitive `resolve_memory` falls back to; locators
    that specifically want the raw static content, bypassing local-write
    shadowing, may call it directly.
    """

    def __init__(
        self,
        port: "IdaPort",
        cache: "InstructionCache",
        func_ea: int | None,
        resolve_register: Callable[..., ValueLattice],
        resolve_memory: Callable[[int | None, int, int, int], ValueLattice],
        dereference: Callable[[int, int], ValueLattice],
        choose: Callable[[str, int, tuple[int, ...]], int | None] | None = None,
        vector_lane_size: int | None = None,
    ):
        self.port = port
        self.cache = cache
        self.func_ea = func_ea
        self.resolve_register = resolve_register
        self.resolve_memory = resolve_memory
        self.dereference = dereference
        # Optional alternative exploration. None means use the ordinary
        # conservative result even when tracing is enabled.
        self.choose = choose
        # A scalar read through a full vector copy need only recover the
        # requested low bytes. None means no vector lane was requested.
        self.vector_lane_size = vector_lane_size


class OutcomeKind(Enum):
    VALUE = auto()
    NOT_APPLICABLE = auto()


@dataclass(frozen=True)
class LocatorOutcome:
    kind: OutcomeKind
    value: ValueLattice | None = None

    @classmethod
    def resolved(cls, value: ValueLattice) -> "LocatorOutcome":
        return cls(kind=OutcomeKind.VALUE, value=value)

    @classmethod
    def not_applicable(cls) -> "LocatorOutcome":
        return cls(kind=OutcomeKind.NOT_APPLICABLE)

    @property
    def is_resolved(self) -> bool:
        return self.kind is OutcomeKind.VALUE


class Locator(ABC):
    """One argument-passing / value-producing instruction form."""

    name: str = "locator"

    @abstractmethod
    def matches(self, instr: Instruction) -> bool:
        """Whether this locator knows how to interpret `instr` as a
        definition of its (single) destination operand."""

    @abstractmethod
    def extract(self, instr: Instruction, dest_operand: int, ctx: ResolutionContext) -> LocatorOutcome:
        """Interpret `instr` as the backward walk's candidate definition of
        operand `dest_operand` (the resolver has already confirmed this
        operand is register/memory-matched and written by `instr` — most
        locators can ignore `dest_operand` since their instruction shape
        only ever writes operand 0, but it disambiguates instructions with
        more than one written operand, e.g. `xchg`). May recurse via `ctx`.
        Must not raise — callers wrap this defensively, but a well-behaved
        locator returns `LocatorOutcome.not_applicable()` for shapes it
        cannot handle rather than guessing."""

    def copied_value(
        self, instr: Instruction, read: Callable[[Operand], ValueLattice]
    ) -> ValueLattice | None:
        """For an instruction that only *moves* a value (`mov`, `movzx`,
        `push`): what its destination receives, with `read(operand)` giving
        the value of any source operand. `None` (the default) for one that
        computes something.

        The engines cannot tell the two apart from operand flags — `bsf
        ecx, [ebp-8]` writes and reads exactly like `mov ecx, [ebp-8]` — so
        `core.engine_forward` only carries a value into or out of memory
        when the matching locator says so here, and `core.frame_model` uses
        it to recognize `mov ebp, esp`."""
        return None

    def apply_forward(self, instr: Instruction, state: "AbstractState") -> "AbstractState":
        """Forward abstract-interpretation transfer function, used by
        `core.engine_forward.ForwardSymbolicEngine` for register-only
        instructions (memory loads/stores are handled centrally by the
        engine itself through `copied_value`, mirroring
        `core.engine_backward`'s address normalization). Read and write
        registers with their operand's `dtype_size`, or a 16-bit move looks
        like a 32-bit one. Default: conservatively invalidate every written
        register operand to `Unknown` — safe for any locator that only
        implements backward `extract`, since leaving a stale tracked value
        in place would be actively wrong. Locators with precise forward
        semantics (mov/lea/add/sub with an immediate, movzx/movsx, cmov)
        override this to propagate instead of losing the value."""
        from idanalysister.core.insn_model import OperandKind

        for op in instr.operands:
            if op.kind is OperandKind.REG and instr.is_written(op.number):
                state.invalidate_register(op.reg)
        return state

    def __repr__(self) -> str:  # pragma: no cover - cosmetic
        return f"<Locator {self.name}>"


class LocatorRegistry:
    """Ordered, priority-sorted dispatch table for `Locator`s.

    Owned per analysis session (`api.facade.ParamExtractor`) rather than as
    global mutable state, so different sessions can carry different
    extensions without interfering with each other.
    """

    def __init__(self):
        self._locators: list[tuple[int, Locator]] = []  # (priority, locator)
        # Cached frame models depend on which instructions the registry
        # recognizes as copying or computing a stack address.
        self.generation = 0

    def register(self, locator: Locator, priority: int = 0) -> None:
        # Publish the list only after sorting succeeds. A bad extension
        # priority must not change dispatch without advancing generation.
        self._locators = sorted(
            (*self._locators, (priority, locator)), key=lambda entry: entry[0], reverse=True
        )
        self.generation += 1

    def match(self, instr: Instruction) -> Locator | None:
        for _priority, locator in self._locators:
            try:
                if locator.matches(instr):
                    return locator
            except Exception:
                continue
        return None

    def all(self) -> tuple[Locator, ...]:
        return tuple(locator for _priority, locator in self._locators)


_builtin_types: tuple[type[Locator], ...] = ()


def is_builtin_locator(locator: Locator) -> bool:
    """Trust only exact built-in classes, even when extensions reuse their names."""
    if not _builtin_types:
        # A session can start from an entirely user-provided registry.
        default_registry()
    return any(type(locator) is cls for cls in _builtin_types)


def default_registry() -> LocatorRegistry:
    """A `LocatorRegistry` pre-populated with every built-in locator."""
    global _builtin_types
    from idanalysister.locators import (
        aarch64_locators,
        arithmetic_locators,
        call_return_locators,
        immediate_locators,
        memory_locators,
        register_locators,
        scalar_locators,
        stack_locators,
        vector_locators,
    )

    registry = LocatorRegistry()
    for module in (
        aarch64_locators,
        register_locators,
        immediate_locators,
        memory_locators,
        stack_locators,
        call_return_locators,
        arithmetic_locators,
        scalar_locators,
        vector_locators,
    ):
        module.register_builtins(registry)
    # Keep only class identities. Registering additional locators on this
    # dispatch table later cannot alter the classification of any session.
    if not _builtin_types:
        _builtin_types = tuple(type(locator) for locator in registry.all())
    return registry
