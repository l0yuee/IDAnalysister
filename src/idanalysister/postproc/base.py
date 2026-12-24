"""Post-processor interface + chaining, bound to argument indices via
`typespec.argtype.ArgTypeSpec` (requirement 3.2).

Post-processors perform secondary processing on a raw resolved
`core.values.ValueLattice` — dereferencing a pointer into a C string,
formatting an integer as hex, or applying a user-supplied decryption
routine to a buffer. A chain never raises past `run()`: a failing step logs
and degrades to `Unknown` rather than crashing the whole extraction, and an
already-`Unknown` input short-circuits without running later steps.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.evidence import TraceRecorder, describe
from idanalysister.core.values import ValueLattice, unknown
from idanalysister.errors import WrongThreadError
from idanalysister.logging_ import get_logger

if TYPE_CHECKING:
    from idanalysister.adapters.ida_port import IdaPort

_logger = get_logger("postproc.base")


@dataclass(frozen=True)
class CallContext:
    """One actual argument and its siblings, captured before any processing."""

    call_ea: int
    func_ea: int
    index: int
    raw_values: tuple[ValueLattice, ...]
    raw_assumptions: tuple[tuple[str, ...], ...] = field(default=(), kw_only=True, repr=False)

    def argument(self, index: int) -> ValueLattice:
        if type(index) is int and 0 <= index < len(self.raw_values):
            return self.raw_values[index]
        return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "missing sibling argument")


class PostProcessor(ABC):
    name: str = "postprocessor"

    @abstractmethod
    def process(self, value: ValueLattice, port: "IdaPort") -> ValueLattice:
        """Transform `value`. Should prefer returning `Unknown` over
        raising on failure — `PostProcessorChain.run` wraps this
        defensively regardless, as a second safety net."""

    def __repr__(self) -> str:  # pragma: no cover - cosmetic
        return f"<PostProcessor {self.name}>"


class ContextProcessor(PostProcessor):
    """Opt into access to sibling raw values without changing legacy process()."""

    def process(self, value: ValueLattice, port: IdaPort) -> ValueLattice:
        return self.process_context(value, port, None, None)

    @abstractmethod
    def process_context(
        self, value: ValueLattice, port: IdaPort, context: CallContext | None, recorder: TraceRecorder | None
    ) -> ValueLattice:
        """Context and recorder are optional for standalone chains."""


class PostProcessorChain:
    def __init__(self, steps: list[PostProcessor] | None = None):
        self.steps: list[PostProcessor] = list(steps) if steps else []

    def run(
        self,
        value: ValueLattice,
        port: IdaPort,
        *,
        recorder: TraceRecorder | None = None,
        context: CallContext | None = None,
    ) -> ValueLattice:
        current = value
        for step in self.steps:
            if not current.is_known:
                return current
            before = current
            try:
                if isinstance(step, ContextProcessor):
                    current = step.process_context(current, port, context, recorder)
                else:
                    current = step.process(current, port)
                if not isinstance(current, ValueLattice):
                    raise TypeError(f"expected ValueLattice, got {type(current).__name__}")
            except WrongThreadError:
                raise
            except Exception:
                name = type(step).__name__
                _logger.exception("Post-processor %s failed", name)
                current = unknown(UnknownReason.INTERNAL_ERROR, detail=f"post-processor {name} failed")
            if recorder:
                from idanalysister.postproc.builtins import (
                    CStringDeref, HexFormat, IntCast, StructFieldDeref, WideStringDeref, record_static_read,
                )
                from idanalysister.postproc.typed import Interpret

                if type(step) not in (Interpret, CStringDeref, WideStringDeref, StructFieldDeref, IntCast, HexFormat):
                    recorder.assume("custom_processor")
                record_static_read(recorder, step, before, current)
                recorder.record("postprocess", detail=f"{type(step).__name__} -> {describe(current)}")
        return current

    def __bool__(self) -> bool:
        return bool(self.steps)
