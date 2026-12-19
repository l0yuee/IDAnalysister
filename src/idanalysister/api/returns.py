"""Optional direct-return explanations attached to ordinary call reports."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import TYPE_CHECKING

from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.values import Concrete, Symbolic, Unknown, ValueLattice
from idanalysister.interproc.models import FunctionSpec
from idanalysister.interproc.queries import _limit, _specs

if TYPE_CHECKING:
    from idanalysister.api.facade import ParamExtractor, _CallPlan
    from idanalysister.core.evidence import TraceRecorder


@dataclass(frozen=True)
class ReturnPolicy:
    """Opt-in, per-call limits and immutable function-signature snapshot."""

    signatures: Mapping[int, FunctionSpec] | None = None
    max_depth: int = field(default=4, kw_only=True)
    max_functions: int = field(default=128, kw_only=True)
    max_steps: int = field(default=4096, kw_only=True)
    max_paths: int = field(default=64, kw_only=True)

    def __post_init__(self) -> None:
        _limit("max_depth", self.max_depth, 0, 16)
        _limit("max_functions", self.max_functions, 1, 1024)
        _limit("max_steps", self.max_steps, 0, 65536)
        _limit("max_paths", self.max_paths, 1, 4096)
        object.__setattr__(self, "signatures", MappingProxyType(_specs(self.signatures)))

    def explain(self, extractor: ParamExtractor, call_ea: int) -> ReturnTrace:
        """Evaluate one direct invocation, without requiring a later consumer."""
        from idanalysister.api.facade import ParamExtractor, _check_ea
        from idanalysister.interproc.substitution import explain

        if not isinstance(extractor, ParamExtractor):
            raise TypeError("expected a ParamExtractor")
        _check_ea("call_ea", call_ea)
        return explain(extractor, call_ea, self)


@dataclass(frozen=True)
class ReturnStep:
    """One invocation. Bindings and expression are recorded before publication."""

    call_ea: int
    func_ea: int
    arguments: tuple[ValueLattice, ...]
    expression: str
    value: ValueLattice
    depth: int
    is_tail: bool = False
    return_sites: tuple[int, ...] = ()

    def to_dict(self) -> dict:
        from idanalysister.api.reporting import _address, _count, _flag, _text, _value

        return {
            "call_ea": _address(self.call_ea),
            "func_ea": _address(self.func_ea),
            "arguments": [_value(a) for a in self.arguments],
            "expression": _text(self.expression),
            "value": _value(self.value),
            "depth": _count(self.depth),
            "is_tail": _flag(self.is_tail),
            "return_sites": [_address(ea) for ea in self.return_sites],
        }


@dataclass(frozen=True)
class ReturnTrace:
    """Original symbolic answer and the result of bounded substitution."""

    original: Symbolic
    value: Concrete | Unknown
    steps: tuple[ReturnStep, ...] = ()

    @property
    def complete(self) -> bool:
        return isinstance(self.value, Concrete)

    @property
    def truncated(self) -> bool:
        return isinstance(self.value, Unknown) and self.value.reason is UnknownReason.BUDGET_EXCEEDED

    @property
    def failure(self) -> Unknown | None:
        return self.value if isinstance(self.value, Unknown) else None

    def to_dict(self) -> dict:
        from idanalysister.api.reporting import _value

        if type(self.original) is not Symbolic or type(self.value) not in (Concrete, Unknown):
            raise TypeError("invalid return trace values")
        if type(self.steps) is not tuple or any(type(step) is not ReturnStep for step in self.steps):
            raise TypeError("expected a tuple of ReturnStep instances")
        return {
            "original": _value(self.original),
            "value": _value(self.value),
            "steps": [step.to_dict() for step in self.steps],
            "complete": self.complete,
            "truncated": self.truncated,
        }


def resolve_returns(
    extractor: ParamExtractor,
    call_ea: int,
    func_ea: int,
    plan: _CallPlan,
    primary: list[tuple[ValueLattice, TraceRecorder | None]],
) -> tuple[list[tuple[ValueLattice, TraceRecorder | None]], tuple[ReturnTrace | None, ...]]:
    """Refine only verified symbolic arguments before engine comparison."""
    if plan.return_policy is None or not any(type(raw) is Symbolic for raw, _ in primary):
        return primary, (None,) * len(primary)
    from idanalysister.interproc.substitution import refine

    return refine(extractor, call_ea, func_ea, plan, primary)
