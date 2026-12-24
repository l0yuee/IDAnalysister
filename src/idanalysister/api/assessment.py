"""Classify the support for an argument without inventing a probability."""

from __future__ import annotations

from enum import StrEnum
from typing import TYPE_CHECKING

from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.values import (
    Concrete,
    MemoryRef,
    MutatedRegion,
    Symbolic,
    Unknown,
    ValueLattice,
    unknown,
)

if TYPE_CHECKING:
    from idanalysister.api.results import ArgumentResult
    from idanalysister.core.evidence import TraceRecorder


class AnalysisMode(StrEnum):
    BALANCED = "balanced"
    STRICT = "strict"
    EXPLORATORY = "exploratory"


class EvidenceLevel(StrEnum):
    PROVEN = "PROVEN"
    ASSUMPTION_BASED = "ASSUMPTION_BASED"
    SYMBOLIC = "SYMBOLIC"
    MULTIPLE = "MULTIPLE"
    PARTIAL = "PARTIAL"
    UNKNOWN = "UNKNOWN"


def _leaf(value: ValueLattice) -> ValueLattice | None:
    for _ in range(65):
        if type(value) is not MemoryRef:
            return value
        value = value.value
    return None


def assess(arg: ArgumentResult) -> EvidenceLevel:
    """Use the processed answer and the raw path coverage together."""
    if arg.has_conflict or len(arg.candidates) > 1:
        return EvidenceLevel.MULTIPLE
    leaf = _leaf(arg.processed_value)
    if isinstance(leaf, (Symbolic, MutatedRegion)):
        return EvidenceLevel.SYMBOLIC
    if type(leaf) is Unknown:
        if leaf.reason is UnknownReason.UNVERIFIED_EVIDENCE and arg.assumptions:
            return EvidenceLevel.ASSUMPTION_BASED
        if arg.candidates or isinstance(_leaf(arg.raw_value), (Concrete, Symbolic, MutatedRegion)):
            return EvidenceLevel.PARTIAL
        return EvidenceLevel.UNKNOWN
    if type(leaf) is not Concrete:
        return EvidenceLevel.UNKNOWN
    raw = _leaf(arg.raw_value)
    if arg.assumptions or arg.source in ("hexrays", "hexrays_fallback"):
        return EvidenceLevel.ASSUMPTION_BASED
    if arg.trace is not None and (leaf.from_memory is not None or type(raw) is Concrete and raw.from_memory is not None):
        return EvidenceLevel.ASSUMPTION_BASED
    if (
        arg.trace is None
        or arg.trace.truncated
        or not arg.is_unique
        or type(raw) is not Concrete
        or arg.source != "raw"
    ):
        return EvidenceLevel.PARTIAL
    return EvidenceLevel.PROVEN


def restrict(value: ValueLattice, recorder: TraceRecorder | None) -> ValueLattice:
    """Gate raw inputs before sibling access and interpreted outputs before publication."""
    if not value.is_known:
        return value
    if recorder is not None:
        leaf = _leaf(value)
        if type(leaf) is Concrete and leaf.from_memory is not None:
            recorder.assume("static_memory_snapshot", recorder.current_ea)
        trace = recorder.finish()
        if trace.is_complete and not trace.truncated and not trace.assumptions and len(trace.candidates) == 1:
            return value
        recorder.record("withheld", detail="strict analysis requires complete, assumption-free evidence")
    return unknown(UnknownReason.UNVERIFIED_EVIDENCE, "strict analysis withheld an unverified value")
