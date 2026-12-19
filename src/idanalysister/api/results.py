"""Public result dataclasses returned by `api.facade.ParamExtractor`."""

from __future__ import annotations

from dataclasses import dataclass
from os import PathLike

from idanalysister.conventions.base import EntrySlot
from idanalysister.core.evidence import ArgumentTrace, Candidate, EvidenceStep
from idanalysister.core.tracking import ArgumentAccess, TrackedLocation
from idanalysister.core.values import Unknown, ValueLattice


class _JsonResult:
    def to_dict(self) -> dict:
        from idanalysister.api.reporting import to_dict

        return to_dict(self)

    def to_json(self, *, indent: int | None = 2) -> str:
        from idanalysister.api.reporting import to_json

        return to_json(self, indent=indent)

    def export_json(self, path: str | PathLike[str], *, indent: int | None = 2) -> None:
        from idanalysister.api.reporting import export_json

        export_json(self, path, indent=indent)


@dataclass(frozen=True)
class ArgumentTrackingResult(_JsonResult):
    """Facts at the target, plus observations on paths leading to it.

    A failed walk publishes no partial facts. A successful walk may have
    lost the value in the entry location yet still know of other copies.
    """

    func_ea: int
    arg_index: int
    target_ea: int
    entry: EntrySlot | None
    value: ValueLattice
    live_locations: tuple[TrackedLocation, ...] = ()
    derived_values: tuple[TrackedLocation, ...] = ()
    definitions: tuple[ArgumentAccess, ...] = ()
    uses: tuple[ArgumentAccess, ...] = ()
    last_uses: tuple[int, ...] = ()
    last_use: int | None = None
    failure: Unknown | None = None
    stack_complete: bool = False


@dataclass(frozen=True)
class ArgumentResult(_JsonResult):
    index: int
    #: The value as directly resolved by the backward/forward engine,
    #: before any post-processing (still fully dereferenced per the "never
    #: return a bare address" requirement — this is not "raw bytes", it's
    #: "raw *before user-declared type interpretation*").
    raw_value: ValueLattice
    #: `raw_value` after running the `ArgTypeSpec`-bound post-processor
    #: chain, if one was declared for this index; identical to `raw_value`
    #: otherwise.
    processed_value: ValueLattice
    label: str | None = None
    #: Which engine ultimately produced `raw_value`: `"raw"` (the default
    #: instruction-level backward resolver) or `"hexrays_fallback"` (the
    #: optional Hex-Rays cross-check, only ever used when the raw walk
    #: itself returned `Unknown` and `ParamExtractor(use_hexrays_fallback=True)`
    #: — see `adapters.hexrays_backend`). Never silently blended: a caller
    #: can always tell which engine is responsible for a given value.
    source: str = "raw"
    #: Optional evidence from the original raw pass, even if a later
    #: decompiler fallback or post-processor supplied a different answer.
    trace: ArgumentTrace | None = None

    @property
    def evidence(self) -> tuple[EvidenceStep, ...]:
        return self.trace.evidence if self.trace else ()

    @property
    def path_evidence(self) -> tuple[EvidenceStep, ...]:
        """Control-flow choices and outcomes, in exploration order."""
        kinds = {"merge", "conditional_move", "path", "alternative", "loop", "incomplete_cfg", "limit"}
        return tuple(event for event in self.evidence if event.kind in kinds)

    @property
    def assumptions(self) -> tuple[str, ...]:
        return self.trace.assumptions if self.trace else ()

    @property
    def candidates(self) -> tuple[Candidate, ...]:
        return self.trace.candidates if self.trace else ()

    @property
    def is_complete(self) -> bool | None:
        """Coverage of raw alternatives. None means tracing was disabled."""
        return self.trace.is_complete if self.trace else None

    @property
    def is_unique(self) -> bool | None:
        """A single raw alternative with no missing outcomes."""
        return self.is_complete and len(self.candidates) == 1

    @property
    def is_known(self) -> bool:
        return self.processed_value.is_known


@dataclass(frozen=True)
class CallSiteResult(_JsonResult):
    call_ea: int
    func_ea: int
    arguments: tuple[ArgumentResult, ...]

    def argument(self, index: int) -> ArgumentResult | None:
        for arg in self.arguments:
            if arg.index == index:
                return arg
        return None


@dataclass(frozen=True)
class ExtractionReport(_JsonResult):
    func_ea: int
    call_sites: tuple[CallSiteResult, ...]

    @property
    def call_count(self) -> int:
        return len(self.call_sites)
