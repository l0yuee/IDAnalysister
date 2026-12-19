"""Immutable, auditable snapshots of one bounded memory query."""

from __future__ import annotations

import json
from dataclasses import dataclass
from os import PathLike

from idanalysister.api.assessment import EvidenceLevel
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.values import Unknown, ValueLattice, unknown
from idanalysister.memory.model import MemoryLocation
from idanalysister.typespec.data import bounded
from idanalysister.version import REPORT_SCHEMA_VERSION


@dataclass(frozen=True, slots=True)
class MemoryEvent:
    """Instruction or contract access. None in a range denotes an unknown bound."""

    ea: int
    kind: str
    direction: str
    location: MemoryLocation | None
    size: int | None
    argument: int | None = None
    summary: str = ""
    detail: str = ""

    def overlaps(self, location: MemoryLocation, size: int) -> bool:
        if not size or self.size == 0:
            return False
        if self.location is None:
            return True
        if self.location.space != location.space:
            return False
        return (self.location.offset < location.offset + size
                and (self.size is None or location.offset < self.location.offset + self.size))

    def to_dict(self) -> dict:
        return {
            "ea": hex(self.ea), "kind": self.kind, "direction": self.direction,
            "location": self.location.to_dict() if self.location else None,
            "size": self.size, "argument": self.argument, "summary": self.summary, "detail": self.detail,
        }


@dataclass(frozen=True, slots=True)
class MemorySpan:
    """A run of adjacent bytes sharing the final writer and evidence."""

    offset: int
    size: int
    data: bytes | None
    source: str
    ea: int | None
    assumptions: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "offset": self.offset, "size": self.size, "data_hex": self.data.hex() if self.data is not None else None,
            "source": self.source, "ea": hex(self.ea) if self.ea is not None else None,
            "assumptions": list(self.assumptions),
        }


@dataclass(frozen=True, slots=True)
class MemoryPath:
    """One control-flow route. No claim of runtime feasibility is made."""

    blocks: tuple[int, ...]
    location: MemoryLocation | None
    size: int | None
    raw_value: ValueLattice
    value: ValueLattice
    spans: tuple[MemorySpan, ...]
    events: tuple[MemoryEvent, ...]
    assumptions: tuple[str, ...]

    def history(self, offset: int = 0, size: int | None = None) -> tuple[MemoryEvent, ...]:
        """Read/write history for a field. Include potential aliases."""
        if self.location is None or self.size is None:
            return self.events
        bounded(offset, "field offset", 0, self.size)
        if size is None:
            size = self.size - offset
        bounded(size, "field size", 0, self.size - offset)
        if size == 0:
            return ()
        field = MemoryLocation(self.location.space, self.location.offset + offset)
        return tuple(event for event in self.events if event.overlaps(field, size))

    def to_dict(self) -> dict:
        from idanalysister.api.reporting import _value

        return {
            "blocks": [hex(block) for block in self.blocks],
            "location": self.location.to_dict() if self.location else None, "size": self.size,
            "raw_value": _value(self.raw_value), "value": _value(self.value),
            "spans": [span.to_dict() for span in self.spans], "events": [event.to_dict() for event in self.events],
            "assumptions": list(self.assumptions),
        }


@dataclass(frozen=True, slots=True)
class MemoryReport:
    """One object query. Paths keep their own addresses, extents and histories."""

    target_ea: int
    arg_index: int | None
    after_call: bool
    paths: tuple[MemoryPath, ...]
    failures: tuple[Unknown, ...] = ()

    @property
    def paths_complete(self) -> bool:
        return bool(self.paths) and not self.failures

    @property
    def truncated(self) -> bool:
        return any(item.reason is UnknownReason.BUDGET_EXCEEDED for item in self.failures) or any(
            isinstance(value, Unknown) and value.reason is UnknownReason.BUDGET_EXCEEDED
            for path in self.paths for value in (path.raw_value, path.value)
        )

    @property
    def location(self) -> MemoryLocation | None:
        if self.paths_complete and all(path.location == self.paths[0].location for path in self.paths):
            return self.paths[0].location
        return None

    @property
    def assumptions(self) -> tuple[str, ...]:
        return tuple(sorted({item for path in self.paths for item in path.assumptions}))

    def _merge(self, raw: bool) -> ValueLattice:
        from idanalysister.api.analysis import _key

        if self.failures:
            return self.failures[0]
        if not self.paths:
            return unknown(UnknownReason.NO_DEFINITION_FOUND, "no route to target")
        values = tuple(path.raw_value if raw else path.value for path in self.paths)
        failure = next((value for value in values if isinstance(value, Unknown)), None)
        if failure is not None:
            return failure
        first = _key(values[0])
        if any(_key(value) != first for value in values[1:]):
            return unknown(UnknownReason.DIVERGENT_PATHS, "different memory contents on incoming paths")
        return values[0]

    @property
    def raw_value(self) -> ValueLattice:
        """The complete byte range, before any type interpretation."""
        return self._merge(True)

    @property
    def value(self) -> ValueLattice:
        """The decoded object. Without an explicit type, this is raw_value."""
        return self._merge(False)

    @property
    def evidence_level(self) -> EvidenceLevel:
        value = self.value
        if not self.paths_complete:
            return EvidenceLevel.PARTIAL if self.paths else EvidenceLevel.UNKNOWN
        if isinstance(value, Unknown):
            if value.reason is UnknownReason.DIVERGENT_PATHS:
                return EvidenceLevel.MULTIPLE
            if value.reason is UnknownReason.UNVERIFIED_EVIDENCE and self.assumptions:
                return EvidenceLevel.ASSUMPTION_BASED
            return EvidenceLevel.PARTIAL if any(
                p.value.is_known or any(span.data is not None for span in p.spans) for p in self.paths
            ) else EvidenceLevel.UNKNOWN
        if self.assumptions:
            return EvidenceLevel.ASSUMPTION_BASED
        if self.location is None or not self.raw_value.is_known:
            return EvidenceLevel.PARTIAL
        return EvidenceLevel.PROVEN

    def preview_comment(self) -> str:
        """A short annotation for review. Does not modify the database."""
        label = "memory" if self.arg_index is None else f"arg{self.arg_index}"
        where = "after" if self.after_call else "before"
        result = self.value
        status = result.reason.name if isinstance(result, Unknown) else result.kind.name
        return f"{label} {where} {self.target_ea:#x} | {status} | {self.evidence_level} | paths={len(self.paths)}"

    def to_dict(self) -> dict:
        from idanalysister.api.reporting import _value

        return {
            "schema_version": REPORT_SCHEMA_VERSION, "type": "MemoryReport", "target_ea": hex(self.target_ea),
            "arg_index": self.arg_index, "after_call": self.after_call, "paths_complete": self.paths_complete,
            "truncated": self.truncated, "evidence_level": self.evidence_level.value,
            "location": self.location.to_dict() if self.location else None, "assumptions": list(self.assumptions),
            "raw_value": _value(self.raw_value), "value": _value(self.value),
            "paths": [path.to_dict() for path in self.paths], "failures": [_value(item) for item in self.failures],
        }

    def to_json(self, *, indent: int | None = 2) -> str:
        if indent is not None:
            bounded(indent, "indent", 0, 32)
        return json.dumps(self.to_dict(), ensure_ascii=False, allow_nan=False, indent=indent)

    def export_json(self, path: str | PathLike[str], *, indent: int | None = 2) -> None:
        from idanalysister.api.reporting import _atomic_output

        text = self.to_json(indent=indent)
        with _atomic_output(path) as out:
            out.write(text + "\n")
