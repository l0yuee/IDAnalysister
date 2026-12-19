"""Inspectable, immutable call-target candidates and independently scored edges."""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from os import PathLike

from idanalysister.api.results import CallSiteResult
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.values import Unknown, ValueLattice
from idanalysister.version import REPORT_SCHEMA_VERSION


class _Snapshot:
    def to_dict(self) -> dict:
        raise NotImplementedError

    def to_json(self, *, indent: int | None = 2) -> str:
        if indent is not None and (type(indent) is not int or not 0 <= indent <= 32):
            raise ValueError("indent must be None or an integer between 0 and 32")
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False, allow_nan=False)

    def export_json(self, path: str | PathLike[str], *, indent: int | None = 2) -> None:
        from idanalysister.api.reporting import _atomic_output

        document = self.to_json(indent=indent)
        with _atomic_output(path) as out:
            out.write(document + "\n")


def _items(values: tuple, cls: type) -> list[dict]:
    if type(values) is not tuple or any(type(v) is not cls for v in values):
        raise TypeError(f"expected a tuple of {cls.__name__} objects")
    return [v.to_dict() for v in values]


@dataclass(frozen=True)
class TargetEvidence:
    """One route to a candidate. Arguments are raw values from that same route."""

    kind: str
    origin_eas: tuple[int, ...]
    slot_ea: int | None = None
    thunk_eas: tuple[int, ...] = ()
    blocks: tuple[int, ...] = ()
    verified: bool = False
    arguments: tuple[ValueLattice, ...] = ()
    decisions: tuple[tuple[int, bool | None], ...] = ()

    def to_dict(self) -> dict:
        from idanalysister.api.reporting import _address, _flag, _text, _value

        return {
            "kind": _text(self.kind),
            "origin_eas": [_address(ea) for ea in self.origin_eas],
            "slot_ea": None if self.slot_ea is None else _address(self.slot_ea),
            "thunk_eas": [_address(ea) for ea in self.thunk_eas],
            "blocks": [_address(ea) for ea in self.blocks],
            "verified": _flag(self.verified),
            "arguments": [_value(arg) for arg in self.arguments],
            "decisions": [
                {"ea": _address(ea), "taken": None if taken is None else _flag(taken)}
                for ea, taken in self.decisions
            ],
        }


@dataclass(frozen=True)
class DiscoveryGap:
    """One unresolved route or slot, including any symbolic import identity."""

    failure: Unknown
    origin_eas: tuple[int, ...] = ()
    slot_ea: int | None = None
    import_name: str | None = None
    blocks: tuple[int, ...] = ()
    thunk_eas: tuple[int, ...] = ()

    def to_dict(self) -> dict:
        from idanalysister.api.reporting import _address, _failure, _text

        return {
            "failure": _failure(self.failure),
            "origin_eas": [_address(ea) for ea in self.origin_eas],
            "slot_ea": None if self.slot_ea is None else _address(self.slot_ea),
            "import_name": None if self.import_name is None else _text(self.import_name),
            "blocks": [_address(ea) for ea in self.blocks],
            "thunk_eas": [_address(ea) for ea in self.thunk_eas],
        }


@dataclass(frozen=True)
class DiscoveryTarget:
    """One function entry, with a separate argument report for its own signature."""

    func_ea: int
    evidence: tuple[TargetEvidence, ...]
    result: CallSiteResult | None = None
    failure: Unknown | None = None

    def to_dict(self) -> dict:
        from idanalysister.api.reporting import _address, _failure, _result

        return {
            "func_ea": _address(self.func_ea),
            "evidence": _items(self.evidence, TargetEvidence),
            "result": None if self.result is None else _result(self.result, CallSiteResult),
            "failure": _failure(self.failure),
        }


@dataclass(frozen=True)
class DiscoveredCall(_Snapshot):
    call_ea: int
    caller_ea: int | None
    is_tail: bool
    indirect: bool
    targets: tuple[DiscoveryTarget, ...] = ()
    unresolved: tuple[DiscoveryGap, ...] = ()

    @property
    def complete(self) -> bool:
        """Target enumeration is distinct from argument recovery and path feasibility."""
        return bool(self.targets) and not self.unresolved

    @property
    def is_unique(self) -> bool:
        return self.complete and len(self.targets) == 1

    @property
    def truncated(self) -> bool:
        return any(g.failure.reason is UnknownReason.BUDGET_EXCEEDED for g in self.unresolved)

    @property
    def failure(self) -> Unknown | None:
        return self.unresolved[0].failure if self.unresolved else None

    def target(self, func_ea: int) -> DiscoveryTarget | None:
        if type(func_ea) is not int:
            return None
        return next((t for t in self.targets if t.func_ea == func_ea), None)

    def to_dict(self) -> dict:
        from idanalysister.api.reporting import _address, _flag

        return {
            "schema_version": REPORT_SCHEMA_VERSION,
            "type": "DiscoveredCall",
            "call_ea": _address(self.call_ea),
            "caller_ea": None if self.caller_ea is None else _address(self.caller_ea),
            "is_tail": _flag(self.is_tail),
            "indirect": _flag(self.indirect),
            "targets": _items(self.targets, DiscoveryTarget),
            "unresolved": _items(self.unresolved, DiscoveryGap),
            "complete": self.complete,
            "is_unique": self.is_unique,
            "truncated": self.truncated,
        }


type _Edges = tuple[tuple[int, int], ...]


@dataclass(frozen=True)
class DiscoveryScore(_Snapshot):
    """One edge is a (call address, function entry) pair, deduplicated across routes."""

    matched: _Edges
    missing: _Edges
    unexpected: _Edges
    missed_calls: tuple[int, ...]
    unresolved_calls: tuple[int, ...]

    @property
    def recall(self) -> float | None:
        total = len(self.matched) + len(self.missing)
        return len(self.matched) / total if total else None

    @property
    def precision(self) -> float | None:
        total = len(self.matched) + len(self.unexpected)
        return len(self.matched) / total if total else None

    @property
    def false_positives(self) -> int:
        return len(self.unexpected)

    def to_dict(self) -> dict:
        from idanalysister.api.reporting import _address

        def pairs(edges):
            return [[_address(call), _address(target)] for call, target in edges]

        return {
            "type": "DiscoveryScore",
            "schema_version": REPORT_SCHEMA_VERSION,
            "matched": pairs(self.matched),
            "missing": pairs(self.missing),
            "unexpected": pairs(self.unexpected),
            "missed_calls": [_address(ea) for ea in self.missed_calls],
            "unresolved_calls": [_address(ea) for ea in self.unresolved_calls],
            "recall": self.recall,
            "precision": self.precision,
            "false_positives": self.false_positives,
        }


@dataclass(frozen=True)
class DiscoveryReport(_Snapshot):
    caller_ea: int
    call_sites: tuple[DiscoveredCall, ...]
    scan_failure: Unknown | None = None

    @property
    def complete(self) -> bool:
        return self.scan_failure is None and all(site.complete for site in self.call_sites)

    @property
    def truncated(self) -> bool:
        return (
            self.scan_failure is not None and self.scan_failure.reason is UnknownReason.BUDGET_EXCEEDED
        ) or any(site.truncated for site in self.call_sites)

    @property
    def unresolved_count(self) -> int:
        return sum(not site.complete for site in self.call_sites)

    @property
    def target_count(self) -> int:
        return sum(len(site.targets) for site in self.call_sites)

    def score(self, expected: Mapping[int, int | Iterable[int]]) -> DiscoveryScore:
        from idanalysister.api.facade import _check_ea

        if not isinstance(expected, Mapping):
            raise TypeError("expected a mapping from call addresses to known targets")
        wanted = set()
        visits = 0
        for ea, group in expected.items():
            _check_ea("expected call", ea)
            if type(group) is int:
                group = (group,)
            if isinstance(group, (str, bytes, Mapping)) or not isinstance(group, Iterable):
                raise TypeError("expected a target address or iterable of addresses")
            for target in group:
                visits += 1
                if visits > 1 << 20:
                    raise ValueError("too many reference targets")
                _check_ea("expected target", target)
                wanted.add((ea, target))
        observed = {(s.call_ea, t.func_ea) for s in self.call_sites for t in s.targets}
        sites = {s.call_ea for s in self.call_sites}
        return DiscoveryScore(
            tuple(sorted(wanted & observed)),
            tuple(sorted(wanted - observed)),
            tuple(sorted(observed - wanted)),
            tuple(sorted(set(expected) - sites)),
            tuple(s.call_ea for s in self.call_sites if not s.complete),
        )

    def to_dict(self) -> dict:
        from idanalysister.api.reporting import _address, _failure

        return {
            "type": "DiscoveryReport",
            "schema_version": REPORT_SCHEMA_VERSION,
            "caller_ea": _address(self.caller_ea),
            "call_sites": _items(self.call_sites, DiscoveredCall),
            "scan_failure": _failure(self.scan_failure),
            "complete": self.complete,
            "truncated": self.truncated,
            "target_count": self.target_count,
            "unresolved_count": self.unresolved_count,
        }
