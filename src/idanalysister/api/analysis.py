"""Queries over report snapshots. No query reads the IDB or reruns an extractor."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from struct import pack
from typing import TYPE_CHECKING, Self

from idanalysister.api.comparison import ComparisonStatus
from idanalysister.api.assessment import EvidenceLevel
from idanalysister.core.bitslice import origins_of
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.values import (
    Concrete,
    MemoryRef,
    MutatedRegion,
    Symbolic,
    Unknown,
    ValueKind,
    ValueLattice,
)
from idanalysister.typespec import AggregateValue

if TYPE_CHECKING:
    from idanalysister.api.results import ArgumentResult, CallSiteResult
    from idanalysister.api.review import EvidenceDiff


@dataclass(frozen=True)
class ReportStatistics:
    """Site counts partition total. Value and reason counts count arguments."""

    total: int
    fully_resolved: int
    partially_resolved: int
    unresolved: int
    empty: int
    concrete: int
    symbolic: int
    unknown: int
    reasons: dict[UnknownReason, int]
    comparisons: dict[ComparisonStatus, int] = field(default_factory=dict)
    # Preserve equality with summaries constructed before this optional breakdown.
    evidence_levels: dict[EvidenceLevel, int] = field(default_factory=dict, compare=False)


@dataclass(frozen=True)
class ValueGroup:
    """The first occurrence of a value and every site with that value."""

    value: ValueLattice
    sites: tuple[CallSiteResult, ...]

    @property
    def count(self) -> int:
        return len(self.sites)


@dataclass(frozen=True)
class ReportDiff:
    """Differences between observed sites. Changed pairs are (before, after)."""

    added: tuple[CallSiteResult, ...]
    removed: tuple[CallSiteResult, ...]
    changed: tuple[tuple[CallSiteResult, CallSiteResult], ...]


def _unwrap(value: ValueLattice) -> tuple[tuple[int, ...], ValueLattice]:
    """Separate read locations from their final value without following cycles."""
    path = ()
    if isinstance(value, MemoryRef):
        addresses, seen = [], set()
        while isinstance(value, MemoryRef):
            if id(value) in seen:
                raise ValueError("cyclic memory reference")
            seen.add(id(value))
            addresses.append(value.addr)
            value = value.value
        path = tuple(addresses)
    # Counts are keyed by UnknownReason. Never hash or render an extension's
    # malformed diagnostic in an otherwise valid report.
    if isinstance(value, Unknown) and type(value.reason) is not UnknownReason:
        raise TypeError("expected an UnknownReason")
    return path, value


def _check_raw(raw: bool) -> None:
    if type(raw) is not bool:
        raise ValueError("raw must be a boolean")


def _selected(arg: ArgumentResult, raw: bool) -> ValueLattice:
    return _unwrap(arg.raw_value if raw else arg.processed_value)[1]


def value_kind(value: ValueLattice) -> str:
    """Classify the contents of a read. A tracked pointer may still be symbolic."""
    _, value = _unwrap(value)
    if isinstance(value, Concrete):
        return "concrete"
    if isinstance(value, (Symbolic, MutatedRegion)):
        return "symbolic"
    if isinstance(value, Unknown):
        return "unknown"
    raise TypeError("unsupported argument value")


def _status(kinds: set[str]) -> str:
    if not kinds:
        return "empty"
    if kinds == {"concrete"}:
        return "fully_resolved"
    if kinds == {"unknown"}:
        return "unresolved"
    return "partially_resolved"


def site_status(site: CallSiteResult, *, raw: bool = False) -> str:
    """Symbolic results are known expressions but only constants are fully resolved."""
    _check_raw(raw)
    return _status({value_kind(a.raw_value if raw else a.processed_value) for a in site.arguments})


def _payload_key(data: object) -> tuple:
    """Typed keys for built-ins. Never format, compare or hash extension objects.

    Bound the work even if a custom processor returns a cyclic container or
    a small graph with exponentially many paths. Opaque payloads match only
    by identity. Objects remain alive for the duration of the query.
    """
    remaining = 4096

    def freeze(item: object, depth: int) -> tuple:
        nonlocal remaining
        remaining -= 1
        if depth > 32 or remaining < 0:
            raise ValueError("argument payload too deeply nested or large to group")
        t = type(item)
        if item is None or t is str or t is int or t is bool or t is bytes:
            return t, item
        if t is float:
            return t, pack("!d", item)
        if t is bytearray:
            return t, bytes(item)
        if t is tuple or t is list:
            return t, tuple(freeze(x, depth + 1) for x in item)
        if t is dict:
            return t, frozenset((freeze(k, depth + 1), freeze(v, depth + 1)) for k, v in item.items())
        return object, id(item)

    if type(data) is AggregateValue:
        return AggregateValue, data.as_tuple()
    return freeze(data, 0)


def _memory_key(value: Concrete) -> tuple:
    # Only invoked after _payload_key has bounded and validated the aggregate.
    origins = tuple(sorted(origins_of(value)))
    if type(value.value) is AggregateValue:
        return origins, tuple((k, _memory_key(field)) for k, field in value.value.items)
    return origins


def _key(value: ValueLattice, *, portable: bool = False) -> tuple:
    """Keep memory addresses in diffs. Grouping has already unwrapped reads."""
    addresses, leaf = _unwrap(value)
    if type(leaf) is Concrete:
        data = bytes(leaf.value) if portable and type(leaf.value) is bytearray else leaf.value
        key = addresses, Concrete, leaf.kind, _payload_key(data)
        return (*key, _memory_key(leaf)) if portable else key
    if type(leaf) in (Symbolic, Unknown, MutatedRegion):
        return addresses, leaf
    return addresses, object, id(leaf)


def _searchable(value: ValueLattice):
    """Search public fields only. repr() of a processor result can leak private state."""
    if isinstance(value, Concrete):
        if type(value.kind) is ValueKind:
            yield value.kind.name
        data = value.value
        if type(data) is int:
            yield hex(data)
            if data.bit_length() <= 512:
                yield str(data)
        elif type(data) is bytes or type(data) is bytearray:
            yield data.hex()
        elif type(data) is AggregateValue:
            yield json.dumps(data.to_dict(), ensure_ascii=False)
        elif type(data) is str or type(data) is float or type(data) is bool or data is None:
            yield str(data)
    elif isinstance(value, Unknown):
        yield value.reason.name
        yield value.detail
    elif isinstance(value, Symbolic):
        yield value.expr
    elif isinstance(value, MutatedRegion):
        yield value.base_expr
        yield value.via


def _check_index(index: int) -> None:
    if type(index) is not int or index < 0:
        raise ValueError("expected a non-negative argument index")


def _by_address(sites: tuple[CallSiteResult, ...]) -> dict[tuple[int, int], CallSiteResult]:
    indexed = {(site.func_ea, site.call_ea): site for site in sites}
    if len(indexed) != len(sites):
        raise ValueError("cannot diff duplicate target and call addresses")
    return indexed


def _comparison_key(arg: ArgumentResult, *, portable: bool = False) -> tuple | None:
    if arg.comparison is not None:
        return (_key(arg.comparison.raw, portable=portable), _key(arg.comparison.hexrays, portable=portable))
    return None


def _snapshot(site: CallSiteResult) -> tuple:
    return site.caller_ea, tuple(
        (a.index, a.label, a.type_name, a.source, _key(a.raw_value), _key(a.processed_value), _comparison_key(a))
        for a in site.arguments
    )


class ReportQueries:
    """Preserve report type, target metadata and call-site order across filters."""

    if TYPE_CHECKING:
        call_sites: tuple[CallSiteResult, ...]

        def _with_sites(self, sites: tuple[CallSiteResult, ...], selection: str = "selection") -> Self: ...

    def statistics(self, *, raw: bool = False) -> ReportStatistics:
        """Count only sites present in this report, including any partial batch."""
        _check_raw(raw)
        sites = Counter()
        values = Counter()
        reasons = Counter()
        comparisons = Counter()
        levels = Counter()
        for site in self.call_sites:
            kinds = set()
            for arg in site.arguments:
                value = _selected(arg, raw)
                kind = value_kind(value)
                kinds.add(kind)
                values[kind] += 1
                levels[arg.evidence_level] += 1
                if arg.comparison is not None:
                    comparisons[arg.comparison.status] += 1
                if isinstance(value, Unknown):
                    reasons[value.reason] += 1
            sites[_status(kinds)] += 1
        return ReportStatistics(
            total=sites.total(),
            fully_resolved=sites["fully_resolved"],
            partially_resolved=sites["partially_resolved"],
            unresolved=sites["unresolved"],
            empty=sites["empty"],
            concrete=values["concrete"],
            symbolic=values["symbolic"],
            unknown=values["unknown"],
            reasons=dict(reasons),
            comparisons=dict(comparisons),
            evidence_levels=dict(levels),
        )

    def filter(
        self,
        *,
        caller_ea: int | None = None,
        func_ea: int | None = None,
        start_ea: int | None = None,
        end_ea: int | None = None,
        arg_index: int | None = None,
        type_name: str | None = None,
        reason: UnknownReason | str | None = None,
        status: str | None = None,
        kind: str | None = None,
        comparison: ComparisonStatus | str | None = None,
        evidence_level: EvidenceLevel | str | None = None,
        text: str | None = None,
        raw: bool = False,
        assumption: str | None = None,
        truncated: bool | None = None,
        coverage: str | None = None,
        limit: str | None = None,
        stop_ea: int | None = None,
    ) -> Self:
        """Match [start_ea, end_ea) at the call instruction and status on the whole site.

        All argument predicates must match the same argument. Text matches
        substrings of its label, declared type, source, scalar value or aggregate JSON.
        """
        _check_raw(raw)
        for name, ea in (("caller_ea", caller_ea), ("func_ea", func_ea), ("start_ea", start_ea),
                         ("end_ea", end_ea), ("stop_ea", stop_ea)):
            if ea is not None and (type(ea) is not int or not 0 <= ea < 1 << 64):
                raise ValueError(f"invalid {name}")
        if start_ea is not None and end_ea is not None and start_ea > end_ea:
            raise ValueError("start_ea must not exceed end_ea")
        if arg_index is not None:
            _check_index(arg_index)
        if type(reason) is str:
            try:
                reason = UnknownReason[reason.upper()]
            except KeyError:
                raise ValueError("invalid reason") from None
        if reason is not None and not isinstance(reason, UnknownReason):
            raise ValueError("invalid reason")
        if status not in (None, "fully_resolved", "partially_resolved", "unresolved", "empty"):
            raise ValueError("invalid status")
        if kind not in (None, "concrete", "symbolic", "unknown"):
            raise ValueError("invalid kind")
        if comparison is not None:
            comparison = ComparisonStatus(comparison)
        if evidence_level is not None:
            evidence_level = EvidenceLevel(evidence_level)
        if truncated is not None and type(truncated) is not bool:
            raise ValueError("truncated must be a boolean")
        if coverage is not None and (type(coverage) is not str or coverage not in (
            "uncollected", "complete", "partial", "truncated"
        )):
            raise ValueError("invalid raw coverage")
        for name, term in (("type_name", type_name), ("text", text), ("assumption", assumption), ("limit", limit)):
            if term is not None and type(term) is not str:
                raise ValueError(f"invalid {name}")
        needle = text.casefold() if text else ""
        by_argument = any(
            item is not None for item in (arg_index, type_name, reason, kind, comparison, evidence_level,
                                          assumption, truncated, coverage, limit, stop_ea)
        ) or bool(needle)

        def matches(arg: ArgumentResult) -> bool:
            if arg_index is not None and arg.index != arg_index:
                return False
            if type_name is not None and type_name != arg.type_name:
                return False
            if comparison is not None and (arg.comparison is None or arg.comparison.status != comparison):
                return False
            if evidence_level is not None and arg.evidence_level != evidence_level:
                return False
            if assumption is not None and assumption not in arg.assumptions:
                return False
            if truncated is not None and (arg.trace is None or arg.trace.truncated is not truncated):
                return False
            if coverage is not None and arg.review.coverage != coverage:
                return False
            if limit is not None and not any(limit.casefold() in s.casefold() for s in arg.review.limits):
                return False
            if stop_ea is not None and arg.review.stop_ea != stop_ea:
                return False
            value = _selected(arg, raw)
            if reason is not None and not (isinstance(value, Unknown) and value.reason is reason):
                return False
            if kind is not None and kind != value_kind(value):
                return False
            if needle:
                fields = (arg.label, arg.type_name, arg.source, *_searchable(value))
                return any(type(item) is str and needle in item.casefold() for item in fields)
            return True

        selection = dict(
            caller_ea=caller_ea, func_ea=func_ea, start_ea=start_ea, end_ea=end_ea, arg_index=arg_index,
            type_name=type_name, reason=reason.name if reason else None, status=status, kind=kind,
            comparison=comparison, evidence_level=evidence_level, text=text, raw=raw or None,
            assumption=assumption, truncated=truncated, coverage=coverage, limit=limit, stop_ea=stop_ea,
        )
        return self._with_sites(
            tuple(
                site
                for site in self.call_sites
                if (caller_ea is None or site.caller_ea == caller_ea)
                and (func_ea is None or site.func_ea == func_ea)
                and (start_ea is None or site.call_ea >= start_ea)
                and (end_ea is None or site.call_ea < end_ea)
                and (status is None or site_status(site, raw=raw) == status)
                and (not by_argument or any(matches(a) for a in site.arguments))
            ),
            json.dumps({k: v for k, v in selection.items() if v is not None}, separators=(",", ":")),
        )

    def filter_known(self, index: int | None = None, *, raw: bool = False) -> Self:
        """Keep nonempty sites with no unknowns, or sites where index is known."""
        _check_raw(raw)
        if index is not None:
            _check_index(index)
        kept = []
        for site in self.call_sites:
            args = site.arguments if index is None else (site.argument(index),)
            if args and all(a is not None and _selected(a, raw).is_known for a in args):
                kept.append(site)
        return self._with_sites(tuple(kept), f"known(index={index}, raw={raw})")

    def filter_unknown(self, index: int | None = None, *, raw: bool = False) -> Self:
        """Keep sites with any unknown, optionally only at the given index."""
        return self.filter(arg_index=index, kind="unknown", raw=raw)

    def filter_conflicts(self, index: int | None = None) -> Self:
        """Retain calls with disagreeing instruction and microcode results."""
        return self.filter(arg_index=index, comparison=ComparisonStatus.CONFLICT)

    def group_by_caller(self) -> dict[int | None, tuple[CallSiteResult, ...]]:
        """None is a distinct group for missing caller information."""
        groups = defaultdict(list)
        for site in self.call_sites:
            groups[site.caller_ea].append(site)
        return {caller: tuple(sites) for caller, sites in groups.items()}

    def group_by_argument(self, index: int, *, raw: bool = False, evidence: bool = False) -> tuple[ValueGroup, ...]:
        """Group by final value, skipping absent arguments and ignoring memory addresses."""
        _check_raw(raw)
        _check_index(index)
        if type(evidence) is not bool:
            raise ValueError("evidence must be a boolean")
        groups: dict[tuple, tuple[ValueLattice, list[CallSiteResult]]] = {}
        for site in self.call_sites:
            arg = site.argument(index)
            if arg is not None:
                value = _selected(arg, raw)
                key = _group_key(value, arg, evidence)
                groups.setdefault(key, (value, []))[1].append(site)
        return tuple(ValueGroup(value, tuple(sites)) for value, sites in groups.values())

    def unique_values(self, index: int, *, raw: bool = False) -> tuple[ValueLattice, ...]:
        """Return first-seen values, including distinct unknown diagnostics."""
        return tuple(group.value for group in self.group_by_argument(index, raw=raw))

    def deduplicate(self, *, raw: bool = False, evidence: bool = False) -> Self:
        """Keep the first site per target and argument values. Never merge failures or empty sites."""
        _check_raw(raw)
        if type(evidence) is not bool:
            raise ValueError("evidence must be a boolean")
        seen = set()
        kept = []
        for site in self.call_sites:
            args = [(a.index, _selected(a, raw)) for a in site.arguments]
            if args and all(value.is_known for _, value in args):
                key = site.func_ea, tuple(
                    (i, _group_key(value, a, evidence), None if evidence else _comparison_key(a))
                    for (i, value), a in zip(args, site.arguments)
                )
                if key in seen:
                    continue
                seen.add(key)
            kept.append(site)
        return self._with_sites(tuple(kept), f"deduplicate(raw={raw}, evidence={evidence})")

    def diff_evidence(self, other: ReportQueries) -> EvidenceDiff:
        """Compare both values and their support, preserving coverage gaps."""
        from idanalysister.api.review import compare_reports

        return compare_reports(self, other)

    def filter_changes(self, previous: ReportQueries, *, field: str | None = None) -> Self:
        """Select the new side of a change, optionally by an argument field."""
        if field is not None and (type(field) is not str or field not in {
            "added", "removed", "raw", "processed", "metadata", "engines", "level", "coverage",
            "assumptions", "candidates", "origins", "evidence", "returns", "caller", "configuration",
        }):
            raise ValueError("unknown change field")
        diff = previous.diff_evidence(self)
        ids = {id(change.after) for change in diff.changed if field is None
               or (field == "caller" and change.caller_changed)
               or any(field in delta.fields for delta in change.arguments)}
        if field in (None, "added"):
            ids.update(map(id, diff.added))
        configs = set(diff.configuration_changed) if field in (None, "configuration") else set()
        return self._with_sites(tuple(site for site in self.call_sites if id(site) in ids or site.func_ea in configs),
                                f"changes({field})")

    def diff(self, other: ReportQueries) -> ReportDiff:
        """Compare observed sites by (target, call). Include metadata and both values, ignoring traces."""
        before = _by_address(self.call_sites)
        after = _by_address(other.call_sites)
        return ReportDiff(
            added=tuple(site for k, site in after.items() if k not in before),
            removed=tuple(site for k, site in before.items() if k not in after),
            changed=tuple(
                (site, after[k])
                for k, site in before.items()
                if k in after and _snapshot(site) != _snapshot(after[k])
            ),
        )


def _group_key(value, arg, evidence):
    if not evidence:
        return _key(value)
    from idanalysister.api.review import evidence_key

    # Includes both raw and processed payloads and the engine comparison,
    # normalized exactly as in diff_evidence and the saved snapshot.
    return tuple(evidence_key(arg).values())
