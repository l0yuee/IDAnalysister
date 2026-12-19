"""Cross-build suggestions, one-to-one review decisions and argument changes."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from collections.abc import Mapping
from dataclasses import dataclass
from os import PathLike

from idanalysister.api.analysis import _by_address
from idanalysister.api.checkpoints import SiteKey
from idanalysister.api.fingerprints import SiteFingerprint, fingerprint_calls
from idanalysister.api.relocation import BuildIdentity, Relocation
from idanalysister.api.reporting import _atomic_output
from idanalysister.api.results import BatchReport, CallSiteResult, ExtractionReport
from idanalysister.api.review import CoverageGap, EvidenceChange, _coverage, compare_site
from idanalysister.typespec.data import bounded

__all__ = [
    "BuildComparison", "BuildIdentity", "BuildMatch", "SiteFingerprint", "compare_builds", "fingerprint_calls",
]

type Report = ExtractionReport | BatchReport


def _site(key: SiteKey, index: dict[SiteKey, CallSiteResult]) -> SiteKey:
    if (type(key) is not tuple or len(key) != 2 or any(type(ea) is not int or not 0 <= ea < 2**64 - 1 for ea in key)
            or key not in index):
        raise ValueError("expected a (func_ea, call_ea) pair from this snapshot")
    return key


def _address(key: SiteKey) -> list[str]:
    return [hex(key[0]), hex(key[1])]


def _key(site: CallSiteResult) -> SiteKey:
    return site.func_ea, site.call_ea


def _features(
    entries: Mapping[SiteKey, SiteFingerprint] | None, index: dict[SiteKey, CallSiteResult],
) -> dict[SiteKey, SiteFingerprint]:
    if entries is None:
        return {}
    if not isinstance(entries, Mapping) or len(entries) > len(index):
        raise ValueError("expected one fingerprint per observed site")
    validated = {}
    for key, entry in entries.items():
        if type(entry) is not SiteFingerprint:
            raise TypeError("expected a SiteFingerprint")
        validated[_site(key, index)] = entry
    return validated


@dataclass(frozen=True, slots=True)
class BuildMatch:
    before: SiteKey
    after: SiteKey
    status: str
    reasons: tuple[str, ...]

    def to_dict(self) -> dict:
        return dict(before=_address(self.before), after=_address(self.after), status=self.status,
                    reasons=list(self.reasons))


@dataclass(frozen=True, slots=True)
class _Decision:
    action: str
    before: SiteKey
    after: SiteKey
    prior: BuildMatch | None = None
    was_rejected: bool = False


class BuildComparison:
    """Local review state. Only exact same-image RVAs and explicit decisions can transfer notes."""

    def __init__(
        self, before: Report, after: Report, *, before_build: BuildIdentity, after_build: BuildIdentity,
        before_fingerprints: Mapping[SiteKey, SiteFingerprint] | None = None,
        after_fingerprints: Mapping[SiteKey, SiteFingerprint] | None = None,
        max_candidates: int = 16,
    ):
        if type(before_build) is not BuildIdentity or type(after_build) is not BuildIdentity:
            raise TypeError("expected BuildIdentity objects")
        if before_build.module != after_build.module:
            raise ValueError("use a stable module identifier for both builds")
        bounded(max_candidates, "max_candidates", 1, 256)
        self.before_build = before_build
        self.after_build = after_build
        self._align = Relocation(before_build, after_build)
        self._before = _by_address(before.call_sites)
        self._after = _by_address(after.call_sites)
        self._left, self._right = _coverage(before), _coverage(after)
        self._accepted: dict[SiteKey, BuildMatch] = {}
        self._reverse: dict[SiteKey, SiteKey] = {}
        self._suggested: dict[tuple[SiteKey, SiteKey], BuildMatch] = {}
        self._rejected: set[tuple[SiteKey, SiteKey]] = set()
        self._removed: dict[SiteKey, int] = {}
        self._added: dict[SiteKey, int] = {}
        self._history: list[_Decision] = []
        self._truncated: set[SiteKey] = set()
        old = _features(before_fingerprints, self._before)
        new = _features(after_fingerprints, self._after)
        if before_build.same_image(after_build):
            for key in self._before:
                projected = before_build.project_site(key, after_build)
                if projected in self._after:
                    self._assign(BuildMatch(key, projected, "relocated", ("module", "build_id", "relative_address")))
        else:
            self._suggest(old, new, max_candidates)

    def _assign(self, match: BuildMatch):
        self._accepted[match.before] = match
        self._reverse[match.after] = match.before

    def _suggest(self, old: dict[SiteKey, SiteFingerprint], new: dict[SiteKey, SiteFingerprint], limit: int):
        # Index pairs of features instead of comparing every old row with
        # every new one. Highly repetitive code never creates a giant product.
        groups = defaultdict(list)
        for key in sorted(new):
            for bucket in new[key].buckets():
                group = groups[bucket]
                if len(group) <= limit:
                    group.append(key)
        for left in sorted(old):
            if len(self._suggested) == 100000:
                if any(bucket in groups for bucket in old[left].buckets()):
                    self._truncated.add(left)
                continue
            choices = set()
            for bucket in old[left].buckets():
                group = groups.get(bucket, ())
                if len(group) > limit:
                    self._truncated.add(left)
                choices.update(group[:limit])
            if not choices:
                continue
            ranked = [(old[left].agreement(new[right]), right) for right in choices]
            available = min(limit, 100000 - len(self._suggested))
            if len(ranked) > available:
                self._truncated.add(left)
            for reasons, right in sorted(ranked, key=lambda item: (-len(item[0]), item[1]))[:available]:
                self._suggested[left, right] = BuildMatch(left, right, "candidate", reasons)

    @property
    def matches(self) -> tuple[BuildMatch, ...]:
        return tuple(self._accepted[k] for k in sorted(self._accepted))

    @property
    def mapping(self) -> dict[SiteKey, SiteKey]:
        """Copy the accepted one-to-one associations. Pending suggestions are excluded."""
        return {key: match.after for key, match in self._accepted.items()}

    @property
    def candidates(self) -> tuple[BuildMatch, ...]:
        return tuple(
            match for pair, match in self._suggested.items()
            if pair not in self._rejected and match.before not in self._accepted
            and match.after not in self._reverse and match.before not in self._removed
            and match.after not in self._added
        )

    @property
    def rejected(self) -> tuple[tuple[SiteKey, SiteKey], ...]:
        return tuple(sorted(self._rejected))

    @property
    def truncated_before(self) -> tuple[SiteKey, ...]:
        """Old rows whose full set of suggestions did not fit."""
        return tuple(sorted(self._truncated))

    @property
    def ambiguous_before(self) -> tuple[SiteKey, ...]:
        candidates = self.candidates
        left, right = Counter(m.before for m in candidates), Counter(m.after for m in candidates)
        return tuple(sorted(
            {m.before for m in candidates if left[m.before] > 1 or right[m.after] > 1}
            | (self._truncated - self._accepted.keys() - self._removed.keys())
        ))

    def confirm(self, before: SiteKey, after: SiteKey) -> None:
        """Accept a suggested or independently verified pair. Never displace an accepted pair."""
        _site(before, self._before)
        _site(after, self._after)
        if before in self._accepted or after in self._reverse or before in self._removed or after in self._added:
            raise ValueError("a site already has a decision")
        pair = before, after
        proposed = self._suggested.get(pair)
        reasons = proposed.reasons if proposed else ()
        self._history.append(_Decision("confirm", before, after, was_rejected=pair in self._rejected))
        self._rejected.discard(pair)
        self._assign(BuildMatch(before, after, "confirmed", reasons + ("analyst",)))

    def reject(self, before: SiteKey, after: SiteKey) -> None:
        """Reject a suggestion or retract an accepted match."""
        _site(before, self._before)
        _site(after, self._after)
        prior = self._accepted.get(before)
        pair = before, after
        if (pair in self._rejected or before in self._removed or after in self._added
                or after in self._reverse and self._reverse[after] != before
                or (prior and prior.after != after) or (not prior and pair not in self._suggested)):
            raise ValueError("no current association to reject")
        self._history.append(_Decision("reject", before, after, prior))
        if prior:
            del self._accepted[before]
            del self._reverse[after]
        self._rejected.add(pair)

    def mark_removed(self, before: SiteKey, *, after_target: int) -> None:
        """Record a verified absence in a fully covered target of the new build."""
        _site(before, self._before)
        projected = self.before_build.project(before[0], self.after_build)
        if (type(after_target) is not int or after_target not in self._right or self._right[after_target][1]
                or projected is not None and projected != after_target
                or before in self._accepted or before in self._removed
                or self.before_build.project_site(before, self.after_build) in self._after):
            raise ValueError("target coverage or prior decision prevents removal")
        self._removed[before] = after_target
        self._history.append(_Decision("remove", before, (after_target, 0)))

    def mark_added(self, after: SiteKey, *, before_target: int) -> None:
        """Record a verified addition relative to a fully covered earlier target."""
        _site(after, self._after)
        projected = self.after_build.project(after[0], self.before_build)
        if (type(before_target) is not int or before_target not in self._left or self._left[before_target][1]
                or projected is not None and projected != before_target
                or after in self._reverse or after in self._added
                or self.after_build.project_site(after, self.before_build) in self._before):
            raise ValueError("target coverage or prior decision prevents addition")
        self._added[after] = before_target
        self._history.append(_Decision("add", (before_target, 0), after))

    def undo(self) -> bool:
        """Undo the last manual operation and restore any previous decision."""
        if not self._history:
            return False
        decision = self._history.pop()
        before, after = decision.before, decision.after
        if decision.action == "remove":
            del self._removed[before]
        elif decision.action == "add":
            del self._added[after]
        elif decision.action == "confirm":
            del self._accepted[before]
            del self._reverse[after]
            if decision.was_rejected:
                self._rejected.add((before, after))
        else:
            self._rejected.remove((before, after))
            if decision.prior:
                self._assign(decision.prior)
        return True

    def _absence(self, previous: bool):
        if previous:
            source, other, coverage = self._before, self._after, self._right
            origin, destination = self.before_build, self.after_build
            accepted, manual = self._accepted, self._removed
        else:
            source, other, coverage = self._after, self._before, self._left
            origin, destination = self.after_build, self.before_build
            accepted, manual = self._reverse, self._added
        missing, unresolved, gaps = [], [], []
        for key, site in source.items():
            if key in accepted:
                continue
            projected = origin.project_site(key, destination)
            if key in manual:
                missing.append(site)
            elif projected is None or projected in other:
                unresolved.append(key)
            else:
                reason = coverage.get(projected[0], (None, "outside_request"))[1]
                if reason is None:
                    missing.append(site)
                else:
                    gaps.append(CoverageGap(site, "after" if previous else "before", reason))
        return tuple(missing), tuple(unresolved), tuple(gaps)

    @property
    def added(self) -> tuple[CallSiteResult, ...]:
        return self._absence(False)[0]

    @property
    def removed(self) -> tuple[CallSiteResult, ...]:
        return self._absence(True)[0]

    @property
    def unmatched_before(self) -> tuple[SiteKey, ...]:
        return self._absence(True)[1]

    @property
    def unmatched_after(self) -> tuple[SiteKey, ...]:
        return self._absence(False)[1]

    @property
    def uncovered(self) -> tuple[CoverageGap, ...]:
        return self._absence(True)[2] + self._absence(False)[2]

    @property
    def changed(self) -> tuple[EvidenceChange, ...]:
        """Compare evidence on accepted pairs while retaining the original report objects."""
        result = []
        for match in self.matches:
            old, new = self._before[match.before], self._after[match.after]
            difference = compare_site(self._align.align(old), new)
            if difference:
                result.append(EvidenceChange(old, new, difference.arguments, difference.caller_changed))
        return tuple(result)

    @property
    def configuration_changed(self) -> tuple[tuple[int, int], ...]:
        changed = set()
        for match in self.matches:
            a, b = match.before[0], match.after[0]
            old, new = self._left[a][0], self._right[b][0]
            if old is not None and new is not None and old.configuration != new.configuration:
                changed.add((a, b))
        return tuple(sorted(changed))

    def score(self, expected: Mapping[SiteKey, SiteKey | None]) -> dict[str, int]:
        """Count correct, wrong and missing associations against an independent oracle."""
        mapping = self.mapping
        correct = wrong = missing = expected_absent = 0
        for left, right in expected.items():
            _site(left, self._before)
            if right is not None:
                _site(right, self._after)
            if left in mapping:
                if mapping[left] == right:
                    correct += 1
                else:
                    wrong += 1
            elif right is None:
                expected_absent += 1
            else:
                missing += 1
        return dict(correct=correct, wrong=wrong, unmatched=missing, expected_absent=expected_absent)

    def to_dict(self) -> dict:
        removed, old, missing_old = self._absence(True)
        added, new, missing_new = self._absence(False)
        return {
            "type": "BuildComparison", "schema_version": 1,
            "before_build": self.before_build.to_dict(), "after_build": self.after_build.to_dict(),
            "matches": [match.to_dict() for match in self.matches],
            "candidates": [match.to_dict() for match in self.candidates],
            "rejected": [[_address(a), _address(b)] for a, b in self.rejected],
            "manual_additions": [dict(site=_address(k), before_target=hex(v)) for k, v in sorted(self._added.items())],
            "manual_removals": [dict(site=_address(k), after_target=hex(v)) for k, v in sorted(self._removed.items())],
            "changed": [
                dict(before=_address(_key(d.before)), after=_address(_key(d.after)),
                     arguments=[dict(index=c.index, fields=list(c.fields)) for c in d.arguments],
                     caller_changed=d.caller_changed) for d in self.changed
            ],
            "configuration_changed": [_address(pair) for pair in self.configuration_changed],
            "added": [_address(_key(s)) for s in added], "removed": [_address(_key(s)) for s in removed],
            "ambiguous_before": list(map(_address, self.ambiguous_before)),
            "truncated_before": list(map(_address, self.truncated_before)),
            "unmatched_before": list(map(_address, old)), "unmatched_after": list(map(_address, new)),
            "uncovered": [dict(site=_address(_key(g.site)), missing_from=g.missing_from, reason=g.reason)
                          for g in missing_old + missing_new],
        }

    def to_json(self, *, indent: int | None = 2) -> str:
        if indent is not None:
            bounded(indent, "indent", 0, 32)
        return json.dumps(self.to_dict(), allow_nan=False, ensure_ascii=False, indent=indent)

    def export_json(self, path: str | PathLike[str], *, indent: int | None = 2) -> None:
        text = self.to_json(indent=indent)
        with _atomic_output(path) as stream:
            stream.write(text + "\n")


def compare_builds(
    before: Report, after: Report, *, before_build: BuildIdentity, after_build: BuildIdentity,
    before_fingerprints: Mapping[SiteKey, SiteFingerprint] | None = None,
    after_fingerprints: Mapping[SiteKey, SiteFingerprint] | None = None,
    max_candidates: int = 16,
) -> BuildComparison:
    """Compare two reports without touching either database."""
    return BuildComparison(
        before, after, before_build=before_build, after_build=after_build,
        before_fingerprints=before_fingerprints, after_fingerprints=after_fingerprints,
        max_candidates=max_candidates,
    )
