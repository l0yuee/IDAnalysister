"""Score raw integer call arguments against an independent, exhaustive oracle."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Mapping
from dataclasses import dataclass

from idanalysister import ArgumentResult, Concrete, MemoryRef, Unknown, ValueKind

# A sample names one argument of one static call site. Its oracle is the
# complete set of possible integers, including both sides of a branch.
type Oracle = Mapping[str, tuple[int, ...]]
_STATES = ("correct", "false_concrete", "unknown", "symbolic", "missing")


def _ratio(a: int, b: int) -> float | None:
    return a / b if b else None


def _values(numbers, *, allow_empty=False) -> tuple[str, ...]:
    if not isinstance(numbers, (tuple, list)) or (not allow_empty and not numbers):
        raise ValueError("expected a sequence of integers")
    if any(type(n) is not int for n in numbers) or len(set(numbers)) != len(numbers):
        raise ValueError("expected distinct integers")
    return tuple(hex(n) for n in sorted(numbers))


def _unwrap(value):
    for _ in range(64):
        if not isinstance(value, MemoryRef):
            return value
        value = value.value
    if isinstance(value, MemoryRef):
        raise ValueError("invalid or excessively nested memory reference")
    return value


def _integer(value) -> bool:
    return (
        isinstance(value, Concrete)
        and value.kind in (ValueKind.INT, ValueKind.POINTER)
        and type(value.value) is int
    )


@dataclass(frozen=True)
class _Sample:
    key: str
    expected: tuple[str, ...]
    status: str
    actual: str | None = None
    candidates: tuple[str, ...] = ()
    reason: str | None = None

    @property
    def hits(self) -> set[str]:
        return set(self.expected).intersection(self.candidates)

    def record(self) -> dict:
        return {
            "key": self.key,
            "expected": list(self.expected),
            "status": self.status,
            "actual": self.actual,
            "candidates": list(self.candidates),
            "reason": self.reason,
        }


def _score(key: str, values: tuple[int, ...], arg: ArgumentResult | None) -> _Sample:
    if type(key) is not str or not key:
        raise ValueError("sample keys must be nonempty strings")
    expected = _values(values)
    if arg is None:
        return _Sample(key, expected, "missing")
    raw = _unwrap(arg.raw_value)
    actual = reason = None
    if isinstance(raw, Concrete):
        # A singleton chosen from two valid alternatives is still a false
        # assertion of certainty. A float or bool is not a raw integer.
        actual = hex(raw.value) if _integer(raw) else None
        status = "correct" if (actual,) == expected else "false_concrete"
    elif isinstance(raw, Unknown):
        status = "unknown"
        reason = raw.reason.name
    else:
        status = "symbolic"
    seen = set()
    for candidate in arg.candidates:
        item = _unwrap(candidate.value)
        if _integer(item):
            seen.add(item.value)
    return _Sample(key, expected, status, actual, _values(tuple(seen), allow_empty=True), reason)


def _hex_list(record: dict, field: str) -> tuple[str, ...]:
    items = record.get(field)
    if not isinstance(items, list) or any(type(s) is not str for s in items):
        raise ValueError(f"invalid baseline {field}")
    canonical = _values([int(s, 16) for s in items], allow_empty=field == "candidates")
    if sorted(items) != sorted(canonical):
        raise ValueError(f"invalid baseline {field}")
    return canonical


def _baseline(data: dict) -> dict[str, _Sample]:
    if (
        not isinstance(data, dict)
        or type(data.get("schema_version")) is not int
        or data["schema_version"] != 1
        or not isinstance(data.get("samples"), list)
    ):
        raise ValueError("expected an accuracy report with schema_version 1")
    counts = data.get("counts")
    if (
        not isinstance(counts, dict)
        or type(counts.get("total")) is not int
        or counts["total"] != len(data["samples"])
    ):
        raise ValueError("incomplete baseline sample set")
    rows = {}
    for record in data["samples"]:
        if not isinstance(record, dict):
            raise ValueError("invalid baseline sample")
        key = record.get("key")
        if type(key) is not str or not key or key in rows:
            raise ValueError("missing or duplicate baseline sample key")
        expected = _hex_list(record, "expected")
        candidates = _hex_list(record, "candidates")
        status, actual = record.get("status"), record.get("actual")
        if status not in _STATES or (
            actual is not None and (type(actual) is not str or hex(int(actual, 16)) != actual)
        ):
            raise ValueError("invalid baseline result")
        if (
            (status == "correct") != (expected == (actual,))
            or (actual is not None and status not in ("correct", "false_concrete"))
            or (status == "missing" and candidates)
        ):
            raise ValueError("inconsistent baseline result")
        rows[key] = _Sample(key, expected, status, actual, candidates)
    return rows


def _regressions(current: dict[str, _Sample], baseline: dict, require_full_baseline: bool) -> list[dict]:
    previous = _baseline(baseline)
    if require_full_baseline and current.keys() - previous.keys():
        raise ValueError("incomplete baseline for the selected suite")
    changes = []
    for key, old in sorted(previous.items()):
        row = current.get(key)
        if row is None:
            reasons = ["removed"]
        else:
            if row.expected != old.expected:
                raise ValueError(f"oracle changed for {key}, use a new baseline")
            reasons = []
            if row.status == "missing" and old.status != "missing":
                reasons.append("missing")
            if row.status == "false_concrete" and old.status != "false_concrete":
                reasons.append("new_false_concrete")
            if old.status == "correct" and row.status != "correct":
                reasons.append("lost_correct")
            if old.status == "symbolic" and row.status == "unknown":
                reasons.append("lost_symbolic")
            if old.hits - row.hits:
                reasons.append("lost_candidate")
            if set(row.candidates).difference(row.expected, old.candidates):
                reasons.append("new_unexpected_candidate")
        if reasons:
            changes.append(
                {"key": key, "before": old.status, "after": row.status if row else None, "reasons": reasons}
            )
    return changes


def analyst_metrics(data: dict) -> dict:
    """Recompute call-level outcomes on v1 snapshots without changing old denominators."""
    rows = _baseline(data)
    calls = defaultdict(list)
    single, multiple = [], []
    extras = 0
    for sample in rows.values():
        prefix, sep, index = sample.key.rpartition("/")
        calls[prefix if sep and index.isdecimal() else sample.key].append(sample)
        (single if len(sample.expected) == 1 else multiple).append(sample)
        extras += len(set(sample.candidates).difference(sample.expected))

    def exact(row):
        return row.expected == row.candidates and row.status not in ("missing", "false_concrete")

    def metric(n, total):
        return {"count": n, "total": total, "rate": _ratio(n, total)}

    return {
        "unique_recovered": metric(sum(s.status == "correct" for s in single), len(single)),
        "multiple_exact": metric(sum(map(exact, multiple)), len(multiple)),
        "calls_exact": metric(sum(all(map(exact, group)) for group in calls.values()), len(calls)),
        "calls_observed": metric(sum(any(s.status != "missing" for s in group) for group in calls.values()),
                                 len(calls)),
        "extra_candidates": extras,
    }


def evaluate(
    expected: Oracle,
    observed: Mapping[str, ArgumentResult],
    *,
    baseline: dict | None = None,
    require_full_baseline: bool = False,
) -> dict:
    """Compute rates over the oracle, even for unrecognized calls and absent arguments.

    Use an explicit empty tuple of candidates when evidence is disabled. The
    returned dictionary is directly serializable and can be a future baseline.
    """
    if set(observed) - set(expected):
        raise ValueError("unexpected sample key in observations")
    samples = {key: _score(key, values, observed.get(key)) for key, values in expected.items()}
    states = Counter(s.status for s in samples.values())
    concrete = states["correct"] + states["false_concrete"]
    total = len(samples)
    hits = sum(len(s.hits) for s in samples.values())
    alternatives = sum(len(s.expected) for s in samples.values())
    regressions = _regressions(samples, baseline, require_full_baseline) if baseline is not None else []
    result = {
        "schema_version": 1,
        "counts": {
            "total": total,
            "concrete": concrete,
            **{k: states[k] for k in _STATES},
            "expected_candidates": alternatives,
            "covered_candidates": hits,
        },
        "metrics": {
            "precision": _ratio(states["correct"], concrete),
            "resolution_rate": _ratio(concrete, total),
            "false_concrete_rate": _ratio(states["false_concrete"], total),
            "unknown_rate": _ratio(states["unknown"] + states["missing"], total),
            "candidate_coverage": _ratio(hits, alternatives),
            "regression_count": len(regressions) if baseline is not None else None,
        },
        "regressions": regressions,
        "unexpected_candidates": [
            {"key": key, "values": sorted(extra)}
            for key, sample in sorted(samples.items())
            if (extra := set(sample.candidates).difference(sample.expected))
        ],
        "samples": [samples[key].record() for key in sorted(samples)],
    }
    result["analyst"] = analyst_metrics(result)
    return result
