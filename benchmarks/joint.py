"""Score observed tuples without inferring any from per-position alternatives."""
from __future__ import annotations

from .scoring import _integer, _unwrap

# Independent statement-level oracles for the branching C transfers.
_BASE = {"pass_select": ((29, 12, 34), (31, 12, 34))}
_HOLDOUT = {
    "dimensions": ((7, 360, 640), (7, 640, 360)),
    "select_format": ((9, 8, 24), (9, 12, 24)),
}


def oracle(suite):
    if suite == "warehouse":
        return {"shipping": ((21, 6, 480), (21, 12, 240)), "invoice": ((25, 32, 175), (25, 64, 175))}
    if suite == "layout":
        return {"grid": ((11, 64, 12), (11, 256, 3)), "packing": ((17, 2, 37), (17, 4, 37))}
    return _HOLDOUT if suite == "holdout" else _BASE


def observe(paths):
    tuples = set()
    unresolved = len(paths.unresolved)
    for choice in paths.combinations:
        values = list(map(_unwrap, choice.values))
        if all(map(_integer, values)):
            tuples.add(tuple(v.value for v in values))
        else:
            unresolved += 1
    return dict(observed=[list(t) for t in sorted(tuples)], complete=paths.complete and not unresolved,
                unresolved=unresolved, truncated=paths.truncated,
                unverified=sum(not p.verified for choice in paths.combinations for p in choice.paths))


def _read(row):
    if (type(row) is not dict or type(row.get("complete")) is not bool or type(row.get("observed")) is not list
            or type(row.get("truncated")) is not bool or type(row.get("unresolved")) is not int
            or row["unresolved"] < 0 or type(row.get("unverified")) is not int or row["unverified"] < 0):
        raise ValueError("invalid joint observation")
    result = set()
    for item in row["observed"]:
        if type(item) is not list or len(item) != 3 or any(type(v) is not int for v in item):
            raise ValueError("expected an integer argument triple")
        result.add(tuple(item))
    if len(result) != len(row["observed"]) or (row["complete"] and (
        row["truncated"] or row["unresolved"] or not result
    )):
        raise ValueError("inconsistent joint observation")
    return result


def evaluate(answers, observed, baseline=None):
    """Missing or truncated results cannot count as exact, even with all expected triples."""
    if observed.keys() - answers.keys():
        raise ValueError("unexpected joint observation")
    samples, regressions = {}, []
    exact = extra = covered = total = 0
    prior = None
    if baseline is not None and "joint_paths" in baseline:
        section = baseline["joint_paths"]
        if type(section) is not dict or type(section.get("samples")) is not dict or section["samples"].keys() != answers.keys():
            raise ValueError("incomplete joint baseline")
        prior = section["samples"]
    for key, tuples in answers.items():
        row = observed.get(key, dict(observed=[], complete=False, unresolved=0, truncated=False, unverified=0))
        result, expected = _read(row), set(tuples)
        correct = result == expected and row["complete"]
        samples[key] = dict(row, expected=[list(t) for t in sorted(expected)], exact=correct, missing=key not in observed)
        exact += correct
        extra += len(result - expected)
        covered += len(result & expected)
        total += len(expected)
        if prior is not None:
            previous = _read(prior[key])
            missing = prior[key].get("missing")
            if type(missing) is not bool or (missing and (previous or prior[key]["unresolved"]
                                                        or prior[key]["unverified"] or prior[key]["truncated"])):
                raise ValueError("invalid joint baseline coverage")
            if prior[key].get("expected") != samples[key]["expected"]:
                raise ValueError("joint oracle changed")
            if ((previous & expected) - result or (result - expected) - previous
                    or (not missing and key not in observed)
                    or (prior[key]["complete"] and not row["complete"])):
                regressions.append(key)
    return dict(exact_calls=exact, calls=len(answers), covered=covered, expected=total, extra=extra,
                missing=len(answers.keys() - observed.keys()), regressions=regressions, samples=samples)
