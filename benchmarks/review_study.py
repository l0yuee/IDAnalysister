"""Record and summarize paired review trials offline. No IDA connection."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from statistics import median
from tempfile import NamedTemporaryFile
from time import perf_counter_ns

VERSIONS = ("1.0", "2.0")
PROJECT_VERSIONS = ("2.0.1", "3.0.0")
VERDICTS = {"confirm": "C", "reject": "R", "uncertain": "U", "missed": None}
_MAX_BYTES = 4 * 1024 * 1024
_FIELDS = {"reviewer", "task", "version", "first_ms", "total_ms", "repeats", "decision"}


def _versions(study):
    return PROJECT_VERSIONS if study["schema_version"] == 2 else VERSIONS


def _count(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError("out-of-range count or time")
    return value


def _slot(study, seen, reviewer, task, version):
    _count(reviewer, 1, study["reviewers"])
    _count(task, 1, len(study["key"]))
    if version not in _versions(study):
        raise ValueError("unknown version")
    pair = reviewer, task
    if version in seen.get(pair, {}):
        raise ValueError("this reviewer, task and version have already been recorded")
    first = _versions(study)[(reviewer + task) % 2]
    if pair not in seen and version != first:
        raise ValueError(f"record version {first} first for this pair")
    return pair


def _checked(study):
    if type(study) is not dict or set(study) != {
        "type", "schema_version", "reviewers", "key", "limit_ms", "observations",
    }:
        raise ValueError("unexpected study fields")
    if study["type"] != "ReviewStudy" or type(study["schema_version"]) is not int or study["schema_version"] not in (1, 2):
        raise ValueError("unsupported study format")
    reviewers = _count(study["reviewers"], 1, 64)
    key = study["key"]
    if type(key) is not str or not 1 <= len(key) <= 128 or set(key) - set("CRU"):
        raise ValueError("provide 1 to 128 task answers using C, R and U")
    limit = _count(study["limit_ms"], 1, 86_400_000)
    records = study["observations"]
    if type(records) is not list or len(records) > len(key) * reviewers * 2:
        raise ValueError("invalid trial count")
    seen = {}
    for row in records:
        if type(row) is not dict or set(row) != _FIELDS:
            raise ValueError("unexpected trial fields")
        pair = _slot(study, seen, row["reviewer"], row["task"], row["version"])
        if type(row["decision"]) is not str or row["decision"] not in VERDICTS:
            raise ValueError("unknown decision")
        total = _count(row["total_ms"], 1, limit)
        if row["first_ms"] is not None:
            _count(row["first_ms"], 0, total)
        _count(row["repeats"], 0, 1_000_000)
        seen.setdefault(pair, {})[row["version"]] = row
    return seen


def _measure(values, versions):
    """Summarize the same pairs in both columns, never impute an unobserved time."""
    result = {"pairs": len(values)}
    for version, column in zip(versions, (0, 1), strict=True):
        numbers = [pair[column] for pair in values]
        result[version] = dict(median=median(numbers) if numbers else None, total=sum(numbers) if numbers else None)
    changes = [new - old for old, new in values]
    result["median_paired_change"] = median(changes) if changes else None
    return result


def summarize(study: dict) -> dict:
    """Return paired outcomes and coverage counts, excluding identities and the answer key."""
    seen = _checked(study)
    planned = study["reviewers"] * len(study["key"])
    paired = [pair for pair in seen.values() if len(pair) == 2]
    results = {}
    versions = _versions(study)
    for version in versions:
        rows = [pair[version] for pair in paired]
        missed = sum(r["decision"] == "missed" for r in rows)
        wrong = sum(
            r["decision"] != "missed" and VERDICTS[r["decision"]] != study["key"][r["task"] - 1]
            for r in rows
        )
        submitted = len(rows) - missed
        results[version] = {
            "recorded": sum(version in pair for pair in seen.values()),
            "first_in_pair": sum(next(iter(pair)) == version for pair in paired),
            "evidence_located": sum(r["first_ms"] is not None for r in rows),
            "submitted": submitted, "correct": submitted - wrong, "missed": missed, "wrong": wrong,
            "missed_rate": missed / len(rows) if rows else None,
            "wrong_per_submission": wrong / submitted if submitted else None,
        }
    measurements = {}
    for name, field in (
        ("first_evidence_ms", "first_ms"), ("completion_ms", "total_ms"),
        ("elapsed_ms", "total_ms"), ("repeats", "repeats"),
    ):
        measurements[name] = _measure([
            (pair[versions[0]][field], pair[versions[1]][field]) for pair in paired
            if all(r[field] is not None and (name != "completion_ms" or r["decision"] != "missed")
                   for r in pair.values())
        ], versions)
    return dict(type="ReviewStudySummary", schema_version=study["schema_version"], reviewers=study["reviewers"],
                tasks=len(study["key"]), limit_ms=study["limit_ms"], planned_pairs=planned, paired=len(paired),
                unpaired=len(seen) - len(paired), unstarted=planned - len(seen), results=results,
                measurements=measurements)


def _text(result):
    yield (f"Paired {result['paired']}/{result['planned_pairs']}    "
           f"One trial only {result['unpaired']}    Unstarted {result['unstarted']}")
    if not result["paired"]:
        yield "No paired observations. No comparison is available."
        return
    for version, counts in result["results"].items():
        yield (f"{version}    First {counts['first_in_pair']}    Evidence located {counts['evidence_located']}    "
               f"Submitted {counts['submitted']}    Wrong {counts['wrong']}    Missed {counts['missed']}")
    a_name, b_name = _versions(result)
    yield f"{'Measure':22} {'Pairs':>6} {'Median ' + a_name:>12} {'Median ' + b_name:>12} {'Median paired change':>22}"
    for name, metric in result["measurements"].items():
        values = [metric[v]["median"] for v in _versions(result)] + [metric["median_paired_change"]]
        a, b, delta = ["n/a" if x is None else str(x) for x in values]
        yield f"{name:22} {metric['pairs']:>6} {a:>12} {b:>12} {delta:>22}"
    yield f"Change is {b_name} minus {a_name}. Check missing observations and errors alongside time."


def _timer(limit):
    """A human observer marks evidence and completion. Never inspect application state."""
    input(f"Time limit {limit} ms. Press Enter when the task starts. ")
    start = perf_counter_ns()
    first, repeats = None, 0
    while True:
        event = input("Enter e for first evidence, + for a repeat, or c/r/u/m to finish. ").strip().lower()
        elapsed_ns = perf_counter_ns() - start
        if elapsed_ns > limit * 1_000_000:
            return first, limit, repeats, "missed"
        elapsed = elapsed_ns // 1_000_000
        if event == "e" and first is None:
            first = elapsed
        elif event == "+":
            repeats += 1
        elif event in ("c", "r", "u", "m"):
            decision = {"c": "confirm", "r": "reject", "u": "uncertain", "m": "missed"}[event]
            return first, max(1, elapsed), repeats, decision


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate study field")
    return obj


def _read(path):
    if not path.is_file() or path.is_symlink():
        raise ValueError("expected a local study file")
    with path.open("rb") as stream:
        data = stream.read(_MAX_BYTES + 1)
    if len(data) > _MAX_BYTES:
        raise ValueError("study exceeds 4 MiB")
    return data


def _write(path, study, original=None):
    _checked(study)
    data = (json.dumps(study, allow_nan=False, separators=(",", ":")) + "\n").encode("ascii")
    if original is None:
        with path.open("xb") as stream:
            stream.write(data)
        return
    tmp = NamedTemporaryFile(dir=path.parent, delete=False)
    try:
        with tmp:
            tmp.write(data)
        if _read(path) != original:
            raise ValueError("study changed during recording")
        Path(tmp.name).replace(path)
    finally:
        Path(tmp.name).unlink(missing_ok=True)


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    actions = cli.add_subparsers(dest="action", required=True)
    init = actions.add_parser("init", help="create an empty study, with one C/R/U answer per task")
    init.add_argument("--reviewers", type=int, required=True)
    init.add_argument("--project", action="store_true", help="compare 2.0.1 and 3.0.0")
    init.add_argument("--key", required=True)
    init.add_argument("--limit-ms", type=int, default=300_000)
    record = actions.add_parser("record", help="enter one externally timed observation")
    record.add_argument("--first-ms", type=lambda s: None if s == "none" else int(s), required=True)
    record.add_argument("--total-ms", type=int, required=True)
    record.add_argument("--repeats", type=int, required=True)
    record.add_argument("--decision", choices=VERDICTS, required=True)
    timer = actions.add_parser("time", help="use a local observer stopwatch")
    for action in (record, timer):
        action.add_argument("--reviewer", type=int, required=True)
        action.add_argument("--task", type=int, required=True)
        action.add_argument("--version", choices=VERSIONS + PROJECT_VERSIONS, required=True)
    summary = actions.add_parser("summary", help="compare paired trials only")
    summary.add_argument("--json", action="store_true")
    for action in (init, record, timer, summary):
        action.add_argument("study", type=Path, help="local review study .json file")
    args = cli.parse_args(argv)
    if args.study.suffix.lower() != ".json":
        cli.error("choose a study file ending in .json")
    try:
        if args.action == "init":
            _write(args.study, dict(type="ReviewStudy", schema_version=2 if args.project else 1, reviewers=args.reviewers,
                                    key=args.key, limit_ms=args.limit_ms, observations=[]))
            a, b = PROJECT_VERSIONS if args.project else VERSIONS
            print(f"Empty study created. Even reviewer + task starts with {a}. Odd starts with {b}.")
            return 0
        original = _read(args.study)
        study = json.loads(original.decode("utf-8-sig"), object_pairs_hook=_unique)
        if args.action == "summary":
            result = summarize(study)
            print(json.dumps(result, allow_nan=False, indent=2) if args.json else "\n".join(_text(result)))
            return 0
        _slot(study, _checked(study), args.reviewer, args.task, args.version)
        if args.action == "time":
            args.first_ms, args.total_ms, args.repeats, args.decision = _timer(study["limit_ms"])
        study["observations"].append({name: getattr(args, name) for name in sorted(_FIELDS)})
        _write(args.study, study, original)
        print("One trial recorded.")
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError, EOFError):
        cli.error("could not read or save the study. Use a new file for init and valid UTF-8 JSON for other commands.")
    except ValueError as error:
        cli.error(str(error))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
