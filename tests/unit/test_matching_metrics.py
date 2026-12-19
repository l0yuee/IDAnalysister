"""Verify matching denominators and review operations on independent synthetic sources."""

from dataclasses import replace
import json

import pytest

from benchmarks import matching
from idanalysister import compare_builds


@pytest.fixture(scope="module")
def rows():
    results = matching.run()
    assert json.loads(json.dumps(results, allow_nan=False)) == results
    assert matching.run() == results
    assert len(results["cases"]) == 5
    return {row["case"]: row for row in results["cases"]}


@pytest.mark.parametrize(("name", "count", "automatic", "missing", "absent", "suggested", "hits", "ambiguous"), [
    ("relocation", 4, 4, 0, 0, 0, 0, 0),
    ("reorder", 4, 0, 4, 0, 3, 3, 0),
    ("inlining", 4, 0, 3, 1, 4, 3, 0),
    ("duplicates", 4, 0, 4, 0, 6, 4, 2),
    ("deletion", 3, 0, 3, 1, 3, 3, 0),
])
def test_automatic_and_candidate_metrics(rows, name, count, automatic, missing, absent, suggested, hits, ambiguous):
    row = rows[name]
    assert (row["before"], row["after"]) == (4, count)
    assert row["automatic"] == dict(correct=automatic, wrong=0, unmatched=missing, expected_absent=absent,
                                    added=0, removed=0, changed=0)
    assert row["candidates"] == dict(
        count=suggested, correct=hits, incorrect=suggested - hits, eligible=missing,
        recall=hits / missing if missing else None, ambiguous=ambiguous, truncated=0,
    )


@pytest.mark.parametrize(("name", "action", "confirm", "outside", "reject", "added", "removed"), [
    ("relocation", "retract", 0, 0, 0, 0, 0),
    ("reorder", "confirm_correct", 4, 1, 0, 0, 0),
    ("inlining", "confirm_wrong", 3, 0, 1, 1, 1),
    ("duplicates", "confirm_wrong", 4, 0, 2, 0, 0),
    ("deletion", "confirm_correct", 3, 0, 0, 0, 1),
])
def test_intentional_mistake_and_complete_undo(rows, name, action, confirm, outside, reject, added, removed):
    row = rows[name]
    trial = row["trial"]
    assert trial["action"] == action and trial["wrong"] == int(action == "confirm_wrong")
    assert trial["restored"]
    assert row["reviewed"] == dict(
        confirmed=confirm, outside_suggestions=outside, rejected=reject, added=added, removed=removed,
        remaining=0, correct=4 - removed, wrong=0, unmatched=0, expected_absent=removed,
    )
    assert row["undo"] == dict(count=confirm + reject + added + removed, restored=True)


def test_source_names_do_not_enter_identity_reports_or_fingerprints():
    original = matching._ORIGINAL
    renamed = tuple(replace(source, role=f"hidden_truth_{i}") for i, source in enumerate(original))
    image = matching._image(0x1000, original)
    assert image == matching._image(0x1000, renamed)
    a, b = matching._capture(image, original), matching._capture(image, renamed)
    assert a.report == b.report and a.hints == b.hints and a.truth != b.truth
    assert all(not hint.caller and not hint.target for hint in a.hints.values())
    assert "hidden_truth_" not in b.report.to_json()


def test_wrong_independent_answer_key_detects_bad_automatic_mapping():
    source = matching._ORIGINAL
    old = matching._capture(matching._image(0x1000, source), source)
    new = matching._capture(matching._image(0x5000, source), source)
    comparison = compare_builds(old.report, new.report, before_build=old.image, after_build=new.image)
    swapped = {old.truth["open"]: new.truth["display"], old.truth["display"]: new.truth["open"]}
    assert comparison.score(swapped)["wrong"] == 2


def test_denominator_survives_missing_hints():
    name, before, after = next(case for case in matching._cases() if case[0] == "reorder")
    previous = matching._capture(matching._image(0x1000, before), before)
    current = matching._capture(matching._image(0x5000, after), after)
    result = matching._measure(name, previous, replace(current, hints={}))
    assert result["candidates"]["recall"] == 0 and result["candidates"]["eligible"] == 4
    assert result["trial"]["action"] == "none" and result["reviewed"]["outside_suggestions"] == 4
    assert result["undo"]["restored"]


def test_manifest_detects_missing_or_misaligned_generated_transfer(monkeypatch):
    monkeypatch.setitem(matching._OFFSETS, "copy", 999)
    with pytest.raises(RuntimeError, match="source manifest"):
        matching.run()
