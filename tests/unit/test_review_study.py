"""Scoring and observer controls with synthetic trials only."""

import json

import pytest

from benchmarks import review_study as study


def _init(path, key="CRU", reviewers=2, limit=100):
    assert study.main(["init", str(path), "--reviewers", str(reviewers),
                       "--key", key, "--limit-ms", str(limit)]) == 0


def _trial(path, reviewer, task, version):
    return [str(path), "--reviewer", str(reviewer), "--task", str(task), "--version", version]


def _record(path, reviewer, task, version, first, total, repeats, decision):
    args = _trial(path, reviewer, task, version)
    assert study.main(["record", *args, "--first-ms", "none" if first is None else str(first),
                       "--total-ms", str(total), "--repeats", str(repeats), "--decision", decision]) == 0


def _load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def _summary(path, capsys):
    capsys.readouterr()
    assert study.main(["summary", str(path), "--json"]) == 0
    text = capsys.readouterr().out
    assert path.name not in text
    reply = json.loads(text)
    assert set(reply).isdisjoint({"key", "observations", "path", "reviewer"})
    return reply


def test_empty_and_incomplete_studies_have_no_comparison(tmp_path, capsys):
    path = tmp_path / "study.json"
    _init(path)
    assert _load(path)["observations"] == []
    for count in (0, 2):
        if count:
            # Same task and different reviewers must never be paired.
            _record(path, 1, 1, "1.0", 0, 1, 0, "confirm")
            _record(path, 2, 1, "2.0", 0, 1, 0, "confirm")
        stats = _summary(path, capsys)
        assert stats["planned_pairs"] == 6 and stats["paired"] == 0
        assert stats["unpaired"] == count and stats["unstarted"] == 6 - count
        for counts in stats["results"].values():
            assert counts["recorded"] == count // 2
            assert counts["missed_rate"] is counts["wrong_per_submission"] is None
        for metric in stats["measurements"].values():
            assert metric["pairs"] == 0 and metric["median_paired_change"] is None
            assert metric["1.0"] == metric["2.0"] == {"median": None, "total": None}
        study.main(["summary", str(path)])
        assert "No paired observations" in capsys.readouterr().out


def test_pairing_and_missingness_do_not_hide_wrong_answers_or_timeouts(tmp_path, capsys):
    path = tmp_path / "study.json"
    _init(path)
    _record(path, 1, 1, "1.0", 10, 50, 3, "confirm")
    _record(path, 1, 2, "2.0", None, 55, 2, "uncertain")
    _record(path, 1, 3, "1.0", None, 100, 1, "missed")
    _record(path, 2, 1, "2.0", 5, 7, 4, "reject")
    _record(path, 1, 3, "2.0", 11, 45, 0, "uncertain")
    _record(path, 1, 2, "1.0", 20, 40, 1, "reject")
    _record(path, 1, 1, "2.0", 8, 30, 1, "confirm")
    stats = _summary(path, capsys)
    assert (stats["planned_pairs"], stats["paired"], stats["unpaired"], stats["unstarted"]) == (6, 3, 1, 2)
    assert stats["results"]["1.0"] == {
        "recorded": 3, "first_in_pair": 2, "evidence_located": 2, "submitted": 2,
        "correct": 2, "missed": 1, "wrong": 0, "missed_rate": 1 / 3, "wrong_per_submission": 0,
    }
    assert stats["results"]["2.0"] == {
        "recorded": 4, "first_in_pair": 1, "evidence_located": 2, "submitted": 3,
        "correct": 2, "missed": 0, "wrong": 1, "missed_rate": 0, "wrong_per_submission": 1 / 3,
    }
    times = stats["measurements"]
    assert times["first_evidence_ms"] == {
        "pairs": 1, "1.0": {"median": 10, "total": 10}, "2.0": {"median": 8, "total": 8},
        "median_paired_change": -2,
    }
    assert times["completion_ms"] == {
        "pairs": 2, "1.0": {"median": 45, "total": 90}, "2.0": {"median": 42.5, "total": 85},
        "median_paired_change": -2.5,
    }
    assert times["elapsed_ms"] == {
        "pairs": 3, "1.0": {"median": 50, "total": 190}, "2.0": {"median": 45, "total": 130},
        "median_paired_change": -20,
    }
    assert times["repeats"] == {
        "pairs": 3, "1.0": {"median": 1, "total": 5}, "2.0": {"median": 1, "total": 3},
        "median_paired_change": -1,
    }
    study.main(["summary", str(path)])
    table = capsys.readouterr().out
    assert "Paired 3/6" in table and "Wrong 1" in table and "Missed 1" in table
    assert "2.0 minus 1.0" in table and path.name not in table


def test_change_is_median_of_within_pair_changes(tmp_path):
    path = tmp_path / "study.json"
    _init(path, key="CCC", reviewers=1, limit=101)
    for task, (old, new) in enumerate([(10, 70), (100, 71), (101, 1)], 1):
        versions = [("1.0", old), ("2.0", new)]
        if task == 2:
            versions.reverse()
        for version, total in versions:
            _record(path, 1, task, version, None, total, 0, "missed")
    report = study.summarize(_load(path))
    metric = report["measurements"]["elapsed_ms"]
    assert metric["median_paired_change"] == -29
    assert metric["2.0"]["median"] - metric["1.0"]["median"] == -30
    assert report["measurements"]["completion_ms"]["pairs"] == 0
    assert report["results"]["1.0"]["wrong_per_submission"] is None
    assert report["results"]["2.0"]["missed_rate"] == 1


@pytest.mark.parametrize("key,reviewers,limit", [
    ("", 1, 1), ("Cx", 2, 2), ("C" * 129, 1, 1), ("C", 0, 1), ("R", 65, 1),
    ("U", 1, 0), ("C", 1, 86_400_001),
])
def test_invalid_design_creates_nothing(tmp_path, key, reviewers, limit):
    with pytest.raises(SystemExit, match="2"):
        _init(tmp_path / "study.json", key, reviewers, limit)
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("trial", [
    (1, 1, "2.0", 1, 1, 1, "confirm"),  # wrong order
    (1, 2, "1.0", 1, 1, 1, "reject"),
    (3, 1, "1.0", 1, 1, 1, "confirm"),
    (1, 0, "2.0", 1, 1, 1, "confirm"),
    (1, 1, "1.0", 4, 3, 1, "confirm"),
    (1, 1, "1.0", -1, 3, 1, "confirm"),
    (1, 1, "1.0", 0, 0, 1, "confirm"),
    (1, 1, "1.0", None, 101, 1, "missed"),
    (1, 1, "1.0", 1, 1, -1, "confirm"),
    (1, 1, "1.0", 1, 1, 1, "free-text"),
])
def test_invalid_trial_leaves_file_intact(tmp_path, trial):
    path = tmp_path / "study.json"
    _init(path)
    original = path.read_bytes()
    with pytest.raises(SystemExit, match="2"):
        _record(path, *trial)
    assert path.read_bytes() == original


def test_project_study_requires_matching_release_names(tmp_path, capsys):
    path = tmp_path / "v3.json"
    study.main(["init", str(path), "--key", "C", "--reviewers", "1", "--project"])
    assert not _summary(path, capsys)["paired"]
    with pytest.raises(SystemExit):
        _record(path, 1, 1, "1.0", 5, 10, 0, "confirm")
    _record(path, 1, 1, "2.0.1", 5, 20, 2, "confirm")
    _record(path, 1, 1, "3.0.0", 2, 13, 1, "reject")
    stats = _summary(path, capsys)
    assert stats["results"]["3.0.0"]["wrong"] == 1
    assert stats["measurements"]["elapsed_ms"]["median_paired_change"] == -7
    study.main(["summary", str(path)])
    assert "3.0.0 minus 2.0.1" in capsys.readouterr().out


def test_existing_study_and_previous_decisions_cannot_be_overwritten(tmp_path):
    path = tmp_path / "study.json"
    _init(path)
    _record(path, 1, 1, "1.0", None, 100, 1, "missed")
    original = path.read_bytes()
    with pytest.raises(SystemExit):
        _init(path)
    with pytest.raises(SystemExit):
        _record(path, 1, 1, "1.0", 10, 30, 1, "reject")
    assert path.read_bytes() == original


def test_edited_files_fail_validation_without_echoing_unexpected_fields(tmp_path, capsys):
    path = tmp_path / "study.json"
    _init(path)
    _record(path, 1, 1, "1.0", None, 1, 1, "missed")
    valid = _load(path)
    row = valid["observations"][0]
    for edit in ({"path": "private-marker"}, {"schema_version": True}, {"reviewers": 1.5},
                 {"observations": [row, row]}, {"observations": [dict(row, total_ms=True)]},
                 {"observations": [dict(row, note="private-marker")]},
                 {"observations": [dict(row, version="private-marker")]}):
        path.write_text(json.dumps(valid | edit), encoding="utf-8")
        with pytest.raises(SystemExit):
            study.main(["summary", str(path)])
        assert "private-marker" not in capsys.readouterr().err
    path.write_text('{"key":"C","key":"U"}', encoding="utf-8")
    with pytest.raises(SystemExit):
        study.main(["summary", str(path)])
    assert "duplicate study field" in capsys.readouterr().err


def test_file_type_and_size_guardrails(tmp_path, monkeypatch):
    with pytest.raises(SystemExit):
        _init(tmp_path / "study.txt")
    path = tmp_path / "study.json"
    _init(path)
    monkeypatch.setattr(study, "_MAX_BYTES", 40)
    with pytest.raises(SystemExit):
        study.main(["summary", str(path)])


@pytest.mark.parametrize("events,times,expected", [
    (["", "E", "+", "e", "r"], [0, 3, 4, 5, 7], (3, 7, 1, "reject")),
    (["", "e", "+"], [0, 4, 101], (4, 100, 0, "missed")),
    (["", "+", "u"], [0, 5, 100], (None, 100, 1, "uncertain")),
    (["", "m"], [0, 7], (None, 7, 0, "missed")),
    (["", "c"], [0, 0], (None, 1, 0, "confirm")),
])
def test_local_observer_timer(tmp_path, monkeypatch, events, times, expected):
    path = tmp_path / "study.json"
    _init(path)
    events, ticks = iter(events), iter(times)
    monkeypatch.setattr("builtins.input", lambda _: next(events))
    monkeypatch.setattr(study, "perf_counter_ns", lambda: next(ticks) * 1_000_000)
    assert study.main(["time", *_trial(path, 1, 1, "1.0")]) == 0
    row = _load(path)["observations"][0]
    assert (row["first_ms"], row["total_ms"], row["repeats"], row["decision"]) == expected


def test_observer_does_not_clobber_a_record_saved_during_timing(tmp_path, monkeypatch):
    path = tmp_path / "study.json"
    _init(path)

    def other_recorder(limit):
        _record(path, 2, 1, "2.0", 0, limit, 2, "uncertain")
        return 2, 5, 1, "confirm"

    monkeypatch.setattr(study, "_timer", other_recorder)
    with pytest.raises(SystemExit):
        study.main(["time", *_trial(path, 1, 1, "1.0")])
    assert _load(path)["observations"][0]["reviewer"] == 2
    assert list(tmp_path.iterdir()) == [path]
