"""Review semantics stay separate from value-only matching and job completion."""
import csv
import json
from dataclasses import replace
from pathlib import Path

import pytest

from benchmarks.scoring import analyst_metrics, evaluate
from idanalysister import (
    CDECL, ArgumentResult, ArgumentTrace, BatchFailure, BatchReport, CallSiteResult, Candidate,
    Concrete, EvidenceLevel, EvidenceStep, ExtractionReport, ParamExtractor, QueryScope, Unknown, UnknownReason,
)

V = Concrete(25)
T = ArgumentTrace((EvidenceStep("definition", 0x10), EvidenceStep("register", 0x11)),
                  candidates=(Candidate(V, (0x10,)),), is_complete=True)
A = ArgumentResult(0, V, V, trace=T)
SITE = CallSiteResult(0x20, 0x100, (A,), 0x10)
SCOPE = QueryScope(convention="cdecl", analysis_mode="balanced", num_args=1, tracing=True)
BASE = ExtractionReport(0x100, (SITE,), scope=SCOPE)


def changed(arg, **kwargs):
    return replace(BASE, call_sites=(replace(SITE, arguments=(arg,)),), **kwargs)


def test_legacy_and_review_modes_are_independent():
    arg = replace(A, trace=replace(T, assumptions=("guessed_prototype",)))
    newer = changed(arg)
    assert A.evidence_level is EvidenceLevel.PROVEN
    assert arg.evidence_level is EvidenceLevel.ASSUMPTION_BASED
    assert BASE.diff(newer).changed == ()
    review = BASE.diff_evidence(newer)
    assert review.changed[0].arguments[0].fields == ("level", "assumptions")
    assert newer.filter_changes(BASE, field="assumptions").call_sites == newer.call_sites
    assert not newer.filter_changes(BASE, field="processed").call_sites
    assert review.to_dict()["changed"][0]["call_ea"] == "0x20"
    pair = replace(BASE, call_sites=(SITE, replace(newer.call_sites[0], call_ea=0x25)))
    assert pair.deduplicate().call_count == 1
    assert pair.deduplicate(evidence=True).call_count == 2
    assert len(pair.group_by_argument(0, evidence=True)) == 2
    assert pair.filter(assumption="guessed_prototype").call_count == 1


def test_evidence_event_order_and_work_are_not_semantic_changes():
    other = replace(T, evidence=T.evidence[::-1] + T.evidence, blocks_used=100, steps_used=101)
    assert not BASE.diff_evidence(changed(replace(A, trace=other))).changed
    new = changed(replace(A, trace=replace(T, candidates=(Candidate(V, (0x11,)),))))
    assert BASE.diff_evidence(new).changed[0].arguments[0].fields == ("origins",)
    assert BASE.diff_evidence(changed(replace(A, trace=None))).changed


def test_interpreted_unknown_with_complete_pointer_and_truncated_trace(tmp_path):
    reason = Unknown(UnknownReason.MEMORY_READ_FAILED, "unmapped")
    arg = replace(A, processed_value=reason)
    assert arg.is_unique and arg.review.interpretation == "unknown"
    assert arg.review.reason is reason.reason and arg.review.raw_reason is None
    trace = replace(T, evidence=T.evidence + (EvidenceStep("stop", 21), EvidenceStep("limit", 20, "block limit")),
                    truncated=True)
    report = changed(replace(arg, trace=trace))
    assert report.complete
    assert report.filter(coverage="truncated", limit="BLOCK", stop_ea=20).call_count == 1
    assert not report.filter(truncated=False).call_sites
    assert not changed(replace(A, trace=None)).filter(truncated=False).call_sites
    assert report.filter(truncated=True).scope.filters
    record = report.to_dict()["call_sites"][0]["arguments"][0]["review"]
    assert record["stop_ea"] == "0x14" and record["last_definition"] == "0x10"
    report.export_csv(tmp_path / "x.csv")
    with (tmp_path / "x.csv").open(encoding="utf-8-sig") as stream:
        row = next(csv.DictReader(stream))
    assert row["raw_coverage"] == "truncated" and row["stop_ea"] == "0x14"
    assert json.loads(row["query_scope"]) == SCOPE.to_dict()
    report.export_html(tmp_path / "x.html")
    assert "Raw coverage truncated" in (tmp_path / "x.html").read_text("utf-8")


@pytest.mark.parametrize(("other", "reason"), [
    (BASE.filter(func_ea=1), "filtered"),
    (replace(BASE, call_sites=(), cancelled=True), "cancelled"),
    (replace(BASE, call_sites=(), scope=QueryScope("single")), "single"),
    (replace(BASE, call_sites=(), scope=None), "unknown_scope"),
    (BatchReport((), (BatchFailure(0x100, "err"),)), "failed"),
    (BatchReport((), cancelled=True, requested_targets=(0x100,)), "cancelled"),
    (BatchReport((), requested_targets=(0x100,)), "not_processed"),
    (BatchReport(()), "outside_request"),
])
def test_coverage_gaps_are_never_counted_as_deletions(other, reason):
    delta = BASE.diff_evidence(other)
    assert not delta.removed and delta.uncovered[0].reason == reason
    assert other.diff_evidence(BASE).uncovered[0].missing_from == "before"
    assert BASE.diff(other).removed == (SITE,)


def test_full_target_removal_and_configuration_changes(port):
    empty = replace(BASE, call_sites=())
    assert BASE.diff_evidence(empty).removed == (SITE,)
    assert empty.diff_evidence(BASE).added == (SITE,)
    new = replace(BASE, scope=replace(SCOPE, engine_mode="compare"))
    assert BASE.diff_evidence(new).configuration_changed == (0x100,)
    assert new.filter_changes(BASE, field="configuration").call_count == 1
    with ParamExtractor(port, analysis_mode="strict") as ex:
        job = ex.extract_calls(0x100, CDECL, 1)
    assert job.scope.tracing is True and job.scope.analysis_mode == "strict"
    assert job.scope.num_args == 1 and job.scope.returns is False
    assert job.to_dict()["scope"]["source"] == "known_references"


@pytest.mark.parametrize("kwargs", [dict(truncated=1), dict(coverage="invalid"), dict(stop_ea=True),
                                     dict(assumption=2), dict(limit=object())])
def test_validation(kwargs):
    with pytest.raises(ValueError):
        BASE.filter(**kwargs)


def test_argument_predicates_do_not_cross_arguments():
    trace = replace(T, assumptions=("raw_memory",))
    other = replace(A, index=1, trace=trace)
    report = replace(BASE, call_sites=(replace(SITE, arguments=(A, other)),))
    assert not report.filter(arg_index=0, assumption="raw_memory").call_sites
    with pytest.raises(ValueError):
        BASE.diff_evidence(replace(BASE, call_sites=(replace(SITE, arguments=(A, A)),)))
    with pytest.raises(ValueError):
        BASE.filter_changes(BASE, field="unfamiliar")


def test_original_compiler_oracle_and_missing_calls_remain_in_denominator():
    root = Path(__file__).resolve().parents[3]
    stats = analyst_metrics(json.loads((root / "benchmarks/baselines/compiled.json").read_bytes()))
    for k, n, total in [("unique_recovered", 179, 198), ("multiple_exact", 8, 18), ("calls_exact", 46, 72)]:
        assert stats[k] == {"count": n, "total": total, "rate": n / total}
    score = evaluate({"a/0": (25,), "b/0": (25, 26), "b/1": (25,)}, {"a/0": A})["analyst"]
    assert score["calls_exact"]["rate"] == score["calls_observed"]["rate"] == .5
    assert score["multiple_exact"]["count"] == 0
    extra = replace(A, trace=replace(T, candidates=(*T.candidates, Candidate(Concrete(26)))))
    stats = evaluate({"call/0": (25,)}, {"call/0": extra})["analyst"]
    assert not stats["calls_exact"]["count"] and stats["extra_candidates"] == 1
