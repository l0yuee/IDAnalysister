"""Independent checks for missed sites, candidate edges and argument correlations."""

import json
from dataclasses import replace

import pytest

from benchmarks import discovery
from idanalysister import Concrete, UnknownReason


def test_offline_reference_counts_all_static_misses_and_unresolved_transfers():
    report = discovery.run()
    assert json.loads(json.dumps(report, allow_nan=False)) == discovery.run()
    assert report["adapter"] == "simulated-x86-32"
    assert report["site_coverage"] == report["target_precision"] == 1
    assert report["target_recall"] == 9 / 12
    assert report["totals"] == {
        "reference_sites": 11,
        "found_sites": 11,
        "missed_sites": 0,
        "unexpected_sites": 0,
        "unresolved_sites": 4,
        "truncated_sites": 1,
        "scan_failures": 0,
        "correct_edges": 9,
        "wrong_edges": 0,
        "missed_edges": 3,
        "argument_failures": 1,
        "correct_pairs": 9,
        "wrong_pairs": 0,
        "missed_pairs": 3,
    }
    rows = report["cases"]
    assert {case for case, row in rows.items() if row["missed_edges"]} == {
        "writable",
        "rewritten",
        "target_limit",
    }
    assert rows["shared_target"]["correct_pairs"] == 2
    assert rows["shared_target"]["correct_edges"] == 1
    assert rows["split_targets"]["correct_edges"] == 2
    assert rows["no_signature"]["argument_failures"] == 1
    assert rows["unbound_import"]["unresolved_sites"] == 1
    assert rows["target_limit"]["truncated_sites"] == 1


@pytest.mark.parametrize("case", discovery.REFERENCE)
def test_api_scoring_agrees_with_independent_site_and_edge_counts(case):
    ref = discovery.REFERENCE[case]
    report = discovery.observe(case)
    measures = discovery.measure(ref, report)
    score = report.score({ref.site: tuple(entry for entry, _ in ref.variants)})
    assert len(score.matched) == measures["correct_edges"]
    assert len(score.missing) == measures["missed_edges"]
    assert len(score.unexpected) == measures["wrong_edges"]
    assert len(score.missed_calls) == measures["missed_sites"]
    assert len(score.unresolved_calls) == measures["unresolved_sites"]


def test_distinguish_signature_import_and_table_diagnostics():
    def site(case):
        return discovery.observe(case).call_sites[0]

    assert site("writable").failure.reason is UnknownReason.UNVERIFIED_EVIDENCE
    assert site("rewritten").failure.reason is UnknownReason.MUTATED_MEMORY_CONTENT
    assert site("target_limit").failure.reason is UnknownReason.BUDGET_EXCEEDED
    assert site("unbound_import").unresolved[0].import_name == "fixture_import"
    assert site("no_signature").complete
    assert site("no_signature").targets[0].failure.reason is UnknownReason.UNSUPPORTED_OPERAND_SHAPE


def test_missing_or_extra_calls_do_not_vanish_from_the_denominators():
    ref = discovery.REFERENCE["split_targets"]
    report = discovery.observe("split_targets")
    missing = discovery.measure(ref, replace(report, call_sites=()))
    assert missing["found_sites"] == missing["unresolved_sites"] == 0
    assert missing["missed_sites"] == 1
    assert missing["missed_edges"] == missing["missed_pairs"] == 2
    extra = discovery.observe("direct").call_sites[0]
    surplus = discovery.measure(ref, replace(report, call_sites=(*report.call_sites, extra)))
    assert surplus["found_sites"] == surplus["unexpected_sites"] == 1
    assert surplus["wrong_edges"] == surplus["wrong_pairs"] == 1


def test_stale_known_table_target_is_a_false_positive_and_a_miss():
    ref = discovery.REFERENCE["rewritten"]
    report = discovery.observe("rewritten")
    stale = discovery.observe("direct").call_sites[0].targets[0]
    bad = replace(report.call_sites[0], targets=(replace(stale, result=None),))
    row = discovery.measure(ref, replace(report, call_sites=(bad,)))
    assert row["correct_edges"] == 0
    assert row["wrong_edges"] == row["missed_edges"] == 1
    assert row["wrong_pairs"] == row["missed_pairs"] == 1


def test_cross_product_of_individually_valid_arguments_is_wrong():
    ref = discovery.REFERENCE["shared_target"]
    report = discovery.observe("shared_target")
    (site,) = report.call_sites
    (target,) = site.targets
    first, second = target.evidence
    crossed = replace(first, arguments=(Concrete(4), Concrete(8)))
    bad_target = replace(target, evidence=(crossed, second, crossed))
    row = discovery.measure(ref, replace(report, call_sites=(replace(site, targets=(bad_target,)),)))
    assert row["wrong_edges"] == 0
    assert row["correct_pairs"] == row["wrong_pairs"] == row["missed_pairs"] == 1


def test_wrong_public_argument_binding_is_detected_even_with_correct_proof():
    ref = discovery.REFERENCE["split_targets"]
    report = discovery.observe("split_targets")
    (site,) = report.call_sites
    left, right = site.targets
    bad = replace(site, targets=(replace(left, result=right.result), right))
    row = discovery.measure(ref, replace(report, call_sites=(bad,)))
    assert row["correct_edges"] == row["correct_pairs"] == 2
    assert row["wrong_edges"] == 0
    assert row["wrong_pairs"] == 1


def test_no_observations_yield_undefined_precision_and_zero_recall(monkeypatch):
    empty = replace(discovery.observe("direct"), call_sites=())
    monkeypatch.setattr(discovery, "observe", lambda case: empty)
    result = discovery.run()
    assert result["target_precision"] is None
    assert result["site_coverage"] == result["target_recall"] == 0
    assert result["totals"]["missed_edges"] == result["totals"]["missed_pairs"] == 12
