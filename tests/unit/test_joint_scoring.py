"""The independent oracle checks pairs, missing routes, truncation and false positives."""
from copy import deepcopy

import pytest

from benchmarks import joint
from idanalysister import CallPaths, Concrete, PathCombination, PathEvidence, Unknown, UnknownReason


def _paths(*rows, truncated=False):
    groups = tuple(PathCombination(tuple(map(Concrete, row)), (PathEvidence(i, (0x10,)),))
                   for i, row in enumerate(rows))
    return CallPaths(5, 8, groups, (), (), ("limited",) if truncated else ())


def _score(paths, previous=None):
    expected = {"shape": joint.oracle("holdout")["dimensions"]}
    return joint.evaluate(expected, {"shape": joint.observe(paths)}, previous)


def test_marginally_identical_dimensions_can_be_incorrectly_paired():
    good = _score(_paths((7, 360, 640), (7, 640, 360)))
    assert good["exact_calls"] == good["calls"] == 1 and good["covered"] == 2
    assert good["samples"]["shape"]["unverified"] == 2
    bad = _score(_paths((7, 360, 360), (7, 640, 640)), {"joint_paths": good})
    assert bad["extra"] == 2 and not bad["exact_calls"] and not bad["covered"]
    assert bad["regressions"] == ["shape"]
    truncated = _score(_paths((7, 360, 640), (7, 640, 360), truncated=True), {"joint_paths": good})
    assert truncated["covered"] == 2 and not truncated["exact_calls"]
    assert truncated["regressions"] == ["shape"]


def test_unknown_argument_cannot_make_a_complete_tuple():
    group = PathCombination((Concrete(7), Unknown(UnknownReason.NO_DEFINITION_FOUND), Concrete(360)), ())
    result = _score(CallPaths(5, 8, (group,), (), (), ()))
    assert not result["exact_calls"] and result["samples"]["shape"]["unresolved"] == 1
    missing = joint.evaluate(joint.oracle("compiled"), {})
    assert missing["missing"] == 1 and missing["expected"] == 2


@pytest.mark.parametrize("tamper", [
    lambda x: x.update(expected=[]), lambda x: x.update(complete=1), lambda x: x.update(truncated=True),
    lambda x: x.update(observed=[[1, True, 3]]), lambda x: x.update(observed=[]),
    lambda x: x.update(observed=x["observed"] * 2),
    lambda x: x.update(unverified=-1), lambda x: x.update(unverified=False), lambda x: x.update(missing=True),
])
def test_incompatible_or_forged_joint_reference_is_rejected(tamper):
    paths = _paths((7, 360, 640), (7, 640, 360))
    baseline = deepcopy(_score(paths))
    tamper(baseline["samples"]["shape"])
    with pytest.raises(ValueError):
        _score(paths, {"joint_paths": baseline})
    with pytest.raises(ValueError):
        _score(paths, {"joint_paths": {"samples": {}}})


def test_unresolved_observations_still_count_when_checking_for_lost_calls():
    answers = joint.oracle("compiled")
    unknown = joint.observe(_paths())
    observed = {"pass_select": unknown}
    baseline = joint.evaluate(answers, observed)
    assert not baseline["missing"] and not baseline["exact_calls"]
    missing = joint.evaluate(answers, {}, {"joint_paths": baseline})
    assert missing["missing"] == 1 and missing["regressions"] == ["pass_select"]
    with pytest.raises(ValueError, match="unexpected"):
        joint.evaluate(answers, {"other": unknown})
