"""The accuracy oracle remains independent of IDA's reference enumeration."""

import pytest

from benchmarks.compiler_matrix import score_calls
from benchmarks.scoring import evaluate
from idanalysister import CDECL, ParamExtractor

from .conftest import function_ea, open_fixture

pytestmark = pytest.mark.requires_ida


def test_real_direct_calls_and_missing_observation():
    truth = {"left_caller": ((11,), (22,)), "right_caller": ((33,), (44,))}
    expected = {f"{name}/{i}": v for name, args in truth.items() for i, v in enumerate(args)}
    with open_fixture("interproc32"), ParamExtractor() as extractor:
        names = {function_ea(name): name for name in truth}
        target = function_ea("reorder")
        actual = score_calls(extractor, target, CDECL, names, truth)
        base = evaluate(expected, actual)
        assert base["counts"]["correct"] == 4
        assert base["metrics"]["candidate_coverage"] == 1
        # Simulate a caller that IDA no longer recognizes. Both missing
        # arguments must degrade the metrics and be individually identifiable.
        del names[function_ea("right_caller")]
        partial = score_calls(extractor, target, CDECL, names, truth)
        after = evaluate(expected, partial, baseline=base)
        assert after["counts"]["missing"] == 2
        assert after["metrics"]["resolution_rate"] == 0.5
        assert [r["key"] for r in after["regressions"]] == ["right_caller/0", "right_caller/1"]
