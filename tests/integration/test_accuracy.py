"""The accuracy oracle remains independent of IDA's reference enumeration."""

import pytest

from benchmarks.compiler_matrix import score_calls
from benchmarks.scoring import evaluate
from idanalysister import CDECL, ArgPart, ConventionBuilder, ParamExtractor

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


def test_split_argument_oracle_keeps_full_integer_width_in_a_real_database():
    fixtures = (
        ("pair32", ConventionBuilder().reg_pair(0, "eax", "edx").build(), 0x7654321001234567),
        (
            "mixed32",
            ConventionBuilder().split(0, ArgPart(0, 4, reg_name="eax"), ArgPart(4, 4, stack_offset=0)).build(),
            0x22334455AABBCCDD,
        ),
        (
            "scattered32",
            ConventionBuilder()
            .split(
                0, ArgPart(0, 4, reg_name="eax"), ArgPart(4, 4, reg_name="edx"), ArgPart(8, 4, reg_name="ecx")
            )
            .build(),
            0x30000000200000001,
        ),
    )
    with open_fixture("abi32"), ParamExtractor() as extractor:
        for target, convention, oracle in fixtures:
            name = target.replace("32", "_caller32")
            observed = score_calls(
                extractor, function_ea(target), convention, {function_ea(name): name}, {name: ((oracle,),)}
            )
            result = evaluate({name + "/0": (oracle,)}, observed)
            assert result["counts"]["correct"] == 1
            assert result["samples"][0]["actual"] == hex(oracle)
            assert result["metrics"]["candidate_coverage"] == 1
            assert not result["unexpected_candidates"]
