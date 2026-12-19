"""Probe real headless sessions without requiring the optional decompiler."""

import pytest

from idanalysister import CDECL, EvidenceLevel, ParamExtractor, check_compatibility

from .conftest import open_fixture, transfer_sites

pytestmark = pytest.mark.requires_ida


@pytest.mark.parametrize("fixture,bits", [("abi32", 32), ("abi64", 64)])
def test_runtime_reports_the_open_database(fixture, bits):
    with open_fixture(fixture):
        result = check_compatibility()
        assert result.compatible and result.issues == ()
        assert result.processor == "metapc" and result.bits == bits
        assert result.hexrays_available is None and not result.ui_available
        assert isinstance(check_compatibility(probe_hexrays=True).hexrays_available, bool)


def test_partial_register_retains_only_supported_bits_in_strict_mode():
    with open_fixture("probe"), ParamExtractor(analysis_mode="strict") as ex:
        (ea,) = transfer_sites("caller_partial_reg", "target_func")
        arg = ex.extract_call(ea, convention=CDECL, num_args=1).argument(0)
        assert arg.raw_value.value == 0x1122335A
        assert arg.evidence_level is EvidenceLevel.PROVEN
        assert any(e.kind == "partial_write" for e in arg.evidence)


def test_native_benchmark_validates_both_fixtures_and_all_cache_modes():
    from benchmarks.ida_latency import run

    report = run(2)
    assert report["adapter"] == "IdaPortImpl"
    rows = report["results"]
    assert len(rows) == 8
    assert {(row["bits"], row["cache"], row["trace"]) for row in rows} == {
        (bits, cache, trace) for bits in (32, 64) for cache in ("warm", "cold") for trace in (False, True)
    }
    assert all(0 <= r["p50_ms"] <= r["p95_ms"] <= r["p99_ms"] for r in rows)
