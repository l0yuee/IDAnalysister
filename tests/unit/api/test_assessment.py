"""Evidence is a statement about a specific answer, independent of engine choice."""

import csv
import json
from dataclasses import replace
from unittest.mock import Mock

import pytest

from idanalysister import (
    FASTCALL,
    AnalysisMode,
    ArgTypeSpec,
    ArgumentResult,
    ArgumentTrace,
    Candidate,
    Concrete,
    DataType,
    EngineComparison,
    EvidenceLevel,
    MemoryRef,
    ParamExtractor,
    Symbolic,
    Unknown,
    UnknownReason,
)
from idanalysister.adapters import hexrays_backend
from idanalysister.extensions import Locator, LocatorOutcome
from idanalysister.postproc.base import PostProcessor, PostProcessorChain

from ..conftest import EAX, reg
from .test_single_call import SITE, TARGET, setup_transfer

VALUE = Concrete(17)
TRACE = ArgumentTrace(candidates=(Candidate(VALUE),), is_complete=True)
MISSING = Unknown(UnknownReason.NO_DEFINITION_FOUND)


def test_undecoded_transfer_cannot_prove_the_argument(port, monkeypatch):
    setup_transfer(port).close()
    decode = port.decode_at
    monkeypatch.setattr(port, "decode_at", lambda ea: None if ea == SITE else decode(ea))
    with ParamExtractor(port, analysis_mode="strict") as ex:
        (call,) = ex.extract_calls(TARGET, FASTCALL, 1).call_sites
        arg = call.argument(0)
    assert not arg.is_known
    assert "undecoded_transfer" in arg.assumptions


def test_custom_locator_is_a_declared_dependency(port):
    class Override(Locator):
        def matches(self, instr):
            return instr.mnem == "mov"

        def extract(self, instr, dest_operand, ctx):
            return LocatorOutcome.resolved(Concrete(99))

    setup_transfer(port).close()
    with ParamExtractor(port, analysis_mode="strict") as ex:
        ex.registry.register(Override(), priority=100)
        arg = ex.extract_call(SITE, TARGET, FASTCALL, 1).argument(0)
    assert arg.raw_value.reason is UnknownReason.UNVERIFIED_EVIDENCE
    assert "custom_locator" in arg.assumptions
    assert arg.candidates[0].value == Concrete(99)


@pytest.mark.parametrize(
    "arg,expected",
    [
        (ArgumentResult(0, VALUE, VALUE, trace=TRACE), "PROVEN"),
        (ArgumentResult(0, VALUE, VALUE), "PARTIAL"),
        (ArgumentResult(0, VALUE, VALUE, trace=replace(TRACE, truncated=True)), "PARTIAL"),
        (ArgumentResult(0, VALUE, MISSING), "PARTIAL"),
        (ArgumentResult(0, MISSING, MISSING, trace=replace(TRACE, is_complete=False)), "PARTIAL"),
        (ArgumentResult(0, MISSING, MemoryRef(42, MISSING)), "UNKNOWN"),
        (ArgumentResult(0, VALUE, Symbolic("x")), "SYMBOLIC"),
        (ArgumentResult(0, MISSING, MISSING, comparison=EngineComparison(Concrete(1), VALUE)), "MULTIPLE"),
        (ArgumentResult(0, VALUE, VALUE, source="hexrays"), "ASSUMPTION_BASED"),
        (
            ArgumentResult(0, VALUE, VALUE, trace=replace(TRACE, assumptions=("static_memory_snapshot",))),
            "ASSUMPTION_BASED",
        ),
        (
            ArgumentResult(
                0, MISSING, MISSING, trace=ArgumentTrace(candidates=(Candidate(VALUE), Candidate(Concrete(2))))
            ),
            "MULTIPLE",
        ),
    ],
)
def test_classification_and_json(arg, expected):
    assert arg.evidence_level is EvidenceLevel(expected)
    assert json.loads(arg.to_json())["evidence_level"] == expected


@pytest.mark.parametrize("method", ["extract_calls", "extract_batch", "start_batch"])
@pytest.mark.parametrize("mode", list(AnalysisMode))
def test_mode_and_filters_apply_across_queries_and_exports(port, mode, method, tmp_path):
    setup_transfer(port).close()
    port.set_memory(17, b"test" + b"!" * 30)
    specs = {0: ArgTypeSpec.buffer(0, 1), 1: ArgTypeSpec.typed(1, DataType.integer(4))}
    with ParamExtractor(port, analysis_mode=mode) as ex:
        result = getattr(ex, method)(TARGET if method == "extract_calls" else [TARGET], FASTCALL, 2, specs)
        report = result.run() if method == "start_batch" else result
        assert ex.analysis_mode is mode
        assert ex.extract_call(SITE, TARGET, FASTCALL, 2, specs) == report.call_sites[0]
    first, second = report.call_sites[0].arguments
    if mode is AnalysisMode.BALANCED:
        assert first.trace is None and second.trace is None
        assert report.statistics().evidence_levels == {EvidenceLevel.PARTIAL: 2}
    else:
        assert second.evidence_level is EvidenceLevel.PROVEN
        assert first.evidence_level is EvidenceLevel.ASSUMPTION_BASED
        assert report.filter(func_ea=TARGET, evidence_level="PROVEN", arg_index=1).call_count == 1
        assert report.filter(evidence_level=EvidenceLevel.PROVEN, arg_index=0).call_count == 0
        assert report.filter(func_ea=TARGET + 1).call_count == 0
        assert report.statistics().evidence_levels == {"ASSUMPTION_BASED": 1, "PROVEN": 1}
    assert first.raw_value == VALUE
    if mode is AnalysisMode.STRICT:
        assert first.processed_value.reason is UnknownReason.UNVERIFIED_EVIDENCE
        assert "static_memory_snapshot" in first.assumptions
    else:
        assert first.processed_value.value == b"test" + b"!" * 30
    path = tmp_path / "test.csv"
    report.export_csv(path)
    with path.open(encoding="utf-8-sig", newline="") as stream:
        assert [row["evidence_level"] for row in csv.DictReader(stream)] == [
            first.evidence_level,
            second.evidence_level,
        ]
    html = tmp_path / "test.html"
    report.export_html(html)
    assert first.evidence_level.value in html.read_text("utf-8")


def test_invalid_options_are_not_silently_downgraded(port):
    with pytest.raises(ValueError):
        ParamExtractor(port, analysis_mode="unsafe")
    with setup_transfer(port) as ex:
        report = ex.extract_calls(TARGET, FASTCALL, 1)
    for invalid in (dict(evidence_level="known"), dict(func_ea=False), dict(func_ea=-1)):
        with pytest.raises(ValueError):
            report.filter(**invalid)


def test_strict_raw_inputs_with_assumptions_do_not_reach_sibling_or_custom_code(port, monkeypatch):
    setup_transfer(port, op=reg(0, EAX)).close()
    processor = Mock(spec=PostProcessor)
    read = Mock(side_effect=AssertionError("unexpected memory read"))
    monkeypatch.setattr(port, "read_bytes", read)
    specs = {0: ArgTypeSpec.buffer(0, 1), 1: ArgTypeSpec.custom(1, processor)}
    with ParamExtractor(port, analysis_mode="strict") as ex:
        site = ex.extract_call(SITE, TARGET, FASTCALL, 2, specs)
    for arg in site.arguments:
        assert arg.raw_value.reason is UnknownReason.UNVERIFIED_EVIDENCE
        assert arg.assumptions == ("explicit_indirect_target",)
        assert arg.candidates and not arg.is_known
    processor.process.assert_not_called()
    read.assert_not_called()


@pytest.mark.parametrize("engine", ["compare", "fallback"])
@pytest.mark.parametrize("mode", ["strict", "exploratory"])
def test_secondary_only_length_and_zero_byte_read_retain_the_dependency(port, monkeypatch, engine, mode):
    setup_transfer(port).close()
    monkeypatch.setattr(hexrays_backend, "available", lambda: True)
    monkeypatch.setattr(hexrays_backend.HexraysBackend, "resolve_call_args", lambda *a: {2: Concrete(0)})
    with ParamExtractor(port, analysis_mode=mode, engine_mode=engine) as ex:
        first, _, length = ex.extract_call(SITE, TARGET, FASTCALL, 3, {0: ArgTypeSpec.buffer(0, 2)}).arguments
    assert "decompiler_only" in length.assumptions and "decompiler_only" in first.assumptions
    assert first.raw_value == VALUE
    if mode == "strict":
        assert not first.is_known and not length.is_known
        assert first.processed_value.reason is UnknownReason.UNVERIFIED_EVIDENCE
    else:
        assert first.processed_value.value == b""
        assert first.evidence_level is EvidenceLevel.ASSUMPTION_BASED


def test_strict_truncated_trace_and_custom_processing_do_not_claim_proof(port):
    setup_transfer(port).close()
    with ParamExtractor(port, analysis_mode="strict", max_evidence=1) as ex:
        arg = ex.extract_call(SITE, TARGET, FASTCALL, 1).argument(0)
        assert arg.processed_value.reason is UnknownReason.UNVERIFIED_EVIDENCE
        assert arg.evidence_level is EvidenceLevel.PARTIAL and arg.trace.truncated

    class Chain(PostProcessorChain):
        def run(self, value, port):
            return Concrete(999)

    processor = Mock(spec=PostProcessor)
    processor.process.return_value = Concrete(555)
    with ParamExtractor(port, analysis_mode="strict") as ex:
        for spec in (ArgTypeSpec(0, Chain()), ArgTypeSpec.custom(0, processor)):
            arg = ex.extract_call(SITE, TARGET, FASTCALL, 1, {0: spec}).argument(0)
            assert arg.raw_value == VALUE and "custom_processor" in arg.assumptions
            assert arg.processed_value.reason is UnknownReason.UNVERIFIED_EVIDENCE
