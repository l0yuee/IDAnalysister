"""The JSON schema is shared by batch, single-site and argument exports."""

import json
from pathlib import Path

import pytest

from idanalysister import FASTCALL, ParamExtractor
from idanalysister.api import reporting
from idanalysister.api.results import ArgumentResult, CallSiteResult, ExtractionReport
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.evidence import ArgumentTrace, Candidate, EvidenceStep
from idanalysister.core.insn_model import Operand, OperandKind
from idanalysister.core.values import (
    Concrete,
    MemoryRef,
    MutatedRegion,
    Symbolic,
    Unknown,
    ValueKind,
)

from ..conftest import ECX, blocks, imm, insn, reg

HIGH_ADDRESS = 0xFFFF_FFFF_FFFF_FF01


def test_export_of_traced_extraction_preserves_conflicting_evidence(port):
    port.add_instructions(
        [
            insn(0x1100, "mov", 5, [reg(0, ECX), imm(1, 11)]),
            insn(0x1200, "mov", 5, [reg(0, ECX), imm(1, 22)]),
            insn(
                0x1300,
                "call",
                5,
                [Operand(OperandKind.NEAR, 0, addr=0x2000)],
                written=(False,),
            ),
        ]
    )
    cfg = blocks(
        (0x1000, 0x1100, 0x1100, 0x1200),
        (0x1100, 0x1200, 0x1300),
        (0x1200, 0x1300, 0x1300),
        (0x1300, 0x1400),
    )
    port.set_function(0x1000, 0x1400, blocks=cfg)
    report = ParamExtractor(port=port).extract_calls(0x2000, FASTCALL, 1, trace=True)
    data = json.loads(report.to_json())["call_sites"][0]["arguments"][0]
    assert data["raw_value"]["reason"] == "DIVERGENT_PATHS"
    assert data["is_known"] is False
    assert data["trace"]["is_complete"] is True
    candidates = data["trace"]["candidates"]
    assert {item["value"]["value"]: item["origins"] for item in candidates} == {
        11: ["0x1100"],
        22: ["0x1200"],
    }


def test_report_matches_each_export_root_and_preserves_unicode(tmp_path):
    raw = MemoryRef(HIGH_ADDRESS, Concrete(0x1234, ValueKind.POINTER))
    arg = ArgumentResult(
        0,
        raw,
        Concrete("汉字", ValueKind.STRING),
        label="参数",
        source="hexrays_fallback",
    )
    site = CallSiteResult(0x230, HIGH_ADDRESS, (arg,))
    report = ExtractionReport(HIGH_ADDRESS, (site,))
    for result in (report, site, arg):
        path = tmp_path / "结果.json"
        path.write_bytes(b"old")
        result.export_json(path)
        assert path.read_bytes() == (result.to_json() + "\n").encode("utf-8")
        assert "汉字" in result.to_json()
        assert "\n" not in result.to_json(indent=None)
        assert json.loads(result.to_json()) == result.to_dict()
        assert result.to_dict()["schema_version"] == 1
        assert result.to_dict()["type"] == type(result).__name__
    doc = report.to_dict()
    assert doc["func_ea"] == "0xffffffffffffff01"
    assert doc["call_count"] == 1
    assert doc["call_sites"][0]["call_ea"] == "0x230"
    assert {"schema_version": 1, **doc["call_sites"][0]} == site.to_dict()
    data = doc["call_sites"][0]["arguments"][0]
    assert {"schema_version": 1, **data} == arg.to_dict()
    assert data["label"] == "参数"
    assert data["trace"] is None
    assert data["source"] == "hexrays_fallback"
    assert data["is_known"] is True
    assert data["raw_value"] == {
        "type": "MemoryRef",
        "addr": "0xffffffffffffff01",
        "value": {"type": "Concrete", "kind": "POINTER", "value": "0x1234"},
    }
    assert data["processed_value"] == {
        "type": "Concrete",
        "kind": "STRING",
        "value": "汉字",
    }


def test_trace_contains_nested_values_addresses_and_budget_details():
    raw = MemoryRef(0, Unknown(UnknownReason.MEMORY_READ_FAILED, "missing byte"))
    trace = ArgumentTrace(
        evidence=(
            EvidenceStep("read", HIGH_ADDRESS, "global", width=4, address=0, depth=1),
            EvidenceStep("stop"),
        ),
        candidates=(
            Candidate(Symbolic("arg0"), (0, HIGH_ADDRESS)),
            Candidate(MutatedRegion("arg1", "index")),
        ),
        assumptions=("static bytes",),
        truncated=True,
        steps_used=11,
        blocks_used=4,
    )
    result = ArgumentResult(1, raw, raw, trace=trace)
    data = json.loads(result.to_json())
    assert data["is_known"] is False
    assert data["raw_value"]["value"] == {
        "type": "Unknown",
        "reason": "MEMORY_READ_FAILED",
        "detail": "missing byte",
    }
    assert data["trace"] == {
        "evidence": [
            {
                "kind": "read",
                "ea": "0xffffffffffffff01",
                "detail": "global",
                "width": 4,
                "address": "0x0",
                "depth": 1,
            },
            {
                "kind": "stop",
                "ea": None,
                "detail": "",
                "width": None,
                "address": None,
                "depth": 0,
            },
        ],
        "assumptions": ["static bytes"],
        "candidates": [
            {
                "value": {"type": "Symbolic", "expr": "arg0"},
                "origins": ["0x0", "0xffffffffffffff01"],
            },
            {
                "value": {"type": "MutatedRegion", "base_expr": "arg1", "via": "index"},
                "origins": [],
            },
        ],
        "is_complete": False,
        "truncated": True,
        "steps_used": 11,
        "blocks_used": 4,
    }


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        (b"\x00\xff", {"encoding": "hex", "data": "00ff"}),
        (bytearray(), {"encoding": "hex", "data": ""}),
        (2**53 - 1, 2**53 - 1),
        (2**53, "0x20000000000000"),
        (-(2**53), "-0x20000000000000"),
        (1.5, 1.5),
        (True, True),
        (None, None),
    ],
)
def test_concrete_payloads(payload, expected):
    kind = ValueKind.BYTES if isinstance(payload, (bytes, bytearray)) else ValueKind.UNKNOWN_KIND
    result = ArgumentResult(0, Concrete(0), Concrete(payload, kind))
    assert json.loads(result.to_json())["processed_value"]["value"] == expected


def test_unsupported_payload_does_not_invoke_repr_or_replace_file(tmp_path):
    class PrivateObject:
        def __repr__(self):
            pytest.fail("private state should never be formatted")

        __str__ = __repr__

    path = tmp_path / "report.json"
    path.write_bytes(b"original")
    result = ArgumentResult(0, Concrete(0), Concrete(PrivateObject()))
    with pytest.raises(TypeError):
        result.export_json(str(path))
    assert path.read_bytes() == b"original"
    assert list(tmp_path.iterdir()) == [path]


def test_failed_rename_leaves_destination_untouched(monkeypatch, tmp_path):
    path = tmp_path / "report.json"
    path.write_bytes(b"original")

    def fail_replace(self, target):
        assert self.parent == path.parent
        assert target == path
        assert json.loads(self.read_bytes())["call_count"] == 0
        raise PermissionError("destination in use")

    monkeypatch.setattr(Path, "replace", fail_replace)
    with pytest.raises(PermissionError):
        ExtractionReport(0, ()).export_json(path)
    assert path.read_bytes() == b"original"
    assert list(tmp_path.iterdir()) == [path]


@pytest.mark.parametrize("indent", [False, -1, 33, "\t", 1.25])
def test_invalid_indentation(indent):
    with pytest.raises(ValueError):
        ExtractionReport(0, ()).to_json(indent=indent)


@pytest.mark.parametrize("invalid", [float("nan"), float("inf"), float("-inf")])
def test_non_finite_floats_are_rejected(invalid):
    with pytest.raises(ValueError):
        ArgumentResult(0, Concrete(0), Concrete(invalid)).to_dict()


def test_invalid_or_deep_values_fail_before_json_serialization():
    with pytest.raises(TypeError):
        reporting.to_json(object())
    with pytest.raises(ValueError):
        ExtractionReport(True, ()).to_dict()
    with pytest.raises(TypeError):
        ArgumentResult(0, Concrete(0), object()).to_dict()
    value = Concrete(0)
    for index in range(2000):
        value = MemoryRef(index, value)
    with pytest.raises(ValueError, match="too deep"):
        ArgumentResult(0, Concrete(0), value).to_dict()


@pytest.mark.parametrize(
    "invalid",
    [
        ArgumentResult(-1, Concrete(1), Concrete(1)),
        ArgumentResult(0, Concrete(1), Concrete(1), label={"unexpected": 8}),
        ArgumentResult(0, Concrete(1), Concrete("\ud800", ValueKind.STRING)),
        ArgumentResult(0, Concrete(1), Concrete(-1, ValueKind.POINTER)),
        ArgumentResult(0, Concrete(1), Concrete(1, "INT")),
        ArgumentResult(0, Unknown("BAD_REASON"), Concrete(1)),
        ArgumentResult(0, Concrete(1), Concrete(1), trace=ArgumentTrace(truncated=1)),
        ExtractionReport(0, (ExtractionReport(0, ()),)),
    ],
    ids=[
        "index",
        "label",
        "unicode",
        "address",
        "kind",
        "reason",
        "flags",
        "nested-report",
    ],
)
def test_invalid_data_is_not_returned_as_a_json_ready_snapshot(invalid):
    with pytest.raises((TypeError, ValueError)):
        invalid.to_dict()
