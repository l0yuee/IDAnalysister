"""Report projections retain coverage, provenance and safe analyst-visible fields."""

import csv
import json
from codecs import BOM_UTF8
from html.parser import HTMLParser
from pathlib import Path

import pytest

from idanalysister.api.exports import export_csv, export_html
from idanalysister.api.results import (
    ArgumentResult,
    BatchFailure,
    BatchReport,
    CallSiteResult,
    ExtractionReport,
)
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.evidence import ArgumentTrace, Candidate, EvidenceStep
from idanalysister.core.values import Concrete, MemoryRef, MutatedRegion, Symbolic, Unknown, ValueKind

_HIGH = 0xFFFF_FFFF_FFFF_FFEF
_PAYLOAD = """</code><script>alert(1)</script><img src=x onerror="alert(2)">'&"""


def _report(*args, cancelled=False):
    return ExtractionReport(_HIGH, (CallSiteResult(0x42, _HIGH, args, caller_ea=0),), cancelled=cancelled)


def _read_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def _traced():
    trace = ArgumentTrace(
        evidence=(EvidenceStep("read", 0, "read value", width=8, address=_HIGH, depth=2),),
        assumptions=("static bytes",),
        candidates=(Candidate(Symbolic("arg0"), (0, _HIGH)), Candidate(MutatedRegion("ptr", "index"))),
        truncated=True,
        steps_used=15,
        blocks_used=3,
    )
    raw = MemoryRef(_HIGH, MemoryRef(0, Unknown(UnknownReason.MEMORY_READ_FAILED, "unreadable")))
    text = Concrete('查找,"结果"\r\n字段', ValueKind.STRING)
    return _report(
        ArgumentResult(0, raw, raw, "未知", trace=trace),
        ArgumentResult(
            1, Concrete(_HIGH, ValueKind.POINTER), text, "文本", "hexrays_fallback", type_name="c_string"
        ),
    )


def test_csv_layout_and_trace_cells(tmp_path):
    report = _traced()
    path = tmp_path / "调用.csv"
    path.write_bytes(b"old")
    report.export_csv(path)
    data = path.read_bytes()
    assert data.startswith(BOM_UTF8)
    assert data.endswith(b"\r\n") and b"\r\r\n" not in data
    unknown, text = _read_csv(path)
    assert unknown["record"] == "argument"
    assert unknown["status"] == "partially_resolved"
    assert (unknown["caller_ea"], unknown["call_ea"], unknown["func_ea"]) == ("0x0", "0x42", hex(_HIGH))
    assert (unknown["complete"], unknown["cancelled"]) == ("True", "False")
    assert unknown["raw_reason"] == unknown["reason"] == "MEMORY_READ_FAILED"
    assert unknown["arg_index"] == "0" and unknown["label"] == "未知"
    assert hex(_HIGH) in unknown["processed_value"] and "unreadable" in unknown["processed_value"]
    trace = report.call_sites[0].argument(0).to_dict()["trace"]
    for field in ("evidence", "candidates", "assumptions"):
        assert json.loads(unknown[field]) == trace[field]
    assert unknown["trace_truncated"] == "True" and unknown["trace_complete"] == "False"
    assert unknown["steps_used"] == "15" and unknown["blocks_used"] == "3"
    assert text["processed_value"] == '查找,"结果"\r\n字段'
    assert text["processed_type"] == "Concrete/STRING"
    assert text["raw_value"] == hex(_HIGH)
    assert text["source"] == "hexrays_fallback" and text["type_name"] == "c_string"
    assert text["trace_complete"] == text["evidence"] == text["reason"] == ""


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (10**15, hex(10**15)),
        (10**15 - 1, str(10**15 - 1)),
        (_HIGH, hex(_HIGH)),
        (-(2**54), "'" + hex(-(2**54))),
        (b"\x00\xff", "hex:00ff"),
        (bytearray(b"\x12"), "hex:12"),
        (None, "null"),
        (True, "true"),
        (0, "0"),
        (1.25, "1.25"),
    ],
)
def test_csv_scalars(tmp_path, data, expected):
    path = tmp_path / "out.csv"
    value = Concrete(data, ValueKind.UNKNOWN_KIND)
    export_csv(_report(ArgumentResult(0, value, value)), str(path))
    (row,) = _read_csv(path)
    assert row["raw_value"] == row["processed_value"] == expected


@pytest.mark.parametrize(
    "formula",
    [
        "=1+1",
        "+1",
        "-1+2",
        "@SUM(A1:A9)",
        "\t=1",
        "\n+2",
        "\r-3",
        " \u200b\ufeff=1",
        " \u200e@1",
        "＝1+1",
        "＠SUM(A1:A9)",
    ],
)
def test_formula_like_payloads_are_text_in_all_csv_columns(tmp_path, formula):
    value = Concrete(formula, ValueKind.STRING)
    arg = ArgumentResult(0, value, Symbolic(formula), formula, formula, type_name=formula)
    batch = BatchReport((_report(arg),), (BatchFailure(99, formula),))
    path = tmp_path / "out.csv"
    export_csv(batch, path)
    row, failure = _read_csv(path)
    for field in ("raw_value", "processed_value", "source", "label", "type_name"):
        assert row[field] == "'" + formula
    assert failure["error"] == "'" + formula


def test_csv_and_html_make_empty_cancelled_failed_and_pending_records_explicit(tmp_path):
    partial = BatchReport(
        reports=(ExtractionReport(0, ()), _report(cancelled=True)),
        failures=(BatchFailure(0xFF, "No prototype"),),
        requested_targets=(0, _HIGH, 0xFF, 0xDEAD),
        cancelled=True,
    )
    path = tmp_path / "out.csv"
    partial.export_csv(path)
    rows = _read_csv(path)
    assert [row["record"] for row in rows] == ["target", "call", "error", "pending"]
    assert [row["func_ea"] for row in rows] == ["0x0", hex(_HIGH), "0xff", "0xdead"]
    assert [row["target_cancelled"] for row in rows] == ["False", "True", "", ""]
    assert rows[1]["status"] == "empty"
    assert rows[2]["error"] == "No prototype"
    assert all(row["cancelled"] == "True" and row["complete"] == "False" for row in rows)
    path = tmp_path / "out.html"
    partial.export_html(str(path))
    text = path.read_text("utf-8")
    assert "Analysis cancelled" in text and "No prototype" in text
    assert "0xdead" in text and "0x0" in text and hex(_HIGH) in text


def test_empty_batch_can_still_signal_cancellation(tmp_path):
    path = tmp_path / "out.csv"
    BatchReport((), cancelled=True).export_csv(path)
    (row,) = _read_csv(path)
    assert (row["record"], row["cancelled"], row["complete"]) == ("batch", "True", "False")


def test_filtered_report_exports_only_visible_sites_and_keeps_target_metadata(tmp_path):
    sites = tuple(
        CallSiteResult(ea, 0, (ArgumentResult(0, Concrete(0), Concrete(n)),))
        for n, ea in enumerate((0x1337, 0xCAFE))
    )
    batch = BatchReport((ExtractionReport(0, sites), ExtractionReport(1, ())), requested_targets=(0, 1))
    filtered = batch.filter(start_ea=0xCAFE)
    for exporter in (export_csv, export_html):
        path = tmp_path / exporter.__name__
        exporter(filtered, path)
        text = path.read_text("utf-8-sig")
        assert "0xcafe" in text and "0x1337" not in text
        assert "0x1" in text


def test_html_keeps_trace_and_diagnostics(tmp_path):
    path = tmp_path / "out.html"
    _traced().export_html(path)
    text = path.read_text("utf-8")
    for part in (
        "default-src 'none'",
        "1 concrete",
        "1 unknown",
        "MEMORY_READ_FAILED",
        "unreadable",
        "查找",
        "c_string",
        "hexrays_fallback",
        "static bytes",
        "arg0",
        "ptr via index",
        "incomplete",
        "truncated",
        "15 steps",
        "3 blocks",
        "memory " + hex(_HIGH),
        "8 B",
        "depth 2",
        "0x0",
    ):
        assert part in text
    assert text.endswith("</main></body></html>\n")


class _NoActiveContent(HTMLParser):
    def handle_starttag(self, tag, attrs):
        assert tag not in {"script", "img", "iframe", "object", "link", "svg", "embed", "form"}
        for name, _ in attrs:
            assert not name.startswith("on") and name not in {"src", "href", "action"}


def test_html_escapes_text_from_values_traces_and_failures(tmp_path):
    trace = ArgumentTrace(
        evidence=(EvidenceStep(_PAYLOAD, detail=_PAYLOAD),),
        assumptions=(_PAYLOAD,),
        candidates=(Candidate(Symbolic(_PAYLOAD)), Candidate(MutatedRegion(_PAYLOAD, _PAYLOAD))),
    )
    arg = ArgumentResult(
        0,
        Unknown(UnknownReason.DIVERGENT_PATHS, _PAYLOAD),
        Concrete(_PAYLOAD, ValueKind.STRING),
        _PAYLOAD,
        _PAYLOAD,
        trace,
        type_name=_PAYLOAD,
    )
    batch = BatchReport((_report(arg),), (BatchFailure(99, _PAYLOAD),))
    path = tmp_path / "out.html"
    export_html(batch, path)
    data = path.read_text("utf-8")
    assert "Incomplete analysis" in data and data.count("&lt;script&gt;") == 12
    parser = _NoActiveContent()
    parser.feed(data)
    parser.close()


@pytest.mark.parametrize("exporter", [export_csv, export_html])
@pytest.mark.parametrize("payload", ["\ud800", object(), float("inf")])
def test_invalid_late_argument_never_partially_replaces_file(tmp_path, exporter, payload):
    path = tmp_path / "old"
    path.write_bytes(b"keep")
    invalid = ArgumentResult(0, Concrete(0), Concrete(payload))
    batch = BatchReport((_traced(), ExtractionReport(1, (CallSiteResult(2, 1, (invalid,)),))))
    with pytest.raises((TypeError, ValueError)):
        exporter(batch, path)
    assert path.read_bytes() == b"keep" and list(tmp_path.iterdir()) == [path]


@pytest.mark.parametrize("exporter", [export_csv, export_html])
def test_bidi_overrides_and_control_bytes_are_visible(tmp_path, exporter):
    value = Concrete("a\0\u202eb\x01", ValueKind.STRING)
    path = tmp_path / "out"
    exporter(_report(ArgumentResult(0, value, value)), path)
    assert "a\\u0000\\u202eb\\u0001" in path.read_text("utf-8-sig")


@pytest.mark.parametrize("exporter", [export_csv, export_html])
def test_private_values_are_never_formatted(tmp_path, exporter):
    class Private:
        def __repr__(self):
            pytest.fail("private value formatted")

        __str__ = __repr__

    with pytest.raises(TypeError):
        exporter(_report(ArgumentResult(0, Concrete(0), Concrete(Private()))), tmp_path / "private")
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("exporter", [export_csv, export_html])
def test_private_reason_rejected_before_aggregation(tmp_path, exporter):
    value = Unknown("not an enum")
    with pytest.raises(TypeError, match="UnknownReason"):
        exporter(_report(ArgumentResult(0, value, value)), tmp_path / "invalid")
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("exporter", [export_csv, export_html])
def test_rename_failure_is_atomic(monkeypatch, tmp_path, exporter):
    path = tmp_path / "old"
    path.write_bytes(b"keep")

    def fail_replace(self, target):
        assert self.parent == target.parent
        assert self.stat().st_size > 0
        raise PermissionError("busy")

    monkeypatch.setattr(Path, "replace", fail_replace)
    with pytest.raises(PermissionError):
        exporter(_traced(), path)
    assert path.read_bytes() == b"keep" and list(tmp_path.iterdir()) == [path]


@pytest.mark.parametrize("exporter", [export_csv, export_html])
@pytest.mark.parametrize(
    "report",
    [
        object(),
        BatchReport((object(),)),
        ExtractionReport(0x123, (_report().call_sites[0],)),
        ExtractionReport(0x123, (ArgumentResult(0, Concrete(1), Concrete(1)),)),
    ],
)
def test_wrong_report_or_site_rejected(tmp_path, exporter, report):
    with pytest.raises((TypeError, ValueError)):
        exporter(report, tmp_path / "out")
    assert not list(tmp_path.iterdir())
