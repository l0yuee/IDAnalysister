"""Typed payloads remain usable throughout the report lifecycle."""

import csv
import json

from idanalysister import FASTCALL, ArgTypeSpec, Concrete, DataType, Unknown, ValueKind

from .test_single_call import TARGET, setup_transfer


def test_malformed_processor_sequence_cannot_abort_a_batch(port):
    bad = ArgTypeSpec.typed(0, DataType.named("Item"))
    bad.postprocessors.steps = None
    with setup_transfer(port) as ex:
        batch = ex.extract_batch([TARGET], FASTCALL, 2, {0: bad})
    assert batch.complete
    first, second = batch.call_sites[0].arguments
    assert isinstance(first.processed_value, Unknown)
    assert second.processed_value == Concrete(34)


def test_structured_value_queries_diff_and_exports(port, tmp_path):
    table = DataType.struct(
        {
            "x": (0, DataType.integer(2, signed=True)),
            "samples": (2, DataType.array(DataType.integer(1), 2)),
            "state": (4, DataType.enum(1, {1: "<ready>"})),
        }
    )
    port.set_named_type("Item", table)
    spec = {0: ArgTypeSpec.typed(0, DataType.named("Item"))}
    with setup_transfer(port) as ex:
        port.set_memory(17, bytes.fromhex("fe ff 23 24 01"))
        report = ex.extract_calls(TARGET, FASTCALL, 2, spec, trace=True)
        assert not report.diff(ex.extract_calls(TARGET, FASTCALL, 2, spec)).changed
        port.set_memory(17, bytes.fromhex("fe ff 23 25 01"))
        updated = ex.extract_calls(TARGET, FASTCALL, 2, spec)
    assert report.diff(updated).changed == ((report.call_sites[0], updated.call_sites[0]),)
    assert report.filter(text="<ready>").call_count == 1
    assert report.filter(text="samples", raw=True).call_count == 0
    (record,) = report.unique_values(0)
    assert record.kind is ValueKind.AGGREGATE
    assert record.value["x"] == Concrete(-2)
    assert record.value["samples"].value[1] == Concrete(36)
    assert report.unique_values(0, raw=True) == (Concrete(17),)
    payload = json.loads(report.to_json())["call_sites"][0]["arguments"][0]["processed_value"]["value"]
    assert payload == record.value.to_dict()
    assert payload["kind"] == "struct" and payload["items"]["samples"]["kind"] == "array"
    csv_path = tmp_path / "typed.csv"
    report.export_csv(csv_path)
    with csv_path.open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))
    assert json.loads(rows[0]["processed_value"]) == payload
    path = tmp_path / "typed.html"
    report.export_html(path)
    html = path.read_text(encoding="utf-8")
    assert "&lt;ready&gt;" in html and "<ready>" not in html
