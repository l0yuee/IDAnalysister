"""Nested argument declarations and split ABI layouts loaded from plain configuration."""

import json

import pytest

from idanalysister import CallContext, Concrete, DataType
from idanalysister.config.schema import build_from_config
from idanalysister.core.values import ValueKind
from idanalysister.postproc.typed import Interpret


def test_json_round_trip_static_fields_and_sibling_length(port):
    request = {
        "convention": "fastcall",
        "num_args": 2,
        "arg_types": {
            0: {
                "type": "struct",
                "size": 12,
                "label": "packet",
                "max_bytes": 12,
                "max_elements": 8,
                "max_depth": 3,
                "fields": {
                    "status": {"offset": 0, "type": "enum", "size": 1, "signed": True, "values": {-1: "error"}},
                    "features": {"offset": 1, "type": "flags", "size": 1, "values": {1: "a", 2: "b"}},
                    "payload": {
                        "offset": 2,
                        "type": "pointer",
                        "target": {"type": "buffer", "length_from_arg": 1, "max_length": 3},
                    },
                    "counts": {
                        "offset": 6,
                        "type": "array",
                        "element": {"type": "integer", "size": 1},
                        "count": 2,
                    },
                    "label": {"offset": 8, "type": "string", "encoding": "utf-8", "max_length": 4},
                },
            },
            1: {"type": "integer", "signed": False, "size": 4},
        },
    }
    _, count, specs = build_from_config(json.loads(json.dumps(request)))
    assert count == 2 and specs[0].label == "packet"
    port.set_memory(0x1010, b"\xff\x03" + (0x2020).to_bytes(4, "little") + b"\x11\x22hi\0")
    port.set_memory(0x2020, b"K")
    raw = Concrete(0x1010)
    context = CallContext(0x100, 0x200, 0, (raw, Concrete(1)))
    record = specs[0].postprocessors.run(raw, port, context=context)
    assert record.kind is ValueKind.AGGREGATE
    assert record.value["status"].value == "error"
    assert record.value["features"].value == "a | b"
    assert record.value["payload"].value == b"K"
    assert record.value["counts"].value[1] == Concrete(34)
    assert record.value["label"].value == "hi"
    assert specs[1].postprocessors.steps == [Interpret(DataType.integer(4))]


def test_split_and_float_locations_are_independent_of_processing(port):
    config = {
        "convention": {
            "custom": [
                {
                    "index": 0,
                    "parts": [
                        {"offset": 0, "size": 4, "reg": "ecx"},
                        {"offset": 4, "size": 4, "stack_offset": 0},
                    ],
                },
                {"index": 1, "reg": "edx", "floating": True, "size": 4},
                {"index": 2, "stack_offset": 8, "floating": True, "size": 8},
                {"index": 3, "stack_push": 1, "floating": True, "size": 4},
            ]
        },
        "num_args": 4,
        "arg_types": {
            "0": {"type": "named", "name": "Row"},
            "1": {"type": "float", "size": 4},
            "2": {"type": "buffer", "length_from_arg": 0, "max_length": 90000},
        },
    }
    convention, count, specs = build_from_config(config)
    pair, reg, stack, push = convention.slots(count, port)
    assert pair.size == 8 and pair.parts[0].reg_name == "ecx" and pair.parts[1].stack_offset == 0
    assert reg.floating and stack.floating and push.floating
    assert specs[0].postprocessors.steps == [Interpret(DataType.named("Row"))]
    assert specs[1].postprocessors.steps == [Interpret(DataType.floating(4))]
    assert specs[2].postprocessors.steps[0].max_bytes == 90000


@pytest.mark.parametrize(
    "slot",
    [
        {"reg": "eax", "floating": 1},
        {"reg": "eax", "size": 2, "floating": True},
        {"reg": "eax", "parts": []},
        {"parts": None},
        {"parts": []},
        {"parts": [{"offset": 0, "reg": "edx"}]},
        {"parts": [{"offset": 0, "size": 4, "reg": ""}]},
        {"parts": [{"offset": 0, "size": 4, "reg": 2}, {"offset": 4, "size": 4, "reg": "eax"}]},
        {"parts": [{"offset": 0, "size": 4}, {"offset": 4, "size": 4, "reg": "eax"}]},
        {"parts": [{"offset": 0, "size": 4, "reg": "ecx", "stack_offset": 0}]},
        {"parts": [{"offset": 0, "size": 4, "reg": "ecx"}, {"offset": 3, "size": 4, "stack_offset": 0}]},
    ],
)
def test_malformed_split_or_float_configuration(slot):
    with pytest.raises(ValueError):
        build_from_config({"convention": {"custom": [{"index": 0, **slot}]}})


@pytest.mark.parametrize(
    "spec",
    [
        {"type": "integer", "signed": True},
        {"type": "integer", "size": 0},
        {"type": "struct", "fields": {"field": {"type": "integer", "size": 1}}},
        {"type": "struct", "fields": []},
        {"type": "buffer", "length_from_arg": 0},
        {"type": "buffer", "length_from_arg": 2},
        {"type": "buffer", "length_from_arg": 1, "max_length": True},
        {"type": "array", "count": 2, "element": None},
        {"type": "enum", "values": None},
        {"type": "flags", "size": 1, "values": {1: "one", "1": "two"}},
        {"type": "float", "size": 4, "unknown": 1},
        {"type": "named", "name": 5},
        {"type": "arbitrary_module.function"},
    ],
)
def test_malformed_nested_type_configuration(spec):
    with pytest.raises(ValueError):
        build_from_config({"num_args": 2, "arg_types": {"0": spec}})


def test_recursive_config_does_not_recurse_indefinitely():
    alias = {"type": "pointer"}
    alias["target"] = alias
    with pytest.raises(ValueError, match="deep"):
        build_from_config({"arg_types": {0: alias}})


def test_aggregate_label_budget_accounts_for_sibling_fields():
    table = {key: "label" for key in range(4096)}
    spec = {
        "type": "struct",
        "fields": {
            name: {"type": "enum", "size": 2, "values": table, "offset": offset}
            for name, offset in (("first", 0), ("second", 2))
        },
    }
    with pytest.raises(ValueError, match="labels"):
        build_from_config({"arg_types": {"0": spec}})


def test_config_rejects_unreachable_types_and_duplicate_slots():
    with pytest.raises(ValueError, match="argument count"):
        build_from_config({"num_args": 1, "arg_types": {2: {"type": "buffer", "length_from_arg": 0}}})
    with pytest.raises(ValueError, match="duplicate"):
        build_from_config(
            {"convention": {"custom": [{"index": 0, "reg": "eax"}, {"index": "0", "reg": "ecx"}]}}
        )
