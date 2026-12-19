import pytest

from idanalysister.config.schema import build_from_config
from idanalysister.conventions.base import EntrySlot
from idanalysister.conventions.templates import FASTCALL


def test_convention_by_name():
    convention, num_args, arg_types = build_from_config(
        {"convention": "fastcall", "num_args": 2, "arg_types": {"1": {"type": "c_string"}}}
    )
    assert convention is FASTCALL and num_args == 2 and set(arg_types) == {1}


def test_null_means_unspecified():
    # What `convention:` with nothing after it loads as, in YAML or JSON.
    assert build_from_config({"convention": None, "num_args": 1, "arg_types": None}) == (None, 1, {})
    assert build_from_config({}) == (None, None, {})


def test_decimal_indices_are_normalized_for_both_slots_and_types(port):
    convention, count, types = build_from_config(
        {
            "convention": {"custom": [{"index": "0", "reg": "cx"}]},
            "num_args": 1,
            "arg_types": {"0": {"type": "integer"}},
        }
    )
    assert convention.slots(count, port)[0].index == types[0].index == 0


@pytest.mark.parametrize(
    "config",
    [
        None,
        {"num_args": -1},
        {"num_args": True},
        {"arg_types": {0.9: {"type": "integer"}}},
        {"arg_types": {"1": {"type": "integer"}, 1: {"type": "c_string"}}},
        {"arg_types": {"1": {"type": "integer", "hex": "false"}}},
        {"arg_types": {"1": {"type": "wide_string", "max_len": -1}}},
        {"arg_types": {"1": {"type": "c_string", "max_len": True}}},
        {"convention": {"custom": None}},
        {"convention": {"custom": [{"index": 0, "reg": ""}]}},
        {"convention": {"custom": [{"index": 0, "reg": "cx", "stack_push": 0}]}},
        {"convention": {"custom": [{"index": 0, "stack_push": -1}]}},
    ],
)
def test_ambiguous_or_malformed_config_raises_value_error(config):
    with pytest.raises(ValueError):
        build_from_config(config)


def test_custom_entry_metadata_from_json(port64):
    convention, count, _ = build_from_config(
        {
            "num_args": 4,
            "convention": {
                "custom": [
                    {"index": "0", "reg": "rdx", "size": 4},
                    {"index": 1, "stack_offset": 16, "entry_stack_offset": 40, "size": 2},
                    {"index": 2, "stack_push": 0, "entry_stack_offset": 48},
                    {"index": 3, "stack_offset": 8},
                ]
            },
        }
    )
    assert convention.entry_slots(count, port64) == [
        EntrySlot(0, port64.register_by_name("rdx"), None, 4),
        EntrySlot(1, None, 40, 2),
        EntrySlot(2, None, 48, 8),
        None,
    ]
    assert convention.slots(count, port64)[1].stack_offset == 16


@pytest.mark.parametrize(
    "entry",
    [
        {"reg": "cx", "entry_stack_offset": 4},
        {"reg": "ecx", "size": "2"},
        {"stack_offset": 4, "entry_stack_offset": False},
        {"stack_offset": 4, "entry_stack_offset": -1},
        {"stack_push": 0, "entry_stack_offset": 1.5},
        {"stack_push": 0, "size": True},
        {"stack_push": 0, "size": 0},
        {"stack_offset": 0, "size": 3},
    ],
)
def test_invalid_custom_entry_metadata(entry):
    with pytest.raises(ValueError):
        build_from_config({"convention": {"custom": [{"index": 0, **entry}]}})
