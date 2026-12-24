"""Disallow contradictions within a single artifact. Never match paths across captures."""

from copy import deepcopy

import pytest

import idanalysister as api
from examples.review_offline import CALL, fixture
from idanalysister.documents import _copy

from .test_return_substitution import LEAF, SPEC, caller, leaf

OPTIONS = {"convention": api.FASTCALL, "num_args": 2}
REQUEST = api.MemoryRequest.argument(0, length_from_arg=1)


def _assert_rejected(original, edit):
    changed = deepcopy(original)
    edit(changed)
    with pytest.raises(ValueError):
        api.read_evidence(changed)
    assert api.read_evidence(original) == original


@pytest.mark.parametrize("change", [
    lambda d: d.update(is_unique=True),
    lambda d: d.update(request="wrong"),
    lambda d: d.update(request={}),
    lambda d: d["request"].update(element_size=2),
    lambda d: d["request"].update(length_from_arg=0),
    lambda d: d["request"].update(length_from_arg=4),
    lambda d: d["request"].update(offset=1),
    lambda d: d["paths"][0].update(memory=d["paths"][1]["memory"]),
    lambda d: d["paths"][0]["values"][1].update(value=1),
    lambda d: d["paths"][0]["memory"].update(location={"space": "absolute", "offset": "0x4000"}),
    lambda d: d["paths"][0].update(memory=None),
    lambda d: d["paths"][0].update(verified=True),
    lambda d: d["paths"][0]["origins"].pop(),
    lambda d: d["paths"][0]["memory"].update(blocks=[]),
    lambda d: d["paths"][0].update(reason="gap"),
])
def test_inconsistent_joint_data(change):
    with api.ParamExtractor(fixture()) as ex:
        original = api.inspect_call(ex, CALL, request=REQUEST, **OPTIONS)
    _assert_rejected(original, change)


def test_extent_uses_same_branch_even_if_both_value_columns_changed():
    with api.ParamExtractor(fixture()) as ex:
        doc = api.inspect_call(ex, CALL, request=REQUEST, **OPTIONS)
    for key in ("raw_values", "values"):
        doc["paths"][0][key][1]["value"] = 8
    with pytest.raises(ValueError, match="object size"):
        api.read_evidence(doc)


@pytest.mark.parametrize("kw", [
    {"max_steps": 0}, {"max_paths": 1}, {"max_bytes": 0}, {"cancelled": lambda: True},
    {"request": api.MemoryRequest.argument(5, size=2)},
    {"request": api.MemoryRequest.absolute(0x3000, 0)},
    {"request": api.MemoryRequest.argument(0, 2, offset=1)},
    {"request": api.MemoryRequest.argument(0, length_from_arg=1, element_size=2)},
    {"request": api.MemoryRequest.stack(-16, 8)},
])
def test_incomplete_joint_and_fixed_locations_are_readable(kw):
    with api.ParamExtractor(fixture()) as ex:
        item = api.inspect_call(ex, CALL, **dict({"request": REQUEST}, **OPTIONS, **kw))
    assert api.read_evidence(item) == item


def test_substitutions_require_exact_return_records(port):
    caller(port)
    leaf(port)
    with api.ParamExtractor(port) as ex:
        args = dict(convention=api.FASTCALL, num_args=1)
        plain = api.inspect_call(ex, 0x14, **args)
        doc = api.inspect_call(ex, 0x14, **args, signatures={LEAF: SPEC})
        weak = api.inspect_call(ex, 0x14, **args, signatures={LEAF: api.FunctionSpec(api.FASTCALL, 2, 0)})
    for record in (plain, doc, weak):
        assert api.read_evidence(record) == record
    for edit in [
        lambda d: d["paths"][0]["returns"].clear(),
        lambda d: d["paths"][0]["returns"][0].update(used_by=[2]),
        lambda d: d["paths"][0]["returns"][0].update(source="guess"),
        lambda d: d["paths"][0]["returns"][0].update(trace=None),
        lambda d: d["paths"][0]["returns"][0]["trace"]["value"].update(value=42),
    ]:
        _assert_rejected(doc, edit)


def test_reject_duplicate_path_ids_including_unresolved_routes():
    with api.ParamExtractor(fixture()) as ex:
        paths = ex.extract_paths(CALL, **OPTIONS).to_dict()
    first, second = [group["paths"][0] for group in paths["combinations"]]
    second["path_id"] = first["path_id"]
    with pytest.raises(ValueError, match="identifier"):
        api.read_evidence(paths)


@pytest.mark.parametrize("change", [
    lambda d: d["paths"][0]["spans"][0].update(data_hex="61616161"),
    lambda d: d["paths"][0]["spans"][0].update(data_hex=None),
    lambda d: d["paths"][0]["spans"].clear(),
    lambda d: d["paths"][0].update(size=5),
    lambda d: d["paths"][0].update(location=None),
    lambda d: d["paths"][0]["spans"][0].update(offset=1, size=3, data_hex="616161"),
])
def test_memory_data_agrees_with_spans(change):
    with api.ParamExtractor(fixture()) as ex:
        original = ex.trace_memory(CALL, REQUEST, **OPTIONS).to_dict()
    _assert_rejected(original, change)


@pytest.mark.parametrize("change", [
    lambda d: d.update(complete=False, truncated=True),
    lambda d: d["paths"][0].update(truncated=True),
    lambda d: d["paths"][0]["fields"].clear(),
    lambda d: d["paths"][0].update(after=d["paths"][1]["after"]),
    lambda d: d["paths"][0]["before"].update(blocks=["0xabc"]),
    lambda d: d["paths"][0]["after"]["spans"][0].update(data_hex="61616161"),
    lambda d: d.update(length_from_arg=0),
])
def test_change_reports_preserve_path_and_fields(change):
    with api.ParamExtractor(fixture()) as ex:
        original = api.compare_memory(ex, 0x1000, CALL, REQUEST, **OPTIONS)
    _assert_rejected(original, change)


@pytest.mark.parametrize("mode", ["strict", "exploratory", "balanced"])
def test_read_complete_strict_partial_and_cancelled(mode):
    with api.ParamExtractor(fixture(), analysis_mode=mode) as ex:
        for item in [
            ex.trace_memory(CALL, REQUEST, **OPTIONS).to_dict(),
            ex.trace_memory(CALL, api.MemoryRequest.absolute(0x3000, 0)).to_dict(),
            ex.trace_memory(CALL, api.MemoryRequest.stack(-8, 8)).to_dict(),
            ex.extract_paths(CALL, **OPTIONS).to_dict(),
            api.inspect_call(ex, CALL, request=REQUEST, **OPTIONS),
            api.compare_memory(ex, 0x1000, CALL, REQUEST, **OPTIONS),
            api.compare_memory(ex, 0x1000, CALL, REQUEST, max_paths=1, **OPTIONS),
            api.compare_memory(ex, 0x1000, CALL, REQUEST, cancelled=lambda: True, **OPTIONS),
        ]:
            assert api.read_evidence(item) == item


def test_shared_subtrees_are_bounded_before_encoding():
    node = {"argument": 1}
    doc = {"a": node, "b": node}
    result = _copy(doc)
    assert result["a"] == result["b"] and result["a"] is not result["b"]
    for _ in range(80):
        node = [node, node]
    with pytest.raises(ValueError, match="shared"):
        _copy(node)
    with pytest.raises(ValueError, match="plain"):
        _copy([float("nan")])
