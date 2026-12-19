"""Substitution and serialization of scalar relations are independent of IDA."""

from dataclasses import replace

import pytest
from hypothesis import given, strategies as st

from idanalysister import (
    CallRelation,
    Concrete,
    FunctionSummary,
    MemoryRef,
    OriginResult,
    Symbolic,
    Transform,
    Unknown,
    UnknownReason,
    ValueRelation,
)
from idanalysister.core.bitslice import adjust_argument, extend_argument, slice_value
from idanalysister.core.values import ArgumentValue, SplitRegister, ValueKind
from idanalysister.interproc.models import relation


@given(st.integers(), st.integers(), st.booleans())
def test_truncate_extend_add_matches_fixed_width_arithmetic(data, delta, signed):
    byte = slice_value(ArgumentValue.seed(7, 8), 16, 8)
    value = adjust_argument(extend_argument(byte, 4, signed=signed), delta, 4)
    item = relation(value, 4)
    assert not item.is_forwarded and item.arg_index == 7 and item.source_size == 8
    n = (data >> 16) & 255
    if signed and n >= 128:
        n -= 256
    assert item.apply(Concrete(data)) == Concrete((n + delta) & 0xFFFFFFFF)
    assert item.apply(Symbolic("arg7")) == item.value


def test_dependencies_use_typed_ids_and_mask_bindings():
    fact = relation(ArgumentValue.seed(77, 2), 2, {77: 0x401050})
    assert fact.value == Symbolic("ret(0x401050)") and not fact.is_forwarded
    assert fact.arg_index is None and fact.return_call_ea == 0x401050 and fact.source_size == 2
    assert fact.apply(Concrete(-1)) == Concrete(65535)
    assert fact.apply(MemoryRef(0x10, Concrete(0x12345))) == MemoryRef(0x10, Concrete(0x2345))
    pointer = Concrete(12, ValueKind.POINTER)
    assert fact.apply(pointer) is pointer
    failure = Unknown(UnknownReason.ADAPTER_ERROR, "not loaded")
    assert fact.apply(failure) is failure
    assert fact.apply(MemoryRef(1, failure)) is failure
    assert isinstance(fact.apply(Concrete(True)), Unknown)
    for label in ("arg0", "ret(0x401050)"):
        local = relation(Symbolic(label), 4)
        assert local.apply(Concrete(9)) == Symbolic(label)
        assert local.arg_index is local.return_call_ea is None
    call = CallRelation(1, 2, (fact, relation(ArgumentValue.seed(3, 4), 4)))
    assert call.forwarding == ((3, 1),)
    assert all(call.argument(i) is None for i in (-1, 2, False))


def test_invalid_or_too_deep_relations_remain_unknown():
    seed = ArgumentValue.seed(1, 1)
    assert isinstance(relation(SplitRegister(seed, seed), 1).value, Unknown)
    assert isinstance(relation(seed, 0).value, Unknown)
    item = relation(seed, 1)
    for transform in (
        Transform("add", True),
        Transform("slice", 1, 8),
        Transform("mul", 1),
        Transform("zext", 4),
        Transform("add", 4),
        Transform("sext", 0),
    ):
        assert isinstance(replace(item, transforms=(transform,)).apply(Concrete(1)), Unknown)
    for change in (dict(source_size=0), dict(return_call_ea=2), dict(size=8)):
        assert isinstance(replace(item, **change).apply(Concrete(1)), Unknown)
    assert isinstance(item.apply(Concrete("a")), Unknown)
    deep = replace(item, transforms=(Transform("add", 1, 2),) * 25)
    assert deep.apply(Concrete(1)).reason is UnknownReason.BUDGET_EXCEEDED
    malformed = seed.derive("other", 1, "bad")
    assert isinstance(relation(malformed, 1).value, Unknown)
    for _ in range(25):
        seed = replace(seed, source=seed, operation="add")
    assert relation(seed, 1).value.reason is UnknownReason.BUDGET_EXCEEDED


def test_json_preserves_large_signed_deltas_and_unsupported_fields():
    large = (1 << 63) - 5
    fact = relation(adjust_argument(ArgumentValue.seed(0, 8), -large, 8), 8)
    failure = Unknown(UnknownReason.INDIRECT_CONTROL_FLOW, "未识别")
    call = CallRelation(large, None, (), failure=failure)
    data = FunctionSummary(large - 1, (None,), (call,), fact, layout_failure=failure).to_dict()
    assert data["func_ea"] == hex(large - 1) and data["entries"] == [None]
    assert data["return_value"]["transforms"] == [{"operation": "add", "operand": hex(-large), "size": 8}]
    assert data["calls"][0]["failure"]["detail"] == "未识别"
    assert data["calls"][0]["target_ea"] is None


def test_export_rejects_private_objects_before_replacing_file(tmp_path):
    class Private:
        def __repr__(self):
            raise AssertionError("repr must never be requested")

    path = tmp_path / "existing.json"
    path.write_text("original")
    item = ValueRelation(Concrete(1), 1)
    for record in (
        replace(item, value=Concrete(Private())),
        replace(item, transforms=(Private(),)),
        CallRelation(1, None, (), failure=Private()),
        FunctionSummary(1, (Private(),), (), item),
        OriginResult(1, 0, Concrete(1), (), 1, False),
    ):
        with pytest.raises(TypeError):
            record.export_json(path)
        assert path.read_text() == "original"
