"""Width arithmetic, static reads and aggregate bounds for declared argument types."""

from dataclasses import FrozenInstanceError
from math import copysign
from struct import pack

import pytest
from hypothesis import given, strategies as st

from idanalysister import (
    AggregateValue,
    ArgTypeSpec,
    CallContext,
    Concrete,
    ContextProcessor,
    DataType,
    FASTCALL,
    MemoryRef,
    ParamExtractor,
    Symbolic,
    Unknown,
    UnknownReason,
)
from idanalysister.adapters.fake_port import FakeIdaPort
from idanalysister.core.evidence import TraceRecorder
from idanalysister.core.insn_model import Operand, OperandKind
from idanalysister.core.values import MutatedRegion, ValueKind
from idanalysister.postproc.typed import Interpret
from idanalysister.postproc.builtins import CStringDeref, WideStringDeref, StructFieldDeref

from ..conftest import ECX, EDX, blocks, imm, insn, reg

BASE = 0x3100
POINTER = Concrete(BASE, ValueKind.POINTER)
U8 = DataType.integer(1)
I16 = DataType.integer(2, signed=True)


def read(port, spec, raw=POINTER, *, context=None, recorder=None, **limits):
    return ArgTypeSpec.typed(0, spec, **limits).postprocessors.run(
        raw, port, context=context, recorder=recorder
    )


@given(st.integers(), st.booleans(), st.sampled_from([1, 2, 4, 8, 16]))
def test_width_matches_native_byte_conversion(raw, signed, size):
    spec = DataType.integer(size, signed=signed)
    bits = (raw % (1 << (size * 8))).to_bytes(size, "little")
    expected = int.from_bytes(bits, "little", signed=signed)
    assert read(FakeIdaPort(), spec, Concrete(raw)) == Concrete(expected)


@pytest.mark.parametrize("width,fmt", [(4, "<f"), (8, "<d")])
def test_float_interpretation_handles_bits_and_predecoded_values(port, width, fmt):
    spec = DataType.floating(width)
    for number in (0.0, -0.0, -2.25, 1.5):
        data = pack(fmt, number)
        result = read(port, spec, Concrete(int.from_bytes(data, "little")))
        assert result == Concrete(number, ValueKind.FLOAT)
        assert copysign(1.0, result.value) == copysign(1.0, number)
        assert read(port, spec, result) == result
        port.set_memory(BASE, data)
        assert read(port, DataType.pointer(spec)) == result
    assert isinstance(read(port, spec, Concrete(float("inf"))), Unknown)
    assert isinstance(read(port, spec, Concrete(float("nan"))), Unknown)
    if width == 4:
        assert isinstance(read(port, spec, Concrete(1e300)), Unknown)


def test_signed_enum_unsigned_fallback_and_combined_flags(port):
    names = {-1: "missing", 1: "ready"}
    signed = DataType.enum(1, names, signed=True)
    names.clear()
    assert read(port, signed, Concrete(255)) == Concrete("missing", ValueKind.STRING)
    assert read(port, signed, Concrete(128)) == Concrete(-128)
    assert read(port, DataType.enum(1, {2: "two"}), Concrete(-1)) == Concrete(255)
    flags = DataType.flags(1, {0: "empty", 1: "x", 4: "z"})
    for number, label in ((0, "empty"), (1, "x"), (5, "x | z"), (15, "x | z | 0xa"), (8, "0x8")):
        assert read(port, flags, Concrete(number)) == Concrete(label, ValueKind.STRING)
    assert read(port, DataType.flags(1, {1: "x"}), Concrete(0)).value == "0x0"


@pytest.mark.parametrize("encoding", ["utf-8", "utf-16-le", "utf-32-le"])
def test_utf_requires_a_complete_aligned_terminator_and_valid_encoding(port, encoding):
    text = "甲🙂B"
    body = (text + "\0").encode(encoding)
    port.set_memory(BASE, body)
    spec = DataType.string(encoding.removesuffix("-le"), max_length=len(body))
    assert DataType.string(encoding.replace("-le", "LE"), len(body)) == spec
    assert read(port, spec) == Concrete(text, ValueKind.STRING)
    assert read(port, DataType.string(encoding, len(body) - 1)).reason is UnknownReason.BUDGET_EXCEEDED
    assert read(port, spec, max_bytes=len(body) - 1).reason is UnknownReason.BUDGET_EXCEEDED
    invalid = b"\xff" if encoding == "utf-8" else "\ud800".encode(encoding, "surrogatepass")
    port.set_memory(BASE, invalid + bytes(4))
    assert read(port, spec).reason is UnknownReason.UNSUPPORTED_OPERAND_SHAPE


@pytest.mark.parametrize("width", [4, 8])
def test_multi_level_pointer_and_nested_fields_with_explicit_stride(width):
    port = FakeIdaPort(pointer_size=width)
    pointer = (BASE + 0x100).to_bytes(width, "little")
    port.set_memory(BASE, pointer)
    port.set_memory(BASE + 0x100, b"AB" + (BASE + 0x200).to_bytes(width, "little"))
    port.set_memory(BASE + 0x200, b"\xff\xff\xaa\xbb\x08\x00")
    padded = DataType.struct({"amount": (0, I16)}, size=4)
    header = DataType.struct(
        {
            "tag": (0, DataType.array(U8, 2)),
            "numbers": (2, DataType.pointer(DataType.array(padded, 2))),
        }
    )
    spec = DataType.pointer(DataType.pointer(header))
    trace = TraceRecorder()
    result = read(port, spec, recorder=trace, max_bytes=2 * width + 6)
    assert result.kind is ValueKind.AGGREGATE and isinstance(result.value, AggregateValue)
    assert result.value["numbers"].value[1].value["amount"] == Concrete(8)
    assert result.value.to_dict()["items"]["numbers"]["items"][0] == {"kind": "struct", "items": {"amount": -1}}
    assert result.value["tag"].value[0].value == 65
    with pytest.raises(KeyError):
        result.value["tag"].value[False]
    assert hash(result.value.as_tuple()) == hash(read(port, spec).value.as_tuple())
    events = trace.finish()
    assert "static_memory_snapshot" in events.assumptions
    assert [e.address for e in events.evidence if e.kind == "memory_read"] == [
        BASE,
        BASE + 0x100,
        BASE + 0x101,
        BASE + 0x102,
        BASE + 0x200,
        BASE + 0x204,
    ]
    for cap in (dict(max_bytes=2 * width + 5), dict(max_elements=7), dict(max_depth=5)):
        assert read(port, spec, **cap).reason is UnknownReason.BUDGET_EXCEEDED


def test_named_type_uses_session_local_layout_and_stops_alias_cycles(port, monkeypatch):
    spec = DataType.named("Node")
    table = {"Node": DataType.struct({"x": (0, I16)})}
    monkeypatch.setattr(port, "get_named_type", table.get, raising=False)
    port.set_memory(BASE, b"\xfe\xff")
    trace = TraceRecorder()
    assert read(port, spec, recorder=trace).value["x"].value == -2
    assert [e.detail for e in trace.finish().evidence if e.kind == "named_type"] == ["Node"]
    table["Node"] = DataType.struct({"y": (1, U8)})
    assert read(port, spec).value["y"].value == 255
    table["Node"] = spec
    assert read(port, spec).reason is UnknownReason.BUDGET_EXCEEDED
    table["Node"] = DataType.struct({"x": (0, spec)})
    assert read(port, spec).reason is UnknownReason.BUDGET_EXCEEDED
    table.clear()
    assert read(port, spec).reason is UnknownReason.UNSUPPORTED_OPERAND_SHAPE


def test_bad_memory_is_not_a_runtime_constant(port, monkeypatch):
    spec = DataType.pointer(I16)
    port.set_memory(BASE, b"z")
    assert read(port, spec).reason is UnknownReason.MEMORY_READ_FAILED
    assert isinstance(read(port, spec, Concrete(0)), Unknown)
    for invalid in (Symbolic("arg1"), MutatedRegion("arg0"), Concrete(True), Concrete("abc"), Concrete(3.5)):
        assert read(port, spec, invalid).reason is UnknownReason.UNSUPPORTED_OPERAND_SHAPE
    memory = MemoryRef(BASE, Unknown(UnknownReason.MUTATED_MEMORY_CONTENT))
    assert read(port, spec, memory) is memory
    port.set_memory(BASE + 1, b"\0")
    assert read(port, spec, MemoryRef(BASE + 9, POINTER)) == Concrete(122)
    for addr in (-1, (1 << 32) - 1, 1 << 32):
        assert read(port, spec, Concrete(addr)).reason is UnknownReason.UNSUPPORTED_OPERAND_SHAPE
    monkeypatch.setattr(port, "read_bytes", lambda *_: b"x")
    assert read(port, spec).reason is UnknownReason.MEMORY_READ_FAILED

    def broken(*args):
        raise ValueError("not part of the report")

    monkeypatch.setattr(port, "read_bytes", broken)
    failure = read(port, spec)
    assert failure.reason is UnknownReason.ADAPTER_ERROR and "not part" not in failure.detail


def test_layout_bounds_checked_before_children(port, monkeypatch):
    monkeypatch.setattr(port, "read_bytes", lambda *_: pytest.fail("unexpected read"))
    bad = DataType.struct({"x": (1, I16)}, size=2)
    assert read(port, bad).reason is UnknownReason.UNSUPPORTED_OPERAND_SHAPE
    assert (
        read(port, DataType.array(U8, 2), Concrete((1 << 32) - 1)).reason
        is UnknownReason.UNSUPPORTED_OPERAND_SHAPE
    )
    assert read(port, DataType.array(U8, 4096)).reason is UnknownReason.BUDGET_EXCEEDED
    assert read(port, DataType.pointer(I16), max_depth=0).reason is UnknownReason.BUDGET_EXCEEDED
    assert read(port, DataType.pointer(I16), max_bytes=1).reason is UnknownReason.BUDGET_EXCEEDED


def test_exact_buffer_length_from_sibling_and_null_zero_case(port):
    spec = DataType.buffer(1, 3)
    port.set_memory(BASE, b"a\0bZ")

    def ctx(count):
        return CallContext(0x100, 0x200, 0, (POINTER, count))

    assert read(port, spec, context=ctx(MemoryRef(0x10, Concrete(3)))) == Concrete(b"a\0b", ValueKind.BYTES)
    assert read(port, spec, Concrete(0), context=ctx(Concrete(0))) == Concrete(b"", ValueKind.BYTES)
    assert read(port, spec, context=ctx(Concrete(4))).reason is UnknownReason.BUDGET_EXCEEDED
    failure = Unknown(UnknownReason.DIVERGENT_PATHS, "length")
    assert read(port, spec, context=ctx(failure)) == failure
    assert read(port, spec, context=ctx(MemoryRef(0x30, failure))) == failure
    assert isinstance(read(port, spec), Unknown)
    assert isinstance(read(port, DataType.buffer(0), context=ctx(Concrete(1))), Unknown)
    assert isinstance(read(port, DataType.buffer(2), context=ctx(Concrete(1))), Unknown)
    for invalid in (Concrete(-1), Concrete(True), Concrete(0.0), Symbolic("arg1")):
        assert isinstance(read(port, spec, context=ctx(invalid)), Unknown)
    with pytest.raises(ValueError):
        ArgTypeSpec.buffer(0, 0)


def _add_call(port, base, n):
    port.set_function(base, base + 15, blocks((base, base + 15)))
    port.add_instructions(
        [
            insn(base, "mov", 5, [reg(0, ECX), imm(1, BASE)]),
            insn(base + 5, "mov", 5, [reg(0, EDX), imm(1, n)]),
            insn(base + 10, "call", 5, [Operand(OperandKind.NEAR, 0, addr=0x2000)], written=(False,)),
        ]
    )


def test_call_context_uses_raw_values_at_this_site_even_for_later_parameters(port):
    _add_call(port, 0x1000, 2)
    _add_call(port, 0x1100, 4)
    port.set_memory(BASE, b"ABCD")
    types = {0: ArgTypeSpec.buffer(0, 1, 4, "payload"), 1: ArgTypeSpec.integer(1, hex_format=True)}
    with ParamExtractor(port) as ex:
        single = ex.extract_call(0x100A, 0x2000, FASTCALL, 2, types, trace=True)
        report = ex.extract_calls(0x2000, FASTCALL, 2, types, trace=True)
        batch = ex.extract_batch([0x2000], FASTCALL, 2, types, trace=True)
    assert report.call_sites[0] == single and batch.reports[0] == report
    first, second = report.call_sites
    assert first.argument(0).raw_value.value == BASE
    assert first.argument(1).processed_value.value == "0x2"
    assert first.argument(0).processed_value.value == b"AB"
    assert second.argument(0).processed_value.value == b"ABCD"
    assert first.argument(0).label == "payload"
    assert "static_memory_snapshot" in first.argument(0).assumptions
    assert any(e.kind == "argument_length" for e in first.argument(0).evidence)


def test_context_extension_runs_once_and_observes_only_raw_values(port):
    _add_call(port, 0x1000, 4)
    observed = []

    class Inspect(ContextProcessor):
        def process_context(self, value, port, context, recorder):
            observed.append(context)
            return context.argument(0)

    specs = {0: ArgTypeSpec.integer(0, hex_format=True), 1: ArgTypeSpec.custom(1, Inspect())}
    with ParamExtractor(port) as ex:
        result = ex.extract_call(0x100A, 0x2000, FASTCALL, 2, specs)
    first, second = result.arguments
    assert second.processed_value == first.raw_value
    assert observed == [CallContext(0x100A, 0x2000, 1, (first.raw_value, second.raw_value))]
    with pytest.raises(FrozenInstanceError):
        observed[0].index = 5


def test_aggregate_report_keys_and_json_fail_closed():
    def item(payload, kind=ValueKind.INT):
        return AggregateValue("array", ((0, Concrete(payload, kind)),))

    assert item(0.0, ValueKind.FLOAT).as_tuple() != item(-0.0, ValueKind.FLOAT).as_tuple()
    assert item(1 << 63).to_dict()["items"] == ["0x8000000000000000"]
    assert item(b"x", ValueKind.BYTES).to_dict()["items"] == [{"encoding": "hex", "data": "78"}]
    assert item("a", ValueKind.STRING).to_dict()["items"] == ["a"]

    class Private:
        def __repr__(self):
            pytest.fail("untrusted repr")

    for invalid in (
        item(Private()),
        item(float("inf")),
        item(1 << 128),
        item("x" * (2**21 + 1)),
        AggregateValue("array", ((1,),)),
        AggregateValue("struct", ((1, Concrete(0)),)),
        AggregateValue("array", ((True, Concrete(0)),)),
        AggregateValue("list", ()),
        AggregateValue("array", ((0, Private()),)),
        AggregateValue("struct", (("x", Concrete(0)),) * 2),
    ):
        with pytest.raises((ValueError, TypeError)):
            invalid.to_dict()
        with pytest.raises((ValueError, TypeError)):
            invalid.as_tuple()
    deep = item(3)
    for _ in range(17):
        deep = item(deep, ValueKind.AGGREGATE)
    with pytest.raises(ValueError):
        deep.to_dict()


@pytest.mark.parametrize(
    "bad",
    [
        lambda: DataType.integer(True),
        lambda: DataType.integer(3),
        lambda: DataType.floating(2),
        lambda: DataType.enum(1, {-1: "x"}),
        lambda: DataType.enum(1, {0: ""}),
        lambda: DataType.named(""),
        lambda: DataType(1),
        lambda: DataType("invalid"),
        lambda: DataType("integer", size=1, values=[]),
        lambda: DataType("integer", size=1, fields=(("x", 0, U8),)),
        lambda: DataType("enum", size=1, values=((0, "x"), (0, "y"))),
        lambda: DataType("enum", size=1, values=((0,),)),
        lambda: DataType("struct", fields=(("x", 0, U8), ("x", 1, U8))),
        lambda: DataType("struct", fields=(("x", 0),)),
        lambda: DataType.struct({"x": False}),
        lambda: DataType.flags(1, None),
        lambda: DataType.string(1),
        lambda: DataType.flags(1, {256: "x"}),
        lambda: DataType.array(U8, 4097),
        lambda: DataType.array("bad", 1),
        lambda: DataType.buffer(-1),
        lambda: DataType.string("latin-1"),
        lambda: DataType.string(max_length=-1),
        lambda: DataType.struct({"x": (3, U8)}, size=2),
        lambda: DataType.pointer(None),
        lambda: Interpret(None),
        lambda: Interpret(U8, max_depth=17),
        lambda: Interpret(U8, max_elements=False),
        lambda: Interpret(U8, max_bytes=1 << 21),
    ],
)
def test_invalid_declarations(bad):
    with pytest.raises(ValueError):
        bad()


def test_named_type_budget_includes_opaque_pointee_definitions(port, monkeypatch):
    calls = []

    def database_type(name):
        calls.append(name)
        return DataType.pointer(DataType.enum(2, {k: str(k) for k in range(100)}))

    monkeypatch.setattr(port, "get_named_type", database_type, raising=False)
    spec = DataType.struct({str(i): (4 * i, DataType.named(f"Item{i}")) for i in range(100)})
    monkeypatch.setattr(port, "read_bytes", lambda *_: pytest.fail("layout must fail before memory access"))
    result = read(port, spec)
    assert result.reason is UnknownReason.BUDGET_EXCEEDED and len(calls) < 100


def test_labels_and_layouts_are_bounded_separately_from_memory_reads(port):
    flags = DataType.flags(1, {1 << i: "z" * 512 for i in range(8)})
    port.set_memory(BASE, b"\xff" * 300)
    assert read(port, DataType.array(flags, 300)).reason is UnknownReason.BUDGET_EXCEEDED
    many = DataType.struct({str(k): (0, U8) for k in range(4096)})
    spec = DataType.struct({"a": (0, many), "b": (1, DataType.struct(dict(x=(0, many))))})
    assert read(port, spec).reason is UnknownReason.BUDGET_EXCEEDED


def test_legacy_readers_cannot_wrap_or_read_unbounded_memory(port, monkeypatch):
    port.set_memory((1 << 32) - 2, b"A\0")
    assert CStringDeref().process(Concrete((1 << 32) - 2), port).value == "A"
    for method in ("read_int", "read_cstring", "read_wstring"):
        monkeypatch.setattr(port, method, lambda *_: pytest.fail("unchecked legacy read"))
    for step in (CStringDeref(1 << 21), WideStringDeref(1 << 20), StructFieldDeref(0, 1 << 21)):
        assert step.process(POINTER, port).reason is UnknownReason.BUDGET_EXCEEDED
    for step, value in (
        (CStringDeref(True), POINTER),
        (WideStringDeref(), Concrete((1 << 32) - 1)),
        (StructFieldDeref(4, 4), Concrete(-1)),
        (StructFieldDeref(0, 4), Concrete((1 << 32) - 2)),
        (CStringDeref(), Concrete(False)),
        (WideStringDeref(), Symbolic("arg0")),
    ):
        assert step.process(value, port).reason is UnknownReason.UNSUPPORTED_OPERAND_SHAPE


def test_standalone_typed_steps_are_defensive(port, monkeypatch):
    assert Interpret(I16).process(Concrete(65535), port) == Concrete(-1)
    assert isinstance(Interpret(U8).process(Concrete(1.5), port), Unknown)
    monkeypatch.setattr(port, "pointer_size", lambda: None)
    assert isinstance(Interpret(DataType.pointer(U8)).process(POINTER, port), Unknown)
