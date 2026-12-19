"""Object queries use path-local bytes in preference to database snapshots."""

import json

import pytest
from hypothesis import given, settings, strategies as st

from idanalysister import (
    CDECL, FASTCALL, MS_X64, Concrete, DataType, EvidenceLevel, ParamExtractor, UnknownReason, ValueKind,
)
from idanalysister.adapters.fake_port import FakeIdaPort
from idanalysister.core.insn_model import Operand, OperandKind
from idanalysister.memory import MemoryLocation, MemoryRequest

from .conftest import (
    EAX, EBP, ECX, EDX, ESP, RAX, RCX, RSP, blocks, imm, insn, mem_direct, mem_displ, mem_index,
    mem_phrase, reg,
)

SITE = 0x1100
TARGET = 0x2000
DATA = 0x9000


def call(ea=SITE, target=TARGET):
    return insn(ea, "call", 1, [Operand(OperandKind.NEAR, 0, addr=target)], written=(False,))


def setup(port, *code, cfg=None, **options):
    port.add_instructions([*code, call()])
    port.set_function(0x1000, SITE + 1, cfg if cfg is not None else blocks((0x1000, SITE + 1)))
    return ParamExtractor(port, **options)


def test_stack_fields_aliases_history_and_export(port, tmp_path):
    ex = setup(
        port,
        insn(0x1000, "sub", 1, [reg(0, ESP), imm(1, 16)], read=(True, True)),
        insn(0x1001, "mov", 1, [reg(0, EBP), reg(1, ESP)]),
        insn(0x1002, "lea", 1, [reg(0, ECX), mem_displ(1, ESP, 4)]),
        insn(0x1003, "mov", 1, [mem_displ(0, EBP, 4), imm(1, 0x44434241)]),
        insn(0x1004, "mov", 1, [mem_displ(0, ECX, 1, 2), imm(1, 0x5a59, 2)]),
        insn(0x1005, "mov", 1, [reg(0, EDX), imm(1, 2)]),
    )
    layout = DataType.struct({"tag": (0, DataType.integer(1)), "payload": (1, DataType.integer(2))}, size=4)
    req = MemoryRequest.argument(0, length_from_arg=1, element_size=2, data_type=layout)
    report = ex.trace_memory(SITE, req, convention=FASTCALL)
    assert report.location == MemoryLocation("stack", -12)
    assert report.paths_complete and not report.truncated and not report.assumptions
    assert report.raw_value == Concrete(b"AYZD", ValueKind.BYTES)
    assert report.value.value["tag"] == Concrete(65)
    assert report.value.value["payload"] == Concrete(0x5a59)
    assert report.evidence_level is EvidenceLevel.PROVEN
    path, = report.paths
    assert [(span.offset, span.data, span.ea) for span in path.spans] == [
        (0, b"A", 0x1003), (1, b"YZ", 0x1004), (3, b"D", 0x1003)
    ]
    assert [event.ea for event in path.history(0, 1)] == [0x1003]
    assert [event.ea for event in path.history(1, 2)] == [0x1003, 0x1004]
    assert path.history(4) == ()
    with pytest.raises(ValueError):
        path.history(3, 2)
    assert "arg0 before 0x1100" in report.preview_comment()
    out = tmp_path / "object.json"
    report.export_json(out)
    obj = json.loads(out.read_text(encoding="utf-8"))
    assert obj == report.to_dict() == json.loads(report.to_json(indent=None))
    assert obj["location"] == {"space": "stack", "offset": "-0xc"}
    assert obj["paths"][0]["spans"][1]["data_hex"] == "595a"
    assert obj["value"]["value"]["items"]["payload"] == 0x5a59
    assert ex.trace_memory(SITE, MemoryRequest.stack(-11, 2)).value == Concrete(b"YZ", ValueKind.BYTES)


def test_stack_pointer_argument_pushed_and_reloaded(port):
    ex = setup(
        port,
        insn(0x1000, "sub", 1, [reg(0, ESP), imm(1, 16)], read=(True, True)),
        insn(0x1001, "mov", 1, [mem_displ(0, ESP, 4), imm(1, 0x00420041)]),
        insn(0x1002, "lea", 1, [reg(0, EAX), mem_displ(1, ESP, 4)]),
        insn(0x1003, "push", 1, [reg(0, EAX)], written=(False,), implicit_reg_writes=(ESP,)),
        insn(0x1004, "pop", 1, [reg(0, ECX)], implicit_reg_writes=(ESP,)),
        insn(0x1005, "mov", 1, [mem_displ(0, ECX, 4, 2), imm(1, 0, 2)]),
        insn(0x1006, "push", 1, [imm(0, 3)], written=(False,)),
        insn(0x1007, "push", 1, [reg(0, ECX)], written=(False,)),
    )
    req = MemoryRequest.argument(0, length_from_arg=1, element_size=2, data_type=DataType.string("utf16", 6))
    result = ex.trace_memory(SITE, req, convention=CDECL)
    assert result.raw_value.value == "AB\0".encode("utf-16-le")
    assert result.value == Concrete("AB", ValueKind.STRING)
    assert result.location == MemoryLocation("stack", -12)
    byte_length = MemoryRequest.argument(0, length_from_arg=1, data_type=DataType.string("utf16", 6))
    truncated = ex.trace_memory(SITE, byte_length, convention=CDECL)
    assert truncated.truncated and truncated.value.reason is UnknownReason.BUDGET_EXCEEDED
    assert truncated.raw_value.value == b"A\0B"


def test_x64_offsets_and_pointer_fields(port64):
    ex = setup(
        port64,
        insn(0x1000, "sub", 1, [reg(0, RSP, 8), imm(1, 64)], read=(True, True)),
        insn(0x1001, "lea", 1, [reg(0, RAX, 8), mem_displ(1, RSP, 48, 8)]),
        insn(0x1002, "mov", 1, [mem_phrase(0, RAX, 2), imm(1, 0xfedc, 2)]),
        insn(0x1003, "lea", 1, [reg(0, RCX, 8), mem_displ(1, RSP, 40, 8)]),
        insn(0x1004, "mov", 1, [mem_phrase(0, RCX, 8), reg(1, RAX, 8)]),
        insn(0x1005, "mov", 1, [mem_displ(0, RSP, 32, 8), imm(1, 8, 8)]),
    )
    layout = DataType.struct({"value": (0, DataType.pointer(DataType.integer(2)))})
    req = MemoryRequest.argument(0, length_from_arg=4, data_type=layout)
    result = ex.trace_memory(SITE, req, convention=MS_X64)
    assert result.value.value["value"] == Concrete(0xfedc)
    assert result.raw_value.reason is UnknownReason.NO_DEFINITION_FOUND  # SP has no concrete runtime address
    assert result.evidence_level is EvidenceLevel.PARTIAL
    assert result.paths[0].events[-1].kind == "dereference"
    port64.add_instruction(insn(0x1006, "mov", 1, [mem_displ(0, RCX, 1, 1), imm(1, 0, 1)]))
    assert not ex.trace_memory(SITE, req, convention=MS_X64).value.is_known


def test_global_overlay_partial_known_and_strict(port):
    port.set_memory(DATA, b"ABCD")
    code = (
        insn(0x1000, "mov", 1, [reg(0, ECX), imm(1, DATA)]),
        insn(0x1001, "mov", 1, [mem_displ(0, ECX, 2, 2), imm(1, 0x4645, 2)]),
    )
    request = MemoryRequest.argument(0, 4)
    result = setup(port, *code).trace_memory(SITE, request, convention=FASTCALL)
    assert result.value == Concrete(b"ABEF", ValueKind.BYTES)
    assert result.assumptions == ("static_memory_snapshot",)
    assert result.evidence_level is EvidenceLevel.ASSUMPTION_BASED
    assert [span.source for span in result.paths[0].spans] == ["static_snapshot", "store"]
    strict = setup(port, *code, analysis_mode="strict")
    blocked = strict.trace_memory(SITE, request, convention=FASTCALL)
    assert blocked.location == MemoryLocation("absolute", DATA)
    assert blocked.value.reason is UnknownReason.UNVERIFIED_EVIDENCE
    assert blocked.raw_value.reason is UnknownReason.UNVERIFIED_EVIDENCE
    assert all(span.data is None for span in blocked.paths[0].spans)
    port.add_instruction(insn(0x1002, "mov", 1, [mem_direct(0, DATA, 2), imm(1, 0x4847, 2)]))
    certain = strict.trace_memory(SITE, request, convention=FASTCALL)
    assert certain.value.value == b"GHEF"
    assert certain.evidence_level is EvidenceLevel.PROVEN


def test_absolute_pointer_follows_modified_current_bytes(port):
    port.set_memory(DATA, (DATA + 8).to_bytes(4, "little") + b"----old\0")
    port.set_named_type("item", DataType.pointer(DataType.string(max_length=4)))
    ex = setup(port, insn(0x1000, "mov", 1, [mem_direct(0, DATA + 8), imm(1, 0x0077656e)]))
    result = ex.trace_memory(SITE, MemoryRequest.absolute(DATA, 4, data_type=DataType.named("item")))
    assert result.value == Concrete("new", ValueKind.STRING)
    assert result.assumptions == ("static_memory_snapshot",)
    low = MemoryRequest.absolute(DATA, 4, data_type=DataType.named("item"), max_depth=1)
    assert ex.trace_memory(SITE, low).truncated
    port.set_memory(DATA, bytes(4))
    assert ex.trace_memory(SITE, MemoryRequest.absolute(DATA, 4, data_type=DataType.named("item"))).value.reason \
        is UnknownReason.MEMORY_READ_FAILED


def test_dynamic_type_limited_by_requested_window(port):
    port.set_memory(DATA, b"a\0\0\0")
    ex = setup(port, insn(0x1000, "mov", 1, [reg(0, ECX), imm(1, DATA)]),
               insn(0x1001, "mov", 1, [reg(0, EDX), imm(1, 4)]))
    req = MemoryRequest.argument(0, 4, data_type=DataType.buffer(1))
    assert ex.trace_memory(SITE, req, convention=FASTCALL, num_args=2).value.value == b"a\0\0\0"
    req = MemoryRequest.argument(0, 3, data_type=DataType.buffer(1))
    assert ex.trace_memory(SITE, req, convention=FASTCALL, num_args=2).truncated
    req = MemoryRequest.absolute(DATA, 1, data_type=DataType.integer(2))
    assert ex.trace_memory(SITE, req).truncated


def test_unknown_store_clobbers_only_exact_range(port):
    port.set_memory(DATA, b"1111")
    ex = setup(port, insn(0x1000, "mov", 1, [mem_direct(0, DATA + 1, 2), reg(1, EAX, 2)]))
    result = ex.trace_memory(SITE, MemoryRequest.absolute(DATA, 4))
    assert result.value.reason is UnknownReason.MUTATED_MEMORY_CONTENT
    assert [span.data for span in result.paths[0].spans] == [b"1", None, b"1"]
    assert result.evidence_level is EvidenceLevel.PARTIAL


@pytest.mark.parametrize("operand", [
    mem_phrase(0, EAX), mem_index(0, ECX, EDX), mem_direct(0, DATA, segment_name="gs"), mem_direct(0, DATA, size=0)
])
def test_possible_alias_blocks_stale_fallback_until_overwritten(port, operand):
    port.set_memory(DATA, b"1111")
    ex = setup(port,
               insn(0x1000, "mov", 1, [mem_direct(0, DATA), imm(1, 0x22222222)]),
               insn(0x1001, "mov", 1, [operand, imm(1, 0x33333333)]))
    result = ex.trace_memory(SITE, MemoryRequest.absolute(DATA, 4))
    assert result.value.reason is UnknownReason.MUTATED_MEMORY_CONTENT
    assert result.paths[0].history()[-1].kind == "possible_alias"
    assert result.evidence_level is EvidenceLevel.UNKNOWN
    port.add_instruction(insn(0x1002, "mov", 1, [mem_direct(0, DATA), imm(1, 0x44444444)]))
    result = ex.trace_memory(SITE, MemoryRequest.absolute(DATA, 4))
    assert result.value.value == b"DDDD" and result.evidence_level is EvidenceLevel.PROVEN


def test_constant_index_and_exact_register_alias(port):
    ex = setup(
        port,
        insn(0x1000, "mov", 1, [reg(0, ECX), imm(1, DATA)]),
        insn(0x1001, "mov", 1, [reg(0, EAX), reg(1, ECX)]),
        insn(0x1002, "mov", 1, [reg(0, EDX), imm(1, 1)]),
        insn(0x1003, "mov", 1, [mem_index(0, EAX, EDX, 2, size=1), imm(1, 0x44, 1)]),
        insn(0x1004, "lea", 1, [reg(0, ECX), mem_index(1, ECX, EDX, 2)]),
    )
    result = ex.trace_memory(SITE, MemoryRequest.argument(0, 1), convention=FASTCALL)
    assert result.location == MemoryLocation("absolute", DATA + 2)
    assert result.value.value == b"D"


@pytest.mark.parametrize(("mnem", "expected"), [
    ("add", 3), ("sub", 0xfb), ("inc", 0), ("dec", 0xfe), ("and", 4), ("or", 0xff), ("xor", 0xfb)
])
def test_scalar_update_wrapping(port, mnem, expected):
    ops = [mem_direct(0, DATA, 1)]
    if mnem not in ("inc", "dec"):
        ops.append(imm(1, 4, 1))
    ex = setup(port, insn(0x1000, "mov", 1, [mem_direct(0, DATA, 1), imm(1, 0xff, 1)]),
               insn(0x1001, mnem, 1, ops, read=(True,) * len(ops)))
    result = ex.trace_memory(SITE, MemoryRequest.absolute(DATA, 1))
    assert result.value.value == bytes([expected])
    assert result.paths[0].history()[-1].direction == "inout"


def test_same_memory_and_divergence_on_two_routes(port):
    graph = blocks((0x1000, 0x1001, 0x1010, 0x1020), (0x1010, 0x1011, SITE), (0x1020, 0x1021, SITE),
                   (SITE, SITE + 1))
    ex = setup(port, insn(0x1000, "jz", 1, []),
               insn(0x1010, "mov", 1, [mem_direct(0, DATA, 1), imm(1, 1, 1)]),
               insn(0x1020, "mov", 1, [mem_direct(0, DATA, 1), imm(1, 2, 1)]), cfg=graph)
    req = MemoryRequest.absolute(DATA, 1)
    report = ex.trace_memory(SITE, req)
    assert report.paths_complete and report.value.reason is UnknownReason.DIVERGENT_PATHS
    assert report.evidence_level is EvidenceLevel.MULTIPLE
    assert [p.value.value for p in report.paths] == [b"\x01", b"\x02"]
    limited = ex.trace_memory(SITE, req, max_paths=1)
    assert len(limited.paths) == 1 and limited.truncated and not limited.paths_complete
    assert limited.evidence_level is EvidenceLevel.PARTIAL and not limited.value.is_known
    port.add_instruction(insn(0x1020, "mov", 1, [mem_direct(0, DATA, 1), imm(1, 1, 1)]))
    report = ex.trace_memory(SITE, req)
    assert report.value.value == b"\x01" and report.evidence_level is EvidenceLevel.PROVEN


@settings(max_examples=50, deadline=None)
@given(st.lists(st.tuples(st.integers(0, 11), st.sampled_from([1, 2, 4]), st.integers(0, 0xffffffff)),
                min_size=1, max_size=15))
def test_partial_overwrites_match_bytearray_oracle(writes):
    port = FakeIdaPort(pointer_size=4)
    expected = bytearray(range(16))
    port.set_memory(DATA, bytes(expected))
    code = []
    for i, (offset, width, value) in enumerate(writes):
        code.append(insn(0x1000 + i, "mov", 1, [mem_direct(0, DATA + offset, width), imm(1, value, width)]))
        expected[offset:offset + width] = value.to_bytes(4, "little")[:width]
    result = setup(port, *code).trace_memory(SITE, MemoryRequest.absolute(DATA, 16))
    assert result.value == Concrete(bytes(expected), ValueKind.BYTES)
