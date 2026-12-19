"""Declared input, output and read/write ranges across calls."""

import pytest

from idanalysister import (
    CDECL, FASTCALL, MS_X64, STDCALL, SYSV_X64, Concrete, DataType, EvidenceLevel, ParamExtractor, UnknownReason, ValueKind,
)
from idanalysister.core.ida_types import ArgLocation, FunctionPrototype
from idanalysister.memory import MemoryEffect, MemoryLocation, MemoryRequest, MemorySummary

from .conftest import EAX, ECX, EDX, ESP, R8, RAX, RCX, RDI, RDX, RSI, RSP, imm, insn, mem_direct, mem_displ, reg
from .test_object_memory import DATA, SITE, TARGET, call, setup

HELPER = 0x3000


def _obj(port, *, mode="balanced"):
    return setup(
        port,
        insn(0x1000, "mov", 1, [mem_direct(0, DATA), imm(1, 0x44434241)]),
        insn(0x1001, "mov", 1, [reg(0, ECX), imm(1, DATA)]),
        insn(0x1002, "mov", 1, [reg(0, EDX), imm(1, 4)]),
        analysis_mode=mode,
    )


def test_before_after_same_argument_and_multiple_effects(port):
    ex = _obj(port)
    req = MemoryRequest.argument(0, length_from_arg=1)
    summary = MemorySummary((
        MemoryEffect.read(0, 1),
        MemoryEffect.write(0, 2, offset=1, data=b"xy"),
        MemoryEffect.inout(0, 1, offset=2, data=b"z"),
    ), FASTCALL, 2, "put_fields")
    before = ex.trace_memory(SITE, req, summaries={TARGET: summary})
    after = ex.trace_memory(SITE, req, after_call=True, summaries={TARGET: summary})
    assert before.value.value == b"ABCD" and before.evidence_level is EvidenceLevel.PROVEN
    assert after.value.value == b"AxzD" and after.evidence_level is EvidenceLevel.ASSUMPTION_BASED
    assert after.assumptions == ("declared_call_summary",)
    assert [(e.argument, e.direction, e.size) for e in after.paths[0].history() if e.summary] == [
        (0, "in", 1), (0, "out", 2), (0, "inout", 1)
    ]
    assert [e.kind for e in after.paths[0].history(2, 1)] == ["store", "summary_write", "summary_inout"]
    assert "after" in after.preview_comment()
    blocked = _obj(port, mode="strict").trace_memory(SITE, req, after_call=True, summaries={TARGET: summary})
    assert blocked.value.reason is UnknownReason.UNVERIFIED_EVIDENCE
    assert all(span.data is None for span in blocked.paths[0].spans)


@pytest.mark.parametrize("kind", ["write", "inout"])
def test_output_without_bytes_is_a_range_kill(port, kind):
    summary = MemorySummary((MemoryEffect(kind, 0, size=2, offset=1),), FASTCALL, 2)
    report = _obj(port).trace_memory(SITE, MemoryRequest.argument(0, 4), after_call=True, summaries={TARGET: summary})
    assert report.value.reason is UnknownReason.MUTATED_MEMORY_CONTENT
    assert [span.data for span in report.paths[0].spans] == [b"A", None, b"D"]
    assert report.paths[0].history()[-1].detail == "output bytes unspecified"


def test_unknown_and_indirect_calls_kill_previous_writes(port):
    ex = _obj(port)
    req = MemoryRequest.absolute(DATA, 4)
    port.set_memory(DATA, b"OLD!")
    result = ex.trace_memory(SITE, req, after_call=True)
    assert result.value.reason is UnknownReason.MUTATED_MEMORY_CONTENT
    assert result.paths[0].events[-1].kind == "unknown_call"
    port.add_instruction(insn(0x1003, "call", 1, [mem_direct(0, HELPER)], written=(False,)))
    result = ex.trace_memory(SITE, req, summaries={HELPER: MemorySummary((), CDECL)})
    assert not result.value.is_known
    port.add_instruction(call(0x1003, HELPER))
    assert ex.trace_memory(SITE, req, summaries={HELPER: MemorySummary((), CDECL)}).value.value == b"ABCD"


@pytest.mark.parametrize("source", [RDI, RSI])
@pytest.mark.parametrize("abi", [MS_X64, SYSV_X64, None])
def test_mixed_x64_call_conventions_do_not_preserve_sysv_volatile_registers(port64, source, abi):
    ex = setup(
        port64,
        insn(0x1000, "mov", 1, [reg(0, source, 8), imm(1, 0x41424344, 8)]),
        call(0x1001, HELPER),
        insn(0x1002, "mov", 1, [mem_direct(0, DATA, 8), reg(1, source, 8)]),
    )
    summaries = {HELPER: MemorySummary((), abi, 0)} if abi is not None else {}
    result = ex.trace_memory(SITE, MemoryRequest.absolute(DATA, 8), summaries=summaries)
    if abi is MS_X64:
        assert result.value.value == (0x41424344).to_bytes(8, "little")
    else:
        assert not result.value.is_known


@pytest.mark.parametrize(("summary", "expected"), [
    (MemorySummary((), STDCALL), None),
    (MemorySummary((), FASTCALL), None),
    (MemorySummary((), STDCALL, 0), b"AAAA"),
    (MemorySummary((), STDCALL, 1), b"BBBB"),
    (MemorySummary((), FASTCALL, 3), b"BBBB"),
    (MemorySummary((), STDCALL, stack_cleanup=4), b"BBBB"),
])
def test_callee_cleanup_requires_complete_arity_or_explicit_delta(port, summary, expected):
    ex = setup(
        port,
        insn(0x1000, "sub", 1, [reg(0, ESP), imm(1, 8)], read=(True, True)),
        insn(0x1001, "mov", 1, [mem_displ(0, ESP, 0), imm(1, 0x41414141)]),
        insn(0x1002, "mov", 1, [mem_displ(0, ESP, 4), imm(1, 0x42424242)]),
        call(0x1003, HELPER),
        insn(0x1004, "mov", 1, [reg(0, EAX), mem_displ(1, ESP, 0)]),
        insn(0x1005, "mov", 1, [mem_direct(0, DATA), reg(1, EAX)]),
    )
    report = ex.trace_memory(SITE, MemoryRequest.absolute(DATA, 4), summaries={HELPER: summary})
    if expected is None:
        assert not report.value.is_known
    else:
        assert report.value.value == expected


def test_return_pointer_propagation_fill_and_call_clobbers(port64):
    summary = MemorySummary.memset(MS_X64)
    ex = setup(
        port64,
        insn(0x1000, "mov", 1, [reg(0, RCX, 8), imm(1, DATA, 8)]),
        insn(0x1001, "mov", 1, [reg(0, RDX), imm(1, 0x141)]),
        insn(0x1002, "mov", 1, [reg(0, R8), imm(1, 4)]),
        call(0x1003, HELPER),
        insn(0x1004, "mov", 1, [reg(0, RCX, 8), reg(1, RAX, 8)]),
    )
    result = ex.trace_memory(SITE, MemoryRequest.argument(0, 4), convention=MS_X64, summaries={HELPER: summary})
    assert result.location == MemoryLocation("absolute", DATA)
    assert result.value == Concrete(b"AAAA", ValueKind.BYTES)
    assert result.paths[0].history()[0].kind == "summary_fill"
    unknown_length = ex.trace_memory(SITE, MemoryRequest.argument(0, length_from_arg=1), convention=MS_X64,
                                     summaries={HELPER: summary})
    assert unknown_length.value.reason is UnknownReason.UNSUPPORTED_OPERAND_SHAPE  # caller-saved RDX


def _copy(port, dest, source, count):
    return setup(
        port,
        insn(0x1000, "mov", 1, [mem_direct(0, DATA), imm(1, 0x44434241)]),
        insn(0x1001, "push", 1, [imm(0, count)], written=(False,)),
        insn(0x1002, "push", 1, [imm(0, source)], written=(False,)),
        insn(0x1003, "push", 1, [imm(0, dest)], written=(False,)),
    )


def test_memcpy_and_overlap_sensitive_move(port):
    req = MemoryRequest.argument(0, length_from_arg=2)
    ex = _copy(port, DATA + 16, DATA, 4)
    summary = MemorySummary.memcpy(CDECL)
    result = ex.trace_memory(SITE, req, summaries={TARGET: summary}, after_call=True)
    assert result.value.value == b"ABCD"
    assert result.paths[0].history()[-1].kind == "summary_copy"
    assert result.paths[0].events[-2].location == MemoryLocation("absolute", DATA)
    ex = _copy(port, DATA + 1, DATA, 3)
    req = MemoryRequest.absolute(DATA, 4)
    overlap = ex.trace_memory(SITE, req, summaries={TARGET: summary}, after_call=True)
    assert overlap.value.reason is UnknownReason.MUTATED_MEMORY_CONTENT
    moved = ex.trace_memory(SITE, req, summaries={TARGET: MemorySummary.memmove(CDECL)}, after_call=True)
    assert moved.value.value == b"AABC"


def test_copy_uses_current_stack_bytes_and_tracks_result(port):
    ex = setup(
        port,
        insn(0x1000, "sub", 1, [reg(0, ESP), imm(1, 16)], read=(True, True)),
        insn(0x1001, "lea", 1, [reg(0, EAX), mem_displ(1, ESP, 4)]),
        insn(0x1002, "mov", 1, [mem_displ(0, ESP, 4), imm(1, 0x00434241)]),
        insn(0x1003, "push", 1, [imm(0, 4)], written=(False,)),
        insn(0x1004, "push", 1, [reg(0, EAX)], written=(False,)),
        insn(0x1005, "push", 1, [imm(0, DATA)], written=(False,)),
        call(0x1006, HELPER),
        insn(0x1007, "add", 1, [reg(0, ESP), imm(1, 12)], read=(True, True)),
        insn(0x1008, "push", 1, [reg(0, EAX)], written=(False,)),
    )
    req = MemoryRequest.argument(0, 4, data_type=DataType.string(max_length=4))
    report = ex.trace_memory(SITE, req, convention=CDECL, summaries={HELPER: MemorySummary.memcpy(CDECL)})
    assert report.value == Concrete("ABC", ValueKind.STRING)
    assert report.paths[0].spans[0].source == "summary_copy"


def test_ms_x64_shadow_space_is_scratch(port64):
    ex = setup(
        port64,
        insn(0x1000, "sub", 1, [reg(0, RSP, 8), imm(1, 64)], read=(True, True)),
        insn(0x1001, "mov", 1, [mem_displ(0, RSP, 4), imm(1, 0x11111111)]),
        insn(0x1002, "mov", 1, [mem_displ(0, RSP, 36), imm(1, 0x22222222)]),
        call(0x1003, HELPER),
    )
    summary = {HELPER: MemorySummary((), MS_X64, 0)}
    assert not ex.trace_memory(SITE, MemoryRequest.stack(-60, 4), summaries=summary).value.is_known
    assert ex.trace_memory(SITE, MemoryRequest.stack(-28, 4), summaries=summary).value.value == b'""""'
    other = {HELPER: MemorySummary((), SYSV_X64, 0)}
    assert ex.trace_memory(SITE, MemoryRequest.stack(-60, 4), summaries=other).value.value == b"\x11" * 4


def test_zero_output_unknown_pointer_and_unknown_extent(port):
    ex = _obj(port)
    req = MemoryRequest.absolute(DATA, 4)
    summary = MemorySummary((MemoryEffect.fill(2, 0, value=65),), FASTCALL, 3)
    result = ex.trace_memory(SITE, req, summaries={TARGET: summary}, after_call=True)
    assert result.value.value == b"ABCD"
    for effect in (MemoryEffect.write(2, 1), MemoryEffect.write(0, length_from_arg=2)):
        summary = MemorySummary((effect,), FASTCALL, 3)
        result = ex.trace_memory(SITE, req, summaries={TARGET: summary}, after_call=True)
        assert result.value.reason is UnknownReason.MUTATED_MEMORY_CONTENT
        assert result.paths[0].events[-1].kind == "possible_alias"


def test_implicit_register_write_and_stale_data_on_call(port):
    ex = _obj(port)
    port.add_instruction(insn(0x1003, "cpuid", 1, [], implicit_reg_writes=(ECX, EDX)))
    result = ex.trace_memory(SITE, MemoryRequest.argument(0, 4), convention=FASTCALL)
    assert result.location is None and not result.value.is_known


def test_current_function_prototype_and_explicit_indirect_assumptions(port):
    ex = _obj(port)
    port.set_prototype(TARGET, FunctionPrototype("fastcall", (
        ArgLocation(0, True, ECX), ArgLocation(1, True, EDX)
    )))
    req = MemoryRequest.argument(0, length_from_arg=1)
    assert ex.trace_memory(SITE, req).evidence_level is EvidenceLevel.PROVEN
    port.set_prototype(TARGET, FunctionPrototype("fastcall", (ArgLocation(0, True, ECX),), guessed=True))
    inferred = ex.trace_memory(SITE, req)
    assert set(inferred.assumptions) == {"guessed_prototype", "prototype_extension"}
    port.add_instruction(insn(SITE, "call", 1, [reg(0, EAX)], written=(False,)))
    with pytest.raises(ValueError):
        ex.trace_memory(SITE, req)
    indirect = ex.trace_memory(SITE, req, func_ea=TARGET, convention=FASTCALL)
    assert indirect.assumptions == ("explicit_indirect_target",)
    blocked = ParamExtractor(port, analysis_mode="strict").trace_memory(SITE, req, func_ea=TARGET)
    assert blocked.value.reason is UnknownReason.UNVERIFIED_EVIDENCE and blocked.location is None


def test_ambiguous_and_partial_pointer_slots_fail_closed(port):
    ex = _obj(port)
    req = MemoryRequest.argument(0, 4)
    for slots in (
        (ArgLocation(0, True, ECX), ArgLocation(1, True, ECX)),
        (ArgLocation(0, True, ECX, size=2),),
        (ArgLocation(0, True, ECX, size=4, floating=True),),
    ):
        port.set_prototype(TARGET, FunctionPrototype("fastcall", slots))
        assert not ex.trace_memory(SITE, req).value.is_known


def test_foreign_architecture_returns_unknown(port):
    port.architecture = lambda: "aarch64"
    report = _obj(port).trace_memory(SITE, MemoryRequest.absolute(DATA, 4))
    assert report.value.reason is UnknownReason.UNSUPPORTED_OPERAND_SHAPE


def test_old_default_raw_and_typed_queries_remain_static(port):
    from idanalysister import ArgTypeSpec

    port.set_memory(DATA, b"OLD\0")
    ex = _obj(port)
    req = MemoryRequest.argument(0, 4)
    old = ex.extract_call(SITE, convention=FASTCALL, num_args=2,
                          arg_types={0: ArgTypeSpec.buffer(0, length_from_arg=1, max_length=4)})
    current = ex.trace_memory(SITE, req, convention=FASTCALL)
    assert old.argument(0).processed_value.value == b"OLD\0"
    assert current.value.value == b"ABCD"
