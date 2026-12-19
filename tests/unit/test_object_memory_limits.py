"""Limits and counterexamples for the memory replay and declaration boundary."""

from dataclasses import replace

import pytest

from idanalysister import CDECL, FASTCALL, DataType, EvidenceLevel, ParamExtractor, UnknownReason
from idanalysister.core.ida_types import BasicBlockInfo
from idanalysister.core.insn_model import Operand, OperandKind
from idanalysister.memory import MemoryEffect, MemoryLocation, MemoryRequest, MemorySummary

from .conftest import EAX, ECX, EDX, ESP, blocks, imm, insn, mem_direct, mem_displ, mem_phrase, reg
from .test_object_memory import DATA, SITE, TARGET, call, setup


@pytest.mark.parametrize("build", [
    lambda: MemoryLocation("other", 0),
    lambda: MemoryLocation("stack", True),
    lambda: MemoryLocation("absolute", -1),
    lambda: MemoryRequest.argument(0),
    lambda: MemoryRequest.argument(0, 2, element_size=2),
    lambda: MemoryRequest.argument(0, length_from_arg=0),
    lambda: MemoryRequest.argument(1, -1),
    lambda: MemoryRequest.argument(0, 1, max_elements=True),
    lambda: MemoryRequest.absolute(DATA, 1, data_type="u8"),
    lambda: MemoryRequest(0, size=1),
    lambda: MemoryRequest(size=4),
    lambda: MemoryRequest.stack(-4, 4, max_depth=17),
    lambda: MemoryEffect("other", 0, 4),
    lambda: MemoryEffect.read(0, 2, source_offset=1),
    lambda: MemoryEffect.copy(0, 1, length_from_arg=1),
    lambda: MemoryEffect.copy(0, 1, 4, allow_overlap=1),
    lambda: MemoryEffect.fill(1, 2),
    lambda: MemoryEffect.fill(1, 2, value=256),
    lambda: MemoryEffect.fill(1, 2, value=True),
    lambda: MemoryEffect.write(1, 4, data=b"1"),
    lambda: MemoryEffect.write(1, 4, value=7),
    lambda: MemorySummary([MemoryEffect.read(0, 4)]),
    lambda: MemorySummary((), 3),
    lambda: MemorySummary((), name="\0"),
    lambda: MemorySummary((), returns_arg=1, num_args=1),
    lambda: MemorySummary((), stack_cleanup=-1),
    lambda: MemorySummary((), name="\ud800"),
])
def test_validation(build):
    with pytest.raises((ValueError, TypeError)):
        build()


@pytest.mark.parametrize("options", [
    {"max_steps": True}, {"max_paths": -1}, {"max_bytes": 1 << 21}, {"after_call": 1},
    {"func_ea": -1}, {"func_ea": TARGET + 1}, {"num_args": -1}, {"summaries": ()},
    {"summaries": {False: MemorySummary(())}}, {"summaries": {TARGET: ()}},
])
def test_invalid_queries_raise(port, options):
    with pytest.raises((ValueError, TypeError)):
        setup(port).trace_memory(SITE, MemoryRequest.absolute(DATA, 1), **options)


def test_contract_cannot_silently_override_a_different_layout(port):
    ex = setup(port)
    req = MemoryRequest.argument(0, length_from_arg=1)
    with pytest.raises(ValueError):
        ex.trace_memory(SITE, req, convention=FASTCALL, num_args=1)
    with pytest.raises(ValueError):
        ex.trace_memory(SITE, req, after_call=True, convention=FASTCALL,
                        summaries={TARGET: MemorySummary.memset(CDECL)})
    with pytest.raises(ValueError):
        ex.trace_memory(SITE, req, after_call=True, num_args=2, summaries={TARGET: MemorySummary.memset(CDECL)})


def test_invalid_target_and_dormant_session(port):
    ex = setup(port, insn(0x1000, "nop", 1, []))
    request = MemoryRequest.absolute(DATA, 1)
    with pytest.raises(TypeError):
        ex.trace_memory(SITE, request=None)
    with pytest.raises(ValueError):
        ex.trace_memory(SITE + 1, request)
    with pytest.raises(ValueError):
        ex.trace_memory(0x1000, MemoryRequest.argument(0, 1))
    with pytest.raises(ValueError):
        ex.trace_memory(0x1000, request, after_call=True)
    with pytest.raises(ValueError):
        ex.trace_memory(0x1000, request).to_json(indent=True)
    ex.close()
    with pytest.raises(RuntimeError):
        ex.trace_memory(SITE, request)


def test_loop_unknown_and_incomplete_cfg(port):
    req = MemoryRequest.absolute(DATA, 4)
    for cfg, reason in [
        (blocks((0x1000, SITE, 0x1000, SITE), (SITE, SITE + 1)), UnknownReason.LOOP_NON_CONVERGENT),
        (blocks((0x1000, 0x1002), (SITE, SITE + 1)), UnknownReason.NO_DEFINITION_FOUND),
        (blocks((0x1000, 0x1001)), UnknownReason.NO_DEFINITION_FOUND),
        (blocks((0x1000, SITE), (0x1000, SITE + 1)), UnknownReason.INDIRECT_CONTROL_FLOW),
        ((BasicBlockInfo(SITE, SITE + 1, (), (0x1000,)),), UnknownReason.INDIRECT_CONTROL_FLOW),
        ((BasicBlockInfo(SITE, SITE + 1, (), (0x1000, 0x1000)),), UnknownReason.INDIRECT_CONTROL_FLOW),
        (blocks((0x1000, 0x1001, 0x1020), (0x1020, 0x1030, 0x1020, SITE), (SITE, SITE + 1)),
         UnknownReason.LOOP_NON_CONVERGENT),
    ]:
        ex = setup(port, insn(0x1000, "mov", 1, [mem_direct(0, DATA), imm(1, 42)]), cfg=cfg)
        result = ex.trace_memory(SITE, req)
        assert not result.paths_complete and result.value.reason is reason
        assert result.evidence_level is not EvidenceLevel.PROVEN


def test_linear_without_graph_carries_assumption_and_refuses_to_skip_branch(port):
    req = MemoryRequest.absolute(DATA, 4)
    ex = setup(port, insn(0x1000, "mov", 1, [mem_direct(0, DATA), imm(1, 42)]), cfg=())
    assert ex.trace_memory(SITE, req).assumptions == ("linear_without_flowchart",)
    assert ex.trace_memory(SITE, req, max_paths=0).truncated
    port.add_instruction(insn(0x1001, "jnz", 1, []))
    assert ex.trace_memory(SITE, req).value.reason is UnknownReason.INDIRECT_CONTROL_FLOW


@pytest.mark.parametrize("op", ["je", "jmp", "ret"])
def test_memory_cannot_prove_value_across_omitted_or_inconsistent_branch(port, op):
    graph = blocks((0x1000, 0x1002, 0x1002), (0x1002, SITE, SITE), (SITE, SITE + 1))
    branch = insn(0x1001, op, 1, [Operand(OperandKind.NEAR, 0, addr=SITE)], written=(False,))
    ex = setup(port, insn(0x1000, "mov", 1, [mem_direct(0, DATA), imm(1, 1)]), branch,
               insn(0x1002, "mov", 1, [mem_direct(0, DATA), imm(1, 2)]), cfg=graph)
    result = ex.trace_memory(SITE, MemoryRequest.absolute(DATA, 4))
    assert not result.paths_complete and result.value.reason is UnknownReason.INDIRECT_CONTROL_FLOW
    if op == "je":
        port.set_function(0x1000, SITE + 1, blocks((0x1000, 0x1002, 0x1002, SITE),
                                                  (0x1002, SITE, SITE), (SITE, SITE + 1)))
        result = ex.trace_memory(SITE, MemoryRequest.absolute(DATA, 4))
        assert result.paths_complete and result.value.reason is UnknownReason.DIVERGENT_PATHS


def test_stale_query_discarded_and_adapter_failures_isolated(port):
    req = MemoryRequest.absolute(DATA, 1)
    ex = setup(port)

    def stale(addr, size):
        port.set_memory(addr, b"K")
        return b"X"

    port.read_bytes = stale
    result = ex.trace_memory(SITE, req)
    assert not result.paths and result.value.reason is UnknownReason.ANALYSIS_CHANGED

    def failed(addr, size):
        raise RuntimeError("no active database")

    port.read_bytes = failed
    result = ex.trace_memory(SITE, req)
    assert result.value.reason is UnknownReason.ADAPTER_ERROR
    assert "no active database" not in result.to_json()


def test_count_budget_and_null_requests_never_read(port):
    ex = setup(port, insn(0x1000, "mov", 1, [reg(0, ECX), imm(1, DATA)]),
               insn(0x1001, "mov", 1, [reg(0, EDX), imm(1, 0xffffffff)]))
    calls = []
    port.read_bytes = lambda address, size: calls.append((address, size))
    req = MemoryRequest.argument(0, length_from_arg=1, element_size=4)
    assert ex.trace_memory(SITE, req, convention=FASTCALL).truncated
    assert ex.trace_memory(SITE, MemoryRequest.absolute(DATA, 4), max_bytes=3).truncated
    assert ex.trace_memory(SITE, MemoryRequest.absolute(DATA, 4), max_steps=0).truncated
    assert ex.trace_memory(SITE, MemoryRequest.absolute(DATA, 4), max_paths=0).truncated
    assert not ex.trace_memory(SITE, MemoryRequest.absolute(0xffffffff, 4)).value.is_known
    assert not ex.trace_memory(SITE, MemoryRequest.absolute(0, 1, offset=1)).value.is_known
    assert not ex.trace_memory(SITE, MemoryRequest.stack(0x7fffffff, 4)).value.is_known
    assert ex.trace_memory(SITE, MemoryRequest.absolute(0, 0)).value.value == b""
    assert not calls


def test_stack_declared_extent_and_event_limit(port):
    ex = setup(
        port,
        insn(0x1000, "mov", 1, [mem_displ(0, ESP, -4), imm(1, 0x11111111)]),
        insn(0x1001, "mov", 1, [mem_displ(0, ESP, -8), imm(1, 0x22222222)]),
        max_evidence=1,
    )
    port.declare_stack_variable(0x1000, -8, -4)
    assert ex.trace_memory(SITE, MemoryRequest.stack(-8, 8)).value.reason is UnknownReason.UNSUPPORTED_OPERAND_SHAPE
    assert ex.trace_memory(SITE, MemoryRequest.stack(-8, 4), max_paths=1).truncated
    assert ex.trace_memory(SITE, MemoryRequest.stack(-8, 4)).value.value == b'""""'


def test_unmapped_suffix_and_malformed_string(port):
    port.set_memory(DATA, b"h\0")
    ex = setup(port)
    result = ex.trace_memory(SITE, MemoryRequest.absolute(DATA, 4, data_type=DataType.string(max_length=4)))
    assert result.raw_value.reason is UnknownReason.MEMORY_READ_FAILED
    assert result.value.value == "h"
    assert [span.data for span in result.paths[0].spans] == [b"h\0", None]
    port.set_memory(DATA, b"\xff\0")
    result = ex.trace_memory(SITE, MemoryRequest.absolute(DATA, 4, data_type=DataType.string(max_length=4)))
    assert result.value.reason is UnknownReason.UNSUPPORTED_OPERAND_SHAPE
    missing = ex.trace_memory(SITE, MemoryRequest.absolute(DATA + 512, 512, data_type=DataType.integer(4)))
    assert missing.value.reason is UnknownReason.MEMORY_READ_FAILED


def test_unknown_padding_is_distinct_from_decoded_fields(port):
    layout = DataType.struct({"tag": (0, DataType.integer(1))}, size=4)
    req = MemoryRequest.stack(-4, 4, data_type=layout)
    ex = setup(port, insn(0x1000, "mov", 1, [mem_displ(0, ESP, -4, 1), imm(1, 65, 1)]))
    result = ex.trace_memory(SITE, req)
    assert result.value.value["tag"].value == 65 and not result.raw_value.is_known
    assert result.evidence_level is EvidenceLevel.PARTIAL
    strict = ParamExtractor(port, analysis_mode="strict").trace_memory(SITE, req)
    assert strict.value.reason is UnknownReason.UNVERIFIED_EVIDENCE
    assert strict.evidence_level is EvidenceLevel.PARTIAL


def test_known_register_lanes_and_implicit_invalidation(port):
    ex = setup(
        port,
        insn(0x1000, "mov", 1, [reg(0, EAX, 2), imm(1, 0x4142, 2)]),
        insn(0x1001, "mov", 1, [reg(0, 20, 1), imm(1, 0x43, 1)]),  # AH
        insn(0x1002, "mov", 1, [mem_direct(0, DATA, 2), reg(1, EAX, 2)]),
        insn(0x1003, "mov", 1, [mem_direct(0, DATA + 2, 1), reg(1, 16, 1)]),  # AL
        insn(0x1004, "mul", 1, [reg(0, ECX)], written=(False,), implicit_reg_writes=(EAX, EDX)),
        insn(0x1005, "mov", 1, [mem_direct(0, DATA + 3, 1), reg(1, 16, 1)]),
    )
    assert ex.trace_memory(SITE, MemoryRequest.absolute(DATA, 3)).value.value == b"BCB"
    assert not ex.trace_memory(SITE, MemoryRequest.absolute(DATA, 4)).value.is_known


def test_call_without_caller_and_invalid_cfg_boundaries(port):
    port.add_instruction(call())
    req = MemoryRequest.absolute(DATA, 1)
    ex = ParamExtractor(port)
    assert ex.trace_memory(SITE, req).value.reason is UnknownReason.NO_DEFINITION_FOUND
    port.set_function(0x1000, SITE + 1, blocks((0x1000, SITE + 1)))
    port.add_instruction(insn(SITE - 1, "mov", 2, [reg(0, EAX), imm(1, 1)]))
    assert ex.trace_memory(SITE, req).value.reason is UnknownReason.ADAPTER_ERROR
    port.add_instruction(replace(insn(SITE - 1, "mov", 1, [reg(0, EAX), imm(1, 1)]), operand_written=()))
    assert ex.trace_memory(SITE, req).value.reason is UnknownReason.UNSUPPORTED_OPERAND_SHAPE


def test_tail_call_stack_skips_return_address_and_rejects_loop(port):
    ex = setup(port,
               insn(0x1000, "mov", 1, [mem_direct(0, DATA, 1), imm(1, 7, 1)]),
               insn(0x1001, "mov", 1, [mem_displ(0, ESP, 4), imm(1, DATA)]))
    port.add_instruction(insn(SITE, "jmp", 1, [Operand(OperandKind.NEAR, 0, addr=TARGET)], written=(False,)))
    request = MemoryRequest.argument(0, 1)
    assert ex.trace_memory(SITE, request, convention=CDECL).value.value == b"\x07"
    port.add_instruction(insn(SITE, "jmp", 1, [Operand(OperandKind.NEAR, 0, addr=0x1000)], written=(False,)))
    with pytest.raises(ValueError):
        ex.trace_memory(SITE, request, convention=CDECL)


def test_unknown_rmw_and_repeat_writes_cannot_reveal_old_bytes(port):
    ex = setup(port,
               insn(0x1000, "mov", 1, [reg(0, EAX), imm(1, DATA)]),
               insn(0x1001, "mov", 1, [mem_phrase(0, EAX), imm(1, 0x41414141)]))
    req = MemoryRequest.absolute(DATA, 4)
    for instruction in (
        insn(0x1002, "adc", 1, [mem_phrase(0, EAX), imm(1, 1)], read=(True, True)),
        insn(0x1002, "add", 1, [mem_phrase(0, EAX), reg(1, EDX)], read=(True, True)),
        insn(0x1002, "mov", 1, [mem_phrase(0, EAX), reg(1, EAX, 2)]),
        insn(0x1002, "stos", 1, [], is_repeated=True),
        insn(0x1002, "stosd", 1, []),
        insn(0x1002, "movsb", 1, []),
        insn(0x1002, "syscall", 1, []),
        insn(0x1002, "unknown", 1, [Operand(OperandKind.SPECIAL, 0)]),
        insn(0x1002, "mov", 1, [mem_direct(1, DATA), imm(1, 7)]),
    ):
        port.add_instruction(instruction)
        assert not ex.trace_memory(SITE, req).value.is_known


def test_followed_pointer_and_output_contract_respect_declared_local_size(port):
    ex = setup(
        port,
        insn(0x1000, "sub", 1, [reg(0, ESP), imm(1, 8)], read=(True, True)),
        insn(0x1001, "lea", 1, [reg(0, ECX), mem_displ(1, ESP, 0)]),
        insn(0x1002, "mov", 1, [mem_displ(0, ESP, 0), imm(1, 0x41424344)]),
        insn(0x1003, "mov", 1, [mem_direct(0, DATA), reg(1, ECX)]),
    )
    port.declare_stack_variable(0x1000, -8, -6)
    small = MemoryRequest.absolute(DATA, 4, data_type=DataType.pointer(DataType.integer(2)))
    large = replace(small, data_type=DataType.pointer(DataType.integer(4)))
    assert ex.trace_memory(SITE, small).value.value == 0x4344
    assert ex.trace_memory(SITE, large).value.reason is UnknownReason.UNSUPPORTED_OPERAND_SHAPE
    summary = MemorySummary((MemoryEffect.fill(0, 4, value=0),), FASTCALL, 1)
    result = ex.trace_memory(SITE, MemoryRequest.stack(-8, 2), summaries={TARGET: summary}, after_call=True)
    assert result.value.reason is UnknownReason.MUTATED_MEMORY_CONTENT
    assert result.paths[0].history()[-1].kind == "possible_alias"


@pytest.mark.parametrize("adjusted", [True, False])
def test_pop_to_memory_uses_correct_coordinate(port, adjusted):
    ex = setup(
        port,
        insn(0x1000, "push", 1, [imm(0, 0xff, 1)], written=(False,)),
        insn(0x1001, "pop", 1, [mem_displ(0, ESP, 8 if adjusted else 4)], stack_destination_adjusted=adjusted),
    )
    report = ex.trace_memory(SITE, MemoryRequest.stack(4, 4))
    assert report.value.value == b"\xff" * 4
    assert report.paths[0].history()[0].kind == "pop"
    port.add_instruction(insn(0x1001, "pop", 1, [mem_displ(0, EDX, 0)]))
    assert ex.trace_memory(SITE, MemoryRequest.stack(4, 4)).value.reason is UnknownReason.MUTATED_MEMORY_CONTENT


def test_memory_arithmetic_sign_extension_and_unknowns(port):
    request = MemoryRequest.absolute(DATA, 4)
    ex = setup(
        port,
        insn(0x1000, "mov", 1, [mem_direct(0, DATA), imm(1, 2)]),
        insn(0x1001, "add", 1, [mem_direct(0, DATA), imm(1, 0xff, 1)], read=(True, True)),
    )
    assert ex.trace_memory(SITE, request).value.value == b"\x01\0\0\0"
    for instruction in (
        insn(0x1001, "add", 1, [mem_direct(0, DATA), reg(1, EAX)], read=(True, True)),
        insn(0x1001, "mov", 1, [mem_direct(0, DATA, 0), imm(1, 8)]),
        insn(0x1001, "mov", 1, [mem_direct(0, DATA), Operand(OperandKind.SPECIAL, 1)]),
        insn(0x1001, "mov", 1, [mem_direct(0, DATA), reg(1, EAX, 8)]),
    ):
        port.add_instruction(instruction)
        assert not ex.trace_memory(SITE, request).value.is_known
