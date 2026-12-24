"""Path-local field comparisons and bounded, checkable object initialization."""

import json

import pytest

from idanalysister import DataType, FASTCALL, MemoryEffect, MemoryRequest, MemorySummary, ParamExtractor, UnknownReason
from idanalysister.memory.changes import compare_memory

from .conftest import EAX, ECX, EDX, ESI, ESP, blocks, imm, insn, mem_direct, mem_displ, mem_index, reg
from .test_joint_paths import CALL, TARGET, branch, compare, mov, numbers
from .test_object_memory import DATA, SITE, TARGET as OUTPUT, setup


def test_compare_output_contract_same_call(port):
    ex = setup(port, mov(0x1000, ECX, DATA))
    port.set_memory(DATA, b"ABCD")
    shape = DataType.struct({"id": (0, DataType.integer(2)), "flags": (2, DataType.integer(2))}, size=4)
    req = MemoryRequest.argument(0, 4, data_type=shape)
    summary = MemorySummary((MemoryEffect.write(0, 1, offset=1, data=b"B"),
                             MemoryEffect.write(0, 2, offset=2)), FASTCALL, 1)
    report = compare_memory(ex, SITE, SITE, req, after_call=True, summaries={OUTPUT: summary})
    assert report["complete"] and json.loads(json.dumps(report)) == report
    whole, head, flags = report["paths"][0]["fields"]
    assert whole["change"] == "invalidated" and whole["after"]["known_bytes"] == 2
    assert head["change"] == "source_changed"
    assert head["before"]["data_hex"] == head["after"]["data_hex"] == b"AB".hex()
    assert flags["change"] == "invalidated" and flags["writes"][0]["detail"] == "output bytes unspecified"


@pytest.mark.parametrize("available", (True, False))
def test_local_type_fields_and_missing_layout(port, available):
    ex = setup(port, insn(0x1000, "mov", 1, [mem_direct(0, DATA, 1), imm(1, 42, 1)]))
    port.set_memory(DATA, b"abcd")
    if available:
        port.set_named_type("record", DataType.struct({"id": (0, DataType.named("short")),
                                                        "rest": (2, DataType.array(DataType.integer(1), 2))}))
        port.set_named_type("short", DataType.integer(2))
    request = MemoryRequest.absolute(DATA, 4, data_type=DataType.named("record"))
    row, = compare_memory(ex, 0x1000, SITE, request)["paths"]
    assert row["fields"][0]["after"]["data_hex"] == b"*bcd".hex()
    if available:
        assert [(f["name"], f["size"], f["change"]) for f in row["fields"][1:]] == [
            ("id", 2, "changed"), ("rest", 2, "unchanged")
        ]
    else:
        assert row["layout_failure"] and len(row["fields"]) == 1


def test_earlier_dereference_does_not_mask_the_first_intervening_write(port):
    ex = setup(port, insn(0x1000, "mov", 1, [mem_direct(0, DATA, 4), imm(1, DATA + 16)]))
    port.set_memory(DATA, (DATA + 8).to_bytes(4, "little"))
    port.set_memory(DATA + 8, b"A")
    port.set_memory(DATA + 16, b"B")
    request = MemoryRequest.absolute(DATA, 4, data_type=DataType.pointer(DataType.integer(1)))
    row, = compare_memory(ex, 0x1000, SITE, request)["paths"]
    assert row["before"]["events"][-1]["kind"] == "dereference"
    assert row["fields"][0]["writes"][0]["ea"] == "0x1000"


def test_comparison_stays_on_the_selected_path(port):
    cfg = blocks((0x1000, 0x1010, 0x1010, 0x1011), (0x1010, 0x1011, SITE),
                 (0x1011, 0x1012, SITE), (SITE, SITE + 1))
    ex = setup(port, insn(0x1000, "nop", 1, []),
               insn(0x1010, "mov", 1, [mem_direct(0, DATA, 1), imm(1, 1, 1)]),
               insn(0x1011, "mov", 1, [mem_direct(0, DATA, 1), imm(1, 2, 1)]), cfg=cfg)
    port.set_memory(DATA, b"\x00")
    request = MemoryRequest.absolute(DATA, 1)
    report = compare_memory(ex, 0x1000, SITE, request)
    assert report["complete"] and {r["fields"][0]["after"]["data_hex"] for r in report["paths"]} == {"01", "02"}
    assert all(r["fields"][0]["before"]["data_hex"] == "00" for r in report["paths"])
    missed = compare_memory(ex, 0x1011, SITE, request)
    assert not missed["complete"] and sum(not r["reason"] for r in missed["paths"]) == 1
    assert compare_memory(ex, 0x1000, SITE, request, max_paths=1)["truncated"]


def loop(port, count=3, *, copy=False, gap=False):
    code = [mov(0x1000, EDX, DATA), mov(0x1001, ESI, DATA + 16)]
    if count is not None:
        code.append(mov(0x1002, ECX, count))
    code.extend([compare(0x100e, what=ECX), branch(0x100f, "jz", 0x1014)])
    code.append(insn(0x1010, "mov", 1, [reg(0, EAX, 1), mem_index(1, ESI, ECX, 1, -1, 1)]))
    code.append(insn(0x1011, "mov", 1, [mem_index(0, EDX, ECX, 1, -1, 1),
                                      reg(1, EAX, 1) if copy else imm(1, 65, 1)]))
    if not gap:
        code.append(insn(0x1012, "dec", 1, [reg(0, ECX)], read=(True,)))
    code.append(branch(0x1013, "jnz", 0x1010))
    cfg = blocks((0x1000, 0x1010, 0x1010, 0x1014), (0x1010, 0x1014, 0x1010, 0x1014), (0x1014, SITE + 1))
    port.set_memory(DATA, b"....")
    port.set_memory(DATA + 16, b"abcd")
    return setup(port, *code, cfg=cfg)


@pytest.mark.parametrize("count,copy,answer", [(0, False, b"...."), (1, False, b"A..."),
                                                (3, False, b"AAA."), (4, True, b"abcd")])
def test_bounded_initialized_range(port, count, copy, answer):
    ex = loop(port, count, copy=copy)
    req = MemoryRequest.absolute(DATA, 4)
    report = ex.trace_memory(SITE, req)
    assert report.paths_complete and len(report.paths) == 1
    assert report.raw_value.value == answer
    events = report.paths[0].events
    assert sum(e.kind == "store" for e in events) == count
    changed = compare_memory(ex, 0x1000, SITE, req)
    assert changed["complete"] and changed["paths"][0]["fields"][0]["after"]["data_hex"] == answer.hex()


@pytest.mark.parametrize("count,gap", [(None, False), (5, False), (1, True)])
def test_unproven_loop_produces_no_known_result(port, count, gap):
    ex = loop(port, count, gap=gap)
    result = ex.trace_memory(SITE, MemoryRequest.absolute(DATA, 4))
    assert not result.paths_complete and result.raw_value.reason is UnknownReason.LOOP_NON_CONVERGENT


def test_cancelled_loop_or_short_budget(port):
    ex = loop(port)
    req = MemoryRequest.absolute(DATA, 4)
    stops = iter([False] * 14 + [True])
    result = compare_memory(ex, 0x1000, SITE, req, cancelled=lambda: next(stops))
    assert result["truncated"] and not result["complete"]
    assert ex.trace_memory(SITE, req, max_steps=11).truncated


@pytest.mark.parametrize("alias", ["none", "overlap", "unknown", "base", "disjoint"])
def test_branch_identity_in_two_stack_comparisons(port, alias):
    cfg = blocks((0x100, 0x110, 0x110, 0x118), (0x110, 0x118, 0x120), (0x118, 0x120, 0x120),
                 (0x120, 0x128, 0x128, 0x129), (0x128, 0x129, CALL), (0x129, CALL, CALL), (CALL, 0x140))
    port.set_function(0x100, 0x140, cfg)
    def test(at):
        return insn(at, "cmp", 1, [mem_displ(0, ESP, 4), imm(1, 0)], written=(False, False))

    port.add_instructions([test(0x10e), branch(0x10f, "jz", 0x118), mov(0x110, EDX, 1), mov(0x118, EDX, 2),
                           test(0x126), branch(0x127, "jz", 0x129), mov(0x128, ECX, 3), mov(0x129, ECX, 4),
                           branch(CALL, "call", TARGET)])
    if alias == "base":
        port.add_instruction(mov(0x123, ESP, 1234))
    elif alias != "none":
        op = mem_displ(0, EAX if alias == "unknown" else ESP, 6 if alias == "overlap" else 0, 2)
        port.add_instruction(insn(0x123, "mov", 1, [op, imm(1, 7, 2)]))
    with ParamExtractor(port) as ex:
        result = ex.extract_paths(CALL, convention=FASTCALL, num_args=2)
        expected = {(3, 1), (4, 2)}
        if alias in ("base", "unknown", "overlap"):
            expected |= {(3, 2), (4, 1)}
        assert numbers(result) == expected
