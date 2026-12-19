"""Call-level histories on synthetic code, including contradictory edge choices."""

from dataclasses import replace
import json

import pytest

from idanalysister import CDECL, FASTCALL, MS_X64, Concrete, ParamExtractor, UnknownReason
from idanalysister.api.paths import extract_paths
from idanalysister.core.ida_types import BasicBlockInfo
from idanalysister.core.insn_model import Operand, OperandKind

from .conftest import EAX, EBX, ECX, EDX, ESI, blocks, imm, insn, mem_direct, reg


TARGET = 0x500
CALL = 0x130


def branch(ea, mnem, target):
    return insn(ea, mnem, 1, [Operand(OperandKind.NEAR, 0, addr=target)], written=(False,))


def mov(ea, dst, value):
    return insn(ea, "mov", 1, [reg(0, dst), imm(1, value)])


def compare(ea, mnem="test", what=EAX, other=None):
    return insn(
        ea, mnem, 1, [reg(0, what), other or reg(1, what)], written=(False, False), read=(True, True)
    )


def pair(port, *, same=False, explicit=True):
    port.set_function(0x100, 0x140, blocks(
        (0x100, 0x110, 0x110, 0x120), (0x110, 0x120, CALL), (0x120, 0x130, CALL), (CALL, 0x140),
    ))
    port.add_instructions([
        compare(0x10E), mov(0x110, ECX, 0x3000), mov(0x111, EDX, 4),
        mov(0x120, ECX, 0x3000 if same else 0x4000), mov(0x121, EDX, 4 if same else 8),
        branch(CALL, "call", TARGET),
    ])
    if explicit:
        port.add_instruction(branch(0x10F, "jz", 0x120))


def query(port, *args, ea=CALL, n=2, cc=FASTCALL, **limits):
    with ParamExtractor(port, *args) as ex:
        return extract_paths(ex, ea, convention=cc, num_args=n, **limits)


def numbers(report):
    return {tuple(v.value for v in group.values) for group in report.combinations}


@pytest.mark.parametrize("explicit", [False, True])
def test_crossed_pairs_are_never_manufactured(port, explicit):
    pair(port, explicit=explicit)
    report = query(port)
    assert numbers(report) == {(0x3000, 4), (0x4000, 8)}
    assert report.complete and not report.is_unique and not report.truncated
    assert not report.excluded and not report.unresolved
    assert report.call_ea == CALL and report.func_ea == TARGET
    raw = json.loads(report.to_json())
    assert raw == report.to_dict()
    assert raw["call_ea"] == "0x130" and raw["func_ea"] == "0x500"
    left, right = [group.paths[0] for group in report.combinations]
    assert left.origins == ((0x110,), (0x111,)) and right.origins == ((0x120,), (0x121,))
    assert left.blocks == (0x100, 0x110, CALL) and right.blocks == (0x100, 0x120, CALL)
    assert not left.verified and not right.verified
    assert [left.path_id, right.path_id] == [1, 2]
    first = left.decisions[0]
    if explicit:
        assert first.ea == 0x10F and first.condition_ea == 0x10E and first.taken is False
    else:
        assert first.taken is None
    assert first.target == 0x110


def test_equal_values_retain_per_path_origins(port):
    pair(port, same=True)
    report = query(port)
    assert numbers(report) == {(0x3000, 4)}
    assert report.complete and report.is_unique
    assert len(report.combinations[0].paths) == 2


@pytest.mark.parametrize(("value", "selected"), [(0, (0x4000, 8)), (1, (0x3000, 4))])
def test_concrete_condition_excludes_only_the_impossible_edge(port, value, selected):
    pair(port)
    port.add_instruction(mov(0x100, EAX, value))
    report = query(port)
    assert numbers(report) == {selected}
    assert report.complete and report.is_unique and len(report.excluded) == 1
    assert report.combinations[0].paths[0].verified
    assert "contradiction" in report.excluded[0].reason


def two_decisions(port, first, second, *between):
    port.set_function(0x100, 0x180, blocks(
        (0x100, 0x110, 0x110, 0x120), (0x110, 0x120, 0x130), (0x120, 0x130, 0x130),
        (0x130, 0x140, 0x140, 0x150), (0x140, 0x150, 0x160), (0x150, 0x160, 0x160), (0x160, 0x180),
    ))
    port.add_instructions([
        first, branch(0x10F, "je", 0x120), mov(0x110, ECX, 0), mov(0x120, ECX, 1), *between,
        second, branch(0x13F, "jz", 0x150), mov(0x140, EDX, 0), mov(0x150, EDX, 1), branch(0x160, "call", TARGET),
    ])


@pytest.mark.parametrize("mask", [0, 1, 2, 3, 5, 8, 15])
@pytest.mark.parametrize("compared", [0, 1, 2, 3, 5, 8, 15])
def test_mask_and_equality_against_exhaustive_small_input(port, compared, mask):
    two_decisions(
        port, compare(0x10E, "cmp", other=imm(1, compared)), compare(0x13E, other=imm(1, mask)),
    )
    expected = {(int(i == compared), int(i & mask == 0)) for i in range(32)}
    report = query(port, ea=0x160)
    assert numbers(report) == expected
    assert len(report.excluded) == 4 - len(expected)
    assert report.complete


@pytest.mark.parametrize("bits", [1, 3, 7, 8, 9])
def test_same_input_mask_after_copy_and_in_place_mask(port, bits):
    two_decisions(
        port, compare(0x10E, other=imm(1, bits)), compare(0x13E, what=EBX),
        insn(0x130, "mov", 1, [reg(0, EBX), reg(1, EAX)]),
        insn(0x131, "and", 1, [reg(0, EBX), imm(1, bits)], read=(True, True)),
    )
    assert numbers(query(port, ea=0x160)) == {(1, 1), (0, 0)}


def test_register_redefinition_and_alias_break_old_predicate(port):
    replacement = insn(0x130, "mov", 1, [reg(0, port.register_by_name("al"), 1), imm(1, 1, 1)])
    two_decisions(port, compare(0x10E), compare(0x13E), replacement)
    # Ignoring partial-write facts is conservative, assuming an unchanged EAX would be wrong.
    report = query(port, ea=0x160)
    assert numbers(report) == {(0, 0), (0, 1), (1, 0), (1, 1)}
    assert all(not group.paths[0].verified for group in report.combinations)
    port.add_instruction(mov(0x130, EAX, 6))
    assert numbers(query(port, ea=0x160)) == {(0, 0), (1, 0)}


def test_memory_reads_do_not_impose_equality_even_at_same_address(port):
    def test(ea):
        return insn(ea, "cmp", 1, [mem_direct(0, 0x700), imm(1, 5)], written=(False, False))

    two_decisions(port, test(0x10E), test(0x13E))
    assert len(query(port, ea=0x160).combinations) == 4


def linear(port, code):
    port.set_function(0x100, 0x140, blocks((0x100, 0x140)))
    port.add_instructions([*code, branch(CALL, "call", TARGET)])


def test_opposite_condition_codes_reuse_unmodified_flags(port):
    linear(port, [
        mov(0x100, ECX, 0x3000), mov(0x101, EDX, 8), mov(0x102, EBX, 0x4000), mov(0x103, ESI, 4),
        compare(0x104), insn(0x105, "cmove", 1, [reg(0, ECX), reg(1, EBX)]),
        insn(0x106, "cmovnz", 1, [reg(0, EDX), reg(1, ESI)]),
    ])
    report = query(port)
    assert numbers(report) == {(0x3000, 4), (0x4000, 8)}
    assert len(report.excluded) == 2 and report.complete
    assert len(report.combinations[0].paths[0].decisions) == 2
    port.add_instruction(compare(0x105, what=EBX))
    port.add_instruction(insn(0x104, "cmove", 1, [reg(0, ECX), reg(1, EBX)]))
    # The new comparison of EBX fixes the second choice only.
    assert numbers(query(port)) == {(0x3000, 4), (0x4000, 4)}


def test_setcc_and_sbb_share_relation_for_unsigned_compare_one(port):
    cl = port.register_by_name("cl")
    linear(port, [
        mov(0x100, ECX, 0), compare(0x101, "cmp", other=imm(1, 1)),
        insn(0x102, "setb", 1, [reg(0, cl, 1)]),
        insn(0x103, "sbb", 1, [reg(0, EDX), reg(1, EDX)], read=(True, True)),
    ])
    assert numbers(query(port)) == {(0, 0), (1, 0xFFFFFFFF)}


def test_repeated_block_replays_different_increment_occurrences(port):
    port.set_function(0x100, 0x140, blocks((0x100, 0x110, 0x110), (0x110, CALL, 0x110, CALL), (CALL, 0x140)))
    port.add_instructions([
        mov(0x100, ECX, 50), insn(0x110, "inc", 1, [reg(0, ECX)], read=(True,)),
        branch(0x12F, "jnz", 0x110), branch(CALL, "call", TARGET),
    ])
    report = query(port, n=1, max_loop_visits=3)
    assert numbers(report) == {(51,), (52,), (53,)}
    assert report.truncated and "max_loop_visits" in report.limits
    assert not report.is_unique and not report.complete
    assert report.combinations[-1].paths[0].blocks == (0x100, 0x110, 0x110, 0x110, CALL)


def test_push_fallback_and_tail_call_replay(port):
    pair(port)
    for ea, val in [(0x110, 4), (0x111, 0x3000), (0x120, 8), (0x121, 0x4000)]:
        port.add_instruction(insn(ea, "push", 1, [imm(0, val)], written=(False,)))
    report = query(port, cc=CDECL)
    assert numbers(report) == {(0x3000, 4), (0x4000, 8)}
    assert "push_sequence_without_stack_delta" in report.combinations[0].paths[0].assumptions
    port.add_instruction(branch(CALL, "jmp", TARGET))
    report = query(port, cc=CDECL, n=1)
    assert numbers(report) == {(4,), (8,)}


@pytest.mark.parametrize("limit", ["max_paths", "max_combinations"])
def test_bounded_partial_answer_is_not_unique(port, limit):
    pair(port)
    report = query(port, **{limit: 1})
    assert report.truncated and limit in report.limits and not report.is_unique
    assert len(report.combinations) == 1


def test_partial_conditional_choice_is_also_budgeted(port):
    linear(port, [mov(0x100, ECX, 1), mov(0x101, EDX, 2), insn(0x102, "cmovbe", 1, [reg(0, ECX), reg(1, EDX)])])
    report = query(port, n=1, max_paths=1)
    assert numbers(report) == {(1,)} and report.limits == ("max_paths",)
    assert not report.complete and not report.is_unique


@pytest.mark.parametrize(("name", "n"), [
    ("max_paths", -1), ("max_paths", 4097), ("max_combinations", False), ("max_combinations", 4097),
    ("max_loop_visits", 0), ("max_loop_visits", 17), ("max_loop_visits", 2.5),
])
def test_invalid_limit_rejected_before_instruction_lookup(port, name, n):
    with pytest.raises(ValueError, match=name):
        query(port, **{name: n})


def test_incomplete_edge_is_never_credited_as_a_unique_solution(port):
    pair(port)
    old = port.get_flowchart_blocks(0x100)
    port.set_function(0x100, 0x140, old[:-1] + (replace(old[-1], pred_starts=(0x110, 0x9999)),))
    report = query(port)
    assert len(report.combinations) == len(report.unresolved) == 1
    assert "missing predecessor" in report.unresolved[0].reason
    assert not report.complete and not report.is_unique


def test_bad_graph_undeclared_and_empty_cases(port):
    port.add_instruction(branch(CALL, "call", TARGET))
    assert query(port).unresolved[0].reason == "no caller function"
    port.set_function(0x100, 0x140, blocks((0x100, 0x110)))
    assert query(port).unresolved[0].reason == "call outside flow chart"
    port.set_function(0x100, 0x140, (BasicBlockInfo(CALL, 0x140, (), ()),))
    assert "no incoming edge" in query(port).unresolved[0].reason


def test_linear_fallback_and_strict_mode_keep_the_assumption_visible(port):
    port.set_function(0x100, 0x140)
    port.add_instructions([mov(0x100, ECX, 5), branch(CALL, "call", TARGET)])
    report = query(port, n=1)
    assert numbers(report) == {(5,)} and not report.complete
    assert not report.combinations[0].paths[0].verified
    with ParamExtractor(port, analysis_mode="strict") as ex:
        strict = extract_paths(ex, CALL, convention=FASTCALL, num_args=1)
    assert not strict.combinations
    assert strict.unresolved[0].values[0].reason is UnknownReason.UNVERIFIED_EVIDENCE
    assert strict.unresolved[0].assumptions == ("linear_fallback",)


def test_partial_argument_result_retained_separately(port):
    linear(port, [mov(0x100, ECX, 10)])
    report = query(port)
    assert not report.combinations and not report.complete
    path = report.unresolved[0]
    assert path.values[0] == Concrete(10) and "arg1" in path.reason and not path.verified


def test_missing_trace_budget_and_resolution_limits(port):
    pair(port)
    with ParamExtractor(port, max_evidence=1) as ex:
        report = extract_paths(ex, CALL, convention=FASTCALL, num_args=2)
        assert "max_evidence" in report.limits and not report.complete
    with ParamExtractor(port, max_steps=0) as ex:
        report = extract_paths(ex, CALL, convention=FASTCALL, num_args=2)
        assert "instructions" in report.limits and not report.complete
    with ParamExtractor(port, max_blocks=0) as ex:
        report = extract_paths(ex, CALL, convention=FASTCALL, num_args=2)
        assert "max_blocks" in report.limits and not report.combinations
    linear(port, [insn(0x10F, "nop", 1, []), mov(0x122, ECX, 11)])
    with ParamExtractor(port, max_steps=1) as ex:
        report = extract_paths(ex, CALL, convention=FASTCALL, num_args=1)
        assert "resolution" in report.limits and not report.is_unique


def test_high_address_literal_keeps_json_precision(port64):
    value = 0x1000000000000001
    linear(port64, [insn(0x100, "mov", 1, [reg(0, ECX, 8), imm(1, value, 8)])])
    report = query(port64, n=1, cc=MS_X64)
    assert report.to_dict()["combinations"][0]["values"][0]["value"] == hex(value)


def test_registry_change_discards_session_snapshot(port, monkeypatch):
    pair(port)
    with ParamExtractor(port) as ex:
        original = ex._resolve_slot

        def changed(*args, **kwargs):
            ex.registry.generation += 1
            return original(*args, **kwargs)

        monkeypatch.setattr(ex, "_resolve_slot", changed)
        report = extract_paths(ex, CALL, convention=FASTCALL, num_args=2)
    assert not report.complete and not report.combinations
    assert "ANALYSIS_CHANGED" in report.unresolved[0].reason


def test_zero_arguments_and_validation(port):
    linear(port, [])
    assert numbers(query(port, n=0)) == {()}
    with pytest.raises(ValueError, match="conflicts"):
        with ParamExtractor(port) as ex:
            extract_paths(ex, CALL, TARGET + 1, FASTCALL, 1)


def test_equality_can_supply_a_whole_register_only_on_the_matching_edge(port):
    port.set_function(0x100, 0x140, blocks((0x100, 0x110, 0x110, CALL), (0x110, CALL), (CALL, 0x140)))
    port.add_instructions([
        compare(0x100, "cmp", ECX, imm(1, 81)), branch(0x10F, "je", CALL), branch(CALL, "call", TARGET),
    ])
    report = query(port, n=1)
    assert numbers(report) == {(81,)}
    path = report.combinations[0].paths[0]
    assert path.assumptions == ("branch_constraint",) and not path.verified
    port.add_instruction(compare(0x100, "test", ECX, imm(1, 0xFF)))
    assert not query(port, n=1).combinations
    with ParamExtractor(port, analysis_mode="strict") as ex:
        port.add_instruction(compare(0x100, "cmp", ECX, imm(1, 81)))
        assert not ex.extract_paths(CALL, TARGET, FASTCALL, 1).combinations


def test_narrow_comparison_cannot_determine_an_entire_x64_register(port64):
    port64.set_function(0x100, 0x140, blocks((0x100, 0x110, 0x110, CALL), (0x110, CALL), (CALL, 0x140)))
    port64.add_instructions([
        compare(0x100, "cmp", ECX, imm(1, 1)), branch(0x10F, "je", CALL), branch(CALL, "call", TARGET),
    ])
    assert not query(port64, n=1, cc=MS_X64).combinations


def test_path_replay_rejects_inconsistent_direct_transfer_and_tracks_indirect_uncertainty(port):
    pair(port)
    port.add_instruction(branch(0x11F, "jmp", 0x999))
    result = query(port)
    assert not result.complete and "inconsistent successor" in result.unresolved[0].reason
    assert numbers(result) == {(0x4000, 8)}
    port.add_instruction(mov(0x100, EAX, 1))
    port.add_instruction(insn(0x11F, "jmp", 1, [reg(0, EBX)], written=(False,)))
    path, = query(port).combinations[0].paths
    assert not path.verified and path.decisions[-1].taken is None


def test_omitted_incoming_edge_cannot_imply_uniqueness(port):
    pair(port)
    old = port.get_flowchart_blocks(0x100)
    port.set_function(0x100, 0x140, old[:-1] + (replace(old[-1], pred_starts=(0x110,)),))
    report = query(port)
    assert numbers(report) == {(0x3000, 4)}
    assert "missing predecessor" in report.unresolved[0].reason
    assert not report.complete and not report.is_unique


def test_atomic_path_export_checks_indentation_before_replacing_existing_file(port, tmp_path):
    pair(port)
    output = tmp_path / "paths.json"
    output.write_text("preserved", encoding="utf8")
    report = query(port)
    with pytest.raises(ValueError, match="indentation"):
        report.export_json(output, indent=100)
    assert output.read_text(encoding="utf8") == "preserved"
    report.export_json(output)
    assert json.loads(output.read_text(encoding="utf8")) == report.to_dict()
