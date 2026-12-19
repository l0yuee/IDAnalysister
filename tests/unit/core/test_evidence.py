"""Public trace semantics on small graphs with independently known answers."""

import pytest

from idanalysister import CDECL, FASTCALL, ArgTypeSpec, Concrete, MemoryRef, ParamExtractor, Unknown, UnknownReason
from idanalysister.core.insn_model import Operand, OperandKind

from ..conftest import EAX, EBX, ECX, EDX, ESP, blocks, imm, insn, mem_direct, mem_displ, reg

START, LEFT, RIGHT, MERGE, CALL = 0x100, 0x110, 0x120, 0x130, 0x140
TARGET = 0x800
DIAMOND = blocks(
    (START, LEFT, LEFT, RIGHT),
    (LEFT, RIGHT, MERGE),
    (RIGHT, MERGE, MERGE),
    (MERGE, CALL + 5),
)


def program(port, *instructions, cfg=None, **options):
    if cfg is None:
        cfg = blocks((START, CALL + 5))
    port.set_function(START, CALL + 5, cfg)
    port.add_instructions(list(instructions))
    port.add_instruction(insn(CALL, "call", 5, [Operand(OperandKind.NEAR, 0, addr=TARGET)], written=(False,)))
    return ParamExtractor(port=port, **options)


def arg(extractor, convention=FASTCALL, trace=True, arg_types=None):
    return extractor.extract_call(
        CALL, convention=convention, num_args=1, arg_types=arg_types, trace=trace
    ).argument(0)


def assign(ea, value, dst=ECX):
    return insn(ea, "mov", 5, [reg(0, dst), imm(1, value)])


def alternatives(result):
    return [c.value.value for c in result.candidates]


def test_trace_is_opt_in_and_independent_for_each_query(port):
    extractor = program(port, assign(START, 42, EAX), insn(LEFT, "mov", 2, [reg(0, ECX), reg(1, EAX)]))
    plain = arg(extractor, trace=False)
    assert plain.trace is plain.is_complete is plain.is_unique is None
    assert not plain.evidence and not plain.candidates and not plain.assumptions
    traced = arg(extractor)
    assert traced.raw_value == plain.raw_value and traced.is_unique and traced.is_complete
    assert traced.trace.steps_used > 0 and not traced.trace.truncated
    assert alternatives(traced) == [42]
    defs = [(e.ea, e.depth, e.width) for e in traced.evidence if e.kind == "definition"]
    assert defs == [(LEFT, 0, 4), (START, 1, 4)]
    assert traced.candidates[0].origins == (LEFT, START)
    assert [(e.ea, e.detail) for e in traced.evidence if e.kind == "computed"] == [
        (START, "Concrete(0x2a)"),
        (LEFT, "Concrete(0x2a)"),
    ]
    assert arg(extractor, trace=False) == plain
    assert arg(extractor) == traced


@pytest.mark.parametrize("values", [(5, 6), (0, 1), (0xFFFFFFFF, 7)])
def test_candidate_is_final_argument_not_nested_source(port, values):
    extractor = program(
        port,
        assign(LEFT, values[0], EAX),
        assign(RIGHT, values[1], EAX),
        insn(MERGE, "add", 3, [reg(0, EAX), imm(1, 1)], read=(True, True)),
        insn(MERGE + 3, "mov", 2, [reg(0, ECX), reg(1, EAX)]),
        cfg=DIAMOND,
    )
    traced = arg(extractor)
    assert traced.raw_value == arg(extractor, trace=False).raw_value
    assert traced.raw_value.reason is UnknownReason.DIVERGENT_PATHS
    assert alternatives(traced) == [(v + 1) % 2**32 for v in values]
    assert [c.origins[-1] for c in traced.candidates] == [LEFT, RIGHT]
    assert traced.is_complete and not traced.is_unique and not traced.is_known
    assert traced.trace.blocks_used > 0 and any(e.kind == "merge" for e in traced.evidence)
    assert [e.kind for e in traced.path_evidence] == ["merge", "path", "alternative", "path", "alternative"]


def test_agreement_deduplicates_and_needs_no_replay(port):
    result = arg(program(port, assign(LEFT, 8), assign(RIGHT, 8), cfg=DIAMOND))
    assert result.is_unique and result.raw_value.value == 8
    assert alternatives(result) == [8] and set(result.candidates[0].origins) == {LEFT, RIGHT}
    assert not any(e.kind == "path" for e in result.evidence)


@pytest.mark.parametrize("valid,bad", [(LEFT, RIGHT), (RIGHT, LEFT)])
def test_one_bad_branch_does_not_suppress_the_other(port, valid, bad):
    result = arg(program(port, assign(valid, 17), insn(bad, "unsupported", 2, [reg(0, ECX)]), cfg=DIAMOND))
    assert isinstance(result.raw_value, Unknown)
    assert alternatives(result) == [17] and not result.is_complete and not result.is_unique
    assert not result.trace.truncated
    assert any(e.kind == "stop" and e.ea == bad and "UNSUPPORTED" in e.detail for e in result.evidence)


def test_no_definition_on_entry_is_incomplete(port):
    result = arg(program(port, assign(RIGHT, 3), cfg=DIAMOND))
    assert result.raw_value.reason is UnknownReason.NO_DEFINITION_FOUND
    assert not result.is_complete and alternatives(result) == [3]
    assert any("undefined on entry" in e.detail for e in result.evidence)


def test_bounded_candidates_cannot_make_a_unique_answer(port):
    result = arg(program(port, assign(LEFT, 8), assign(RIGHT, 3), cfg=DIAMOND, max_candidates=1))
    assert alternatives(result) == [8]
    assert not result.is_unique and not result.is_complete and result.trace.truncated
    assert result.raw_value.reason is UnknownReason.DIVERGENT_PATHS


def test_short_evidence_does_not_discard_candidate_coverage(port):
    result = arg(program(port, assign(LEFT, 5), assign(RIGHT, 6), cfg=DIAMOND, max_evidence=1))
    assert result.trace.truncated and len(result.evidence) == 1
    assert result.is_complete and alternatives(result) == [5, 6]


def test_replay_budget_independent_of_distinct_outcomes(port):
    starts = tuple(range(LEFT, RIGHT))
    graph = blocks((START, LEFT, *starts), *((ea, ea + 1, MERGE) for ea in starts), (MERGE, CALL + 5))
    writes = [insn(ea, "mov", 1, [reg(0, ECX), imm(1, 1 if ea != RIGHT - 1 else 2)]) for ea in starts]
    result = arg(program(port, *writes, cfg=graph, max_candidates=1))
    assert sum(e.kind == "path" for e in result.evidence) == 4
    assert result.trace.truncated and not result.is_complete
    assert alternatives(result) == [1]


def test_conditional_move_and_branch_share_one_query(port):
    result = arg(
        program(
            port,
            assign(START, 4),
            assign(LEFT, 1, EAX),
            assign(RIGHT, 2, EAX),
            insn(MERGE, "cmovz", 3, [reg(0, ECX), reg(1, EAX)]),
            cfg=DIAMOND,
        )
    )
    assert result.raw_value.reason is UnknownReason.DIVERGENT_PATHS
    assert result.is_complete and set(alternatives(result)) == {1, 2, 4}


def test_conditional_move_can_agree_without_replacing_raw_unknown(port):
    result = arg(
        program(
            port,
            assign(START, 4),
            assign(LEFT, 4, EAX),
            insn(MERGE, "cmovnz", 3, [reg(0, ECX), reg(1, EAX)]),
        )
    )
    assert result.is_unique and not result.is_known and alternatives(result) == [4]
    assert set(result.candidates[0].origins) == {START, LEFT, MERGE}


def test_stack_push_alternatives_without_stack_deltas(port):
    result = arg(
        program(
            port,
            insn(LEFT, "push", 1, [imm(0, 21)], written=(False,)),
            insn(RIGHT, "push", 1, [imm(0, 22)], written=(False,)),
            cfg=DIAMOND,
        ),
        CDECL,
    )
    assert result.raw_value.reason is UnknownReason.DIVERGENT_PATHS
    assert result.is_complete and alternatives(result) == [21, 22]
    assert "push_sequence_without_stack_delta" in result.assumptions


def test_stack_slot_branch_and_assumed_padding(port64):
    for ea in (START, LEFT, RIGHT, MERGE, CALL):
        port64.set_sp_delta(START, ea, 0)
    result = arg(
        program(
            port64,
            insn(LEFT, "mov", 4, [mem_displ(0, ESP, 0), imm(1, 7)]),
            insn(RIGHT, "mov", 4, [mem_displ(0, ESP, 0), imm(1, 8)]),
            cfg=DIAMOND,
        ),
        CDECL,
    )
    assert result.is_complete and alternatives(result) == [7, 8]
    assert "argument_padding" in result.assumptions


def test_read_failure_contains_width_address_and_nested_diagnostic(port):
    result = arg(program(port, insn(START, "mov", 5, [reg(0, ECX), mem_direct(1, 0x900)])))
    assert isinstance(result.raw_value, MemoryRef) and not result.is_known and not result.is_complete
    assert not result.candidates
    assert any(e.ea == START and e.address == 0x900 and e.width == 4 for e in result.evidence)
    assert any("MEMORY_READ_FAILED" in e.detail and "0x900" in e.detail for e in result.evidence)


def test_static_memory_and_call_survival_are_distinct_assumptions(port):
    port.set_memory(0x900, (42).to_bytes(4, "little"))
    result = arg(
        program(
            port,
            insn(START, "call", 5, [mem_direct(0, 0x700)], written=(False,)),
            insn(RIGHT, "mov", 5, [reg(0, ECX), mem_direct(1, 0x900)]),
        )
    )
    assert result.raw_value.value.value == 42
    assert set(result.assumptions) == {"nonstack_memory_survives_call", "static_memory_snapshot"}


def test_two_unresolved_pointers_assumption(port):
    result = arg(
        program(
            port,
            insn(START, "mov", 4, [mem_displ(0, EBX, 8), imm(1, 8)]),
            insn(LEFT, "mov", 4, [mem_displ(0, EDX, 8), imm(1, 9)]),
            insn(RIGHT, "mov", 4, [reg(0, ECX), mem_displ(1, EBX, 8)]),
        )
    )
    assert result.raw_value.value == 8
    assert "unresolved_pointers_distinct" in result.assumptions


def test_a_loop_is_not_pinned_to_a_single_incoming_edge(port):
    graph = blocks((START, LEFT, LEFT), (LEFT, RIGHT, LEFT, RIGHT), (RIGHT, CALL + 5))
    result = arg(
        program(
            port,
            assign(START, 3),
            insn(LEFT, "add", 2, [reg(0, ECX), imm(1, 1)], read=(True, True)),
            cfg=graph,
        )
    )
    assert isinstance(result.raw_value, Unknown)
    assert not result.is_complete and not result.candidates
    assert any(e.kind == "loop" for e in result.evidence)


def test_postprocessor_does_not_transform_candidate_values(port):
    result = arg(program(port, assign(START, 13)), arg_types={0: ArgTypeSpec.integer(0, hex_format=True)})
    assert isinstance(result.raw_value, Concrete) and result.raw_value.value == 13
    assert result.processed_value != result.raw_value and alternatives(result) == [13]
    assert any(e.kind == "postprocess" for e in result.evidence)


def test_step_limit_keeps_unknown_and_names_the_failed_scan(port):
    result = arg(program(port, assign(START, 13), max_steps=1))
    assert result.raw_value.reason is UnknownReason.BUDGET_EXCEEDED
    assert not result.is_complete and any("0x100" in e.detail for e in result.evidence)


@pytest.mark.parametrize("other", ["distinct", "missing", "unsupported", "conditional"])
def test_divergent_store_base_can_shadow_a_static_value_on_one_path(port, other):
    port.set_memory(0x900, (12).to_bytes(4, "little"))
    if other == "conditional":
        setup = [
            assign(START, 0x900, EDX),
            insn(LEFT, "cmovz", 3, [reg(0, EAX), reg(1, EDX)]),
        ]
    else:
        setup = [assign(LEFT, 0x900, EAX)]
        if other == "distinct":
            setup.append(assign(RIGHT, 0xA00, EAX))
        if other == "unsupported":
            setup.append(insn(RIGHT, "unsupported", 3, [reg(0, EAX)]))
    extractor = program(
        port,
        *setup,
        insn(MERGE, "mov", 5, [mem_displ(0, EAX, 0), imm(1, 7)]),
        insn(MERGE + 5, "mov", 5, [reg(0, ECX), mem_direct(1, 0x900)]),
        cfg=None if other == "conditional" else DIAMOND,
    )
    result = arg(extractor)
    assert result.raw_value == arg(extractor, trace=False).raw_value
    assert isinstance(result.raw_value, Unknown)
    values = [c.value for c in result.candidates]
    assert Concrete(7) in values
    if other == "distinct":
        assert MemoryRef(0x900, Concrete(12)) in values and result.is_complete
    else:
        assert values == [Concrete(7)] and not result.is_complete


def test_equal_pointer_and_integer_alternatives_share_one_candidate(port):
    result = arg(
        program(
            port,
            assign(START, 0x900),
            insn(LEFT, "lea", 5, [reg(0, EAX), mem_direct(1, 0x900)]),
            insn(RIGHT, "cmovz", 3, [reg(0, ECX), reg(1, EAX)]),
            max_candidates=1,
        )
    )
    assert result.is_unique and not result.trace.truncated
    assert alternatives(result) == [0x900]
    assert result.candidates[0].value.kind.name == "POINTER"


def test_missing_cfg_predecessor_cannot_authorize_a_unique_value(port):
    graph = tuple(b for b in DIAMOND if b.start_ea != RIGHT)
    extractor = program(port, assign(LEFT, 7), assign(RIGHT, 8), cfg=graph)
    result = arg(extractor)
    assert result.raw_value == arg(extractor, trace=False).raw_value
    assert result.raw_value.reason is UnknownReason.INDIRECT_CONTROL_FLOW
    assert not result.is_complete and not result.candidates
    assert any(step.kind == "incomplete_cfg" for step in result.evidence)


def test_loop_condition_cannot_be_pinned_across_iterations(port):
    graph = blocks((START, LEFT, LEFT), (LEFT, RIGHT, MERGE), (MERGE, CALL, LEFT, CALL), (CALL, CALL + 5))
    result = arg(
        program(
            port,
            assign(START, 1),
            assign(START + 5, 2, EAX),
            insn(LEFT, "cmovz", 3, [reg(0, ECX), reg(1, EAX)]),
            cfg=graph,
        )
    )
    assert not result.is_complete and not result.candidates
    assert any(e.kind == "loop" for e in result.evidence)


@pytest.mark.parametrize("mode", ["raises", "none", "wrong_payload"])
def test_locator_fault_is_identifiable_and_does_not_reveal_exception(port, mode):
    from idanalysister.locators.base import Locator, LocatorOutcome

    class InvalidLocator(Locator):
        def matches(self, instr):
            return instr.mnem == "mov"

        def extract(self, instr, dest_operand, ctx):
            if mode == "raises":
                raise ValueError("private marker")
            if mode == "wrong_payload":
                return LocatorOutcome.resolved("private marker")
            return None

    extractor = program(port, assign(START, 5))
    extractor.registry.register(InvalidLocator(), priority=10)
    result = arg(extractor)
    assert result.raw_value.reason is UnknownReason.INTERNAL_ERROR
    assert "InvalidLocator" in result.raw_value.detail and "private marker" not in result.to_json()


@pytest.mark.parametrize("kind", ["string", "wide", "field"])
def test_builtin_postprocessing_identifies_actual_static_read(port, kind):
    from idanalysister.postproc.builtins import StructFieldDeref

    spec = {
        "string": ArgTypeSpec.c_string(0),
        "wide": ArgTypeSpec.wide_string(0),
        "field": ArgTypeSpec.custom(0, StructFieldDeref(offset=4, size=4)),
    }[kind]
    port.set_memory(0x900, b"A\0\0\0\x10\0\0\0")
    result = arg(program(port, assign(START, 0x900)), arg_types={0: spec})
    assert result.is_known and "static_memory_snapshot" in result.assumptions
    reads = [e for e in result.evidence if e.kind == "memory_read"]
    assert len(reads) == 1
    assert reads[0].address == (0x904 if kind == "field" else 0x900)


def test_failed_step_name_cannot_leak_information_or_run_later_steps(port):
    from idanalysister.postproc.base import PostProcessor
    from idanalysister.postproc.builtins import CStringDeref

    class BadStep(PostProcessor):
        @property
        def name(self):
            raise ValueError("private marker")

        def process(self, value, port):
            raise ValueError("private marker")

    spec = ArgTypeSpec.custom(0, BadStep(), CStringDeref())
    result = arg(program(port, assign(START, 0x900)), arg_types={0: spec})
    assert result.processed_value.reason is UnknownReason.INTERNAL_ERROR
    assert "private marker" not in result.to_json() and "CStringDeref" not in result.to_json()
    assert [(e.kind, e.detail) for e in result.evidence if e.kind == "postprocess"] == [
        ("postprocess", "BadStep -> INTERNAL_ERROR: post-processor BadStep failed")
    ]


def test_invalid_export_fields_are_rejected_before_reporting(port):
    from idanalysister.config.schema import build_from_config
    from idanalysister.postproc.builtins import StructFieldDeref

    with pytest.raises(ValueError, match="label"):
        build_from_config({"arg_types": {0: {"type": "integer", "label": 8}}})
    for field in (StructFieldDeref(0, True), StructFieldDeref(False, 1), StructFieldDeref(0, 2, "no")):
        result = arg(program(port, assign(START, 0x900)), arg_types={0: ArgTypeSpec.custom(0, field)})
        assert "UNSUPPORTED_OPERAND_SHAPE" in result.to_json()


def test_empty_choice_does_not_imply_complete_coverage():
    from idanalysister.core.evidence import TraceRecorder

    rec = TraceRecorder()
    assert rec.choose("custom", START, ()) is None
    rec.explore(Unknown(UnknownReason.NO_DEFINITION_FOUND), lambda: pytest.fail("unexpected replay"))
    assert not rec.finish().is_complete


def test_bounded_combined_origins_do_not_change_a_single_value(port):
    result = arg(
        program(
            port,
            assign(START, 4),
            assign(LEFT, 4, EAX),
            insn(MERGE, "cmovz", 3, [reg(0, ECX), reg(1, EAX)]),
            max_evidence=2,
        )
    )
    assert result.is_unique and result.trace.truncated
    assert len(result.candidates[0].origins) == 2


def test_replay_error_cannot_replace_primary_or_leak_into_next_query(port, monkeypatch):
    extractor = program(port, assign(LEFT, 3), assign(RIGHT, 5), cfg=DIAMOND)
    primary = arg(extractor, trace=False)
    original = extractor._resolve_slot
    calls = 0

    def fail_once(*args):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise RuntimeError("private marker")
        return original(*args)

    monkeypatch.setattr(extractor, "_resolve_slot", fail_once)
    failed = arg(extractor)
    assert failed.raw_value == primary.raw_value and not failed.is_complete
    assert failed.evidence[-1].kind == "error" and "private marker" not in failed.to_json()
    assert arg(extractor, trace=False) == primary
    assert arg(extractor).is_complete
