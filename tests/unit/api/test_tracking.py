"""Forward query contracts, independent of IDA or the disassembler."""

import json
from dataclasses import replace

import pytest

from idanalysister import (
    CDECL, FASTCALL, MS_X64, STDCALL, SYSV_X64, ArgumentTrackingResult, Concrete, EntrySlot,
    ParamExtractor, Symbolic, Unknown, UnknownReason,
)
from idanalysister.config.schema import build_from_config
from idanalysister.conventions.custom_builder import ConventionBuilder
from idanalysister.core.ida_types import ArgLocation, FunctionPrototype
from idanalysister.errors import ConventionError

from ..conftest import EAX, EBX, ECX, EDX, ESP, R8, blocks, imm, insn, mem_direct, mem_displ, mem_index, reg

START, LEFT, RIGHT, MERGE, TARGET = 0x100, 0x110, 0x120, 0x130, 0x140
DIAMOND = blocks((START, LEFT, LEFT, RIGHT), (LEFT, RIGHT, MERGE), (RIGHT, MERGE, MERGE), (MERGE, TARGET + 5))


def program(port, *body, graph=None, **limits):
    port.add_instructions(list(body))
    port.set_function(START, TARGET + 5, graph or blocks((START, TARGET + 5)))
    return ParamExtractor(port=port, **limits)


def copy(ea, dst, src, size=4):
    return insn(ea, "mov", 2, [reg(0, dst, size), reg(1, src, size)])


def assign(ea, dst, value, size=4):
    return insn(ea, "mov", 5, [reg(0, dst, size), imm(1, value, size)])


def track(extractor, convention=FASTCALL, index=0, count=1, target=TARGET):
    result = extractor.track_argument(START, index, target, convention, count)
    assert isinstance(result, ArgumentTrackingResult)
    assert result.value == extractor.resolve_argument_at(START, index, target, convention, count)
    return result


def addresses(locations):
    return {(loc.reg, loc.stack_offset, loc.size) for loc in locations}


@pytest.mark.parametrize("abi,index,offset,size", [
    (CDECL, 0, 4, 4), (STDCALL, 2, 12, 4), (FASTCALL, 2, 4, 4),
    (MS_X64, 4, 40, 8), (SYSV_X64, 6, 8, 8),
])
def test_abi_entry_sp_can_be_used_without_delta_at_first_head(port, port64, abi, index, offset, size):
    adapter = port if size == 4 else port64
    x = program(adapter, insn(START, "mov", 4, [reg(0, EBX, size), mem_displ(1, ESP, offset, size)]))
    result = track(x, abi, index, index + 1)
    assert result.failure is None and result.stack_complete
    assert result.entry == EntrySlot(index, None, offset, size)
    assert x.entry_layout(START, abi, index + 1)[index] == result.entry
    assert result.value == Symbolic(f"arg{index}")
    assert addresses(result.live_locations) == {(EBX, None, size), (None, offset, size)}
    assert result.definitions[0].location.reg == EBX and result.uses[0].location.stack_offset == offset
    assert result.last_use == START


def test_stack_home_is_overwritten_but_reload_survives(port):
    for ea in (START, LEFT, RIGHT, MERGE):
        port.set_sp_delta(START, ea, 0)
    x = program(
        port,
        insn(START, "mov", 4, [reg(0, EAX), mem_displ(1, ESP, 4)]),
        insn(LEFT, "mov", 4, [mem_displ(0, ESP, -4), reg(1, EAX)]),
        insn(RIGHT, "mov", 4, [mem_displ(0, ESP, 4), imm(1, 22)]),
        insn(MERGE, "mov", 4, [reg(0, ECX), mem_displ(1, ESP, -4)]),
    )
    result = track(x, CDECL)
    assert result.value == Concrete(22)
    assert addresses(result.live_locations) == {(EAX, None, 4), (ECX, None, 4), (None, -4, 4)}
    assert [event.ea for event in result.uses] == [START, LEFT, MERGE]
    assert [event.ea for event in result.definitions] == [START, LEFT, MERGE]
    assert result.last_use == MERGE and result.last_uses == (MERGE,)
    assert result.live_locations[-1].space == "stack"


def test_target_is_exclusive_and_zeroing_does_not_read_old_value(port):
    x = program(port, copy(START, EBX, ECX),
                insn(LEFT, "xor", 2, [reg(0, ECX), reg(1, ECX)], read=(True, True)),
                copy(TARGET, EDX, EBX))
    before = track(x, target=START)
    assert before.value == Symbolic("arg0") and not before.definitions and not before.uses
    result = track(x)
    assert result.value == Concrete(0)
    assert addresses(result.live_locations) == {(EBX, None, 4)}
    assert result.last_use == START and len(result.uses) == 1


def test_only_common_locations_survive_and_last_uses_follow_edges(port):
    result = track(program(port, copy(START, EAX, ECX), copy(LEFT, EBX, ECX),
                           copy(RIGHT, EDX, ECX), graph=DIAMOND))
    assert result.failure is None and result.last_use is None
    assert result.last_uses == (LEFT, RIGHT)
    assert addresses(result.live_locations) == {(ECX, None, 4), (EAX, None, 4)}
    assert {d.ea for d in result.definitions} == {START, LEFT, RIGHT}


def test_unique_last_use_can_have_a_lower_address(port):
    graph = blocks((START, LEFT, RIGHT), (LEFT, RIGHT, MERGE), (RIGHT, MERGE, LEFT), (MERGE, TARGET + 5))
    result = track(program(port, copy(RIGHT, EAX, ECX), copy(LEFT, EDX, EAX), graph=graph))
    assert result.last_use == LEFT and result.last_uses == (LEFT,)


def test_report_excludes_unreachable_and_dead_end_blocks(port):
    graph = blocks((START, LEFT, LEFT, RIGHT), (LEFT, RIGHT, MERGE), (RIGHT, MERGE), (MERGE, TARGET + 5))
    result = track(program(port, copy(LEFT, EAX, ECX), copy(RIGHT, EBX, ECX), graph=graph))
    assert [access.ea for access in result.uses] == [LEFT]
    assert result.last_use == LEFT


def test_address_components_and_arithmetic_derive_but_do_not_load_the_argument(port):
    result = track(program(
        port, insn(START, "lea", 4, [reg(0, EBX), mem_displ(1, ECX, 16)]),
        insn(LEFT, "sub", 4, [reg(0, EBX), imm(1, 4)], read=(True, True)),
        insn(RIGHT, "mov", 4, [reg(0, EDX), mem_index(1, EBX, ECX)]),
    ))
    assert result.derived_values[0].value == Symbolic("(arg0 + 0xc)")
    assert result.derived_values[0].reg == EBX and not result.derived_values[0].is_original
    assert [(r.ea, r.role) for r in result.uses] == [
        (START, "base"), (LEFT, "read"), (RIGHT, "base"), (RIGHT, "index"),
    ]
    assert [d.ea for d in result.definitions] == [START, LEFT]
    assert result.last_use == RIGHT
    assert addresses(result.live_locations) == {(ECX, None, 4)}


def test_precise_register_widths_and_typed_stack_slot(port64):
    builder = ConventionBuilder("custom").reg(0, "ecx").stack_offset(1, 32, entry_stack_offset=40, size=4)
    x = program(port64, copy(START, R8, ECX), insn(LEFT, "lea", 4, [reg(0, EAX), mem_displ(1, ECX, 8)]))
    result = track(x, builder.build(), 0, 2)
    assert addresses(result.live_locations) == {(ECX, None, 4), (R8, None, 4)}
    assert addresses(result.derived_values) == {(R8, None, 8), (EAX, None, 8)}
    assert result.last_use == LEFT and result.uses[-1].role == "base"


def test_x64_truncation_never_preserves_a_whole_pointer(port64):
    result = track(program(port64, copy(START, EBX, ECX), assign(LEFT, ECX, 7)), MS_X64)
    assert not result.live_locations
    assert result.derived_values[0].reg == EBX and result.derived_values[0].size == 8
    assert result.uses[0].location.size == 4 and not result.uses[0].location.is_original


def test_inferred_entry_keeps_argument_index_and_width(port):
    port.set_prototype(START, FunctionPrototype("cdecl", (ArgLocation(1, False, stack_offset=4, size=2),)))
    x = program(port, insn(START, "movzx", 4, [reg(0, EAX), mem_displ(1, ESP, 8, 2)]))
    assert x.entry_layout(START) == (None, EntrySlot(1, None, 8, 2))
    result = x.track_argument(START, 1, TARGET)
    assert result.entry == EntrySlot(1, None, 8, 2)
    assert (EAX, None, 2) in addresses(result.live_locations)
    assert result.derived_values[0].value == Symbolic("zext16(arg1)")
    assert x.track_argument(START, 0, TARGET).failure.reason is UnknownReason.UNSUPPORTED_OPERAND_SHAPE


def test_explicit_custom_stack_slot_from_config_is_entry_relative(port):
    spec, count, _ = build_from_config({"convention":{"custom":[
        {"index":0, "stack_push":0, "entry_stack_offset":12, "size":2}
    ]}, "num_args":1})
    x = program(port)
    assert track(x, spec, 0, count).entry == EntrySlot(0, None, 12, 2)
    custom = ConventionBuilder().stack_offset(0, 8).build()
    failure = track(x, custom)
    assert failure.entry is None and not failure.live_locations
    assert failure.failure is failure.value and failure.failure.reason is UnknownReason.UNSUPPORTED_OPERAND_SHAPE
    assert failure.to_dict()["failure"]["reason"] == "UNSUPPORTED_OPERAND_SHAPE"


@pytest.mark.parametrize("has_delta", [True, False])
def test_explicit_push_width_also_applies_to_caller(port, has_delta):
    x = program(port, insn(START, "push", 5, [imm(0, 0x12345678)], written=(False,)),
                insn(START + 5, "call", 5, [mem_direct(0, 0x900)], written=(False,)))
    if has_delta:
        port.set_sp_delta(START, START, 0)
        port.set_sp_delta(START, START + 5, -4)
    custom = ConventionBuilder().stack_push(0, 0, entry_stack_offset=4, size=2).build()
    result = x.extract_call(START + 5, 0x900, custom, 1)
    assert result.argument(0).raw_value == Concrete(0x5678)


def test_failed_or_incomplete_walk_publishes_no_transient_facts(port):
    x = program(port, copy(START, EBX, ECX), max_steps=0)
    result = track(x)
    assert result.failure is result.value and result.failure.reason is UnknownReason.BUDGET_EXCEEDED
    assert not result.uses and not result.definitions and not result.live_locations and not result.stack_complete
    assert track(x, target=0x200).failure.reason is UnknownReason.NO_DEFINITION_FOUND


@pytest.mark.parametrize("edge", ["missing_pred", "missing_succ", "unknown_pred", "missing_first_edge"])
def test_incomplete_control_flow_cannot_drop_an_arm(port, edge):
    graph = list(DIAMOND)
    if edge == "missing_pred":
        graph[-1] = replace(graph[-1], pred_starts=(LEFT,))
    elif edge == "missing_succ":
        graph[2] = replace(graph[2], succ_starts=())
    elif edge == "missing_first_edge":
        graph[0] = replace(graph[0], succ_starts=(LEFT,))
    else:
        graph[-1] = replace(graph[-1], pred_starts=(LEFT, RIGHT, 0x999))
    result = track(program(port, assign(LEFT, ECX, 7), assign(RIGHT, ECX, 8), graph=tuple(graph)))
    assert result.failure.reason is UnknownReason.INDIRECT_CONTROL_FLOW
    assert not result.live_locations and not result.uses


def test_target_inside_instruction_is_not_a_post_instruction_snapshot(port):
    x = program(port, assign(START, ECX, 57))
    result = track(x, target=START + 1)
    assert result.failure.reason is UnknownReason.UNSUPPORTED_OPERAND_SHAPE
    assert not result.live_locations


def test_fixpoint_does_not_publish_transient_first_iteration(port):
    graph = blocks((START, LEFT, LEFT), (LEFT, RIGHT, LEFT, RIGHT), (RIGHT, TARGET + 5))
    x = program(port, copy(LEFT, EAX, ECX), assign(LEFT + 2, ECX, 7), graph=graph)
    result = track(x)
    assert not result.uses and not result.definitions and not result.live_locations
    assert result.value == Concrete(7) and result.failure is None


def test_surviving_register_is_independent_of_lost_entry_register(port):
    x = program(port, copy(START, EBX, ECX), insn(LEFT, "call", 5, [mem_direct(0, 0x950)], written=(False,)))
    result = track(x)
    assert isinstance(result.value, Unknown) and result.failure is None
    assert addresses(result.live_locations) == {(EBX, None, 4)}


def test_tracking_json_is_stable_and_does_not_export_internal_expression_graph(port, tmp_path):
    port.set_sp_delta(START, LEFT, 0)
    x = program(port, copy(START, EAX, ECX), insn(LEFT, "mov", 4, [mem_displ(0, ESP, -8), reg(1, EAX)]),
                insn(RIGHT, "add", 3, [reg(0, EAX), imm(1, 2)], read=(True, True)))
    result = track(x)
    path = tmp_path / "result.json"
    result.export_json(path)
    data = json.loads(path.read_text("utf8"))
    assert data == result.to_dict() == json.loads(result.to_json(indent=None))
    assert data["type"] == "ArgumentTrackingResult" and data["schema_version"] == 1
    assert data["target_ea"] == hex(TARGET) and data["last_use"] == hex(RIGHT)
    assert data["entry"] == {"index": 0, "reg": ECX, "stack_offset": None, "size": 4}
    assert data["live_locations"][-1]["stack_offset"] == -8
    assert data["derived_values"][0]["value"] == {"type": "Symbolic", "expr": "(arg0 + 0x2)"}
    assert data["uses"][0]["role"] == "read" and data["definitions"][0]["ea"] == hex(START)


def test_reject_malformed_entry_slots_from_extensions(port, monkeypatch):
    spec = ConventionBuilder().reg(0, "ecx").build()
    x = program(port)
    monkeypatch.setattr(spec, "entry_slots", lambda *args: [EntrySlot(0, 1, 4, 4)])
    with pytest.raises(ConventionError):
        x.track_argument(START, 0, TARGET, spec, 1)
    with pytest.raises(ConventionError):
        x.entry_layout(START, spec, 1)


@pytest.mark.parametrize("source", ["register", "memory"])
def test_narrow_push_without_delta_cannot_prove_a_whole_word_or_next_word(port, source):
    port.set_memory(0xA00, b"\x44\x33")
    operand = reg(0, EAX, 2) if source == "register" else mem_direct(0, 0xA00, 2)
    x = program(port, assign(START, EAX, 0x11223344),
                insn(LEFT, "push", 5, [imm(0, 9)], written=(False,)),
                insn(RIGHT, "push", 3, [operand], written=(False,)),
                insn(TARGET, "call", 5, [mem_direct(0, 0x900)], written=(False,)))
    for size in (1, 2, 4):
        convention = ConventionBuilder().stack_push(0, 0, size=size).stack_push(1, 1).build()
        site = x.extract_call(TARGET, 0x900, convention, 2)
        value = site.argument(0).raw_value
        if size == 4:
            assert isinstance(value, Unknown)
        else:
            from idanalysister.core.bitslice import int_of
            assert int_of(value) == (0x44 if size == 1 else 0x3344)
        assert isinstance(site.argument(1).raw_value, Unknown)


def test_pre_entry_layout_duck_typed_extension(port):
    class Legacy:
        def slots(self, num_args, adapter):
            return FASTCALL.slots(num_args, adapter)

    x = program(port, copy(START, EAX, ECX))
    assert track(x, Legacy()).value == Symbolic("arg0")
    assert x.entry_layout(START, Legacy(), 3)[2] is None


def test_both_byte_copies_are_visible_without_promising_ax(port):
    al, ah = port.register_by_name("al"), port.register_by_name("ah")
    spec = ConventionBuilder().reg(0, "al").build()
    x = program(port, copy(START, ah, al, 1), copy(LEFT, EBX, EAX, 2))
    result = track(x, spec)
    assert result.value == Symbolic("arg0")
    assert {(loc.reg, loc.bit_offset, loc.size) for loc in result.live_locations} == {(EAX, 0, 1), (EAX, 8, 1)}
    assert result.definitions[0].location.bit_offset == 8
    assert result.to_dict()["live_locations"][1]["bit_offset"] == 8


@pytest.mark.parametrize("mode", ["raises", "invalid_result"])
def test_locator_cannot_publish_a_partial_update(port, mode):
    from idanalysister.locators.register_locators import MovRegRegLocator

    class Broken(MovRegRegLocator):
        def apply_forward(self, instr, state):
            state.set_register(EDX, state.get_register(ECX))
            if mode == "raises":
                raise ValueError("private marker")
            return None

    x = program(port, copy(START, EAX, ECX))
    x.registry.register(Broken(), priority=100)
    failed = track(x)
    assert failed.failure.reason is UnknownReason.INTERNAL_ERROR
    assert not failed.live_locations and not failed.uses and "private marker" not in failed.to_json()


def test_explicit_and_inferred_counts_checked_before_allocation(port):
    x = program(port, max_arguments=3)
    with pytest.raises(ConventionError):
        x.entry_layout(START, CDECL, 1 << 50)
    port.set_prototype(START, FunctionPrototype("cdecl", (), arg_count=1 << 50))
    with pytest.raises(ConventionError):
        x.track_argument(START, 0, TARGET)
    with pytest.raises(ConventionError):
        x.extract_calls(START, num_args=1)
    with pytest.raises(ValueError):
        x.track_argument(START, 1 << 64, TARGET, CDECL, 1)
    with pytest.raises(ValueError):
        ParamExtractor(port=port, max_arguments=True)
