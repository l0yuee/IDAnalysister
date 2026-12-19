"""ForwardSymbolicEngine (3.3): straight-line propagation, alias tracking,
loop survival without widening, genuine non-convergence, and the
documented stack-argument scope limit."""

from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.engine_forward import ForwardSymbolicEngine
from idanalysister.core.ida_types import BasicBlockInfo
from idanalysister.core.insn_cache import InstructionCache
from idanalysister.core.state import AbstractState
from idanalysister.core.values import Concrete, Symbolic, Unknown
from idanalysister.locators.base import default_registry

from ..conftest import (
    EAX,
    EBP,
    EBX,
    ECX,
    EDX,
    EDI,
    ESI,
    ESP,
    RCX,
    RDX,
    RSI,
    blocks,
    imm,
    insn,
    mem_direct,
    mem_displ,
    mem_index,
    mem_phrase,
    reg,
)

FUNC = 0x500000


def make_engine(port, **kwargs):
    cache = InstructionCache(port)
    return ForwardSymbolicEngine(port, cache, default_registry(), **kwargs)


def test_straight_line_alias_tracking(port64):
    # arg0 enters in rcx; mov rdx, rcx; call — rdx should read as Symbolic('arg0').
    port64.add_instructions(
        [
            insn(0x500000, "mov", 5, [reg(0, RDX, 8), reg(1, RCX, 8)]),
            insn(0x500005, "call", 5, [mem_direct(0, 0x600000, 8)], written=(False,)),
        ]
    )
    port64.set_function(FUNC, 0x500100, blocks=(BasicBlockInfo(FUNC, 0x500100, (), ()),))
    engine = make_engine(port64)
    result = engine.resolve_at(FUNC, arg_index=0, target_ea=0x500005, initial_reg=RCX)
    assert isinstance(result, Symbolic) and result.expr == "arg0"
    # And rdx (read via a second query re-seeded at rdx) should match too —
    # verified indirectly: simulate to just after the mov and check via a
    # fresh engine seeded at rdx is out of scope for this helper API, so we
    # instead confirm rcx itself (the source of the alias) is untouched.


def test_loop_that_never_reassigns_tracked_register_survives(port64):
    # Mirrors the architecture walkthrough: a counting loop writes memory
    # via [rcx+rsi] (index-relative, not sp/fp) without ever touching rcx.
    insns = [
        insn(0x500000, "mov", 5, [reg(0, RSI, 4), imm(1, 0)]),
        insn(0x500005, "cmp", 5, [reg(0, RSI, 4), imm(1, 0x20)], written=(False, False)),
        insn(0x50000A, "jge", 5, [mem_direct(0, 0x500020, 8)], written=(False,)),
        insn(0x50000F, "mov", 5, [mem_phrase(0, RCX, 1), reg(1, EAX, 1)]),
        insn(0x500014, "inc", 5, [reg(0, RSI, 4)]),
        insn(0x500019, "jmp", 1, [mem_direct(0, 0x500005, 8)], written=(False,)),
        insn(0x500020, "call", 5, [mem_direct(0, 0x600000, 8)], written=(False,)),
    ]
    blocks = (
        BasicBlockInfo(0x500000, 0x500005, succ_starts=(0x500005,), pred_starts=()),
        BasicBlockInfo(0x500005, 0x50000F, succ_starts=(0x50000F, 0x500020), pred_starts=(0x500000, 0x50000F)),
        BasicBlockInfo(0x50000F, 0x50001A, succ_starts=(0x500005,), pred_starts=(0x500005,)),
        BasicBlockInfo(0x500020, 0x500100, succ_starts=(), pred_starts=(0x500005,)),
    )
    port64.add_instructions(insns)
    port64.set_function(FUNC, 0x500100, blocks=blocks)
    engine = make_engine(port64)
    result = engine.resolve_at(FUNC, arg_index=0, target_ea=0x500020, initial_reg=RCX)
    assert isinstance(result, Symbolic) and result.expr == "arg0"


def test_divergent_branches_yield_unknown(port64):
    # arg0 in rcx; one branch overwrites rcx with a constant, the other
    # leaves it untouched -> value at the join must be Unknown, not guessed.
    insns = [
        insn(0x500000, "jz", 5, [mem_direct(0, 0x50000A, 8)], written=(False,)),
        insn(0x500005, "mov", 5, [reg(0, RCX, 8), imm(1, 42, 8)]),
        insn(0x50000A, "call", 5, [mem_direct(0, 0x600000, 8)], written=(False,)),
    ]
    blocks = (
        BasicBlockInfo(0x500000, 0x500005, succ_starts=(0x500005, 0x50000A), pred_starts=()),
        BasicBlockInfo(0x500005, 0x50000A, succ_starts=(0x50000A,), pred_starts=(0x500000,)),
        BasicBlockInfo(0x50000A, 0x500100, succ_starts=(), pred_starts=(0x500000, 0x500005)),
    )
    port64.add_instructions(insns)
    port64.set_function(FUNC, 0x500100, blocks=blocks)
    engine = make_engine(port64)
    result = engine.resolve_at(FUNC, arg_index=0, target_ea=0x50000A, initial_reg=RCX)
    assert isinstance(result, Unknown) and result.reason is UnknownReason.DIVERGENT_PATHS


def test_stack_passed_argument_forward_tracking_is_unsupported_not_guessed(port64):
    port64.set_function(FUNC, 0x500100, blocks=(BasicBlockInfo(FUNC, 0x500100, (), ()),))
    engine = make_engine(port64)
    result = engine.resolve_at(FUNC, arg_index=0, target_ea=0x500000, initial_reg=None)
    assert isinstance(result, Unknown) and result.reason is UnknownReason.UNSUPPORTED_OPERAND_SHAPE


# -- regressions: the central memory path used to hijack other shapes ------------------
def simulate(port, instructions, func_ea=0x401000, end_ea=0x401100, seed=None):
    """Run one straight-line block and return the resulting state."""
    port.add_instructions(instructions)
    block = BasicBlockInfo(func_ea, end_ea, (), ())
    port.set_function(func_ea, end_ea, blocks=(block,))
    state = AbstractState()
    for reg_num, value in (seed or {}).items():
        state.set_register(reg_num, value)
    out, failure = make_engine(port)._simulate_block(block, state, func_ea, {"instr": 0})
    assert failure is None
    return out


def test_lea_of_a_stack_address_is_not_a_load_of_that_slot(port):
    # `lea esi, [ebp-8]` computes an address; classifying it by operand
    # shape put it through the memory-load path, so esi took on the
    # *contents* of the slot instead.
    out = simulate(
        port,
        [
            insn(0x401000, "mov", 3, [mem_displ(0, EBP, -8), reg(1, ECX)]),
            insn(0x401003, "lea", 3, [reg(0, ESI), mem_displ(1, EBP, -8)]),
        ],
        seed={ECX: Symbolic("arg0")},
    )
    assert out.get_register(ESI) != Symbolic("arg0")


def test_read_modify_write_to_a_stack_slot_is_not_recorded_as_a_store(port):
    # `add [ebp-8], ecx` leaves the slot holding old+ecx, not ecx.
    out = simulate(
        port,
        [
            insn(0x401000, "mov", 3, [mem_displ(0, EBP, -8), imm(1, 0x10)]),
            insn(0x401003, "add", 3, [mem_displ(0, EBP, -8), reg(1, ECX)], written=(True, False), read=(True, True)),
            insn(0x401006, "mov", 3, [reg(0, EAX), mem_displ(1, EBP, -8)]),
        ],
        seed={ECX: Symbolic("arg0")},
    )
    assert isinstance(out.get_register(EAX), Unknown)


def test_read_modify_write_from_a_stack_slot_is_not_recorded_as_a_load(port):
    # `add eax, [ebp-8]` used to assign eax the slot's contents outright,
    # reporting 0x10 where 0x110 was correct.
    out = simulate(
        port,
        [
            insn(0x401000, "mov", 3, [mem_displ(0, EBP, -8), imm(1, 0x10)]),
            insn(0x401003, "mov", 5, [reg(0, EAX), imm(1, 0x100)]),
            insn(0x401008, "add", 3, [reg(0, EAX), mem_displ(1, EBP, -8)], written=(True, False), read=(True, True)),
        ],
    )
    result = out.get_register(EAX)
    assert isinstance(result, Unknown), f"must not fabricate a value, got {result!r}"


def test_plain_spill_and_reload_still_propagates(port):
    # The gating above must not break the case the memory path exists for.
    out = simulate(
        port,
        [
            insn(0x401000, "mov", 3, [mem_displ(0, EBP, -8), reg(1, ECX)]),
            insn(0x401003, "mov", 3, [reg(0, EAX), mem_displ(1, EBP, -8)]),
        ],
        seed={ECX: Symbolic("arg0")},
    )
    assert out.get_register(EAX) == Symbolic("arg0")


def test_indexed_stack_write_invalidates_the_tracked_slots(port):
    # `mov [ebp+eax*4], edx` lands on *some* frame slot; which one is not
    # knowable, so none of them can be trusted afterwards.
    out = simulate(
        port,
        [
            insn(0x401000, "mov", 3, [mem_displ(0, EBP, -8), reg(1, ECX)]),
            insn(0x401003, "mov", 3, [mem_index(0, EBP, EAX, scale=4), reg(1, EDX)]),
            insn(0x401006, "mov", 3, [reg(0, EBX), mem_displ(1, EBP, -8)]),
        ],
        seed={ECX: Symbolic("arg0")},
    )
    assert isinstance(out.get_register(EBX), Unknown)


def test_indexed_write_through_another_register_leaves_the_stack_model_alone(port):
    # The canonical decryption loop writes `[ptr+counter]`. Those writes
    # must not wipe the caller's tracked stack slots.
    out = simulate(
        port,
        [
            insn(0x401000, "mov", 3, [mem_displ(0, EBP, -8), reg(1, ECX)]),
            insn(0x401003, "mov", 3, [mem_index(0, EBX, EAX, scale=1), reg(1, EDX)]),
            insn(0x401006, "mov", 3, [reg(0, ESI), mem_displ(1, EBP, -8)]),
        ],
        seed={ECX: Symbolic("arg0")},
    )
    assert out.get_register(ESI) == Symbolic("arg0")


def test_partial_register_write_invalidates_the_parent(port):
    out = simulate(
        port,
        [
            insn(0x401000, "mov", 5, [reg(0, EAX), imm(1, 0x11223344)]),
            insn(0x401005, "mov", 4, [reg(0, EAX, size=2), imm(1, 0x99, size=2)]),
        ],
    )
    assert isinstance(out.get_register(EAX), Unknown)


def test_call_clobbers_caller_saved_registers_and_names_its_return_value(port):
    out = simulate(
        port,
        [
            insn(0x401000, "mov", 5, [reg(0, ECX), imm(1, 5)]),
            insn(0x401005, "mov", 5, [reg(0, ESI), imm(1, 7)]),
            insn(0x40100A, "call", 5, [mem_direct(0, 0x402000)], written=(False,)),
        ],
    )
    assert isinstance(out.get_register(ECX), Unknown)
    assert out.get_register(ESI) == Concrete(7, out.get_register(ESI).kind)
    assert out.get_register(EAX) == Symbolic("ret(0x40100a)")


def test_unconverged_fixpoint_reports_budget_exceeded_rather_than_a_value(port64):
    insns = [
        insn(0x500000, "mov", 5, [reg(0, RDX, 8), reg(1, RCX, 8)]),
        insn(0x500005, "jmp", 5, [mem_direct(0, 0x500000, 8)], written=(False,)),
    ]
    blocks = (
        BasicBlockInfo(0x500000, 0x500005, succ_starts=(0x500005,), pred_starts=()),
        BasicBlockInfo(0x500005, 0x500100, succ_starts=(0x500000,), pred_starts=(0x500000,)),
    )
    port64.add_instructions(insns)
    port64.set_function(FUNC, 0x500100, blocks=blocks)
    engine = make_engine(port64, max_instructions=1)
    result = engine.resolve_at(FUNC, arg_index=0, target_ea=0x500005, initial_reg=RCX)
    assert isinstance(result, Unknown) and result.reason is UnknownReason.BUDGET_EXCEEDED


# -- instructions that look like a move but are not ------------------------------------
ARG0 = Symbolic("arg0")
SPILL = insn(0x401000, "mov", 3, [mem_displ(0, EBP, -8), reg(1, ECX)])


def test_only_a_move_carries_a_value_out_of_memory(port):
    # `bsf ecx, [ebp-8]` has exactly the operand flags of a load.
    out = simulate(port, [SPILL, insn(0x401003, "bsf", 4, [reg(0, ECX), mem_displ(1, EBP, -8)])], seed={ECX: ARG0})
    assert isinstance(out.get_register(ECX), Unknown)


def test_exchange_with_memory_changes_the_register(port):
    out = simulate(
        port,
        [
            insn(0x401000, "mov", 7, [mem_displ(0, EBP, -8), imm(1, 0)]),
            insn(0x401007, "xchg", 3, [reg(0, ECX), mem_displ(1, EBP, -8)], written=(True, True), read=(True, True)),
        ],
        seed={ECX: ARG0},
    )
    assert out.get_register(ECX) != ARG0


def test_conditional_load_does_not_take_the_value_of_its_base_register(port):
    out = simulate(
        port, [insn(0x401000, "cmovz", 3, [reg(0, ECX), mem_displ(1, EAX, 0)])], seed={ECX: ARG0, EAX: ARG0}
    )
    assert isinstance(out.get_register(ECX), Unknown)


# -- widths ------------------------------------------------------------------------------
def test_reload_of_one_byte_is_labelled_as_such(port):
    out = simulate(
        port, [SPILL, insn(0x401003, "movzx", 4, [reg(0, EAX), mem_displ(1, EBP, -8, size=1)])], seed={ECX: ARG0}
    )
    assert out.get_register(EAX) == Symbolic("(arg0 & 0xff)")


def test_move_of_a_narrow_register(port):
    out = simulate(port, [insn(0x401000, "movzx", 3, [reg(0, EAX), reg(1, ECX, size=2)])], seed={ECX: Concrete(0x12345)})
    assert out.get_register(EAX) == Concrete(0x2345)


def test_32_bit_lea_clears_the_upper_half_of_a_64_bit_register(port64):
    out = simulate(port64, [insn(0x401000, "lea", 6, [reg(0, RCX, 4), mem_direct(1, 0x1_12345678)])])
    assert out.get_register(RCX) == Concrete(0x12345678)


def test_write_to_a_frame_pointer_alias_invalidates_old_frame_offsets(port64, monkeypatch):
    bpl = 24
    monkeypatch.setattr(port64, "SUB_REGISTERS", {**port64.SUB_REGISTERS, bpl: (EBP, 0)})
    out = simulate(
        port64,
        [
            SPILL,
            insn(0x401003, "mov", 3, [reg(0, bpl, 1), imm(1, 1, 1)]),
            insn(0x401006, "mov", 3, [reg(0, EAX), mem_displ(1, EBP, -8)]),
        ],
        seed={ECX: ARG0},
    )
    assert isinstance(out.get_register(EAX), Unknown)


def test_read_of_a_narrow_argument_after_a_full_register_write(port64):
    port64.add_instruction(insn(FUNC, "mov", 5, [reg(0, RCX, 8), imm(1, 0x12345, 8)]))
    port64.set_function(FUNC, FUNC + 6, blocks=blocks((FUNC, FUNC + 6)))
    result = make_engine(port64).resolve_at(FUNC, 0, FUNC + 5, initial_reg=RCX, initial_size=2)
    assert result == Concrete(0x2345)


def test_untouched_narrow_argument_survives_a_control_flow_join(port):
    port.set_function(
        FUNC,
        FUNC + 4,
        blocks=blocks((FUNC, FUNC + 1, FUNC + 1, FUNC + 2), (FUNC + 1, FUNC + 2, FUNC + 2), (FUNC + 2, FUNC + 4)),
    )
    for name, size in (("al", 1), ("ah", 1), ("cx", 2)):
        initial_reg = port.register_by_name(name)
        result = make_engine(port).resolve_at(FUNC, 0, FUNC + 3, initial_reg, initial_size=size)
        assert result == ARG0


def test_a_high_byte_argument_does_not_supply_the_low_byte(port):
    ah = port.register_by_name("ah")
    al = port.register_by_name("al")
    port.add_instruction(insn(FUNC, "movzx", 3, [reg(0, EAX), reg(1, al, 1)]))
    port.set_function(FUNC, FUNC + 4, blocks=blocks((FUNC, FUNC + 4)))
    result = make_engine(port).resolve_at(FUNC, 0, FUNC + 3, ah, initial_size=1)
    assert isinstance(result, Unknown)


def test_a_full_register_write_replaces_the_narrow_input(port):
    ah = port.register_by_name("ah")
    port.add_instruction(insn(FUNC, "mov", 5, [reg(0, EAX), imm(1, 0x1234)]))
    port.set_function(FUNC, FUNC + 6, blocks=blocks((FUNC, FUNC + 6)))
    assert make_engine(port).resolve_at(FUNC, 0, FUNC + 5, ah, initial_size=1) == Concrete(0x12)


def test_partly_overwritten_slot_is_forgotten(port):
    out = simulate(
        port,
        [
            SPILL,
            insn(0x401003, "mov", 4, [mem_displ(0, EBP, -7, size=1), imm(1, 0, size=1)]),
            insn(0x401007, "mov", 3, [reg(0, EAX), mem_displ(1, EBP, -8)]),
        ],
        seed={ECX: ARG0},
    )
    assert isinstance(out.get_register(EAX), Unknown)


# -- side effects ------------------------------------------------------------------------
def test_implicit_register_write_is_applied(port):
    out = simulate(
        port,
        [insn(0x401000, "stos", 2, [mem_phrase(0, EDI)], implicit_reg_writes=(EDI, ECX), is_repeated=True)],
        seed={ECX: ARG0, EDI: ARG0},
    )
    assert isinstance(out.get_register(ECX), Unknown) and isinstance(out.get_register(EDI), Unknown)


def test_push_overwrites_the_slot_it_lands_on(port):
    for ea, delta in ((0x401000, -4), (0x401003, -4), (0x401006, 0), (0x40100B, -4)):
        port.set_sp_delta(0x401000, ea, delta)
    out = simulate(
        port,
        [
            insn(0x401000, "mov", 3, [mem_displ(0, ESP, 0), reg(1, ECX)]),
            insn(0x401003, "add", 3, [reg(0, ESP), imm(1, 4)], read=(True, True)),
            insn(0x401006, "push", 5, [imm(0, 0)], written=(False,), implicit_reg_writes=(ESP,)),
            insn(0x40100B, "mov", 3, [reg(0, EAX), mem_displ(1, ESP, 0)]),
        ],
        seed={ECX: ARG0},
    )
    assert out.get_register(EAX) == Concrete(0)


def test_push_without_a_stack_delta_can_overwrite_a_tracked_slot(port):
    port.set_sp_delta(0x401000, 0x401000, 0)
    port.set_sp_delta(0x401000, 0x401004, -4)
    out = simulate(
        port,
        [
            insn(0x401000, "mov", 3, [mem_displ(0, ESP, -4), reg(1, ECX)]),
            insn(0x401003, "push", 1, [reg(0, EDX)], written=(False,), implicit_reg_writes=(ESP,)),
            insn(0x401004, "mov", 3, [reg(0, EAX), mem_displ(1, ESP, 0)]),
        ],
        seed={ECX: ARG0},
    )
    assert isinstance(out.get_register(EAX), Unknown)


def test_call_without_a_stack_delta_can_overwrite_a_tracked_slot(port):
    port.set_sp_delta(0x401000, 0x401000, 0)
    port.set_sp_delta(0x401000, 0x401008, 0)
    out = simulate(
        port,
        [
            insn(0x401000, "mov", 3, [mem_displ(0, ESP, -4), reg(1, ECX)]),
            insn(0x401003, "call", 5, [mem_direct(0, 0x402000)], written=(False,)),
            insn(0x401008, "mov", 3, [reg(0, EAX), mem_displ(1, ESP, -4)]),
        ],
        seed={ECX: ARG0},
    )
    assert isinstance(out.get_register(EAX), Unknown)


def test_local_whose_address_was_taken_does_not_survive_a_call(port):
    reload_after = [
        insn(0x401006, "call", 5, [mem_direct(0, 0x402000)], written=(False,)),
        insn(0x40100B, "mov", 3, [reg(0, ESI), mem_displ(1, EBP, -8)]),
    ]
    address = insn(0x401003, "lea", 3, [reg(0, EAX), mem_displ(1, EBP, -8)])
    out = simulate(port, [SPILL, address, *reload_after], seed={ECX: ARG0})
    assert isinstance(out.get_register(ESI), Unknown)


def test_local_kept_to_the_function_survives_a_call(port):
    out = simulate(
        port,
        [
            SPILL,
            insn(0x401006, "call", 5, [mem_direct(0, 0x402000)], written=(False,)),
            insn(0x40100B, "mov", 3, [reg(0, ESI), mem_displ(1, EBP, -8)]),
        ],
        seed={ECX: ARG0},
    )
    assert out.get_register(ESI) == ARG0


# -- fixpoint ------------------------------------------------------------------------------
def many_ways_into_one_block(port, last_path):
    """90 `if (...) goto out;` in a row, then `last_path`, then `out:`"""
    out_ea = FUNC + 0x1000
    edges = [(FUNC + i * 4, FUNC + i * 4 + 4, FUNC + i * 4 + 4, out_ea) for i in range(90)]
    last = FUNC + 90 * 4
    edges += [(last, last + 8, out_ea), (out_ea, out_ea + 8)]
    port.add_instructions([insn(start, "jz", 4, [mem_direct(0, out_ea)], written=(False,)) for start, *_ in edges[:90]])
    port.add_instructions([last_path(last), insn(out_ea, "nop", 1, [])])
    port.set_function(FUNC, out_ea + 8, blocks=blocks(*edges))
    return make_engine(port).resolve_at(FUNC, arg_index=0, target_ea=out_ea, initial_reg=ECX)


def test_every_incoming_path_counts_however_many_there_are(port):
    changed = many_ways_into_one_block(port, lambda ea: insn(ea, "mov", 5, [reg(0, ECX), imm(1, 5)]))
    assert isinstance(changed, Unknown) and changed.reason is UnknownReason.DIVERGENT_PATHS


def test_many_incoming_paths_that_agree_are_not_a_budget_problem(port):
    assert many_ways_into_one_block(port, lambda ea: insn(ea, "nop", 5, [])) == ARG0


def test_back_edge_to_the_entry_block_is_a_path(port):
    port.add_instructions(
        [
            insn(FUNC, "nop", 1, []),
            insn(FUNC + 1, "mov", 5, [reg(0, ECX), imm(1, 5)]),
            insn(FUNC + 6, "jmp", 2, [mem_direct(0, FUNC)], written=(False,)),
        ]
    )
    port.set_function(FUNC, FUNC + 8, blocks=blocks((FUNC, FUNC + 8, FUNC)))
    result = make_engine(port).resolve_at(FUNC, arg_index=0, target_ea=FUNC, initial_reg=ECX)
    assert isinstance(result, Unknown)


def test_merge_keeps_the_narrow_slot_on_which_paths_agree():
    wide, narrow = AbstractState(), AbstractState()
    wide.store_stack("stack", -4, 4, Concrete(0x12345678))
    narrow.store_stack("stack", -3, 2, Concrete(0x3456))
    merged = ForwardSymbolicEngine._join_states([wide, narrow])
    # The key order after a merge depends on the hash seed. The unknown
    # wider slot must not hide the known two bytes in either order.
    for ordered in (sorted(merged.stack.items()), sorted(merged.stack.items(), reverse=True)):
        merged.stack = dict(ordered)
        assert merged.load_stack("stack", -3, 2) == Concrete(0x3456)
        assert merged.load_stack("stack", -2, 1) == Concrete(0x34)
        assert isinstance(merged.load_stack("stack", -4, 4), Unknown)


# -- stack cells under several names ---------------------------------------------------------
def framed(port, *body):
    """Run `body` (from 0x401003 on) with a classic frame and arg0 in ecx."""
    deltas = dict.fromkeys((instr.ea for instr in body), -0x24)
    for ea, delta in ({instr.next_ea: -0x24 for instr in body} | deltas | {0x401000: -4}).items():
        port.set_sp_delta(0x401000, ea, delta)
    return simulate(port, [insn(0x401000, "mov", 3, [reg(0, EBP), reg(1, ESP)]), *body], seed={ECX: ARG0})


def test_store_through_a_copied_address_replaces_the_spilled_value(port):
    out = framed(
        port,
        insn(0x401003, "mov", 3, [mem_displ(0, EBP, -8), reg(1, ECX)]),
        insn(0x401006, "lea", 3, [reg(0, ESI), mem_displ(1, EBP, -0xC)]),
        insn(0x401009, "mov", 7, [mem_displ(0, ESI, 4), imm(1, 7)]),
        insn(0x401010, "mov", 3, [reg(0, EAX), mem_displ(1, EBP, -8)]),
    )
    assert out.get_register(EAX) == Concrete(7)


def test_stack_address_in_the_index_register_can_overwrite_a_spill(port):
    out = framed(
        port,
        insn(0x401003, "mov", 3, [mem_displ(0, EBP, -8), reg(1, ECX)]),
        insn(0x401006, "lea", 3, [reg(0, EDI), mem_displ(1, EBP, -8)]),
        insn(0x401009, "mov", 5, [reg(0, EAX), imm(1, 0)]),
        insn(0x40100E, "mov", 3, [mem_index(0, EAX, EDI, scale=1), reg(1, EDX)]),
        insn(0x401011, "mov", 3, [reg(0, EAX), mem_displ(1, EBP, -8)]),
    )
    assert isinstance(out.get_register(EAX), Unknown)


def test_repeated_write_through_a_stack_alias_can_reach_the_next_variable(port):
    # A type limits an escaped pointer passed to a call. It cannot limit
    # the actual writes of a repeated store in this function.
    port.declare_stack_variable(0x401000, -16, -12)
    out = framed(
        port,
        insn(0x401003, "mov", 3, [mem_displ(0, EBP, -8), reg(1, ECX)]),
        insn(0x401006, "lea", 3, [reg(0, EDI), mem_displ(1, EBP, -16)]),
        insn(0x401009, "stos", 2, [mem_phrase(0, EDI)], implicit_reg_writes=(EDI, ECX), is_repeated=True),
        insn(0x40100B, "mov", 3, [reg(0, EAX), mem_displ(1, EBP, -8)]),
    )
    assert isinstance(out.get_register(EAX), Unknown)


def test_spill_survives_an_unpredictable_stack_pointer_only_under_its_own_name(port):
    out = framed(
        port,
        insn(0x401003, "mov", 3, [mem_displ(0, EBP, -8), reg(1, ECX)]),
        insn(0x401006, "mov", 3, [mem_displ(0, ESP, 0), reg(1, ECX)]),
        insn(0x401009, "sub", 2, [reg(0, ESP), reg(1, EDX)], read=(True, True)),
        insn(0x40100B, "mov", 3, [reg(0, EAX), mem_displ(1, EBP, -8)]),
        insn(0x40100E, "mov", 3, [reg(0, ESI), mem_displ(1, ESP, 0)]),
    )
    assert out.get_register(EAX) == ARG0
    assert isinstance(out.get_register(ESI), Unknown)


# -- the instruction limit ----------------------------------------------------------------------
def long_function(port, before, after):
    """`before` instructions up to the target, `after` more behind it."""
    target = FUNC + before
    port.add_instructions([insn(FUNC + i, "nop", 1, []) for i in range(before + after)])
    end = target + after
    cfg = blocks((FUNC, target, target), (target, target + 1, target + 1), (target + 1, end))
    port.set_function(FUNC, end, blocks=cfg)
    return target


def test_code_behind_the_target_costs_nothing(port):
    target = long_function(port, before=10, after=500)
    result = make_engine(port, max_instructions=50).resolve_at(FUNC, 0, target, initial_reg=ECX)
    assert result == ARG0


def test_budget_covers_only_the_prefix_of_an_acyclic_target_block(port):
    port.add_instructions([insn(FUNC + i, "nop", 1, []) for i in range(100)])
    port.set_function(FUNC, FUNC + 100, blocks=blocks((FUNC, FUNC + 2, FUNC + 2), (FUNC + 2, FUNC + 100)))
    assert make_engine(port, max_instructions=3).resolve_at(FUNC, 0, FUNC + 3, ECX) == ARG0
    too_short = make_engine(port, max_instructions=2).resolve_at(FUNC, 0, FUNC + 3, ECX)
    assert isinstance(too_short, Unknown) and too_short.reason is UnknownReason.BUDGET_EXCEEDED


def test_an_undecodable_instruction_cannot_be_skipped(port, monkeypatch):
    port.add_instruction(insn(FUNC, "mov", 5, [reg(0, ECX), imm(1, 7)]))
    port.set_function(FUNC, FUNC + 6, blocks=blocks((FUNC, FUNC + 6)))
    monkeypatch.setattr(port, "decode_at", lambda _ea: None)
    result = make_engine(port).resolve_at(FUNC, 0, FUNC + 5, initial_reg=ECX)
    assert isinstance(result, Unknown) and result.reason is UnknownReason.ADAPTER_ERROR


def test_failed_frame_scan_keeps_registers_but_cannot_reuse_stack_values(port, monkeypatch):
    monkeypatch.setattr("idanalysister.core.stack_positions._MAX_INSTRUCTIONS", 1)
    code = [
        insn(FUNC, "mov", 3, [mem_phrase(0, ESP), reg(1, ECX)]),
        insn(FUNC + 3, "sub", 2, [reg(0, ESP), reg(1, EDX)], read=(True, True)),
        insn(FUNC + 5, "mov", 3, [reg(0, ECX), mem_phrase(1, ESP)]),
    ]
    port.add_instructions(code)
    port.set_function(FUNC, FUNC + 9, blocks=blocks((FUNC, FUNC + 9)))
    for instr in code:
        port.set_sp_delta(FUNC, instr.ea, 0)
    engine = make_engine(port)
    assert engine.resolve_at(FUNC, 0, FUNC + 5, ECX) == ARG0
    result = engine.resolve_at(FUNC, 0, FUNC + 8, ECX)
    assert isinstance(result, Unknown) and result.reason is UnknownReason.BUDGET_EXCEEDED


def test_default_limit_covers_functions_of_several_thousand_instructions(port):
    target = long_function(port, before=9000, after=10)
    assert make_engine(port).resolve_at(FUNC, 0, target, initial_reg=ECX) == ARG0
