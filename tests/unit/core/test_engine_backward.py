"""BackwardResolver behavior: every requirement 3.1 instruction form, plus
merge/divergence and budget-exceeded semantics."""

from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.engine_backward import BackwardResolver
from idanalysister.core.ida_types import BasicBlockInfo
from idanalysister.core.insn_cache import InstructionCache
from idanalysister.core.insn_model import Operand, OperandKind
from idanalysister.core.values import Concrete, MemoryRef, Symbolic, Unknown, ValueKind
from idanalysister.locators.base import default_registry

from ..conftest import (
    EAX,
    EBP,
    EBX,
    ECX,
    EDI,
    EDX,
    ESI,
    ESP,
    blocks,
    imm,
    insn,
    mem_direct,
    mem_displ,
    mem_index,
    mem_phrase,
    reg,
)

FUNC = 0x401000
END = 0x401100


def make_resolver(port, **kwargs):
    cache = InstructionCache(port)
    return BackwardResolver(port, cache, default_registry(), **kwargs)


def linear_block(port, func_ea=FUNC, end_ea=END):
    port.set_function(func_ea, end_ea, blocks=(BasicBlockInfo(func_ea, end_ea, (), ()),))


# -- form #1: register direct passing -------------------------------------------------
def test_register_direct_mov_reg_reg(port):
    port.add_instructions(
        [
            insn(0x401000, "mov", 5, [reg(0, EAX), imm(1, 0x1234)]),
            insn(0x401005, "mov", 2, [reg(0, EBX), reg(1, EAX)]),
        ]
    )
    linear_block(port)
    result = make_resolver(port).resolve_register(EBX, 0x401007)
    assert result == Concrete(0x1234, result.kind)


# -- form #2: immediate direct passing ------------------------------------------------
def test_immediate_direct(port):
    port.add_instructions([insn(0x401000, "mov", 5, [reg(0, EAX), imm(1, 0x5678)])])
    linear_block(port)
    result = make_resolver(port).resolve_register(EAX, 0x401005)
    assert isinstance(result, Concrete) and result.value == 0x5678


# -- form #3: memory indirect passing (must dereference) ------------------------------
def test_memory_indirect_dereferences_global(port):
    port.set_memory(0x403000, (0xABCDEF).to_bytes(4, "little"))
    port.add_instructions([insn(0x401000, "mov", 5, [reg(0, EAX), mem_direct(1, 0x403000)])])
    linear_block(port)
    result = make_resolver(port).resolve_register(EAX, 0x401005)
    assert isinstance(result, MemoryRef)
    assert result.addr == 0x403000
    assert isinstance(result.value, Concrete) and result.value.value == 0xABCDEF


def test_memory_read_failure_is_unknown_not_crash(port):
    port.add_instructions([insn(0x401000, "mov", 5, [reg(0, EAX), mem_direct(1, 0x999000)])])
    linear_block(port)
    result = make_resolver(port).resolve_register(EAX, 0x401005)
    assert isinstance(result, MemoryRef)
    assert isinstance(result.value, Unknown)
    assert result.value.reason is UnknownReason.MEMORY_READ_FAILED


def test_undecodable_head_cannot_be_skipped_on_the_way_to_an_older_definition(port, monkeypatch):
    port.add_instructions(
        [
            insn(0x401000, "mov", 5, [reg(0, EAX), imm(1, 7)]),
            insn(0x401005, "mov", 5, [reg(0, EAX), imm(1, 8)]),
        ]
    )
    port.set_memory(0x404000, (9).to_bytes(4, "little"))
    linear_block(port)
    decode = port.decode_at
    monkeypatch.setattr(port, "decode_at", lambda ea: None if ea == 0x401005 else decode(ea))
    resolver = make_resolver(port)
    for result in (resolver.resolve_register(EAX, 0x40100A), resolver.resolve_memory(None, 0x404000, 0x40100A, 4)):
        assert isinstance(result, Unknown) and result.reason is UnknownReason.ADAPTER_ERROR


def test_failed_decode_during_base_lookup_cannot_authorize_an_older_store(port, monkeypatch):
    port.add_instructions(
        [
            insn(0x401000, "mov", 5, [reg(0, ESI), imm(1, 0x404000)]),
            insn(0x401005, "mov", 10, [mem_direct(0, 0x404000), imm(1, 1)]),
            store(0x40100F, ESI, 0, 2),
        ]
    )
    linear_block(port)
    decode = port.decode_at
    monkeypatch.setattr(port, "decode_at", lambda ea: None if ea == FUNC else decode(ea))
    result = make_resolver(port).resolve_memory(None, 0x404000, 0x401013, 4)
    assert isinstance(result, Unknown) and result.reason is UnknownReason.ADAPTER_ERROR


# -- form #6: register indirect addressing --------------------------------------------
def test_register_indirect_write_then_read(port):
    port.add_instructions(
        [
            insn(0x401000, "mov", 5, [reg(0, EAX), imm(1, 0x404000)]),
            insn(0x401005, "mov", 6, [mem_displ(0, EAX, 0x10), imm(1, 0x123)]),
            insn(0x40100B, "mov", 3, [reg(0, ECX), mem_displ(1, EAX, 0x10)]),
        ]
    )
    linear_block(port)
    result = make_resolver(port).resolve_register(ECX, 0x40100E)
    assert isinstance(result, Concrete) and result.value == 0x123


# -- form #7: TLS / global passing ------------------------------------------------------
def test_tls_segment_operand_is_not_read_as_a_flat_address(port):
    # `mov eax, gs:[0x30]` names offset 0x30 *within the TLS segment*,
    # whose base is not statically known. Reading linear address 0x30
    # instead would silently report whatever unrelated data happens to
    # live there, so the honest answer is a reasoned Unknown.
    port.set_memory(0x30, (0xCAFEBABE).to_bytes(4, "little"))
    port.add_instructions([insn(0x401000, "mov", 6, [reg(0, EAX), mem_direct(1, 0x30, segment_name="gs")])])
    linear_block(port)
    result = make_resolver(port).resolve_register(EAX, 0x401006)
    assert isinstance(result, Unknown) and result.reason is UnknownReason.UNSUPPORTED_OPERAND_SHAPE
    assert "gs" in result.detail


def test_plain_global_without_segment_override_still_reads_memory(port):
    port.set_memory(0x403000, (0xCAFEBABE).to_bytes(4, "little"))
    port.add_instructions([insn(0x401000, "mov", 6, [reg(0, EAX), mem_direct(1, 0x403000)])])
    linear_block(port)
    result = make_resolver(port).resolve_register(EAX, 0x401006)
    assert isinstance(result, MemoryRef) and result.value.value == 0xCAFEBABE


# -- form #8: prior call's return value used as argument -------------------------------
def test_call_return_value_chained_through_register_copy(port):
    port.add_instructions(
        [
            insn(0x401000, "call", 5, [mem_direct(0, 0x402000)], written=(False,)),
            insn(0x401005, "mov", 2, [reg(0, EBX), reg(1, EAX)]),
        ]
    )
    linear_block(port)
    result = make_resolver(port).resolve_register(EBX, 0x401007)
    assert isinstance(result, Symbolic)
    assert result.expr == "ret(0x401000)"


# -- xchg / cmov / lea / add-sub (form #9 rare forms) -----------------------------------
def test_xchg_swaps_registers(port):
    port.add_instructions(
        [
            insn(0x401000, "mov", 5, [reg(0, EAX), imm(1, 1)]),
            insn(0x401005, "mov", 5, [reg(0, EBX), imm(1, 2)]),
            insn(0x40100A, "xchg", 2, [reg(0, EAX), reg(1, EBX)], written=(True, True)),
        ]
    )
    linear_block(port)
    resolver = make_resolver(port)
    assert resolver.resolve_register(EAX, 0x40100C).value == 2
    assert resolver.resolve_register(EBX, 0x40100C).value == 1


def test_cmov_is_divergent_not_guessed(port):
    port.add_instructions(
        [
            insn(0x401000, "mov", 5, [reg(0, EAX), imm(1, 1)]),
            insn(0x401005, "mov", 5, [reg(0, EBX), imm(1, 2)]),
            insn(0x40100A, "cmovz", 3, [reg(0, EAX), reg(1, EBX)]),
        ]
    )
    linear_block(port)
    result = make_resolver(port).resolve_register(EAX, 0x40100D)
    assert isinstance(result, Unknown) and result.reason is UnknownReason.DIVERGENT_PATHS


def test_lea_computes_address_without_dereferencing(port):
    port.add_instructions(
        [
            insn(0x401000, "mov", 5, [reg(0, EAX), imm(1, 0x404000)]),
            insn(0x401005, "lea", 3, [reg(0, ECX), mem_displ(1, EAX, 0x20)]),
        ]
    )
    linear_block(port)
    result = make_resolver(port).resolve_register(ECX, 0x401008)
    assert isinstance(result, Concrete) and result.value == 0x404020


def test_add_sub_constant_folding(port):
    port.add_instructions(
        [
            insn(0x401000, "mov", 5, [reg(0, EAX), imm(1, 100)]),
            insn(0x401005, "add", 3, [reg(0, EAX), imm(1, 5)]),
            insn(0x401008, "sub", 3, [reg(0, EAX), imm(1, 2)]),
        ]
    )
    linear_block(port)
    result = make_resolver(port).resolve_register(EAX, 0x40100B)
    assert isinstance(result, Concrete) and result.value == 103


# -- unsupported instruction -> Unknown, never a crash ----------------------------------
def test_unrecognized_instruction_yields_unknown(port):
    port.add_instructions([insn(0x401000, "vpternlogd", 6, [reg(0, EAX), imm(1, 1)])])
    linear_block(port)
    result = make_resolver(port).resolve_register(EAX, 0x401006)
    assert isinstance(result, Unknown) and result.reason is UnknownReason.UNSUPPORTED_INSTRUCTION


def test_no_definition_reaches_function_entry(port):
    port.add_instructions([insn(0x401000, "nop", 1, [])])
    linear_block(port)
    result = make_resolver(port).resolve_register(EAX, 0x401001)
    assert isinstance(result, Unknown) and result.reason is UnknownReason.NO_DEFINITION_FOUND


# -- merge at branches: agree vs. diverge -----------------------------------------------
def test_merge_agreeing_paths_stays_concrete(port):
    # entry -> {left, right} -> join ; both branches set eax = 7
    port.add_instructions(
        [
            insn(0x401000, "jz", 5, [mem_direct(0, 0x401010)], written=(False,)),
            insn(0x401005, "mov", 5, [reg(0, EAX), imm(1, 7)]),  # left branch
            insn(0x401010, "mov", 5, [reg(0, EAX), imm(1, 7)]),  # right branch
            insn(0x401015, "mov", 2, [reg(0, EBX), reg(1, EAX)]),  # join point use
        ]
    )
    blocks = (
        BasicBlockInfo(0x401000, 0x401005, succ_starts=(0x401005, 0x401010), pred_starts=()),
        BasicBlockInfo(0x401005, 0x40100A, succ_starts=(0x401015,), pred_starts=(0x401000,)),
        BasicBlockInfo(0x401010, 0x401015, succ_starts=(0x401015,), pred_starts=(0x401000,)),
        BasicBlockInfo(0x401015, 0x40101A, succ_starts=(), pred_starts=(0x401005, 0x401010)),
    )
    port.set_function(FUNC, END, blocks=blocks)
    result = make_resolver(port).resolve_register(EBX, 0x401017)
    assert isinstance(result, Concrete) and result.value == 7


def test_merge_disagreeing_paths_is_divergent(port):
    port.add_instructions(
        [
            insn(0x401000, "jz", 5, [mem_direct(0, 0x401010)], written=(False,)),
            insn(0x401005, "mov", 5, [reg(0, EAX), imm(1, 7)]),
            insn(0x401010, "mov", 5, [reg(0, EAX), imm(1, 9)]),
            insn(0x401015, "mov", 2, [reg(0, EBX), reg(1, EAX)]),
        ]
    )
    blocks = (
        BasicBlockInfo(0x401000, 0x401005, succ_starts=(0x401005, 0x401010), pred_starts=()),
        BasicBlockInfo(0x401005, 0x40100A, succ_starts=(0x401015,), pred_starts=(0x401000,)),
        BasicBlockInfo(0x401010, 0x401015, succ_starts=(0x401015,), pred_starts=(0x401000,)),
        BasicBlockInfo(0x401015, 0x40101A, succ_starts=(), pred_starts=(0x401005, 0x401010)),
    )
    port.set_function(FUNC, END, blocks=blocks)
    result = make_resolver(port).resolve_register(EBX, 0x401017)
    assert isinstance(result, Unknown) and result.reason is UnknownReason.DIVERGENT_PATHS


# -- budget exceeded: pathologically long chain still terminates -----------------------
def test_budget_exceeded_on_long_chain(port):
    ea = 0x401000
    prev_reg = EAX
    port.add_instructions([insn(ea, "mov", 5, [reg(0, EAX), imm(1, 1)])])
    ea += 5
    # Alternate EAX/EBX copies far beyond the default step budget.
    for i in range(500):
        src = EAX if prev_reg == EBX else EBX
        dst = EBX if prev_reg == EBX else EAX
        if i == 0:
            port.add_instruction(insn(ea, "mov", 2, [reg(0, EBX), reg(1, EAX)]))
            prev_reg = EBX
        else:
            port.add_instruction(insn(ea, "mov", 2, [reg(0, dst), reg(1, src)]))
            prev_reg = dst
        ea += 2
    linear_block(port, end_ea=ea + 0x1000)
    resolver = make_resolver(port, max_steps=50)
    result = resolver.resolve_register(prev_reg, ea)
    assert isinstance(result, Unknown) and result.reason is UnknownReason.BUDGET_EXCEEDED


# -- push sequence with a non-stack instruction interleaved before the call ------------
def test_push_sequence_skips_transparent_instruction_before_call(port):
    # Reproduces a real-world MSVC pattern: `/EHsc` unwind-state bookkeeping
    # (`mov byte ptr [ebp+var_4], 1`) inserted between the last push and the
    # call. Regression test for collect_push_sequence stopping too early.
    port.add_instructions(
        [
            insn(0x401000, "push", 5, [imm(0, 0x0A)], written=(False,)),
            insn(0x401005, "push", 5, [mem_direct(0, 0x407930)], written=(False,)),
            insn(0x40100A, "mov", 4, [mem_displ(0, EBX, -4, size=1), imm(1, 1, size=1)]),
            insn(0x40100E, "call", 6, [mem_direct(0, 0x407188)], written=(False,)),
        ]
    )
    linear_block(port, end_ea=0x401100)
    resolver = make_resolver(port)
    pushes = resolver.collect_push_sequence(0x40100E)
    assert pushes == [0x401000, 0x401005]


def test_push_sequence_stops_at_a_real_control_flow_boundary(port):
    # A genuine call/jmp interleaved between pushes must NOT be treated as
    # transparent — only the trailing push(es) after it belong to this
    # call's argument setup.
    port.add_instructions(
        [
            insn(0x401000, "push", 5, [imm(0, 1)], written=(False,)),
            insn(0x401005, "call", 5, [mem_direct(0, 0x402000)], written=(False,)),
            insn(0x40100A, "push", 5, [imm(0, 2)], written=(False,)),
            insn(0x40100F, "call", 6, [mem_direct(0, 0x407188)], written=(False,)),
        ]
    )
    linear_block(port, end_ea=0x401100)
    resolver = make_resolver(port)
    pushes = resolver.collect_push_sequence(0x40100F)
    assert pushes == [0x40100A]


def test_push_sequence_stops_at_stack_pointer_write(port):
    # A `mov [esp+N], X` (stack-offset write) between pushes changes the
    # stack layout being described and must not be treated as transparent.
    port.add_instructions(
        [
            insn(0x401000, "push", 5, [imm(0, 1)], written=(False,)),
            insn(0x401005, "mov", 4, [mem_displ(0, ESP, 4), imm(1, 2)]),
            insn(0x401009, "call", 6, [mem_direct(0, 0x407188)], written=(False,)),
        ]
    )
    linear_block(port, end_ea=0x401100)
    resolver = make_resolver(port)
    pushes = resolver.collect_push_sequence(0x401009)
    assert pushes == []


def test_push_scan_accepts_exactly_the_documented_skip_limit(port):
    port.add_instruction(push(FUNC, imm(0, 5)))
    for ea in range(FUNC + 5, FUNC + 22):
        port.add_instruction(insn(ea, "nop", 1, []))
    linear_block(port)
    resolver = make_resolver(port)
    assert resolver.collect_push_sequence(FUNC + 21) == [FUNC]
    assert resolver.collect_push_sequence(FUNC + 22) == []


def test_push_fallback_respects_the_query_budget_without_scanning_past_the_argument(port):
    port.add_instructions([push(FUNC, imm(0, 1)), push(0x401005, imm(0, 2)), push(0x40100A, imm(0, 3))])
    port.set_function(FUNC, END, blocks=blocks((FUNC, 0x40100A, 0x40100A), (0x40100A, END)))
    resolver = make_resolver(port, max_steps=2)
    assert resolver.resolve_pushed_argument(0, 0x40100F) == Concrete(3)
    result = resolver.resolve_pushed_argument(2, 0x40100F)
    assert isinstance(result, Unknown) and result.reason is UnknownReason.BUDGET_EXCEEDED
    result = make_resolver(port, max_blocks=0).resolve_pushed_argument(1, 0x40100F)
    assert isinstance(result, Unknown) and result.reason is UnknownReason.BUDGET_EXCEEDED


def test_negative_push_index_does_not_read_the_oldest_argument(port):
    port.add_instruction(push(FUNC, imm(0, 1)))
    linear_block(port)
    assert isinstance(make_resolver(port).resolve_pushed_argument(-1, 0x401005), Unknown)


# -- operand width normalization -------------------------------------------------------
def test_lea_with_a_negative_displacement_folds_correctly(port):
    # Displacements arrive from IDA sign-extended to 64 bits; without
    # normalizing them `lea eax, [ebx-4]` folded to base + 2**64 - 4.
    port.add_instructions(
        [
            insn(0x401000, "mov", 5, [reg(0, EBX), imm(1, 0x404004)]),
            insn(0x401005, "lea", 3, [reg(0, EAX), mem_displ(1, EBX, -4)]),
        ]
    )
    linear_block(port)
    result = make_resolver(port).resolve_register(EAX, 0x401008)
    assert isinstance(result, Concrete) and result.value == 0x404000


def test_add_of_a_negative_immediate_wraps_to_the_register_width(port):
    # `add ebx, -8` encodes the immediate as 0xFFFFFFF8; folding without
    # wrapping would land 2**32 away from the right answer.
    port.add_instructions(
        [
            insn(0x401000, "mov", 5, [reg(0, EBX), imm(1, 0x404000)]),
            insn(0x401005, "add", 3, [reg(0, EBX), imm(1, 0xFFFFFFF8)], read=(True, True)),
        ]
    )
    linear_block(port)
    result = make_resolver(port).resolve_register(EBX, 0x401008)
    assert isinstance(result, Concrete) and result.value == 0x403FF8


# -- memory shapes that name no single static address ----------------------------------
def test_indexed_write_elsewhere_does_not_shadow_a_stack_argument(port):
    # `mov [ebx+ecx*4], 0x99` writes into a table through ebx. It used to
    # decode as `[esp+0]` (IDA reports the ModRM SIB marker, not the base),
    # so it shadowed the real argument written by `mov [esp], 0x1234` and
    # the call site reported 0x99.
    port.add_instructions(
        [
            insn(0x401000, "mov", 7, [mem_displ(0, ESP, 0), imm(1, 0x1234)]),
            insn(0x401007, "mov", 7, [mem_index(0, EBX, ECX, scale=4), imm(1, 0x99)]),
            insn(0x40100E, "call", 5, [mem_direct(0, 0x402000)], written=(False,)),
        ]
    )
    linear_block(port)
    for ea in (0x401000, 0x401007, 0x40100E):
        port.set_sp_delta(FUNC, ea, 0)
    result = make_resolver(port).resolve_memory(ESP, 0, 0x40100E, 4)
    assert isinstance(result, Concrete) and result.value == 0x1234


def test_indexed_write_in_the_same_region_is_reported_as_possible_aliasing(port):
    # `mov [esp+ecx*4], 0x99` really might land on [esp+0]; reporting the
    # older write would be a guess.
    port.add_instructions(
        [
            insn(0x401000, "mov", 7, [mem_displ(0, ESP, 0), imm(1, 0x1234)]),
            insn(0x401007, "mov", 7, [mem_index(0, ESP, ECX, scale=4), imm(1, 0x99)]),
        ]
    )
    linear_block(port)
    for ea in (0x401000, 0x401007, 0x40100E):
        port.set_sp_delta(FUNC, ea, 0)
    result = make_resolver(port).resolve_memory(ESP, 0, 0x40100E, 4)
    assert isinstance(result, Unknown) and result.reason is UnknownReason.UNSUPPORTED_OPERAND_SHAPE
    assert "alias" in result.detail


def test_indexed_write_uses_the_queried_pointer_as_an_index(port):
    port.add_instructions(
        [
            store(0x401000, ESI, 0, 1),
            insn(0x401004, "mov", 4, [mem_index(0, EAX, ESI, scale=1), reg(1, ECX)]),
        ]
    )
    linear_block(port)
    result = make_resolver(port).resolve_memory(ESI, 0, 0x401008, 4)
    assert isinstance(result, Unknown) and "alias" in result.detail


def test_indexed_source_operand_is_not_flattened_to_its_base(port):
    port.set_memory(0x404000, (0xDEAD).to_bytes(4, "little"))
    port.add_instructions(
        [
            insn(0x401000, "mov", 5, [reg(0, EBX), imm(1, 0x404000)]),
            insn(0x401005, "mov", 3, [reg(0, EAX), mem_index(1, EBX, ECX, scale=4)]),
        ]
    )
    linear_block(port)
    result = make_resolver(port).resolve_register(EAX, 0x401008)
    assert isinstance(result, Unknown) and result.reason is UnknownReason.UNSUPPORTED_OPERAND_SHAPE


# -- values used inside a loop ---------------------------------------------------------
def test_register_set_before_a_loop_resolves_at_a_use_inside_it(port):
    # The back edge into the loop header used to come back as
    # Unknown(BUDGET_EXCEEDED), and `join` is absorbing on Unknown, so it
    # poisoned the one predecessor that actually proved the value. Every
    # call site inside a loop was affected.
    port.add_instructions(
        [
            insn(0x401000, "mov", 5, [reg(0, ESI), imm(1, 0x404000)]),
            insn(0x401005, "push", 1, [reg(0, ESI)], written=(False,)),
            insn(0x401006, "jmp", 2, [mem_direct(0, 0x401005)], written=(False,)),
        ]
    )
    port.set_function(
        FUNC,
        END,
        blocks=(
            BasicBlockInfo(0x401000, 0x401005, succ_starts=(0x401005,), pred_starts=()),
            BasicBlockInfo(0x401005, END, succ_starts=(0x401005,), pred_starts=(0x401000, 0x401005)),
        ),
    )
    result = make_resolver(port).resolve_register(ESI, 0x401005)
    assert isinstance(result, Concrete) and result.value == 0x404000


def test_stack_slot_written_before_a_loop_resolves_inside_it(port):
    port.add_instructions(
        [
            insn(0x401000, "mov", 5, [mem_displ(0, EBP, -8), imm(1, 0x777)]),
            insn(0x401005, "mov", 3, [reg(0, EAX), mem_displ(1, EBP, -8)]),
            insn(0x401008, "jmp", 2, [mem_direct(0, 0x401005)], written=(False,)),
        ]
    )
    port.set_function(
        FUNC,
        END,
        blocks=(
            BasicBlockInfo(0x401000, 0x401005, succ_starts=(0x401005,), pred_starts=()),
            BasicBlockInfo(0x401005, END, succ_starts=(0x401005,), pred_starts=(0x401000, 0x401005)),
        ),
    )
    result = make_resolver(port).resolve_register(EAX, 0x401005 + 3)
    assert isinstance(result, Concrete) and result.value == 0x777


# -- partial writes and call clobbering ------------------------------------------------
def test_partial_register_write_is_not_reported_as_the_whole_register(port):
    # `mov al, 0x5A` gets its own register number on x86, so the walk used
    # to step straight past it and report the older full-width value.
    al = port.register_by_name("al")
    port.add_instructions(
        [
            insn(0x401000, "mov", 5, [reg(0, EAX), imm(1, 0x11223344)]),
            insn(0x401005, "mov", 2, [reg(0, al, size=1), imm(1, 0x5A, size=1)]),
        ]
    )
    linear_block(port)
    result = make_resolver(port).resolve_register(EAX, 0x401007)
    assert isinstance(result, Unknown) and result.reason is UnknownReason.UNSUPPORTED_OPERAND_SHAPE
    assert "bits [0, 8)" in result.detail


def test_sixteen_bit_write_sharing_the_parent_number_is_also_partial(port):
    port.add_instructions(
        [
            insn(0x401000, "mov", 5, [reg(0, EAX), imm(1, 0x11223344)]),
            insn(0x401005, "mov", 4, [reg(0, EAX, size=2), imm(1, 0x99, size=2)]),
        ]
    )
    linear_block(port)
    result = make_resolver(port).resolve_register(EAX, 0x401009)
    assert isinstance(result, Unknown) and result.reason is UnknownReason.UNSUPPORTED_OPERAND_SHAPE


def test_thirty_two_bit_write_fully_defines_a_sixty_four_bit_register(port64):
    # x86-64 zeroes the upper half on any 32-bit destination, so
    # `mov ecx, 0x1234` really does define the whole of rcx. Without this
    # rule almost every x86-64 argument setup would report Unknown.
    port64.add_instructions([insn(0x401000, "mov", 5, [reg(0, ECX, size=4), imm(1, 0x1234)])])
    port64.set_function(FUNC, END, blocks=(BasicBlockInfo(FUNC, END, (), ()),))
    result = make_resolver(port64).resolve_register(ECX, 0x401005)
    assert isinstance(result, Concrete) and result.value == 0x1234


def test_caller_saved_register_is_not_carried_back_across_a_call(port):
    # ecx is volatile under every x86 convention: whatever `foo` did to it
    # is unknowable, so the value set before the call must not be reported.
    port.add_instructions(
        [
            insn(0x401000, "mov", 5, [reg(0, ECX), imm(1, 5)]),
            insn(0x401005, "call", 5, [mem_direct(0, 0x402000)], written=(False,)),
        ]
    )
    linear_block(port)
    result = make_resolver(port).resolve_register(ECX, 0x40100A)
    assert isinstance(result, Unknown) and result.reason is UnknownReason.NO_DEFINITION_FOUND
    assert "call" in result.detail


def test_callee_saved_register_still_resolves_across_a_call(port):
    port.add_instructions(
        [
            insn(0x401000, "mov", 5, [reg(0, ESI), imm(1, 0x404000)]),
            insn(0x401005, "call", 5, [mem_direct(0, 0x402000)], written=(False,)),
        ]
    )
    linear_block(port)
    result = make_resolver(port).resolve_register(ESI, 0x40100A)
    assert isinstance(result, Concrete) and result.value == 0x404000


def test_xor_register_with_itself_folds_to_zero(port):
    port.add_instructions(
        [
            insn(0x401000, "mov", 5, [reg(0, EAX), imm(1, 0x1234)]),
            insn(0x401005, "xor", 2, [reg(0, EAX), reg(1, EAX)], read=(True, True)),
        ]
    )
    linear_block(port)
    result = make_resolver(port).resolve_register(EAX, 0x401007)
    assert isinstance(result, Concrete) and result.value == 0


# -- registers changed without being named ---------------------------------------------
def test_implicit_register_write_ends_the_older_value(port):
    port.add_instructions(
        [
            insn(0x401000, "mov", 5, [reg(0, EBX), imm(1, 7)]),
            insn(0x401005, "cpuid", 2, [], implicit_reg_writes=(EAX, EBX, ECX, EDX)),
        ]
    )
    linear_block(port)
    result = make_resolver(port).resolve_register(EBX, 0x401007)
    assert isinstance(result, Unknown) and result.reason is UnknownReason.UNSUPPORTED_INSTRUCTION


# -- parts of registers ----------------------------------------------------------------
def test_write_to_the_low_byte_does_not_define_the_high_byte(port):
    al, ah = port.register_by_name("al"), port.register_by_name("ah")
    port.add_instructions(
        [
            insn(0x401000, "mov", 5, [reg(0, EAX), imm(1, 0x1234)]),
            insn(0x401005, "mov", 2, [reg(0, al, size=1), imm(1, 5, size=1)]),
        ]
    )
    linear_block(port)
    resolver = make_resolver(port)
    assert resolver.resolve_register(ah, 0x401007).value == 0x12
    assert resolver.resolve_register(al, 0x401007).value == 5


def test_narrow_read_is_extended_by_the_move(port):
    al = port.register_by_name("al")
    port.add_instructions(
        [
            insn(0x401000, "mov", 5, [reg(0, EAX), imm(1, 0x1280)]),
            insn(0x401005, "movzx", 3, [reg(0, ECX), reg(1, al, size=1)]),
            insn(0x401008, "movsx", 3, [reg(0, EDX), reg(1, al, size=1)]),
        ]
    )
    linear_block(port)
    resolver = make_resolver(port)
    assert resolver.resolve_register(ECX, 0x40100B).value == 0x80
    assert resolver.resolve_register(EDX, 0x40100B).value == 0xFFFFFF80


# -- arithmetic on values that are not plain constants ----------------------------------
def test_add_to_a_loaded_value_is_applied(port):
    port.set_memory(0x403000, (0x404000).to_bytes(4, "little"))
    port.add_instructions(
        [
            insn(0x401000, "mov", 5, [reg(0, EAX), mem_direct(1, 0x403000)]),
            insn(0x401005, "add", 3, [reg(0, EAX), imm(1, 8)], read=(True, True)),
        ]
    )
    linear_block(port)
    assert make_resolver(port).resolve_register(EAX, 0x401008) == Concrete(0x404008, ValueKind.INT)


def test_add_to_a_return_value_is_not_the_return_value(port):
    port.add_instructions(
        [
            insn(0x401000, "call", 5, [mem_direct(0, 0x402000)], written=(False,)),
            insn(0x401005, "add", 3, [reg(0, EAX), imm(1, 8)], read=(True, True)),
        ]
    )
    linear_block(port)
    assert isinstance(make_resolver(port).resolve_register(EAX, 0x401008), Unknown)


# -- indexed globals -------------------------------------------------------------------
def test_indexed_global_is_not_its_first_element(port):
    port.set_memory(0x403000, (0x11).to_bytes(4, "little"))
    table = Operand(kind=OperandKind.MEM_DIRECT, number=1, addr=0x403000, index_reg=ECX, scale=4, dtype_size=4)
    port.add_instructions(
        [
            insn(0x401000, "mov", 7, [reg(0, EAX), table]),
            insn(0x401007, "lea", 7, [reg(0, EDX), table]),
        ]
    )
    linear_block(port)
    resolver = make_resolver(port)
    assert isinstance(resolver.resolve_register(EAX, 0x40100E), Unknown)
    assert isinstance(resolver.resolve_register(EDX, 0x40100E), Unknown)


# -- the stack as memory ---------------------------------------------------------------
def set_deltas(port, deltas):
    for ea, delta in deltas.items():
        port.set_sp_delta(FUNC, ea, delta)


def push(ea, operand, size=5):
    return insn(ea, "push", size, [operand], written=(False,), implicit_reg_writes=(ESP,))


def test_push_is_a_write_to_the_stack(port):
    port.add_instructions(
        [
            push(0x401000, imm(0, 0x22)),
            push(0x401005, imm(0, 0x11)),
            insn(0x40100A, "call", 5, [mem_direct(0, 0x402000)], written=(False,)),
        ]
    )
    linear_block(port)
    set_deltas(port, {0x401000: 0, 0x401005: -4, 0x40100A: -8})
    resolver = make_resolver(port)
    assert resolver.resolve_argument_slot(0, 0x40100A, 4).value == 0x11
    assert resolver.resolve_argument_slot(4, 0x40100A, 4).value == 0x22


def test_missing_stack_pointer_does_not_read_a_global_at_the_slot_offset(port, monkeypatch):
    monkeypatch.setattr(port, "stack_pointer_reg", lambda: None)
    port.set_memory(4, (9).to_bytes(4, "little"))
    linear_block(port)
    result = make_resolver(port).resolve_argument_slot(4, 0x40100A, 4)
    assert isinstance(result, Unknown) and result.reason is UnknownReason.UNSUPPORTED_OPERAND_SHAPE


def test_call_destroys_the_stack_below_it(port):
    # push 5; add esp, 4; call f; sub esp, 4 — the slot now holds whatever
    # `f` left there.
    port.add_instructions(
        [
            push(0x401000, imm(0, 5)),
            insn(0x401005, "add", 3, [reg(0, ESP), imm(1, 4)], read=(True, True)),
            insn(0x401008, "call", 5, [mem_direct(0, 0x402000)], written=(False,)),
            insn(0x40100D, "sub", 3, [reg(0, ESP), imm(1, 4)], read=(True, True)),
            insn(0x401010, "nop", 1, []),
        ]
    )
    linear_block(port)
    set_deltas(port, {0x401000: 0, 0x401005: -4, 0x401008: 0, 0x40100D: 0, 0x401010: -4})
    assert isinstance(make_resolver(port).resolve_memory(ESP, 0, 0x401010, 4), Unknown)


def test_call_without_a_stack_delta_cannot_prove_a_slot_survived(port):
    port.add_instructions([store(FUNC, ESP, 0, 5), insn(0x401004, "call", 5, CALL, written=(False,))])
    linear_block(port)
    set_deltas(port, {FUNC: 0, 0x401009: 0})
    result = make_resolver(port).resolve_memory(ESP, 0, 0x401009, 4)
    assert isinstance(result, Unknown) and result.reason is UnknownReason.NO_DEFINITION_FOUND


def test_narrow_store_fills_an_argument_slot_but_not_a_variable(port64):
    # `mov dword ptr [rsp+20h], 5` passes an int; the same store into a
    # 64-bit variable leaves the upper half as it was.
    port64.add_instructions(
        [
            insn(0x401000, "mov", 8, [mem_displ(0, ESP, 0x20, size=4), imm(1, 5)]),
            insn(0x401008, "call", 5, [mem_direct(0, 0x402000)], written=(False,)),
        ]
    )
    port64.set_function(FUNC, END, blocks=blocks((FUNC, END)))
    set_deltas(port64, {0x401000: -0x28, 0x401008: -0x28})
    resolver = make_resolver(port64)
    assert resolver.resolve_argument_slot(0x20, 0x401008, 8).value == 5
    assert isinstance(resolver.resolve_argument_slot(0x20, 0x401008, 8, allow_padding=False), Unknown)
    assert isinstance(resolver.resolve_memory(ESP, 0x20, 0x401008, 8), Unknown)


# -- pushes and control flow -------------------------------------------------------------
def branchy_pushes(port, left, right):
    """`f(x ? left : right)`"""
    port.add_instructions(
        [
            insn(0x401000, "jz", 5, [mem_direct(0, 0x401010)], written=(False,)),
            push(0x401005, imm(0, left)),
            insn(0x40100A, "jmp", 5, [mem_direct(0, 0x401015)], written=(False,)),
            push(0x401010, imm(0, right)),
            insn(0x401015, "call", 5, [mem_direct(0, 0x402000)], written=(False,)),
        ]
    )
    cfg = blocks(
        (FUNC, 0x401005, 0x401005, 0x401010),
        (0x401005, 0x401010, 0x401015),
        (0x401010, 0x401015, 0x401015),
        (0x401015, END),
    )
    port.set_function(FUNC, END, blocks=cfg)
    return make_resolver(port)


def test_push_on_one_of_two_paths_is_not_the_argument(port):
    resolver = branchy_pushes(port, 1, 2)
    assert resolver.collect_push_sequence(0x401015) == []
    result = resolver.resolve_pushed_argument(0, 0x401015)
    assert isinstance(result, Unknown) and result.reason is UnknownReason.DIVERGENT_PATHS


def test_equal_pushes_on_both_paths_are_joined(port):
    resolver = branchy_pushes(port, 9, 9)
    set_deltas(port, {FUNC: 0, 0x401005: 0, 0x40100A: -4, 0x401010: 0, 0x401015: -4})
    assert resolver.resolve_pushed_argument(0, 0x401015).value == 9


def test_push_sequence_continues_into_a_sole_predecessor(port):
    port.add_instructions(
        [
            push(0x401000, imm(0, 5)),
            insn(0x401005, "jmp", 5, [mem_direct(0, 0x401020)], written=(False,)),
            push(0x401020, imm(0, 6)),
            insn(0x401025, "call", 5, [mem_direct(0, 0x402000)], written=(False,)),
        ]
    )
    port.set_function(FUNC, END, blocks=blocks((FUNC, 0x40100A, 0x401020), (0x401020, END)))
    assert make_resolver(port).collect_push_sequence(0x401025) == [0x401000, 0x401020]


def test_pop_ends_the_push_sequence(port):
    port.add_instructions(
        [
            push(0x401000, imm(0, 1)),
            insn(0x401005, "pop", 1, [reg(0, ECX)], implicit_reg_writes=(ESP,)),
            push(0x401006, imm(0, 2)),
            insn(0x40100B, "call", 5, [mem_direct(0, 0x402000)], written=(False,)),
        ]
    )
    linear_block(port)
    assert make_resolver(port).collect_push_sequence(0x40100B) == [0x401006]


# -- memory through registers --------------------------------------------------------------
def test_field_of_a_reassigned_pointer_is_a_different_field(port):
    port.set_memory(0x405004, (0xB4).to_bytes(4, "little"))
    port.add_instructions(
        [
            insn(0x401000, "mov", 5, [reg(0, EAX), imm(1, 0x404000)]),
            insn(0x401005, "mov", 7, [mem_displ(0, EAX, 4), imm(1, 5)]),
            insn(0x40100C, "mov", 5, [reg(0, EAX), imm(1, 0x405000)]),
        ]
    )
    linear_block(port)
    result = make_resolver(port).resolve_memory(EAX, 4, 0x401011, 4)
    assert isinstance(result, MemoryRef) and result.value.value == 0xB4


def test_unresolvable_pointer_is_matched_by_name_until_it_is_reassigned(port):
    port.add_instructions(
        [
            insn(0x401000, "mov", 7, [mem_displ(0, ESI, 4), imm(1, 5)]),
            insn(0x401007, "nop", 1, []),
            insn(0x401008, "mov", 2, [reg(0, ESI), reg(1, EBX)]),
        ]
    )
    linear_block(port)
    resolver = make_resolver(port)
    assert resolver.resolve_memory(ESI, 4, 0x401008, 4).value == 5
    assert isinstance(resolver.resolve_memory(ESI, 4, 0x40100A, 4), Unknown)


def test_one_cell_written_directly_and_through_a_pointer(port):
    port.add_instructions(
        [
            insn(0x401000, "mov", 5, [reg(0, EAX), imm(1, 0x404000)]),
            insn(0x401005, "mov", 10, [mem_direct(0, 0x404004), imm(1, 1)]),
            insn(0x40100F, "nop", 1, []),
            insn(0x401010, "mov", 7, [mem_displ(0, EAX, 4), imm(1, 2)]),
        ]
    )
    linear_block(port)
    resolver = make_resolver(port)
    assert resolver.resolve_memory(EAX, 4, 0x40100F, 4).value == 1
    assert resolver.resolve_memory(None, 0x404004, 0x401017, 4).value == 2


def test_partly_overwritten_cell_is_unknown_and_its_other_bytes_are_not(port):
    port.add_instructions(
        [
            insn(0x401000, "mov", 10, [mem_direct(0, 0x404000), imm(1, 0x11223344)]),
            insn(0x40100A, "mov", 7, [mem_direct(0, 0x404001, size=1), imm(1, 0, size=1)]),
        ]
    )
    linear_block(port)
    resolver = make_resolver(port)
    assert isinstance(resolver.resolve_memory(None, 0x404000, 0x401011, 4), Unknown)
    assert resolver.resolve_memory(None, 0x404002, 0x401011, 2).value == 0x1122


def test_repeated_string_store_may_have_hit_the_cell(port):
    port.add_instructions(
        [
            insn(0x401000, "mov", 10, [mem_direct(0, 0x404008), imm(1, 5)]),
            insn(0x40100A, "mov", 5, [reg(0, EDI), imm(1, 0x404000)]),
            insn(0x40100F, "stos", 2, [mem_phrase(0, EDI)], implicit_reg_writes=(EDI, ECX), is_repeated=True),
        ]
    )
    linear_block(port)
    result = make_resolver(port).resolve_memory(None, 0x404008, 0x401011, 4)
    assert isinstance(result, Unknown) and "alias" in result.detail


def test_local_is_unknown_after_a_call_that_got_its_address(port):
    port.add_instructions(
        [
            insn(0x401000, "mov", 7, [mem_displ(0, EBP, -8), imm(1, 0x77)]),
            insn(0x401007, "lea", 3, [reg(0, EAX), mem_displ(1, EBP, -8)]),
            insn(0x40100A, "call", 5, [mem_direct(0, 0x402000)], written=(False,)),
        ]
    )
    linear_block(port)
    resolver = make_resolver(port)
    assert resolver.resolve_memory(EBP, -8, 0x40100A, 4).value == 0x77
    after = resolver.resolve_memory(EBP, -8, 0x40100F, 4)
    assert isinstance(after, Unknown) and after.reason is UnknownReason.MUTATED_MEMORY_CONTENT


# -- control flow ------------------------------------------------------------------------
def test_function_entry_is_a_path_into_a_loop_at_the_entry(port):
    # The first time around, eax is whatever the caller left in it.
    port.add_instructions(
        [
            insn(0x401000, "push", 1, [reg(0, EAX)], written=(False,)),
            insn(0x401001, "mov", 5, [reg(0, EAX), imm(1, 5)]),
            insn(0x401006, "jmp", 2, [mem_direct(0, 0x401000)], written=(False,)),
        ]
    )
    port.set_function(FUNC, END, blocks=blocks((FUNC, END, FUNC)))
    result = make_resolver(port).resolve_register(EAX, 0x401000)
    assert isinstance(result, Unknown) and result.reason is UnknownReason.NO_DEFINITION_FOUND


def test_cost_does_not_grow_with_the_number_of_paths(port):
    # 20 `if`s in a row: 2**20 paths, 41 blocks.
    edges, ea = [], FUNC
    port.add_instruction(insn(ea, "mov", 5, [reg(0, EBX), imm(1, 5)]))
    for _ in range(20):
        edges += [(ea, ea + 0x10, ea + 0x10, ea + 0x20), (ea + 0x10, ea + 0x20, ea + 0x20)]
        ea += 0x20
    port.set_function(FUNC, ea + 0x20, blocks=blocks(*edges, (ea, ea + 0x20)))
    assert make_resolver(port).resolve_register(EBX, ea + 0x10).value == 5


def test_value_computed_from_itself_is_reported_as_a_loop(port):
    port.add_instructions(
        [
            insn(0x401000, "mov", 5, [reg(0, ESI), imm(1, 0)]),
            insn(0x401005, "add", 3, [reg(0, ESI), imm(1, 1)], read=(True, True)),
            insn(0x401008, "jmp", 2, [mem_direct(0, 0x401005)], written=(False,)),
        ]
    )
    port.set_function(FUNC, END, blocks=blocks((FUNC, 0x401005, 0x401005), (0x401005, END, 0x401005)))
    result = make_resolver(port, max_steps=100_000).resolve_register(ESI, 0x401005)
    assert isinstance(result, Unknown) and result.reason is UnknownReason.LOOP_NON_CONVERGENT


def test_long_chain_of_definitions_stays_clear_of_the_recursion_limit(port, caplog):
    ea = FUNC
    port.add_instruction(insn(ea, "mov", 5, [reg(0, EAX), imm(1, 1)]))
    for _ in range(2000):
        ea += 5
        port.add_instruction(insn(ea, "add", 5, [reg(0, EAX), imm(1, 1)], read=(True, True)))
    port.set_function(FUNC, ea + 0x10)
    result = make_resolver(port, max_steps=100_000).resolve_register(EAX, ea + 5)
    assert isinstance(result, Unknown) and result.reason is UnknownReason.BUDGET_EXCEEDED
    assert not caplog.records


def test_invalidating_the_cache_also_drops_the_control_flow_graph(port):
    port.add_instructions(
        [
            insn(0x401000, "mov", 5, [reg(0, EAX), imm(1, 7)]),
            insn(0x401010, "nop", 1, []),
        ]
    )
    port.set_function(FUNC, END, blocks=blocks((FUNC, 0x401010), (0x401010, END)))
    cache = InstructionCache(port)
    resolver = BackwardResolver(port, cache, default_registry())
    assert isinstance(resolver.resolve_register(EAX, 0x401011), Unknown)
    # The user fixes the missing edge in the database.
    port.set_function(FUNC, END, blocks=blocks((FUNC, 0x401010, 0x401010), (0x401010, END)))
    cache.invalidate()
    assert resolver.resolve_register(EAX, 0x401011).value == 7


def test_push_resolution_rechecks_the_owning_function_after_invalidation(port):
    port.add_instruction(store(FUNC, ESP, 0, 7))
    resolver = make_resolver(port)
    assert isinstance(resolver.resolve_pushed_argument(0, 0x401004), Unknown)
    linear_block(port)
    set_deltas(port, {FUNC: 0, 0x401004: 0})
    resolver.cache.invalidate()
    assert resolver.resolve_pushed_argument(0, 0x401004) == Concrete(7)


# -- the stack under several names ----------------------------------------------------------
CALL = (mem_direct(0, 0x402000),)


def framed(port, *body, deltas=None, after=-0x24):
    """`push ebp; mov ebp, esp; sub esp, 20h`, then `body` from 0x401006 on.
    Every instruction sees the stack pointer at `after` unless `deltas` says
    otherwise."""
    port.add_instructions(
        [
            insn(0x401000, "push", 1, [reg(0, EBP)], written=(False,), implicit_reg_writes=(ESP,)),
            insn(0x401001, "mov", 2, [reg(0, EBP), reg(1, ESP)]),
            insn(0x401003, "sub", 3, [reg(0, ESP), imm(1, 0x20)], read=(True, True)),
            *body,
        ]
    )
    linear_block(port)
    known = {0x401000: 0, 0x401001: -4, 0x401003: -4}
    for instr in body:
        known[instr.ea] = known[instr.next_ea] = after
    set_deltas(port, {**known, **(deltas or {})})
    return make_resolver(port)


def store(ea, base, disp, value, size=4):
    return insn(ea, "mov", 4, [mem_displ(0, base, disp, size=size), imm(1, value, size=size)])


def test_store_through_a_pointer_is_seen_after_the_stack_was_realigned(port):
    resolver = framed(
        port,
        insn(0x401006, "and", 3, [reg(0, ESP), imm(1, 0xFFFFFFF0)], read=(True, True)),
        insn(0x401009, "lea", 3, [reg(0, EBX), mem_displ(1, EBP, -8)]),
        store(0x40100C, EBP, -8, 5),
        store(0x401010, EBX, 0, 7),
    )
    assert resolver.resolve_memory(EBP, -8, 0x401014, 4).value == 7
    assert resolver.resolve_memory(EBP, -8, 0x401010, 4).value == 5


def test_push_after_an_unpredictable_allocation_does_not_reach_the_locals(port):
    resolver = framed(
        port,
        store(0x401006, EBP, -8, 5),
        insn(0x40100A, "sub", 2, [reg(0, ESP), reg(1, EAX)], read=(True, True)),
        push(0x40100C, imm(0, 9)),
        deltas={0x401011: -0x28},
    )
    assert resolver.resolve_memory(EBP, -8, 0x401011, 4).value == 5
    assert resolver.resolve_memory(ESP, 0, 0x401011, 4).value == 9


def test_stack_pointer_lowered_by_a_register_names_new_cells(port):
    resolver = framed(
        port,
        store(0x401006, ESP, 0, 5),
        insn(0x40100A, "sub", 2, [reg(0, ESP), reg(1, EAX)], read=(True, True)),
    )
    result = resolver.resolve_memory(ESP, 0, 0x40100C, 4)
    assert isinstance(result, Unknown) and result.reason is UnknownReason.NO_DEFINITION_FOUND


def test_both_names_of_a_cell_are_linked_after_registers_are_restored(port):
    everything = (EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI)
    resolver = framed(
        port,
        store(0x401006, ESP, 0x18, 5),
        insn(0x40100A, "pusha", 1, [], implicit_reg_writes=(ESP,)),
        insn(0x40100B, "popa", 1, [], implicit_reg_writes=everything),
        store(0x40100C, EBP, -8, 7),
        deltas={0x40100B: -0x44, 0x40100C: -0x24},
    )
    # ebp is the same as before, but nothing here proves it.
    assert isinstance(resolver.resolve_memory(ESP, 0x18, 0x401010, 4), Unknown)
    assert resolver.resolve_memory(ESP, 0x18, 0x40100C, 4).value == 5
    assert resolver.resolve_memory(EBP, -8, 0x401010, 4).value == 7


def test_store_through_a_copied_address_is_the_same_cell(port):
    resolver = framed(
        port,
        insn(0x401006, "lea", 3, [reg(0, ESI), mem_displ(1, EBP, -0xC)]),
        store(0x401009, ESI, 4, 5),
        store(0x40100D, EBP, -8, 7),
        insn(0x401011, "call", 5, CALL, written=(False,)),
    )
    assert resolver.resolve_memory(ESI, 4, 0x401011, 4).value == 7
    after = resolver.resolve_memory(ESI, 4, 0x401016, 4)
    assert isinstance(after, Unknown) and after.reason is UnknownReason.MUTATED_MEMORY_CONTENT


def test_repeated_store_through_a_stack_pointer_copy_can_reach_another_local(port):
    # A descending store can reach bytes below the starting pointer.
    resolver = framed(
        port,
        store(0x401006, EBP, -12, 5),
        insn(0x40100A, "lea", 3, [reg(0, EDI), mem_displ(1, EBP, -8)]),
        insn(0x40100D, "stos", 2, [mem_phrase(0, EDI)], implicit_reg_writes=(EDI, ECX), is_repeated=True),
    )
    result = resolver.resolve_memory(EBP, -12, 0x40100F, 4)
    assert isinstance(result, Unknown) and "alias" in result.detail


def test_stack_address_may_also_be_the_index_of_a_store(port):
    resolver = framed(
        port,
        store(0x401006, EBP, -8, 5),
        insn(0x40100A, "lea", 3, [reg(0, EDI), mem_displ(1, EBP, -8)]),
        insn(0x40100D, "mov", 5, [reg(0, EAX), imm(1, 0)]),
        insn(0x401012, "mov", 3, [mem_index(0, EAX, EDI, scale=1), reg(1, ECX)]),
    )
    result = resolver.resolve_memory(EBP, -8, 0x401015, 4)
    assert isinstance(result, Unknown) and "alias" in result.detail


def test_incomplete_frame_cannot_prove_pointer_copies_are_unrelated(port, monkeypatch):
    code = [
        insn(FUNC, "mov", 2, [reg(0, ESI), reg(1, ESP)]),
        insn(FUNC + 2, "mov", 2, [reg(0, EDI), reg(1, ESI)]),
        store(FUNC + 4, ESI, 0, 5),
        store(FUNC + 8, EDI, 0, 7),
        insn(FUNC + 12, "mov", 2, [reg(0, EAX), mem_phrase(1, ESI)]),
        insn(FUNC + 14, "nop", 1, []),
    ]
    port.add_instructions(code)
    linear_block(port)
    set_deltas(port, {instr.ea: 0 for instr in code})
    assert make_resolver(port).resolve_register(EAX, FUNC + 14) == Concrete(7)
    decode = port.decode_at
    monkeypatch.setattr(port, "decode_at", lambda ea: None if ea == FUNC + 14 else decode(ea))
    failed = make_resolver(port).resolve_register(EAX, FUNC + 14)
    assert isinstance(failed, Unknown) and failed.reason is UnknownReason.ADAPTER_ERROR


def test_incomplete_frame_cannot_prove_pointer_untouched_by_call(port, monkeypatch):
    code = [
        insn(FUNC, "mov", 2, [reg(0, ESI), reg(1, ESP)]),
        store(FUNC + 2, ESI, 0, 5),
        insn(FUNC + 6, "mov", 2, [reg(0, ECX), reg(1, ESI)]),
        insn(FUNC + 8, "call", 5, CALL, written=(False,)),
        insn(FUNC + 13, "mov", 2, [reg(0, EAX), mem_phrase(1, ESI)]),
    ]
    port.add_instructions(code)
    linear_block(port)
    set_deltas(port, {instr.ea: 0 for instr in code})
    monkeypatch.setattr("idanalysister.core.stack_positions._MAX_INSTRUCTIONS", 1)
    failed = make_resolver(port).resolve_register(EAX, FUNC + 15)
    assert isinstance(failed, Unknown) and failed.reason is UnknownReason.BUDGET_EXCEEDED


def test_incomplete_frame_cannot_use_delta_across_realignment(port, monkeypatch):
    code = [
        store(FUNC, ESP, 0, 5),
        insn(FUNC + 4, "and", 3, [reg(0, ESP), imm(1, 0xFFFFFFF0)], read=(True, True)),
        insn(FUNC + 7, "mov", 2, [reg(0, EAX), mem_phrase(1, ESP)]),
        insn(FUNC + 9, "nop", 1, []),
    ]
    port.add_instructions(code)
    linear_block(port)
    set_deltas(port, {instr.ea: 0 for instr in code})
    decode = port.decode_at
    monkeypatch.setattr(port, "decode_at", lambda ea: None if ea == FUNC + 9 else decode(ea))
    failed = make_resolver(port).resolve_register(EAX, FUNC + 9)
    assert isinstance(failed, Unknown) and failed.reason is UnknownReason.ADAPTER_ERROR


def test_incomplete_frame_still_allows_fixed_addresses(port, monkeypatch):
    port.set_memory(0x404000, (7).to_bytes(4, "little"))
    port.add_instructions([
        insn(FUNC, "mov", 5, [reg(0, ESI), imm(1, 0x404000)]),
        insn(FUNC + 5, "mov", 2, [reg(0, EAX), mem_phrase(1, ESI)]),
    ])
    linear_block(port)
    monkeypatch.setattr("idanalysister.core.stack_positions._MAX_INSTRUCTIONS", 1)
    assert make_resolver(port).resolve_register(EAX, FUNC + 7) == MemoryRef(0x404000, Concrete(7))


def test_push_may_hit_what_a_pointer_of_unknown_position_names(port):
    # esi is one of two stack addresses. Whether `push` lands on [esi-4]
    # depends on which.
    port.add_instructions(
        [
            insn(0x401000, "lea", 4, [reg(0, ESI), mem_displ(1, ESP, 0)]),
            insn(0x401004, "jz", 4, [mem_direct(0, 0x40100C)], written=(False,)),
            insn(0x401008, "lea", 4, [reg(0, ESI), mem_displ(1, ESP, -0x20)]),
            store(0x40100C, ESI, -4, 5),
            push(0x401010, imm(0, 7)),
            insn(0x401015, "nop", 1, []),
        ]
    )
    cfg = blocks((FUNC, 0x401008, 0x401008, 0x40100C), (0x401008, 0x40100C, 0x40100C), (0x40100C, END))
    port.set_function(FUNC, END, blocks=cfg)
    set_deltas(port, {**dict.fromkeys((FUNC, 0x401004, 0x401008, 0x40100C, 0x401010), 0), 0x401015: -4})
    resolver = make_resolver(port)
    assert resolver.resolve_memory(ESI, -4, 0x401010, 4).value == 5
    after = resolver.resolve_memory(ESI, -4, 0x401015, 4)
    assert isinstance(after, Unknown) and "alias" in after.detail


def test_pointer_set_far_away_still_points_where_it_points(port):
    ea = 0x401000
    port.add_instruction(insn(ea, "mov", 5, [reg(0, ESI), imm(1, 0x404000)]))
    for ea in range(0x401005, 0x401005 + 100):
        port.add_instruction(insn(ea, "nop", 1, []))
    direct = insn(0x401069, "mov", 10, [mem_direct(0, 0x404000), imm(1, 5)])
    port.add_instructions([direct, store(0x401073, ESI, 0, 7)])
    linear_block(port)
    assert make_resolver(port).resolve_memory(None, 0x404000, 0x401077, 4).value == 7
    # Short of the steps to find that out, it might point anywhere.
    result = make_resolver(port, max_steps=50).resolve_memory(None, 0x404000, 0x401077, 4)
    assert isinstance(result, Unknown) and result.reason is UnknownReason.BUDGET_EXCEEDED


def test_unresolved_base_due_to_budget_cannot_skip_a_newer_direct_store(port):
    port.add_instruction(insn(FUNC, "mov", 5, [reg(0, ESI), imm(1, 0x404000)]))
    for ea in range(0x401005, 0x401010):
        port.add_instruction(insn(ea, "nop", 1, []))
    port.add_instruction(store(0x401010, ESI, 0, 5))
    port.add_instruction(insn(0x401014, "mov", 10, [mem_direct(0, 0x404000), imm(1, 7)]))
    linear_block(port)
    assert make_resolver(port).resolve_memory(ESI, 0, 0x40101E, 4) == Concrete(7)
    result = make_resolver(port, max_steps=5).resolve_memory(ESI, 0, 0x40101E, 4)
    assert isinstance(result, Unknown) and result.reason is UnknownReason.BUDGET_EXCEEDED


# -- arguments made of, or found by, more than one write -----------------------------------------
def argument(port, *writes, pointer_size=4):
    resolver = framed(port, *writes, insn(0x401030, "call", 5, CALL, written=(False,)), deltas={0x401030: -0x24})
    return resolver.resolve_argument_slot(0, 0x401030, pointer_size)


def test_argument_written_in_two_halves(port):
    halves = store(0x401006, ESP, 2, 0x2222, size=2), store(0x40100A, ESP, 0, 0x1111, size=2)
    assert argument(port, *halves).value == 0x22221111


def test_narrow_argument_halves_are_joined_at_the_written_width(port64):
    port64.add_instructions([store(FUNC, ESP, 2, 0x2222, size=2), store(0x401004, ESP, 0, 0x1111, size=2)])
    linear_block(port64)
    set_deltas(port64, {FUNC: 0, 0x401004: 0, 0x401008: 0})
    resolver = make_resolver(port64)
    assert resolver.resolve_argument_slot(0, 0x401008, 4) == Concrete(0x22221111)
    assert resolver.resolve_argument_slot(0, 0x401008, 4, allow_padding=False) == Concrete(0x22221111)


def test_possible_overwrite_between_argument_halves_does_not_resurrect_the_older_half(port):
    result = argument(
        port,
        store(0x401006, ESP, 2, 0x2222, size=2),
        insn(0x40100A, "mov", 4, [mem_index(0, ESP, ECX, scale=2, size=2), reg(1, EAX, size=2)]),
        store(0x40100E, ESP, 0, 0x1111, size=2),
    )
    assert isinstance(result, Unknown) and "alias" in result.detail


def test_argument_whose_upper_half_was_written_last_is_not_the_older_whole(port):
    whole, upper = store(0x401006, ESP, 0, 0x1111), store(0x40100A, ESP, 2, 0x2222, size=2)
    assert isinstance(argument(port, whole, upper), Unknown)


def test_argument_written_in_halves_of_which_one_is_unknown(port):
    load = insn(0x401006, "mov", 4, [mem_displ(0, ESP, 2, size=2), reg(1, EBX, 2)])
    assert isinstance(argument(port, load, store(0x40100A, ESP, 0, 0x1111, size=2)), Unknown)


def test_bytes_written_for_an_earlier_call_are_padding(port):
    value = argument(
        port,
        store(0x401006, ESP, 0, 0x22221111),
        insn(0x40100A, "call", 5, CALL, written=(False,)),
        store(0x401010, ESP, 0, 3, size=2),
    )
    assert value.value == 3


def test_pushed_argument_overwritten_before_the_call(port):
    resolver = framed(
        port,
        insn(0x401006, "mov", 2, [reg(0, EBX), reg(1, ESP)]),
        push(0x401008, imm(0, 5)),
        store(0x40100D, EBX, -4, 7),
        insn(0x401011, "call", 5, CALL, written=(False,)),
        deltas=dict.fromkeys((0x40100D, 0x401011, 0x401016), -0x28),
    )
    assert resolver.resolve_pushed_argument(0, 0x401011).value == 7


def test_argument_pushed_before_a_nested_call(port):
    # g(f(2), 1)
    resolver = framed(
        port,
        push(0x401006, imm(0, 1)),
        push(0x40100B, imm(0, 2)),
        insn(0x401010, "call", 5, CALL, written=(False,)),
        insn(0x401015, "add", 3, [reg(0, ESP), imm(1, 4)], read=(True, True)),
        push(0x401018, reg(0, EAX), size=1),
        insn(0x401019, "call", 5, CALL, written=(False,)),
        deltas={
            0x40100B: -0x28,
            0x401010: -0x2C,
            0x401015: -0x2C,
            0x401018: -0x28,
            0x401019: -0x2C,
            0x40101E: -0x2C,
        },
    )
    assert resolver.resolve_pushed_argument(0, 0x401019) == Symbolic("ret(0x401010)")
    assert resolver.resolve_pushed_argument(1, 0x401019).value == 1
