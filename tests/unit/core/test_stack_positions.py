"""Where each register points into the stack, followed through a function."""

from idanalysister.core.cfg_model import build_cfg
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.ida_types import BasicBlockInfo
from idanalysister.core.insn_cache import InstructionCache
from idanalysister.core.stack_positions import STACK, StackAddress, StackPositions, StackRange
from idanalysister.locators.base import default_registry

from ..conftest import (
    EAX,
    EBP,
    EBX,
    ECX,
    EDX,
    ESI,
    ESP,
    blocks,
    imm,
    insn,
    mem_direct,
    mem_displ,
    mem_index,
    reg,
)

F = 0x401000
END = 0x401100
ALL = (EAX, ECX, EDX, EBX, ESP, EBP, ESI, 7)


def positions(port, instructions, deltas, cfg=None):
    port.add_instructions(instructions)
    port.set_function(F, END, blocks=cfg or blocks((F, END)))
    for ea, delta in deltas.items():
        port.set_sp_delta(F, ea, delta)
    return StackPositions(port, InstructionCache(port), default_registry(), build_cfg(port, F), F)


def lea(ea, destination, base, disp):
    return insn(ea, "lea", 4, [reg(0, destination), mem_displ(1, base, disp)])


def at(offset):
    return StackAddress(STACK, offset)


# -- ordinary registers ---------------------------------------------------------------------
def test_address_survives_copies_and_constant_arithmetic(port):
    stack = positions(
        port,
        [
            lea(0x401000, ESI, ESP, -0x20),
            insn(0x401004, "mov", 2, [reg(0, EBX), reg(1, ESI)]),
            insn(0x401006, "add", 3, [reg(0, EBX), imm(1, 8)], read=(True, True)),
            insn(0x401009, "sub", 3, [reg(0, EBX), imm(1, 4)], read=(True, True)),
        ],
        {0x401000: 0},
    )
    assert stack.address_in(ESI, 0x401000) is None
    assert stack.address_in(ESI, 0x401004) == at(-0x20)
    assert stack.address_in(EBX, 0x401009) == at(-0x18)
    assert stack.address_in(EBX, 0x40100C) == at(-0x1C)


def test_address_with_a_runtime_index_or_a_narrow_copy_is_not_one(port):
    stack = positions(
        port,
        [
            insn(0x401000, "lea", 4, [reg(0, ESI), mem_index(1, ESP, ECX)]),
            insn(0x401004, "mov", 3, [reg(0, EBX, 2), reg(1, ESP, 2)]),
        ],
        {0x401000: 0, 0x401004: 0},
    )
    assert stack.address_in(ESI, 0x401004) is None
    assert stack.address_in(EBX, 0x401007) is None


def test_overwritten_address_has_no_part_in_the_new_one(port):
    # esi may point anywhere in the stack; after `mov esi, esp` it doesn't.
    code = [
        insn(0x401000, "jz", 4, [mem_direct(0, 0x401008)], written=(False,)),
        lea(0x401004, ESI, ESP, -8),
        insn(0x401008, "mov", 2, [reg(0, ESI), reg(1, ESP)]),
    ]
    cfg = blocks((F, 0x401004, 0x401004, 0x401008), (0x401004, 0x401008, 0x401008), (0x401008, END))
    stack = positions(port, code, {F: 0, 0x401004: 0, 0x401008: 0}, cfg)
    assert stack.address_in(ESI, 0x401008).is_anywhere
    assert stack.address_in(ESI, 0x40100A) == at(0)


def test_call_leaves_addresses_in_preserved_registers_only(port):
    stack = positions(
        port,
        [
            lea(0x401000, ESI, ESP, -8),
            lea(0x401004, EDX, ESP, -8),
            insn(0x401008, "call", 5, [mem_direct(0, 0x402000)], written=(False,)),
        ],
        {0x401000: 0, 0x401004: 0},
    )
    assert stack.address_in(ESI, 0x40100D) == at(-8)
    assert stack.address_in(EDX, 0x401008) == at(-8)
    assert stack.address_in(EDX, 0x40100D) is None


def test_zeroing_a_stack_pointer_copy_forgets_its_address(port):
    code = [
        lea(F, ESI, ESP, -8),
        insn(F + 4, "sub", 2, [reg(0, ESI), reg(1, ESI)], read=(True, True)),
    ]
    stack = positions(port, code, {F: 0})
    assert stack.address_in(ESI, F + 4) == at(-8)
    assert stack.address_in(ESI, F + 6) is None


# -- the frame pointer ----------------------------------------------------------------------
def test_enter_and_leave(port):
    stack = positions(
        port,
        [
            insn(
                0x401000,
                "enter",
                4,
                [imm(0, 0x20), imm(1, 0)],
                written=(False, False),
                implicit_reg_writes=(ESP, EBP),
            ),
            insn(0x401004, "leave", 1, [], implicit_reg_writes=(ESP, EBP)),
            insn(0x401005, "nop", 1, []),
        ],
        {0x401000: 0, 0x401004: -0x24, 0x401005: 0},
    )
    assert stack.address_in(EBP, 0x401004) == at(-4)
    assert stack.address_in(ESP, 0x401004) == at(-0x24)
    assert stack.address_in(ESP, 0x401005) == at(0)


def test_restored_frame_pointer_may_be_the_one_saved_earlier(port):
    code = [
        lea(0x401000, EBP, ESP, -8),
        insn(0x401004, "pusha", 1, [], implicit_reg_writes=(ESP,)),
        insn(0x401005, "mov", 5, [reg(0, EBP), imm(1, 0x404000)]),
        insn(0x40100A, "popa", 1, [], implicit_reg_writes=ALL),
        lea(0x40100B, ESI, EBP, -4),
    ]
    deltas = {0x401000: 0, 0x401004: 0, 0x401005: -0x20, 0x40100A: -0x20, 0x40100B: 0}
    stack = positions(port, code, deltas)
    assert stack.address_in(EBP, 0x40100A) is None
    assert stack.address_in(EBP, 0x40100B).is_anywhere
    assert stack.address_in(ESI, 0x40100F).is_anywhere


def classic_frame_with_an_unreachable_block(port, *extra):
    """The flow chart has no edge to 0x401020, as for an exception handler."""
    code = [
        insn(0x401000, "push", 1, [reg(0, EBP)], written=(False,), implicit_reg_writes=(ESP,)),
        insn(0x401001, "mov", 2, [reg(0, EBP), reg(1, ESP)]),
        insn(0x401020, "nop", 1, []),
        *extra,
    ]
    cfg = blocks((F, 0x401020), (0x401020, END))
    return positions(port, code, {0x401000: 0, 0x401001: -4, 0x401003: -4, 0x401020: -4}, cfg)


def test_classic_frame_pointer_is_known_in_blocks_without_predecessors(port):
    assert classic_frame_with_an_unreachable_block(port).address_in(EBP, 0x401020) == at(-4)


def test_frame_pointer_set_twice_is_not_known_there(port):
    again = insn(0x401010, "mov", 5, [reg(0, EBP), imm(1, 0x404000)])
    assert classic_frame_with_an_unreachable_block(port, again).address_in(EBP, 0x401020) is None


# -- the stack pointer ------------------------------------------------------------------------
def allocation(mnem, *operands):
    return insn(0x401004, mnem, 4, [reg(0, ESP), *operands], read=(True, True))


def test_unpredictable_stack_pointer_gets_a_space_below_the_old_one(port):
    for instr in (allocation("sub", reg(1, EAX)), allocation("and", imm(1, 0xFFFFFFF0))):
        deltas = {0x401000: 0, 0x401004: -0x20, 0x401008: -0x20}
        stack = positions(port, [instr], deltas)
        new = stack.address_in(ESP, 0x401008)
        assert stack.address_in(ESP, 0x401004) == at(-0x20)
        assert new.space != STACK
        assert stack.highest_stack_offset(new) == -0x20
        above, below = StackRange(STACK, -0x20, 0), StackRange(new.space, new.offset - 4, new.offset)
        assert not stack.may_overlap(above, below) and not stack.may_overlap(below, above)
        assert stack.may_overlap(above, below._replace(high=new.offset + 4))


def test_allocation_whose_size_ida_has_worked_out(port):
    stack = positions(port, [allocation("sub", reg(1, EAX))], {0x401000: 0, 0x401004: 0, 0x401008: -0x1000})
    assert stack.address_in(ESP, 0x401008) == at(-0x1000)


def test_added_register_gives_no_bound(port):
    stack = positions(port, [allocation("add", reg(1, EAX))], {0x401000: 0, 0x401004: -0x20, 0x401008: -0x20})
    new = stack.address_in(ESP, 0x401008)
    assert stack.highest_stack_offset(new) is None
    assert stack.may_overlap(StackRange(new.space, -0x100, -0xF0), StackRange(STACK, -8, -4))


def test_paths_with_different_depths_meet_in_a_space_bounded_by_both(port):
    # if (x) { alloca(n); } ... and a loop around it
    code = [
        insn(0x401000, "jz", 4, [mem_direct(0, 0x401008)], written=(False,)),
        allocation("sub", reg(1, EAX)),
        insn(0x401008, "jnz", 4, [mem_direct(0, 0x401000)], written=(False,)),
    ]
    cfg = blocks((F, 0x401004, 0x401004, 0x401008), (0x401004, 0x401008, 0x401008), (0x401008, END, F))
    stack = positions(port, code, dict.fromkeys((F, 0x401004, 0x401008, 0x40100C), 0), cfg)
    meeting = stack.address_in(ESP, 0x40100C)
    assert meeting.space != STACK
    assert stack.highest_stack_offset(meeting) == 0
    assert stack.restarts(meeting.space), "the loop runs through it again"


def test_loop_that_raises_the_stack_pointer_has_no_bound(port):
    # Each round leaves the stack pointer 4 higher, by IDA's own count.
    code = [
        insn(0x401000, "nop", 4, []),
        insn(0x401004, "nop", 4, []),
        insn(0x401008, "jmp", 4, [mem_direct(0, 0x401004)], written=(False,)),
    ]
    cfg = blocks((F, 0x401004, 0x401004), (0x401004, END, 0x401004))
    stack = positions(port, code, {F: -0x20, 0x401004: -0x20, 0x401008: -0x1C}, cfg)
    meeting = stack.address_in(ESP, 0x401004)
    assert meeting.space != STACK
    assert stack.highest_stack_offset(meeting) is None


def test_block_without_instructions_is_harmless(port):
    # IDA makes one for a jump out of the function, and several stack depths
    # can meet there.
    code = [
        insn(0x401000, "jz", 4, [mem_direct(0, 0x402000)], written=(False,)),
        allocation("sub", reg(1, EAX)),
    ]
    cfg = blocks((F, 0x401004, 0x401004, 0x402000), (0x401004, 0x401008, 0x402000), (0x402000, 0x402000))
    stack = positions(port, code, dict.fromkeys((F, 0x401004, 0x401008), 0), cfg)
    assert stack.address_in(ESP, 0x401004) == at(0)
    assert stack.complete


def test_function_too_long_to_follow(port, monkeypatch):
    monkeypatch.setattr("idanalysister.core.stack_positions._MAX_INSTRUCTIONS", 1)
    stack = positions(port, [lea(0x401000, ESI, ESP, -8), insn(0x401004, "nop", 1, [])], {0x401000: 0, 0x401004: 0})
    assert not stack.complete
    assert stack.address_in(ESI, 0x401004) is None
    assert stack.address_in(ESP, 0x401004) == at(0)


def test_decode_failure_discards_stale_stack_addresses(port, monkeypatch):
    decode = port.decode_at
    monkeypatch.setattr(port, "decode_at", lambda ea: None if ea == F + 4 else decode(ea))
    code = [lea(F, ESI, ESP, -8), insn(F + 4, "mov", 5, [reg(0, ESI), imm(1, 0)])]
    stack = positions(port, code, {F: 0, F + 4: 0})
    assert not stack.complete
    assert stack.address_in(ESI, F + 9) is None


def test_inconsistent_predecessors_do_not_crash_the_stack_scan(port):
    cfg = (
        BasicBlockInfo(F, F + 1, (F + 1,), ()),
        BasicBlockInfo(F + 1, F + 2, (F + 1,), (F + 1,)),
    )
    stack = positions(port, [insn(F, "nop", 1, [])], {F: 0}, cfg)
    assert stack.failure_reason is UnknownReason.INDIRECT_CONTROL_FLOW
