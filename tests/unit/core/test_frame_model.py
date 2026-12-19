"""What the frame pointer holds, and which locals a callee can reach."""

from idanalysister.core.cfg_model import build_cfg
from idanalysister.core.frame_model import FRAME, STACK, FrameModel
from idanalysister.core.insn_cache import InstructionCache
from idanalysister.core.stack_positions import StackRange
from idanalysister.locators.base import default_registry

from ..conftest import EAX, EBP, EBX, ECX, ESI, ESP, blocks, imm, insn, mem_direct, mem_displ, mem_index, reg

F = 0x401000


def frame_of(port, instructions, cfg=None, deltas=None):
    port.add_instructions(instructions)
    port.set_function(F, 0x401100, blocks=cfg or blocks((F, 0x401100)))
    for ea, delta in (deltas or {}).items():
        port.set_sp_delta(F, ea, delta)
    return FrameModel(port, InstructionCache(port), default_registry(), build_cfg(port, F), F)


def prologue():
    """push ebp; mov ebp, esp; sub esp, 20h"""
    return (
        [
            insn(0x401000, "push", 1, [reg(0, EBP)], written=(False,), implicit_reg_writes=(ESP,)),
            insn(0x401001, "mov", 2, [reg(0, EBP), reg(1, ESP)]),
            insn(0x401003, "sub", 3, [reg(0, ESP), imm(1, 0x20)], read=(True, True)),
        ],
        {0x401000: 0, 0x401001: -4, 0x401003: -4, 0x401006: -0x24, 0x401010: -0x24, 0x401020: -0x24},
    )


def test_frame_and_stack_pointer_offsets_name_the_same_cell(port):
    code, deltas = prologue()
    frame = frame_of(port, code, deltas=deltas)
    assert frame.locate(EBP, -8, 0x401010) == frame.locate(ESP, 0x18, 0x401010) == (STACK, -12)


def test_frame_pointer_is_not_assumed_before_it_is_set_up(port):
    code, deltas = prologue()
    frame = frame_of(port, code, deltas=deltas)
    assert frame.locate(EBP, -8, 0x401001) == (FRAME, -8)
    assert frame.locate(EBP, -8, 0x401003) == (STACK, -12)


def test_frame_pointer_used_as_a_general_register(port):
    code, deltas = prologue()
    code.append(insn(0x401010, "mov", 5, [reg(0, EBP), imm(1, 0x404000)]))
    frame = frame_of(port, code, deltas=deltas)
    assert frame.locate(EBP, 4, 0x401020) == (FRAME, 4)


def test_frame_pointer_must_agree_on_all_paths(port):
    code, deltas = prologue()
    code += [
        insn(0x401006, "jz", 2, [mem_direct(0, 0x401020)], written=(False,)),
        insn(0x401008, "mov", 5, [reg(0, EBP), imm(1, 0x404000)]),
        insn(0x401020, "nop", 1, []),
    ]
    cfg = blocks((F, 0x401008, 0x401008, 0x401020), (0x401008, 0x401020, 0x401020), (0x401020, 0x401100))
    frame = frame_of(port, code, cfg, deltas)
    assert frame.locate(EBP, 0, 0x401008) == (STACK, -4)
    assert frame.locate(EBP, 0, 0x401020) == (FRAME, 0)
    assert frame.frame_pointer_may_point_into_stack(0x401020)


def test_realigned_stack_pointer_is_below_the_frame_but_not_at_a_known_distance(port):
    code, deltas = prologue()
    # `and esp, -16` moves the stack pointer by an unknown amount, and
    # IDA's stack delta does not change.
    code.append(insn(0x401006, "and", 3, [reg(0, ESP), imm(1, 0xFFFFFFF0)], read=(True, True)))
    deltas[0x401009] = -0x24
    frame = frame_of(port, code, deltas=deltas)
    assert frame.locate(EBP, -8, 0x401010) == (STACK, -12)
    space, offset = frame.locate(ESP, 0, 0x401010)
    assert space != STACK
    local = StackRange(STACK, -12, -8)
    assert frame.may_overlap(StackRange(space, offset, offset + 0x24), local)
    assert not frame.may_overlap(StackRange(space, offset - 4, offset), local), "what is pushed from here on"


def exposed(frame, disp, ea=0x401020):
    space, low = frame.locate(EBP, disp, 0x401010)
    return frame.may_be_written_through_pointer(space, low, low + 4, ea)


def test_pointer_to_an_untyped_local_reaches_everything_above_it(port):
    code, deltas = prologue()
    code.append(insn(0x401010, "lea", 3, [reg(0, EAX), mem_displ(1, EBP, -0x10)]))
    frame = frame_of(port, code, deltas=deltas)
    assert exposed(frame, -0x10) and exposed(frame, -0xC)
    assert not exposed(frame, -0x14)
    assert not exposed(frame, -0x10, ea=0x401006), "the address has not been taken yet"


def test_pointer_to_a_typed_local_reaches_that_local_only(port):
    code, deltas = prologue()
    code.append(insn(0x401010, "lea", 3, [reg(0, EAX), mem_displ(1, EBP, -0x10)]))
    port.declare_stack_variable(F, -0x14, -0x10)  # [ebp-10h], relative to the entry stack pointer
    frame = frame_of(port, code, deltas=deltas)
    assert exposed(frame, -0x10)
    assert not exposed(frame, -0xC)


def test_copy_of_the_stack_pointer_is_a_pointer_to_the_lowest_local(port):
    code, deltas = prologue()
    code.append(insn(0x401010, "mov", 2, [reg(0, EBX), reg(1, ESP)]))
    frame = frame_of(port, code, deltas=deltas)
    assert exposed(frame, -0x20) and exposed(frame, -8)


def test_stack_check_of_debug_builds_is_not_a_pointer(port):
    code, deltas = prologue()
    code += [
        insn(0x401010, "mov", 2, [reg(0, ESI), reg(1, ESP)]),
        insn(0x401018, "cmp", 2, [reg(0, ESI), reg(1, ESP)], written=(False, False)),
    ]
    frame = frame_of(port, code, deltas=deltas)
    assert not exposed(frame, -0x20)


def test_frame_pointer_passed_on_as_a_pointer(port):
    # With the frame pointer omitted, compilers use ebp like any other
    # register: `lea ebp, [esp+10h]` ... `push ebp`.
    code = [
        insn(0x401000, "sub", 3, [reg(0, ESP), imm(1, 0x20)], read=(True, True)),
        insn(0x401003, "lea", 4, [reg(0, EBP), mem_displ(1, ESP, 0x10)]),
        insn(0x401010, "push", 1, [reg(0, EBP)], written=(False,), implicit_reg_writes=(ESP,)),
    ]
    frame = frame_of(port, code, deltas={0x401000: 0, 0x401003: -0x20, 0x401010: -0x20})
    assert frame.may_be_written_through_pointer(STACK, -0xC, -8, 0x401020)
    assert not frame.may_be_written_through_pointer(STACK, -0x18, -0x14, 0x401020)


def test_saving_the_callers_frame_pointer_exposes_nothing(port):
    code, deltas = prologue()
    assert not exposed(frame_of(port, code, deltas=deltas), -8)


def test_comparison_with_the_stack_pointer_excuses_only_the_compared_copy(port):
    # What gcc's -fstack-clash-protection emits: the probe loop ends with
    # `cmp esp, eax`. The same register carries pointers to locals elsewhere.
    code, deltas = prologue()
    code += [
        insn(0x401010, "lea", 3, [reg(0, EAX), mem_displ(1, EBP, -0x10)]),
        insn(0x401013, "push", 1, [reg(0, EAX)], written=(False,), implicit_reg_writes=(ESP,)),
        insn(0x401018, "mov", 2, [reg(0, EAX), reg(1, ESP)]),
        insn(0x40101A, "cmp", 2, [reg(0, ESP), reg(1, EAX)], written=(False, False)),
        insn(0x401020, "mov", 5, [reg(0, EAX), imm(1, 0)]),
    ]
    frame = frame_of(port, code, deltas=deltas)
    assert exposed(frame, -0x10)
    assert not exposed(frame, -0x14)


def test_indexed_lea_hands_out_the_whole_frame(port):
    # `[ebp+ecx*4-10h]` is an element of whatever array is around there, not
    # of the variable that happens to be declared at -10h.
    code, deltas = prologue()
    code.append(insn(0x401010, "lea", 4, [reg(0, EAX), mem_index(1, EBP, ECX, disp=-0x10)]))
    port.declare_stack_variable(F, -0x14, -0x10)
    frame = frame_of(port, code, deltas=deltas)
    assert exposed(frame, -0x10) and exposed(frame, -0xC) and exposed(frame, -0x20)


def test_adjusting_a_pointer_exposes_the_new_local(port):
    code, deltas = prologue()
    code += [
        insn(0x401010, "lea", 3, [reg(0, EAX), mem_displ(1, EBP, -8)]),
        insn(0x401013, "sub", 3, [reg(0, EAX), imm(1, 8)], read=(True, True)),
        insn(0x401016, "push", 1, [reg(0, EAX)], written=(False,)),
    ]
    port.declare_stack_variable(F, -0x14, -0x10)
    frame = frame_of(port, code, deltas=deltas)
    assert not exposed(frame, -0x10, ea=0x401013)
    assert exposed(frame, -0x10)
    assert not exposed(frame, -0x14)


def test_indexed_lea_finds_stack_pointer_in_either_term(port):
    code, deltas = prologue()
    code += [
        insn(0x401010, "lea", 3, [reg(0, ESI), mem_displ(1, EBP, -8)]),
        insn(0x401013, "lea", 3, [reg(0, EAX), mem_index(1, ECX, ESI, scale=1)]),
    ]
    frame = frame_of(port, code, deltas=deltas)
    assert exposed(frame, -0x20)


def test_copy_of_a_restored_frame_pointer_may_point_to_any_local(port):
    code, deltas = prologue()
    code += [
        insn(0x401006, "pusha", 1, [], implicit_reg_writes=(ESP,)),
        insn(0x401007, "popa", 1, [], implicit_reg_writes=(EAX, ECX, EBX, ESI, ESP, EBP)),
        insn(0x401010, "xchg", 2, [reg(0, EBP), reg(1, EAX)], written=(True, True), read=(True, True)),
    ]
    deltas |= {0x401007: -0x44, 0x401008: -0x24}
    frame = frame_of(port, code, deltas=deltas)
    assert frame.may_be_written_through_pointer(STACK, -12, -8, 0x401020)
    assert not frame.may_be_written_through_pointer(STACK, -12, -8, 0x401006)
