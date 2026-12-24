"""x86 facts that only few instructions have.

`Instruction` and `Operand` are exported, and their fields are frozen by the
v2 API contract. They answer the default for every name below, so the engines
can ask any instruction, and the adapter uses these classes where the answer
is something else.
"""

from __future__ import annotations

from dataclasses import dataclass

from idanalysister.core.architecture import architecture_name
from idanalysister.core.insn_model import Instruction, Operand, OperandKind


@dataclass(frozen=True)
class X86Operand(Operand):
    #: Bytes of the address that count, if a prefix made that fewer than a
    #: pointer has (`[ecx+4]` in 64-bit code); 0 otherwise. The rest of the
    #: base register is ignored, so the operand names no known cell.
    address_size: int = 0


@dataclass(frozen=True)
class X86Instruction(Instruction):
    #: Registers this call is known to leave with a certain value, as
    #: `(register, value)`: `call __x86.get_pc_thunk.bx` puts the address of
    #: the next instruction in ebx.
    call_results: tuple[tuple[int, int], ...] = ()
    #: Whether this passes control to code that may write through pointers
    #: it was given, without being a `call`: `syscall`, `int 80h`.
    enters_kernel: bool = False
    #: Whether this call moves the stack pointer by an amount that IDA's
    #: stack deltas don't show (`call __alloca_probe`).
    moves_stack_pointer: bool = False
    #: For a direct call into the middle of the function it is in (an
    #: exception handler): the address it goes to.
    local_call_target: int | None = None


def only_pushes_its_address(instr: Instruction) -> bool:
    """`call $+5`: goes on with the next instruction. Nothing changes but
    the stack."""
    return instr.local_call_target is not None and instr.local_call_target == instr.next_ea


def runs_part_of_own_function(instr: Instruction) -> bool:
    """A call into the middle of the function it is in, such as to a
    `__finally` handler: that code shares every local and register."""
    return instr.local_call_target is not None and instr.local_call_target != instr.next_ea


class LeafLimit(Exception):
    """A leaf proof ran out of instructions in the enclosing walk."""


def constant_leaf_writes(port, cache, call: Instruction, *, step=None) -> frozenset[int] | None:
    """Recognize a local, auditable integer constant leaf, never infer purity from an ABI.

    Compilers can schedule setup of volatile arguments before a call to a
    known leaf. Inspect only contiguous, straight-line immediate MOVs through
    an ordinary near RET. Return None on any incomplete proof.
    """
    dest = call.operand(0)
    if (not call.is_call or call.local_call_target is not None or call.moves_stack_pointer
            or call.call_results or not dest or dest.kind is not OperandKind.NEAR
            or type(dest.addr) is not int or architecture_name(port) not in ("x86", "x86_64")):
        return None
    start = ea = dest.addr
    if port.get_func_start(ea) != ea or port.get_func_start(call.ea) == ea:
        return None
    blocks = port.get_flowchart_blocks(ea)
    if len(blocks) != 1 or blocks[0].start_ea != ea or blocks[0].succ_starts or blocks[0].pred_starts:
        return None
    def parents(instruction):
        for reg in instruction.implicit_reg_writes:
            view = port.register_view(reg, 0)
            yield view.parent if view is not None else reg

    writes = set(parents(call))
    sp = port.stack_pointer_reg()
    for _ in range(9):
        if step is not None and step() is False:
            raise LeafLimit
        if not port.is_instruction_head(ea) or port.get_func_start(ea) != start:
            return None
        insn = cache.get(ea)
        if (not insn or insn.ea != ea or insn.size <= 0 or insn.is_repeated or insn.enters_kernel
                or insn.next_ea > blocks[0].end_ea):
            return None
        hidden = set(parents(insn))
        writes.update(hidden)
        if insn.mnem in ("ret", "retn") and not insn.operands and insn.next_ea == blocks[0].end_ea:
            return frozenset(writes) if ea > start else None
        if (insn.mnem != "mov" or insn.is_control_transfer or len(insn.operands) != 2
                or insn.may_write_other_memory or insn.is_written(1)):
            return None
        dst, src = insn.operands
        if (dst.kind is not OperandKind.REG or dst.reg is None or src.kind is not OperandKind.IMMEDIATE
                or dst.dtype_size not in (1, 2, 4, 8) or not insn.is_written(0)):
            return None
        view = port.register_view(dst.reg, dst.dtype_size)
        if not view or view.parent == sp or sp in hidden:
            return None
        writes.add(view.parent)
        ea = insn.next_ea
    return None
