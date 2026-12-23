"""x86 facts that only few instructions have.

`Instruction` and `Operand` are exported, and their fields are frozen by the
v2 API contract. They answer the default for every name below, so the engines
can ask any instruction, and the adapter uses these classes where the answer
is something else.
"""

from __future__ import annotations

from dataclasses import dataclass

from idanalysister.core.insn_model import Instruction, Operand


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
