"""Finite x86 initialization/copy loops within an explicitly requested object."""

from __future__ import annotations

from idanalysister.core.architecture import architecture_name
from idanalysister.core.bitslice import int_of
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.insn_model import OperandKind
from idanalysister.locators._common import immediate_bits
from idanalysister.memory.store import Stop


class Infeasible(Exception):
    """A known zero-count guard excludes this structural route."""


def _unknown(message):
    return Stop(message, UnknownReason.LOOP_NON_CONVERGENT)


def _test(state, insn):
    reg, rhs = insn.operand(0), insn.operand(1)
    if not reg or reg.kind is not OperandKind.REG or reg.dtype_size not in (1, 2, 4, 8) or not rhs:
        return None
    if insn.mnem == "test" and rhs.kind is OperandKind.REG and rhs.reg == reg.reg and rhs.dtype_size == reg.dtype_size:
        return reg, 0
    if (insn.mnem == "cmp" and rhs.kind is OperandKind.IMMEDIATE and type(rhs.imm_value) is int
            and rhs.dtype_size in (1, 2, 4, 8) and rhs.dtype_size <= reg.dtype_size):
        return reg, immediate_bits(rhs, reg.dtype_size)
    return None


def guard(state, previous, jump, following):
    if (previous is None or jump.mnem not in ("jz", "je", "jnz", "jne")
            or previous.next_ea != jump.ea or architecture_name(state.port) not in ("x86", "x86_64")):
        return
    test = _test(state, previous)
    dest = jump.operand(0)
    if test is None or not dest or dest.kind is not OperandKind.NEAR or dest.addr in (None, jump.next_ea):
        return
    reg, expected = test
    value = int_of(state.regs.get_register(reg.reg, reg.dtype_size))
    if type(value) is int and ((value == expected) == (jump.mnem in ("jz", "je"))) != (dest.addr == following):
        raise Infeasible


def repeat(state, block, following):
    """Accept only a sole back edge, a fixed counter step, and proven byte addresses."""
    budget = state.store.budget
    code = []
    for insn in state.ex.cache.iter_range(block.start_ea, block.end_ea):
        budget.tick()
        if (not insn or insn.is_repeated or insn.may_write_other_memory or insn.enters_kernel
                or len(code) >= 64 or insn.implicit_reg_writes):
            raise _unknown("unsupported loop instruction")
        code.append(insn)
    if (architecture_name(state.port) not in ("x86", "x86_64") or len(code) < 3
            or code[0].ea != block.start_ea or any(a.next_ea != b.ea for a, b in zip(code, code[1:]))
            or code[-1].next_ea != block.end_ea or code[-1].next_ea != following
            or set(block.succ_starts) != {block.start_ea, following}
            or code[-1].mnem not in ("jnz", "jne") or not code[-1].operand(0)
            or code[-1].operand(0).kind is not OperandKind.NEAR or code[-1].operand(0).addr != block.start_ea):
        raise _unknown("expected a complete counted loop")
    comparison = _test(state, code[-2])
    if comparison is not None:
        counter, limit = comparison
        body = code[:-2]
    else:
        counter, limit = code[-2].operand(0), 0
        body = code[:-1]
    if (not counter or counter.kind is not OperandKind.REG or counter.dtype_size not in (1, 2, 4, 8)
            or counter.reg is None):
        raise _unknown("unavailable loop counter")
    word = state.port.register_view(counter.reg, counter.dtype_size)
    if word is None or word.parent == state.sp or word.bit_offset:
        raise _unknown("unsupported loop counter")
    start = int_of(state.regs.get_register(counter.reg, counter.dtype_size))
    step = None
    for op in body:
        dst, src = op.operand(0), op.operand(1)
        if (op.is_control_transfer or op.mnem not in ("mov", "movzx", "inc", "dec", "add", "sub", "nop")
                or op.mnem != "nop" and (not dst or not op.is_written(0) or op.is_written(1))):
            raise _unknown("unsupported loop operation")
        if op.mnem == "nop":
            continue
        if dst.kind is OperandKind.REG:
            view = state.port.register_view(dst.reg, dst.dtype_size)
            if not view or view.parent == state.sp:
                raise _unknown("unknown or moving loop frame")
            if view.parent == word.parent:
                if (step is not None or dst.reg != counter.reg or dst.dtype_size != counter.dtype_size
                        or not comparison and op is not body[-1]):
                    raise _unknown("ambiguous counter writes")
                if op.mnem in ("inc", "dec"):
                    step = 1 if op.mnem == "inc" else -1
                elif (op.mnem in ("add", "sub") and src and src.kind is OperandKind.IMMEDIATE
                      and type(src.imm_value) is int and src.dtype_size in (1, 2, 4, 8)):
                    step = immediate_bits(src, counter.dtype_size) * (1 if op.mnem == "add" else -1)
                else:
                    raise _unknown("counter has no fixed step")
        elif not dst.is_memory or op.mnem != "mov":
            raise _unknown("unsupported loop store")
    if type(start) is not int or not step or (limit - start) % step or (limit - start) // step <= 0:
        raise _unknown("unknown trip count or counter wrap")
    count = (limit - start) // step
    if count > 4096 or count * len(code) > budget.steps:
        raise Stop("loop iteration limit")
    writes = {}
    for iteration in range(count):
        budget.tick(len(code))
        for op in body:
            for operand in op.operands:
                if operand.is_memory:
                    at = state.address(operand, operand.dtype_size)
                    if not at or operand.dtype_size not in (1, 2, 4, 8):
                        raise _unknown("unresolved loop address")
                    if op.is_written(operand.number):
                        writes.setdefault(op.ea, []).append((at, operand.dtype_size))
            state.execute(op)
        if int_of(state.regs.get_register(counter.reg, counter.dtype_size)) != start + step * (iteration + 1):
            raise _unknown("unverified counter update")
    if not writes:
        raise _unknown("missing loop store")
    for history in writes.values():
        first, size = history[0]
        stride = history[1][0].offset - first.offset if count > 1 else 0
        for i, (at, width) in enumerate(history):
            if at.space != first.space or width != size or at.offset != first.offset + i * stride:
                raise _unknown("inconsistent loop stride")
        state.loop_ranges.append((first.space, min(first.offset, history[-1][0].offset),
                                  max(first.offset, history[-1][0].offset) + size))
    state.store.record(code[-1].ea, "counted_loop", "control", None, 0, detail=f"iterations={count}, step={step}")
