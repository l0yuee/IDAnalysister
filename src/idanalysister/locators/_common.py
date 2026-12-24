"""Shared helpers for locators that read operands.

Not a `Locator` itself — used by any locator whose source operand is a
memory reference (register loads, pushes, register-indirect writes) to
route through `ResolutionContext.resolve_memory`, which is what performs
the mandatory "final dereferenced value, not the address" behavior and the
local-write-shadowing search.
"""

from __future__ import annotations

from idanalysister.core.aarch64_model import AArch64Instruction, index_value
from idanalysister.core.architecture import architecture_name
from idanalysister.core.bitslice import dependent_on, extend_argument, int_of, sign_extend_value
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.insn_model import Instruction, Operand, OperandKind
from idanalysister.core.values import ArgumentValue, Concrete, ValueKind, ValueLattice, unknown
from idanalysister.locators.base import ResolutionContext


#: Register width to assume when IDA could not size an operand. Folding
#: without *any* wraparound would let a subtraction underflow into a
#: nonsensical huge/negative address, so a default is safer than none.
_DEFAULT_REGISTER_WIDTH = 8

#: Plain moves, and the subset of them that sign-extends a narrower source.
#: (The adapter gives `cdqe` and its kin a destination and a source operand.)
_SIGN_EXTENDING = ("movsx", "movsxd", "cbw", "cwde", "cdqe")
MOVE_MNEMONICS = ("mov", "movzx") + _SIGN_EXTENDING


def wrap_to_width(value: int, size_bytes: int) -> int:
    """Wrap an arithmetic result to the unsigned bit pattern a register of
    `size_bytes` would actually hold.

    Immediates arrive as the unsigned value of their own width (`add ebx,
    -8` is `0xFFFFFFF8`, the encoding the CPU really adds), so folding has
    to wrap the same way the hardware does or the result is off by a power
    of two."""
    width = size_bytes if size_bytes and 0 < size_bytes <= 8 else _DEFAULT_REGISTER_WIDTH
    return value & ((1 << (width * 8)) - 1)


def immediate_bits(src: Operand, width: int) -> int:
    """Normalize a decoded x86 integer immediate to its consuming width."""
    n = wrap_to_width(src.imm_value, src.dtype_size)
    if src.dtype_size < width and n & (1 << (8 * src.dtype_size - 1)):
        n -= 1 << (src.dtype_size * 8)
    return wrap_to_width(n, width)


def moved_literal(instr: Instruction) -> int:
    """x86 MOV r/m64, imm32 sign-extends. AArch64 MOV has a materialized literal."""
    dst, src = instr.operand(0), instr.operand(1)
    if dst.dtype_size == 8 and src.dtype_size == 4 and not isinstance(instr, AArch64Instruction):
        return immediate_bits(src, dst.dtype_size)
    return src.imm_value


def unsupported_address_shape(op: Operand) -> ValueLattice | None:
    """`Unknown` if this memory operand cannot be reduced to a single
    static `(base, disp)` location, else `None`.

    Two shapes qualify, and both used to be silently flattened into an
    ordinary `(base, disp)` pair:

    * **Indexed addressing** (`[base+index*scale+disp]`, and
      `table[index*scale]` with no base register). The index is a runtime
      value, so the operand names a *family* of addresses, not one cell.
      Dropping it turns an array element access into an access to element
      zero.
    * **A non-default segment override** (`fs:`/`gs:`, i.e. TLS). The
      displacement is an offset within a segment whose base is not known
      statically, so it is not a linear address and must not be read as
      one.
    """
    if op.address_size:
        return unknown(
            UnknownReason.UNSUPPORTED_OPERAND_SHAPE,
            detail=f"only {op.address_size} bytes of the address register count, so the address is not known",
        )
    if op.has_index:
        return unknown(
            UnknownReason.UNSUPPORTED_OPERAND_SHAPE,
            detail=f"indexed addressing [base+reg{op.index_reg}*{op.scale}] has no single static address",
        )
    if op.segment_name:
        return unknown(
            UnknownReason.UNSUPPORTED_OPERAND_SHAPE,
            detail=f"{op.segment_name}:-relative address has no statically known linear equivalent",
        )
    return None


def load_memory_operand(op: Operand, ctx: ResolutionContext, before_ea: int) -> ValueLattice:
    """Resolve the value referenced by a memory operand of any shape."""
    if (op.index_reg is not None and op.reg is not None and not op.address_size
            and not op.segment_name and op.segment_reg is None and op.scale in (1, 2, 4, 8)
            and architecture_name(ctx.port) == "aarch64"):
        source = ctx.resolve_register(op.index_reg, before_ea, 8)
        index = index_value(op, int_of(source))
        if index is not None:
            value = ctx.resolve_memory(op.reg, op.disp + index * op.scale, before_ea, op.dtype_size)
            return dependent_on(value, source)
    rejected = unsupported_address_shape(op)
    if rejected is not None:
        return rejected
    size = op.dtype_size or ctx.port.pointer_size()
    if op.kind is OperandKind.MEM_DIRECT:
        return ctx.resolve_memory(None, op.addr, before_ea, size)
    if op.kind in (OperandKind.MEM_PHRASE, OperandKind.MEM_DISPL):
        if op.reg is None:
            return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE)
        return ctx.resolve_memory(op.reg, op.disp, before_ea, size)
    return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE)


def read_operand(op: Operand, ctx: ResolutionContext, before_ea: int) -> ValueLattice:
    """The value an instruction at `before_ea` reads from `op`, at the
    operand's own width."""
    if op.kind is OperandKind.REG:
        return ctx.resolve_register(op.reg, before_ea, op.dtype_size)
    if op.kind is OperandKind.IMMEDIATE:
        return Concrete(op.imm_value, ValueKind.INT)
    if op.is_memory:
        return load_memory_operand(op, ctx, before_ea)
    return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE)


def moved_value(instr: Instruction, value: ValueLattice) -> ValueLattice:
    """What operand 0 of a `mov`-family instruction receives when operand 1
    holds `value`: sign-extended for `movsx`/`movsxd`, as is otherwise
    for integers. Tracked arguments retain explicit extension metadata."""
    dst, src = instr.operand(0), instr.operand(1)
    if instr.mnem in _SIGN_EXTENDING and src.dtype_size and dst.dtype_size:
        return sign_extend_value(value, src.dtype_size * 8, dst.dtype_size * 8)
    if instr.mnem == "movzx" and isinstance(value, ArgumentValue):
        return extend_argument(value, dst.dtype_size)
    return value
