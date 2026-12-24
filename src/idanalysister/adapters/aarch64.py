"""Normalize AArch64 scalar instructions for the architecture-independent engines.

The in-memory port and IDA use the same operand transformations. Register
numbers are supplied by the processor module. IDA can combine adjacent
MOVZ/MOVK or ADRP/ADD operations into a single wider MOV or ADRL item.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Callable

from idanalysister.adapters.ida_operand_decode import sign_extend, unsigned_of_width
from idanalysister.core.aarch64_model import AArch64Instruction, IndexedOperand
from idanalysister.core.ida_types import RegisterView
from idanalysister.core.insn_model import Instruction, Operand, OperandKind

_BASES = tuple(f"x{index}" for index in range(31)) + ("xzr", "sp")
_VOLATILE = tuple(f"x{i}" for i in range(19)) + ("x30",) + tuple(
    f"d{i}" for i in range(32) if not 8 <= i < 16
)
_CALLS = frozenset({"bl", "blr", "call", "blraa", "blrab", "blraaz", "blrabz"})
_BRANCHES = _CALLS | frozenset({
    "b", "br", "cbz", "cbnz", "tbz", "tbnz", "ret", "retaa", "retab", "braa", "brab", "braaz", "brabz",
})
_ATOMIC = ("swp", "cas", "ldadd", "ldclr", "ldeor", "ldset", "ldsmax", "ldumax", "ldsmin", "ldumin")
_WORD_LOADS = frozenset({"ldr", "ldur"})
_WORD_STORES = frozenset({"str", "stur"})
_NARROW_LOADS = {
    "ldrb": 1, "ldurb": 1, "ldrh": 2, "ldurh": 2, "ldrsb": 1, "ldursb": 1,
    "ldrsh": 2, "ldursh": 2, "ldrsw": 4, "ldursw": 4,
}
_NARROW_STORES = {"strb": 1, "sturb": 1, "strh": 2, "sturh": 2}
_ALU = frozenset({"add", "sub", "and", "orr", "eor", "mul", "lsl", "lsr", "asr"})
_WIDE = frozenset({"movz", "movn", "movk"})
_PAIRS = frozenset({"stp", "ldp", "ldpsw", "stnp", "ldnp"})
_ADDRESSES = frozenset({"adr", "adrp", "adrl"})
_SCALAR_MEMORY = _WORD_LOADS | _WORD_STORES | frozenset(_NARROW_LOADS) | frozenset(_NARROW_STORES)


def registers(lookup: Callable[[str], int | None] | None = None) -> dict[str, int]:
    """One identity for Wn and Xn. The fake namespace is intentionally distinct."""
    result = {}
    for index, name in enumerate(_BASES):
        number = lookup(name) if lookup else 512 + index
        if type(number) is not int or number < 0:
            continue
        if number in result.values():
            raise ValueError("AArch64 register mapping contains duplicate base identities")
        result[name] = number
        if name.startswith("x"):
            result["w" + name[1:]] = number
    for alias, name in (("fp", "x29"), ("lr", "x30"), ("xsp", "sp"), ("wsp", "sp")):
        if name in result:
            result[alias] = result[name]
    for index in range(32):
        for prefix in ("d", "s", "q", "v"):
            name = f"{prefix}{index}"
            number = lookup(name) if lookup else 640 + index
            if type(number) is int and number >= 0:
                result[name] = number
    return result


def register_size(mapping: dict[str, int], name: str) -> int | None:
    name = name.lower()
    if name not in mapping:
        return None
    if name[1:].isdigit() and name[0] in "vq":
        return 16
    return 4 if name.startswith("w") or (name.startswith("s") and name[1:].isdigit()) else 8


def register_view(mapping: dict[str, int], reg: int, size: int) -> RegisterView | None:
    if reg not in mapping.values() or size not in (0, 1, 2, 4, 8):
        return None
    for key, number in mapping.items():
        if reg == number and key[0] in "sdqv" and key[1:].isdigit():
            parent = mapping.get("d" + key[1:])
            if parent is None or size not in (0, 4, 8):
                return None
            # Only the low 64 bits are modeled. A scalar S write clears
            # the rest. Wider vector operations must invalidate this lane.
            return RegisterView(parent, 0, (size or 8) * 8, 64, write_defines_parent=True)
    # Narrow views allow byte and halfword stores. A real W destination
    # defines its whole parent, including the zeroed high half.
    return RegisterView(reg, 0, (size or 8) * 8, 64, write_defines_parent=size in (0, 4, 8))


def volatile(mapping: dict[str, int]) -> frozenset[int]:
    return frozenset(mapping[name] for name in _VOLATILE if name in mapping)


def _immediate(number: int, literal: int, width: int) -> Operand:
    return Operand(OperandKind.IMMEDIATE, number, imm_value=unsigned_of_width(literal, width), dtype_size=width)


def _replace_zero(op: Operand, zero: int | None) -> Operand:
    if zero is not None and op.kind is OperandKind.REG and op.reg == zero:
        return _immediate(op.number, 0, op.dtype_size)
    return op


def _memory_shape(
    mnem: str, ops: list[Operand], implicit: set[int], zero: int | None, pre: bool, post: bool,
) -> tuple[str, list[Operand], tuple[bool, ...], tuple[bool, ...], int | None] | None:
    """Return memory locations relative to the pre-instruction register values."""
    pair = mnem in _PAIRS
    store = mnem.startswith("st")
    count = 2 if pair else 1
    if len(ops) != count + 1 or not ops[-1].is_memory:
        return None
    regs, memory = ops[:count], ops[-1]
    if any(o.kind is not OperandKind.REG for o in regs):
        return None
    width = regs[0].dtype_size
    if width not in (4, 8) or any(o.dtype_size != width for o in regs):
        return None
    if mnem in ("ldpsw", "ldrsw", "ldursw") and width != 8:
        return None
    if mnem in ("ldrb", "ldurb", "ldrh", "ldurh", "strb", "sturb", "strh", "sturh") and width != 4:
        return None
    delta = None
    if pre or post:
        if memory.reg is None or memory.has_index or pre and post:
            return None
        implicit.add(memory.reg)
        if any(op.reg == memory.reg for op in regs):
            # Load/store with the writeback base reused as data can be
            # constrained-unpredictable. Keep every affected write opaque.
            return None
        delta = memory.disp
        if post:
            memory = replace(memory, disp=0)
    if pair:
        size = 4 if mnem == "ldpsw" else width
        if memory.kind is OperandKind.MEM_DIRECT or memory.reg is None:
            return None
        if not store and regs[0].reg == regs[1].reg:
            return None
        if store:
            regs = [_replace_zero(op, zero) for op in regs]
        refs = [
            replace(memory, number=2 + i, dtype_size=size, disp=memory.disp + i * size)
            for i in range(2)
        ]
        writes = (not store, not store, store, store)
        return mnem, regs + refs, writes, tuple(not w for w in writes), delta
    if store:
        size = _NARROW_STORES.get(mnem, width)
        source = _replace_zero(replace(ops[0], number=1, dtype_size=size), zero)
        target = replace(memory, number=0, dtype_size=size)
        return "mov", [target, source], (True, False), (False, True), delta
    size = _NARROW_LOADS.get(mnem, width)
    if mnem in _NARROW_LOADS:
        mnemonic = "movsx" if mnem.startswith(("ldrs", "ldurs")) else "movzx"
    else:
        mnemonic = "mov"
    return mnemonic, [ops[0], replace(memory, number=1, dtype_size=size)], (True, False), (False, True), delta


def normalize(
    instruction: Instruction, mapping: dict[str, int], *, pre: bool = False, post: bool = False,
    opaque_memory: bool = False,
) -> AArch64Instruction:
    """Translate only modelled operations and retain all unsupported writes."""
    if isinstance(instruction, AArch64Instruction):
        return instruction
    source = mnem = instruction.mnem.lower()
    operands = list(instruction.operands)
    writes, reads = instruction.operand_written, instruction.operand_read
    implicit = set(instruction.implicit_reg_writes)
    transfer = instruction.is_control_transfer or mnem in _BRANCHES or mnem.startswith("b.")
    unbounded = instruction.is_repeated
    delta = None
    zero = mapping.get("xzr")
    dest = instruction.operand(0)

    if mnem in _CALLS:
        if "lr" in mapping:
            implicit.add(mapping["lr"])
        mnem = "call"
        writes, reads = (False,) * len(operands), (True,) * len(operands)
    elif mnem in _BRANCHES or mnem.startswith("b."):
        if mnem in ("b", "br"):
            mnem = "jmp"
        writes, reads = (False,) * len(operands), (True,) * len(operands)
    elif mnem.startswith(_ATOMIC):
        # A read-modify-write can invalidate both the prior memory contents
        # and its result register. A failed compare may leave memory alone.
        # Both cases are opaque to a single-value backward query.
        result_indices = (0, 1) if mnem.startswith("casp") else (0,) if mnem.startswith("cas") else (1,)
        writes = tuple(
            op.is_memory or instruction.is_written(op.number)
            or (op.kind is OperandKind.REG and op.number in result_indices)
            for op in operands
        )
        reads = (True,) * len(operands)
        unbounded = True
        mnem = "opaque_" + mnem
    elif mnem.startswith(("ld", "st")):
        shape = None
        if not opaque_memory and (mnem in _SCALAR_MEMORY or mnem in _PAIRS):
            shape = _memory_shape(source, operands, implicit, zero, pre, post)
        if shape is None:
            # Preserve opaque loads, pair destinations and the entire footprint
            # of an unmodelled store. It cannot be treated as transparent.
            store = mnem.startswith("st")
            unbounded |= store
            if pre or post:
                implicit.update(op.reg for op in operands if op.is_memory and op.reg is not None)
            writes = tuple(
                store if op.is_memory else (not store and op.number < (2 if mnem in _PAIRS else 1))
                or instruction.is_written(op.number)
                for op in operands
            )
            reads = tuple(instruction.is_read(op.number) or not w for op, w in zip(operands, writes))
            mnem = "opaque_" + mnem
        else:
            mnem, operands, writes, reads, delta = shape
    elif mnem in _ALU or mnem in _WIDE or mnem in _ADDRESSES or mnem in ("mov", "fmov"):
        if mnem == "fmov":
            mnem = "mov"
        writes = tuple(op.number == 0 for op in operands)
        reads = tuple(op.number != 0 or mnem == "movk" for op in operands)
        operands = [op if op.number == 0 else _replace_zero(op, zero) for op in operands]
        if mnem == "mov" and (
            len(operands) != 2 or dest is None or dest.kind is not OperandKind.REG
            or dest.dtype_size not in (4, 8) or operands[1].kind not in (OperandKind.IMMEDIATE, OperandKind.REG)
            or operands[1].kind is OperandKind.REG and operands[1].dtype_size != dest.dtype_size
            or operands[1].kind is OperandKind.IMMEDIATE and type(operands[1].imm_value) is not int
        ):
            mnem = "opaque_mov"
    elif mnem in ("cmp", "cmn", "tst"):
        writes, reads = (False,) * len(operands), (True,) * len(operands)
    elif mnem in ("paciasp", "pacibsp", "autiasp", "autibsp", "paciaz", "pacibz", "autiaz", "autibz", "xpaclri"):
        if "lr" in mapping:
            implicit.add(mapping["lr"])
    elif mnem in ("pacia1716", "pacib1716", "autia1716", "autib1716"):
        if "x17" in mapping:
            implicit.add(mapping["x17"])
    elif mnem in ("svc", "hvc", "smc"):
        implicit.update(volatile(mapping))
        transfer = True
    elif mnem in ("neg", "xor", "or", "sal", "sar", "shl", "shr", "inc", "dec", "lea", "xchg", "sbb"):
        # A two-operand NEG or other unrelated mnemonic must not fall
        # through to an x86 locator with different source semantics.
        mnem = "opaque_" + mnem

    if zero is not None and len(writes) == len(operands):
        writes = tuple(w and not (op.kind is OperandKind.REG and op.reg == zero) for op, w in zip(operands, writes))
    return AArch64Instruction(
        ea=instruction.ea, mnem=mnem, itype=instruction.itype, size=instruction.size,
        operands=tuple(operands), operand_written=writes, operand_read=reads,
        is_control_transfer=transfer, func_ea=instruction.func_ea, implicit_reg_writes=tuple(sorted(implicit)),
        is_repeated=unbounded, takes_address=source in _ADDRESSES,
        lowers_destination=source == "sub" and len(operands) == 3 and operands[1].reg == operands[0].reg,
        native_mnem=source, writeback=delta,
    )


def decode_operand(op, number: int, mapping: dict[str, int], encoded: int | None) -> Operand:
    """Decode AArch64 addressing without x86 segment or SIB conventions."""
    import ida_ua

    size = ida_ua.get_dtype_size(op.dtype)
    if op.type == ida_ua.o_reg:
        return Operand(OperandKind.REG, number, reg=op.reg, dtype_size=size)
    if op.type == ida_ua.o_imm:
        return _immediate(number, op.value, size)
    if op.type == ida_ua.o_near:
        return Operand(OperandKind.NEAR, number, addr=op.addr, dtype_size=size)
    if op.type == ida_ua.o_mem:
        return Operand(OperandKind.MEM_DIRECT, number, addr=op.addr, dtype_size=size)
    if op.type == ida_ua.o_displ:
        return Operand(OperandKind.MEM_DISPL, number, reg=op.reg, disp=sign_extend(op.addr), dtype_size=size)
    if op.type == ida_ua.o_phrase:
        # Register-offset memory cannot be flattened into [base]. Only name
        # the encoded index when this really is a load/store register offset.
        if encoded is None or encoded & 0x3B204C00 != 0x38204800:
            raise ValueError("unrecognized AArch64 memory phrase")
        index = (encoded >> 16) & 31
        index_reg = mapping["xzr" if index == 31 else f"x{index}"]
        return IndexedOperand(
            OperandKind.MEM_PHRASE, number, reg=op.reg, index_reg=index_reg,
            extension={2: "uxtw", 3: "lsl", 6: "sxtw", 7: "sxtx"}[(encoded >> 13) & 7],
            scale=1 << ((encoded >> 30) & 3) if encoded & (1 << 12) else 1, dtype_size=size,
        )
    return Operand(OperandKind.SPECIAL, number, dtype_size=size)


def _memory_opcode(
    encoded: int | None, mnemonic: str, operands: list[Operand],
) -> tuple[str, bool, bool] | None:
    """Recover the transfer width, sign and writeback from the A64 encoding.

    The processor module can report STR for STRB Wt, for instance. The
    register is four bytes wide even though exactly one byte is stored.
    Check the scalar instruction class before interpreting size and opc,
    since SIMD, atomics and prefetches reuse the same bit positions.
    """
    if encoded is None or len(operands) < 2 or not operands[-1].is_memory:
        return None
    size = (encoded >> 30) & 3
    store = mnemonic.startswith("st")
    register_width = operands[0].dtype_size
    family = encoded & 0x3F000000
    if family in (0x3C000000, 0x3D000000) and size in (2, 3) and register_width == 1 << size:
        # Scalar S/D transfers share the integer addressing modes. Q and
        # sub-lane shapes cannot pass these opcode and width checks.
        family -= 4 << 24
    if mnemonic in _PAIRS:
        if encoded & 0x3E000000 != 0x28000000 or store == bool(encoded & (1 << 22)):
            return None
        mode = (encoded >> 23) & 3
        if size == 1:
            if store or mode == 0 or register_width != 8:
                return None
            name = "ldpsw"
        elif size in (0, 2) and register_width == (8 if size == 2 else 4):
            name = ("st" if store else "ld") + ("p" if mode else "np")
        else:
            return None
        return name, mode == 3, mode == 1
    if family == 0x18000000:  # Load literal.
        if store or size == 3 or register_width != (4 if size == 0 else 8):
            return None
        return "ldrsw" if size == 2 else "ldr", False, False
    if family not in (0x38000000, 0x39000000):
        return None
    opc = (encoded >> 22) & 3
    if store != (opc == 0) or (opc == 2 and size == 3) or (opc == 3 and size >= 2):
        return None
    if register_width != (8 if size == 3 or opc == 2 else 4):
        return None
    unscaled = pre = post = False
    if family == 0x38000000:
        mode = (encoded >> 10) & 3
        if encoded & (1 << 21):
            if mode != 2 or not operands[-1].has_index:
                return None
        elif mode == 2:  # The unprivileged LDTR/STTR family.
            return None
        else:
            unscaled, pre, post = mode == 0, mode == 3, mode == 1
    suffix = ("sb", "sh", "sw")[size] if opc >= 2 else ("b", "h", "", "")[size]
    name = ("st" if store else "ld") + ("ur" if unscaled else "r") + suffix
    return name, pre, post


def convert_instruction(insn, mapping: dict[str, int]) -> AArch64Instruction:
    """Convert the public IDA SDK model and normalize its architecture-specific fields."""
    import ida_bytes
    import ida_idp
    import ida_ua

    encoded = ida_bytes.get_dword(insn.ea) if insn.size == 4 else None
    mnemonic = (insn.get_canon_mnem() or "").lower()
    feature = insn.get_canon_feature()
    operands, writes, reads = [], [], []
    for i in range(8):
        op = insn.ops[i]
        if op.type == ida_ua.o_void:
            continue
        operands.append(decode_operand(op, i, mapping, encoded))
        writes.append(bool(feature & getattr(ida_idp, f"CF_CHG{i + 1}")))
        reads.append(bool(feature & getattr(ida_idp, f"CF_USE{i + 1}")))
    transfer = bool(feature & (ida_idp.CF_CALL | ida_idp.CF_JUMP | ida_idp.CF_STOP))
    if mnemonic.startswith(("st", *_ATOMIC)) and not any(op.is_memory for op in operands):
        raise ValueError("cannot determine AArch64 write footprint")
    pre, post = bool(insn.auxpref & 0x20), bool(insn.auxpref & 0x80)
    opaque_memory = False
    if mnemonic in _SCALAR_MEMORY or mnemonic in _PAIRS:
        parsed = _memory_opcode(encoded, mnemonic, operands)
        if parsed is None:
            opaque_memory = True
        else:
            mnemonic, pre, post = parsed
    if mnemonic == "b" and (encoded is None or encoded & 0xFC000000 != 0x14000000):
        # IDA can use the same canonical name for B and B.<condition>.
        mnemonic = "b.cond"
    if mnemonic == "fmov" and len(operands) == 2:
        if encoded is None:
            mnemonic = "opaque_fmov"
        elif encoded & 0xFFA01FE0 == 0x1E201000:
            # Reserved and half precision encodings are excluded by the mask.
            width = 8 if encoded & (1 << 22) else 4
            fraction = 52 if width == 8 else 23
            imm = (encoded >> 13) & 255
            exponent = (1024 if width == 8 else 128) - (4 if imm & 64 else 0) + ((imm >> 4) & 3)
            bits = ((imm >> 7) << (8 * width - 1)) | (exponent << fraction) | ((imm & 15) << (fraction - 4))
            operands[1] = _immediate(1, bits, width)
        elif (operands[1].kind is not OperandKind.REG or encoded & 0xFFFFFC00 not in
              (0x1E204000, 0x1E604000, 0x1E260000, 0x1E270000, 0x9E660000, 0x9E670000)):
            # High vector lanes, half precision and conversions are not
            # interchangeable with the low scalar S/D register view.
            mnemonic = "opaque_fmov"
    if mnemonic in _WIDE and encoded is not None and len(operands) >= 2:
        # The shift field may be hidden on the printed immediate.
        if encoded & 0x1F800000 == 0x12800000:
            operands[1:] = [_immediate(1, (encoded >> 5) & 0xFFFF, 2), _immediate(2, ((encoded >> 21) & 3) * 16, 1)]
    if mnemonic in _ALU and encoded is not None and len(operands) == 3:
        if mnemonic in ("add", "sub") and encoded & 0x1F000000 == 0x11000000:
            if encoded & (1 << 22) and operands[2].kind is OperandKind.IMMEDIATE:
                operands[2] = _immediate(2, ((encoded >> 10) & 0xFFF) << 12, 8)
        elif mnemonic in ("add", "sub", "and", "orr", "eor") and operands[2].kind is OperandKind.REG:
            if encoded & 0x0020FC00:
                # Shifted or extended register. Do not drop the modifier.
                mnemonic = "opaque_" + mnemonic
    return normalize(Instruction(
        insn.ea, mnemonic, insn.itype, insn.size, tuple(operands), tuple(writes), tuple(reads), transfer,
    ), mapping, pre=pre, post=post, opaque_memory=opaque_memory)
