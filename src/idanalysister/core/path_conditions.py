"""Check simple, width-aware predicates along one bounded instruction history.

Only a contradiction eliminates a route. A consistent set of necessary
conditions does not establish feasibility. Register identities survive
copies and masks, and a write creates a new identity. Stack reads share
an identity only while their base and every overlapping byte are stable.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from idanalysister.core.architecture import architecture_name
from idanalysister.core.insn_model import Instruction, Operand, OperandKind
from idanalysister.locators._common import immediate_bits, wrap_to_width
from idanalysister.locators.scalar_locators import condition_code

if TYPE_CHECKING:
    from idanalysister.adapters.ida_port import IdaPort
    from idanalysister.core.ida_types import BasicBlockInfo

# Position distinguishes separate occurrences of the same instruction
# in a bounded loop. Every argument sees this same dictionary.
type ChoiceKey = tuple[int, int, str]
type Choices = dict[ChoiceKey, int]


@dataclass(frozen=True)
class BranchDecision:
    """One selected edge or conditional instruction, in execution order."""

    ea: int
    kind: str
    taken: bool | None
    target: int | None
    condition_ea: int | None
    detail: str
    verified: bool


@dataclass(frozen=True)
class _Word:
    # Either a literal or an unknown unsigned bit vector ANDed with mask.
    name: str
    mask: int
    literal: int | None = None

    def masked(self, mask: int) -> _Word:
        if self.literal is not None:
            return _integer(self.literal & mask)
        overlap = self.mask & mask
        return _Word(self.name, overlap) if overlap else _integer(0)

    def display(self) -> str:
        if self.literal is not None:
            return hex(self.literal)
        return f"({self.name} & {self.mask:#x})"


def _integer(value: int) -> _Word:
    return _Word("", 0, value)


@dataclass(frozen=True)
class _Predicate:
    word: _Word
    expected: int

    def evaluate(self) -> bool | None:
        if self.word.literal is not None:
            return self.word.literal == self.expected
        if self.expected & ~self.word.mask:
            return False
        return None


@dataclass
class _Facts:
    """A conjunction of masked equalities and forbidden bit patterns."""

    mask: int = 0
    bits: int = 0
    forbidden: list[tuple[int, int]] = field(default_factory=list)

    def allow(self, mask: int, bits: int, equal: bool) -> bool:
        if equal:
            if (self.bits ^ bits) & self.mask & mask:
                return False
            self.bits |= bits
            self.mask |= mask
        else:
            self.forbidden.append((mask, bits))
        # A negative condition with just one undetermined bit fixes it.
        # At most 64 new bits can be learned across all calls on this word.
        while True:
            prior = self.mask
            for excluded, pattern in self.forbidden:
                if (self.bits ^ pattern) & self.mask & excluded:
                    continue
                free = excluded & ~self.mask
                if not free:
                    return False
                if not free & (free - 1):
                    self.bits |= ~pattern & free
                    self.mask |= free
            if prior == self.mask:
                return True


def _width(op: Operand | None) -> int:
    if op is None or type(op.dtype_size) is not int or op.dtype_size not in (1, 2, 4, 8):
        return 0
    return op.dtype_size


def _mask(size: int) -> int:
    return (1 << (size * 8)) - 1


def _same_register(a: Operand | None, b: Operand | None) -> bool:
    return bool(
        a and b and a.kind is b.kind is OperandKind.REG and a.reg is not None and a.reg == b.reg
        and _width(a) and _width(a) == _width(b)
    )


class _Conditions:
    def __init__(self, port: IdaPort):
        self.port = port
        self.arm = architecture_name(port) == "aarch64"
        self.decisions: list[BranchDecision] = []
        self.facts: dict[str, _Facts] = {}
        self.registers: dict[int, _Word] = {}
        self.generation = 0
        self.sequence = 0
        self.flag_ea: int | None = None
        self.flag_id = 0
        self.flags: dict[str, _Predicate] = {}
        self.sp = port.stack_pointer_reg()
        self.fp = port.frame_pointer_reg()
        self.frame = False
        self.cells: dict[tuple[int, int, int], _Word] = {}

    def _stack_key(self, op: Operand) -> tuple[int, int, int] | None:
        if (self.arm or op.kind not in (OperandKind.MEM_DISPL, OperandKind.MEM_PHRASE)
                or op.reg is None or op.has_index or op.segment_reg is not None or op.segment_name
                or not _width(op) or type(op.disp) is not int
                or not (op.reg == self.sp or self.frame and op.reg == self.fp)):
            return None
        return op.reg, op.disp, _width(op)

    def _memory_writes(self, instr: Instruction) -> None:
        if self.arm:
            return
        if (instr.is_call or instr.enters_kernel or instr.is_repeated or instr.may_write_other_memory
                or instr.mnem.startswith(("push", "pop", "enter", "leave", "int", "sys"))):
            self.cells.clear()
        changed = set(instr.implicit_reg_writes)
        for op in instr.operands:
            if not instr.is_written(op.number):
                continue
            if op.kind is OperandKind.REG:
                view = self.port.register_view(op.reg, _width(op))
                if view is None:
                    self.cells.clear()
                    self.frame = False
                else:
                    changed.add(view.parent)
            elif op.is_memory:
                key = self._stack_key(op)
                if key is None:
                    self.cells.clear()
                else:
                    base, start, width = key
                    self.cells = {k: v for k, v in self.cells.items() if k[0] == base and (
                        k[1] + k[2] <= start or start + width <= k[1])}
        if self.sp in changed or self.fp in changed:
            self.cells.clear()
        if self.fp in changed:
            dst, src = instr.operand(0), instr.operand(1)
            self.frame = bool(dst and dst.reg == self.fp and dst.dtype_size == self.port.pointer_size()
                              and src and src.reg == self.sp and not src.has_index and (
                                  instr.mnem == "mov" and src.kind is OperandKind.REG
                                  or instr.mnem == "lea" and src.is_memory))

    def fixed_register(self, reg: int, size: int) -> int | None:
        """Only an equality covering every queried bit can supply an entry value."""
        view = self.port.register_view(reg, size)
        if (
            view is None or view.bit_offset or view.parent_bit_size > 64
            or view.bit_size not in (8, 16, 32, 64) or size and view.bit_size != 8 * size
        ):
            return None
        value = self._read(Operand(OperandKind.REG, 0, reg=reg, dtype_size=view.bit_size // 8))
        facts = self.facts.get(value.name)
        if value.literal is not None or facts is None or value.mask & ~facts.mask:
            return None
        return value.mask & facts.bits

    def _read(self, op: Operand) -> _Word:
        width = _width(op)
        if op.kind is OperandKind.IMMEDIATE and width and type(op.imm_value) is int:
            return _integer(wrap_to_width(op.imm_value, width))
        if op.kind is OperandKind.REG and width:
            if self.arm and op.reg is not None and op.reg == self.port.register_by_name("xzr"):
                return _integer(0)
            view = self.port.register_view(op.reg, width)
            if view and view.bit_size == width * 8 and not view.bit_offset and view.parent_bit_size <= 64:
                word = self.registers.get(view.parent, _Word(f"r{view.parent}.{self.generation}", _mask(8)))
                return word.masked(_mask(width))
        key = self._stack_key(op)
        if key is not None:
            if key not in self.cells:
                if len(self.cells) >= 256:
                    self.cells.clear()
                self.cells[key] = _Word(f"stack.{op.number}.{self.sequence}", _mask(width))
            return self.cells[key]
        # Use a fresh identity for every other memory read.
        return _Word(f"operand{op.number}.{self.sequence}", _mask(width or 8))

    def _write(self, instr: Instruction, result: _Word | None) -> None:
        self._memory_writes(instr)
        if instr.is_call:
            # An unknown callee may alter inputs to a later comparison.
            self.registers.clear()
            self.generation = self.sequence
            return
        if instr.mnem in ("cmp", "test", "cbz", "cbnz", "tbz", "tbnz"):
            return
        for op in instr.operands:
            if op.kind is not OperandKind.REG or not instr.is_written(op.number):
                continue
            view = self.port.register_view(op.reg, _width(op))
            if view is None:
                self.registers.clear()
                self.generation = self.sequence
                continue
            if (
                result is not None and op.number == 0 and _width(op) and view.write_defines_parent
                and not view.bit_offset and view.bit_size == 8 * op.dtype_size
            ):
                word = result.masked(_mask(op.dtype_size))
            else:
                # A partial write may preserve some old bits. Forgetting all
                # of them is preferable to equating the old and new value.
                word = _Word(f"r{view.parent}.{self.sequence}", _mask(8))
            self.registers[view.parent] = word
        for parent in instr.implicit_reg_writes:
            self.registers[parent] = _Word(f"r{parent}.{self.sequence}", _mask(8))

    def _reset_flags(self, instr: Instruction) -> None:
        self.flag_ea = instr.ea
        self.flag_id = self.sequence
        self.flags.clear()

    def _flag(self, code: str) -> _Predicate:
        # Even for a comparison outside our small arithmetic model, two
        # uses of the same undisturbed condition code must agree.
        return self.flags.get(code, _Predicate(_Word(f"flags.{self.flag_id}.{code}", 1), 1))

    def _right(self, op: Operand, size: int) -> _Word | None:
        if not _width(op):
            return None
        if op.kind is OperandKind.IMMEDIATE and type(op.imm_value) is int and op.dtype_size <= size:
            return _integer(immediate_bits(op, size))
        if op.dtype_size == size:
            return self._read(op)
        return None

    def _comparison(self, instr: Instruction) -> _Word | None:
        lhs, rhs = instr.operand(0), instr.operand(1)
        if not _width(lhs) or rhs is None:
            return None
        left = self._read(lhs)
        right = self._right(rhs, lhs.dtype_size)
        if right is None:
            return None
        if instr.mnem == "cmp":
            if left == right:
                self.flags["z"] = _Predicate(_integer(1), 1)
                self.flags["b"] = _Predicate(_integer(0), 1)
            elif right.literal is not None:
                self.flags["z"] = _Predicate(left, right.literal)
                if left.literal is not None:
                    self.flags["b"] = _Predicate(_integer(int(left.literal < right.literal)), 1)
                elif right.literal == 0:
                    self.flags["b"] = _Predicate(_integer(0), 1)
                elif right.literal == 1:
                    self.flags["b"] = _Predicate(left, 0)
            elif left.literal is not None:
                self.flags["z"] = _Predicate(right, left.literal)
            return None
        self.flags["b"] = _Predicate(_integer(0), 1)
        if left == right:
            result = left
        elif right.literal is not None:
            result = left.masked(right.literal)
        elif left.literal is not None:
            result = right.masked(left.literal)
        else:
            return None
        self.flags["z"] = _Predicate(result, 0)
        return result if instr.mnem == "and" else None

    def _update(self, instr: Instruction, selected: int | None) -> None:
        mnem, dst, src = instr.mnem, instr.operand(0), instr.operand(1)
        result = None
        if self.arm:
            if mnem == "mov" and _width(dst) and src and len(instr.operands) == 2:
                # MOV immediates on Arm are already materialized values.
                # The x86 rule for sign-extending a short literal does not apply.
                if src.kind is OperandKind.IMMEDIATE and type(src.imm_value) is int:
                    result = _integer(wrap_to_width(src.imm_value, dst.dtype_size))
                elif src.kind is OperandKind.REG:
                    result = self._right(src, dst.dtype_size)
        elif mnem in ("cmp", "test", "and"):
            self._reset_flags(instr)
            result = self._comparison(instr)
        elif mnem in ("xor", "sub") and len(instr.operands) == 2 and _same_register(dst, src):
            self._reset_flags(instr)
            result = _integer(0)
            self.flags["z"] = _Predicate(result, 0)
            self.flags["b"] = _Predicate(result, 1)
        elif mnem == "sbb" and _same_register(dst, src) and selected in (0, 1):
            self._reset_flags(instr)
            result = _integer(_mask(dst.dtype_size) if selected else 0)
            self.flags["z"] = _Predicate(result, 0)
            self.flags["b"] = _Predicate(_integer(selected), 1)
        elif mnem in ("mov", "movzx") and _width(dst) and src and _width(src):
            if mnem == "movzx" and src.dtype_size < dst.dtype_size:
                result = self._read(src)
            elif mnem == "mov":
                result = self._right(src, dst.dtype_size)
        elif mnem.startswith("cmov") and selected in (0, 1) and src and _width(dst):
            result = self._right(src, dst.dtype_size) if selected else self._read(dst)
        elif mnem.startswith("set") and selected in (0, 1):
            result = _integer(selected)
        elif not (
            mnem in ("jmp", "push", "pop", "nop", "movsx", "movsxd", "lea", "xchg", "not")
            or condition_code(mnem) is not None and mnem != "sbb"
        ):
            self._reset_flags(instr)
        self._write(instr, result)

    def _use(
        self, instr: Instruction, kind: str, taken: bool | None, target: int | None,
    ) -> bool:
        producer = None
        positive = True
        predicate = None
        code = condition_code(instr.mnem)
        if self.arm and instr.mnem in ("cbz", "cbnz", "tbz", "tbnz"):
            source = instr.operand(0)
            positive = instr.mnem in ("cbz", "tbz")
            if _width(source) in (4, 8) and source.kind is OperandKind.REG and source.reg is not None:
                value = self._read(source)
                producer = instr.ea
                if instr.mnem.startswith("cb"):
                    predicate = _Predicate(value, 0)
                else:
                    index = instr.operand(1)
                    if (
                        index and index.kind is OperandKind.IMMEDIATE and type(index.imm_value) is int
                        and 0 <= index.imm_value < source.dtype_size * 8
                    ):
                        predicate = _Predicate(value.masked(1 << index.imm_value), 0)
        elif not self.arm and kind == "masked_bit" and instr.mnem == "and":
            dst, src = instr.operands
            word = self._read(dst).masked(immediate_bits(src, dst.dtype_size))
            predicate, producer, positive = _Predicate(word, 0), instr.ea, False
        elif not self.arm and code is not None:
            canonical, positive = code
            predicate, producer = self._flag(canonical), self.flag_ea

        if predicate is None or taken is None:
            self.decisions.append(BranchDecision(instr.ea, kind, taken, target, producer, instr.mnem, False))
            return True
        outcome = predicate.evaluate()
        required = taken == positive
        word = predicate.word
        relation = "==" if required else "!="
        detail = f"{instr.mnem}: {word.display()} {relation} {predicate.expected:#x}"
        self.decisions.append(BranchDecision(
            instr.ea, kind, taken, target, producer, detail, outcome is not None and outcome == required
        ))
        if outcome is not None:
            return outcome == required
        return self.facts.setdefault(word.name, _Facts()).allow(word.mask, predicate.expected, required)

    def visit(self, instr: Instruction, choice: tuple[str, int] | None) -> bool:
        self.sequence += 1
        if choice is not None:
            kind, selected = choice
            if not self._use(instr, kind, selected == 1 if selected in (0, 1) else None, None):
                return False
        self._update(instr, choice[1] if choice is not None else None)
        return True

    def edge(self, block: BasicBlockInfo, last: Instruction | None, following: int) -> bool:
        if last is None:
            if len(block.succ_starts) > 1:
                self.decisions.append(BranchDecision(
                    block.start_ea, "edge", None, following, None, "unverified successor", False
                ))
            return True
        conditional = (
            (last.mnem in ("cbz", "cbnz", "tbz", "tbnz") or last.mnem.startswith("b.")) if self.arm
            else last.mnem.startswith("j") and last.mnem != "jmp"
        )
        if not conditional and len(block.succ_starts) <= 1:
            target = last.operand(0)
            if last.is_control_transfer and not last.is_call and not (
                last.mnem == "jmp" and target and target.kind is OperandKind.NEAR and target.addr == following
            ):
                self.decisions.append(BranchDecision(
                    last.ea, "edge", None, following, None, "unverified successor", False
                ))
            return True
        target = next((op.addr for op in last.operands if op.kind is OperandKind.NEAR), None)
        taken = None
        if conditional and target is not None and target != last.next_ea:
            if following == target:
                taken = True
            elif following == last.next_ea or target in block.succ_starts and len(block.succ_starts) == 2:
                taken = False
        return self._use(last, "edge", taken, following)


def check_conditions(
    port: IdaPort,
    blocks: tuple[BasicBlockInfo, ...],
    instructions: tuple[tuple[Instruction, ...], ...],
    choices: Choices,
) -> tuple[_Conditions, str]:
    """Return the selected facts and the contradiction, if one can be proven."""
    model = _Conditions(port)
    selected = {(pos, ea): (kind, option) for (pos, ea, kind), option in choices.items()}
    for pos, (block, code) in enumerate(zip(blocks, instructions, strict=True)):
        for instr in code:
            if not model.visit(instr, selected.get((pos, instr.ea))):
                return model, f"contradiction at {instr.ea:#x}"
        if pos + 1 < len(blocks):
            if not model.edge(block, code[-1] if code else None, blocks[pos + 1].start_ea):
                return model, f"contradiction at branch from {block.start_ea:#x}"
    return model, ""
