"""Replay a bounded, ordered instruction stream with the session's locators."""

from __future__ import annotations

from typing import TYPE_CHECKING

from idanalysister.core.aarch64_model import AArch64Instruction, index_value
from idanalysister.core.bitslice import int_of, sign_extend_value
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.insn_model import Instruction, Operand, OperandKind
from idanalysister.core.state import AbstractState
from idanalysister.core.values import Concrete, ValueLattice, unknown
from idanalysister.memory.model import MemoryLocation
from idanalysister.memory.store import Budget, Stop, Store

if TYPE_CHECKING:
    from idanalysister.api.facade import ParamExtractor


_UNSUPPORTED = unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE)


class _Registers(AbstractState):
    """Keep concrete low/high lanes used in later narrow stores (AL, AH, AX).

    Symbolic SP propagation stays in AbstractState. Never fill the missing
    pieces of a pointer with zeros unless the adapter says the write does.
    """

    def __init__(self, register_view):
        super().__init__(register_view=register_view)
        self.known: dict[int, tuple[int, int]] = {}

    def _view(self, reg: int, size: int):
        view = super()._view(reg, size)
        if view is not None and not (
            0 < view.bit_size <= view.parent_bit_size <= 512
            and 0 <= view.bit_offset <= view.parent_bit_size - view.bit_size
        ):
            raise Stop("invalid register view", UnknownReason.UNSUPPORTED_OPERAND_SHAPE)
        return view

    def get_register(self, reg: int, size: int = 0) -> ValueLattice:
        view = self._view(reg, size)
        if view and view.parent in self.known:
            valid, data = self.known[view.parent]
            mask = ((1 << view.bit_size) - 1) << view.bit_offset
            if valid & mask == mask:
                return Concrete((data & mask) >> view.bit_offset)
        return super().get_register(reg, size)

    def set_register(self, reg: int, value: ValueLattice, size: int = 0) -> None:
        view = self._view(reg, size)
        if view is None:
            self.known.pop(reg, None)
        else:
            valid, data = self.known.get(view.parent, (0, 0))
            mask = ((1 << view.bit_size) - 1) << view.bit_offset
            if view.write_defines_parent:
                valid, data = 0, 0
            valid &= ~mask
            bits = int_of(value)
            if type(bits) is int:
                data = (data & ~mask) | ((bits << view.bit_offset) & mask)
                valid |= (1 << view.parent_bit_size) - 1 if view.write_defines_parent else mask
            self.known[view.parent] = valid, data
        super().set_register(reg, value, size)

    def invalidate_register(self, reg: int, reason: UnknownReason = UnknownReason.UNSUPPORTED_INSTRUCTION) -> None:
        view = self._view(reg, 0)
        self.known.pop(view.parent if view else reg, None)
        super().invalidate_register(reg, reason)

    def set_integer_return(self, reg: int, value: Concrete, width: int) -> None:
        """A return type guarantees low bits only, even for EAX/W0 on 64-bit targets."""
        self.invalidate_register(reg)
        parent = self._view(reg, 0)
        if (parent and parent.bit_offset == 0 and 0 < width * 8 <= parent.parent_bit_size
                and type(value.value) is int):
            mask = (1 << (width * 8)) - 1
            self.known[parent.parent] = mask, value.value & mask


class Replay:
    """The entry stack pointer is the single symbolic address origin.

    Exact pointer-sized copies retain that identity through memory. A
    partial copy cannot stand in for an address. Arithmetic on opaque
    values is delegated to the same locators as the scalar forward engine.
    """

    def __init__(self, extractor: ParamExtractor, owner: int, budget: Budget):
        self.ex = extractor
        self.owner = owner
        self.port = extractor.port
        self.store = Store(self.port, budget, owner)
        self.loop_ranges: list[tuple[str, int, int]] = []
        self.regs = _Registers(self.port.register_view)
        self.sp = self.port.stack_pointer_reg()
        self.word = self.store.word
        if self.sp is not None:
            self.regs.seed_argument(self.sp, self.store.entry_sp)

    def stack(self, delta: int = 0, size: int = 0) -> MemoryLocation | None:
        if self.sp is None:
            return None
        return self.store.location(self.regs.get_register(self.sp), delta, size)

    def set_stack(self, location: MemoryLocation | None) -> None:
        if self.sp is not None:
            self.regs.set_register(self.sp, self.store.pointer(location))

    def displacement(self, insn: Instruction) -> int | None:
        before = self.port.get_sp_delta(self.owner, insn.ea)
        after = self.port.get_sp_delta(self.owner, insn.next_ea)
        if type(before) is int and type(after) is int:
            return after - before
        return None

    def address(self, op: Operand, size: int) -> MemoryLocation | None:
        if op.address_size or op.segment_name or op.segment_reg is not None:
            return None
        displacement = op.disp
        if op.has_index:
            index = int_of(self.regs.get_register(op.index_reg))
            if getattr(op, "extension", None) is not None:
                index = index_value(op, index)
            if type(index) is not int or op.scale not in (1, 2, 4, 8):
                return None
            displacement += index * op.scale
        if op.kind is OperandKind.MEM_DIRECT:
            if type(op.addr) is not int or not 0 <= op.addr < self.store.limit:
                return None
            return self.store.offset(MemoryLocation("absolute", op.addr), displacement, size)
        if op.reg is not None:
            return self.store.location(self.regs.get_register(op.reg), displacement, size)
        return None

    def operand(self, insn: Instruction, op: Operand) -> ValueLattice:
        if op.kind is OperandKind.REG and op.reg is not None:
            return self.regs.get_register(op.reg, op.dtype_size)
        if op.kind is OperandKind.IMMEDIATE and type(op.imm_value) is int:
            return Concrete(op.imm_value)
        if op.is_memory:
            location = self.address(op, op.dtype_size)
            self.store.record(insn.ea, "load", "in", location, op.dtype_size)
            return self.store.scalar(location, op.dtype_size)
        return _UNSUPPORTED

    def _push(self, insn: Instruction) -> None:
        source = insn.operand(0)
        size = insn.push_width(self.word)
        delta = self.displacement(insn)
        if delta is not None and 0 < -delta <= size:
            size = -delta
        value = self.operand(insn, source) if source else _UNSUPPORTED
        if source and source.kind is OperandKind.IMMEDIATE and 0 < source.dtype_size < size:
            value = sign_extend_value(value, source.dtype_size * 8, size * 8)
        self.push_value(insn, value, size)

    def push_value(self, insn: Instruction, value: ValueLattice, size: int) -> None:
        location = self.stack(-size, size)
        self.set_stack(location)
        if location is None:
            self.store.invalidate(insn.ea, "possible_alias", "unknown push destination")
            return
        self.store.put(location, size, insn.ea, "push", value)
        self.store.record(insn.ea, "push", "out", location, size)

    def _pop(self, insn: Instruction) -> None:
        destination = insn.operand(0)
        if destination is None or destination.dtype_size not in (2, 4, 8):
            raise Stop("unsupported pop destination", UnknownReason.UNSUPPORTED_OPERAND_SHAPE)
        size = destination.dtype_size
        top = self.stack(0, size)
        value = self.store.scalar(top, size)
        self.store.record(insn.ea, "pop", "in", top, size)
        before = self.address(destination, size) if destination.is_memory else None
        self.set_stack(self.stack(size))
        if destination.kind is OperandKind.REG:
            self.regs.set_register(destination.reg, value, size)
        elif destination.is_memory:
            location = before if insn.stack_destination_adjusted else self.address(destination, size)
            if location is None:
                self.store.invalidate(insn.ea, "possible_alias", "unknown pop destination")
            else:
                self.store.put(location, size, insn.ea, "pop", value)
                self.store.record(insn.ea, "pop", "out", location, size)

    def _update(self, insn: Instruction, op: Operand) -> ValueLattice | None:
        """Only exact fixed-width arithmetic on a scalar memory destination."""
        if op.number or not insn.is_read(0) or op.dtype_size not in (1, 2, 4, 8):
            return None
        if insn.mnem not in ("inc", "dec", "add", "sub", "and", "or", "xor"):
            return None
        left = int_of(self.operand(insn, op))
        if left is None:
            return None
        right = 1
        if insn.mnem not in ("inc", "dec"):
            src = insn.operand(1)
            if src is None or src.kind not in (OperandKind.IMMEDIATE, OperandKind.REG):
                return None
            value = self.operand(insn, src)
            if src.kind is OperandKind.IMMEDIATE and 0 < src.dtype_size < op.dtype_size:
                value = sign_extend_value(value, src.dtype_size * 8, op.dtype_size * 8)
            right = int_of(value)
            if right is None:
                return None
        match insn.mnem:
            case "inc" | "add":
                return Concrete(left + right)
            case "dec" | "sub":
                return Concrete(left - right)
            case "and":
                return Concrete(left & right)
            case "or":
                return Concrete(left | right)
            case _:
                return Concrete(left ^ right)

    def _store(self, insn: Instruction, op: Operand, moved: ValueLattice | None) -> None:
        if not 0 < op.dtype_size <= 64:
            self.store.invalidate(insn.ea, "possible_alias", "unknown store width")
            return
        location = self.address(op, op.dtype_size)
        if location is None:
            self.store.invalidate(insn.ea, "possible_alias", "unresolved store address")
            return
        direction = "inout" if insn.is_read(op.number) else "out"
        value = moved if not op.number and insn.is_pure_definition_of(0) else self._update(insn, op)
        src = insn.operand(1)
        if insn.mnem == "mov" and src and src.kind is OperandKind.REG and op.dtype_size != src.dtype_size:
            value = None
        self.store.put(location, op.dtype_size, insn.ea, "store", value)
        self.store.record(insn.ea, "store", direction, location, op.dtype_size)

    def _transfer(self, insn: Instruction) -> None:
        writes = [op for op in insn.operands if insn.is_written(op.number)]
        memory = [op for op in writes if op.is_memory]
        registers = [op for op in writes if op.kind is OperandKind.REG]
        if insn.enters_kernel or insn.mnem in ("syscall", "sysenter", "int", "svc", "hvc", "smc"):
            raise Stop("unknown system call effects", UnknownReason.INDIRECT_CONTROL_FLOW)
        if (insn.is_repeated or insn.may_write_other_memory or insn.mnem == "enter"
                or insn.mnem.startswith(("pushf", "pusha")) or any(op.kind is OperandKind.SPECIAL for op in writes)):
            self.store.invalidate(insn.ea, "possible_alias", "implicit or variable-size write")
            for op in registers:
                self.regs.invalidate_register(op.reg)
            return
        if not writes:
            return
        locator = self.ex.registry.match(insn)
        moved = None
        if locator and any(op.is_memory for op in insn.operands) and not insn.takes_address:
            moved = locator.copied_value(insn, lambda op: self.operand(insn, op))
        for op in memory:
            self._store(insn, op, moved)
        if not registers:
            return
        if len(registers) == 1 and registers[0].number == 0 and insn.is_pure_definition_of(0):
            dst = registers[0]
            address = insn.operand(1)
            if insn.takes_address and insn.mnem == "lea" and address is not None and address.is_memory:
                moved = self.store.pointer(self.address(address, 0))
            if moved is not None:
                self.regs.set_register(dst.reg, moved, dst.dtype_size)
                return
        if locator and not memory:
            self.regs = locator.apply_forward(insn, self.regs)
        else:
            for op in registers:
                self.regs.invalidate_register(op.reg)

    def _pair(self, insn: AArch64Instruction) -> None:
        """AArch64 pair addresses and sources use the pre-instruction register file."""
        if len(insn.operands) != 4:
            raise Stop("malformed register pair", UnknownReason.UNSUPPORTED_OPERAND_SHAPE)
        first, second, low, high = insn.operands
        if not low.is_memory or not high.is_memory or low.dtype_size != high.dtype_size or low.dtype_size not in (4, 8):
            raise Stop("malformed pair width", UnknownReason.UNSUPPORTED_OPERAND_SHAPE)
        if insn.mnem in ("stp", "stnp"):
            values = self.operand(insn, first), self.operand(insn, second)
            addresses = self.address(low, low.dtype_size), self.address(high, high.dtype_size)
            if None in addresses:
                self.store.invalidate(insn.ea, "possible_alias", "unresolved store pair")
                return
            for loc, value in zip(addresses, values):
                self.store.put(loc, low.dtype_size, insn.ea, "store", value)
                self.store.record(insn.ea, "store", "out", loc, low.dtype_size)
        else:
            values = self.operand(insn, low), self.operand(insn, high)
            for dst, value in zip((first, second), values):
                if insn.is_written(dst.number):
                    if insn.mnem == "ldpsw":
                        value = sign_extend_value(value, 32, 64)
                    self.regs.set_register(dst.reg, value, dst.dtype_size)

    def execute(self, insn: Instruction) -> None:
        if len(insn.operand_written) != len(insn.operands) or any(
            op.number != i or type(op.dtype_size) is not int or not 0 <= op.dtype_size <= 64
            for i, op in enumerate(insn.operands)
        ):
            raise Stop("missing operand metadata", UnknownReason.UNSUPPORTED_OPERAND_SHAPE)
        for op in insn.operands:
            if op.kind is OperandKind.REG and op.reg is None:
                raise Stop("missing register number", UnknownReason.UNSUPPORTED_OPERAND_SHAPE)
        writeback = None
        if isinstance(insn, AArch64Instruction) and insn.writeback is not None:
            writeback = next((op.reg for op in insn.operands if op.is_memory), None)
            if writeback is None:
                raise Stop("missing writeback register", UnknownReason.UNSUPPORTED_OPERAND_SHAPE)
            adjusted = self.store.location(self.regs.get_register(writeback), insn.writeback)
        if isinstance(insn, AArch64Instruction) and insn.mnem in ("stp", "stnp", "ldp", "ldnp", "ldpsw"):
            self._pair(insn)
        elif insn.is_push:
            self._push(insn)
        elif insn.mnem == "pop":
            self._pop(insn)
        else:
            self._transfer(insn)
        for reg in insn.implicit_reg_writes:
            if reg != self.sp or not (insn.is_push or insn.mnem == "pop"):
                self.regs.invalidate_register(reg)
        if writeback is not None:
            self.regs.set_register(writeback, self.store.pointer(adjusted))
