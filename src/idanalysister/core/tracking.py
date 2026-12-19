"""Observations for a single forward argument query.

Only the most recent simulation of each block contributes events. In
particular, a transient fact on the first pass through a loop must not
become a permanent definition or use in the public report.
"""

from __future__ import annotations

from dataclasses import dataclass

from idanalysister.core.bitslice import slice_value
from idanalysister.core.cfg_model import CfgModel
from idanalysister.core.frame_model import FrameModel
from idanalysister.core.ida_types import BasicBlockInfo
from idanalysister.core.insn_model import Instruction, OperandKind
from idanalysister.core.state import AbstractState, StackCell
from idanalysister.core.values import ArgumentValue, Symbolic, ValueLattice, argument_views


@dataclass(frozen=True)
class TrackedLocation:
    """A register view or a cell within a named stack space. Sizes are bytes."""

    value: Symbolic
    size: int
    reg: int | None = None  # canonical parent
    bit_offset: int = 0
    space: str | None = None
    stack_offset: int | None = None
    is_original: bool = True

    @property
    def kind(self) -> str:
        return "register" if self.reg is not None else "stack"


@dataclass(frozen=True)
class ArgumentAccess:
    """A read, address component or definition at one program point."""

    ea: int
    mnemonic: str
    location: TrackedLocation
    role: str
    operand_index: int | None = None


def _location(
    value: ArgumentValue, reg: int | None = None, bit_offset: int = 0, cell: StackCell | None = None
) -> TrackedLocation:
    return TrackedLocation(
        Symbolic(value.expr), value.size, reg, bit_offset,
        cell[0] if cell else None, cell[1] if cell else None, value.is_original,
    )


def _views(value: ArgumentValue, reg: int | None = None, cell: StackCell | None = None):
    """A widened copy can still have an exact original in its low bits."""
    yield _location(value, reg, value.bit_offset, cell)
    if value.original_size < value.size:
        low = slice_value(value, 0, value.original_size * 8)
        if isinstance(low, ArgumentValue) and low.is_original:
            yield _location(low, reg, value.bit_offset, cell)


class TrackingHistory:
    """Optional observations kept outside AbstractState and its fixed point."""

    def __init__(self, arg_index: int):
        self.arg_index = arg_index
        self._blocks: dict[int, list[ArgumentAccess]] = {}
        self._events: list[ArgumentAccess] = []
        self.complete = False
        self.stack_complete = False
        self.live_locations: tuple[TrackedLocation, ...] = ()
        self.derived_values: tuple[TrackedLocation, ...] = ()
        self.definitions: tuple[ArgumentAccess, ...] = ()
        self.uses: tuple[ArgumentAccess, ...] = ()
        self.last_uses: tuple[int, ...] = ()
        self.last_use: int | None = None

    def begin_block(self, start: int) -> None:
        self._events = []
        self._blocks[start] = self._events

    def _access(
        self, instr: Instruction, role: str, operand: int | None, value: ValueLattice,
        reg: int | None = None, bit_offset: int = 0, cell: StackCell | None = None,
    ) -> None:
        if isinstance(value, ArgumentValue) and value.arg_index == self.arg_index:
            location = _location(value, reg, bit_offset, cell)
            self._events.append(ArgumentAccess(instr.ea, instr.mnem, location, role, operand))

    def reads(self, instr: Instruction, state: AbstractState, frame: FrameModel) -> None:
        # xor r,r and sub r,r do not consume the old value, even if the
        # processor describes both operands as reads.
        dst, src = instr.operand(0), instr.operand(1)
        if (instr.mnem in ("xor", "sub") and dst and src and dst.kind is src.kind is OperandKind.REG
                and dst.reg == src.reg and dst.dtype_size == src.dtype_size):
            return
        for op in instr.operands:
            if op.kind is OperandKind.REG:
                if instr.is_read(op.number) or (op.number == 0 and instr.mnem.startswith("cmov")):
                    view = frame.port.register_view(op.reg, op.dtype_size)
                    self._access(
                        instr, "read", op.number, state.get_register(op.reg, op.dtype_size),
                        view.parent if view else op.reg, view.bit_offset if view else 0,
                    )
            elif op.is_memory:
                for role, reg in (("base", op.reg), ("index", op.index_reg)):
                    if reg is not None:
                        width = dst.dtype_size if instr.takes_address and dst is not None else 0
                        self._access(instr, role, op.number, state.get_register(reg, width), frame.positions.parent_of(reg))
                if (frame.complete and instr.is_read(op.number) and not instr.takes_address
                        and not op.has_index and not op.segment_name):
                    address = frame.locate(op.reg, op.disp, instr.ea)
                    if address is not None:
                        cell = (*address, op.dtype_size or frame.port.pointer_size())
                        self._access(instr, "read", op.number, state.load_stack(*cell), cell=cell)

    def register_writes(self, instr: Instruction, state: AbstractState, frame: FrameModel) -> None:
        for op in instr.operands:
            if op.kind is OperandKind.REG and instr.is_written(op.number):
                view = frame.port.register_view(op.reg, op.dtype_size)
                self._access(
                    instr, "write", op.number, state.get_register(op.reg, op.dtype_size),
                    view.parent if view else op.reg, view.bit_offset if view else 0,
                )

    def stack_write(
        self, instr: Instruction, operand: int | None, cell: StackCell, state: AbstractState
    ) -> None:
        self._access(instr, "write", operand, state.load_stack(*cell), cell=cell)

    def finish(
        self, cfg: CfgModel, entry: BasicBlockInfo, target: BasicBlockInfo,
        target_ea: int, state: AbstractState, stack_complete: bool,
    ) -> None:
        locations = {}
        for reg, stored in sorted(state.registers.items()):
            for value in argument_views(stored):
                if value.arg_index == self.arg_index:
                    locations.update(dict.fromkeys(_views(value, reg=reg)))
        if stack_complete:
            for cell, value in sorted(state.stack.items()):
                if isinstance(value, ArgumentValue) and value.arg_index == self.arg_index:
                    locations.update(dict.fromkeys(_views(value, cell=cell)))
        self.live_locations = tuple(loc for loc in locations if loc.is_original)
        self.derived_values = tuple(loc for loc in locations if not loc.is_original)
        events = [event for start in sorted(self._blocks) for event in self._blocks[start]]
        self.definitions = tuple(e for e in events if e.role == "write")
        self.uses = tuple(e for e in events if e.role != "write")
        self._last_reads(cfg, entry, target, target_ea)
        self.stack_complete = stack_complete
        self.complete = True

    def _last_reads(self, cfg: CfgModel, entry: BasicBlockInfo, target: BasicBlockInfo, target_ea: int) -> None:
        """Find final observed reads by control flow, never by largest EA."""
        pending = [(target, target_ea)]
        seen = set()
        last: set[int] = set()
        missing = False
        while pending:
            block, limit = pending.pop()
            reads = self._blocks[block.start_ea]
            found = next((event for event in reversed(reads) if event.ea < limit and event.role != "write"), None)
            if found:
                last.add(found.ea)
                continue
            if block == entry:
                missing = True
            for pred in cfg.predecessors(block):
                if pred.start_ea in self._blocks and pred.start_ea not in seen:
                    seen.add(pred.start_ea)
                    pending.append((pred, pred.end_ea))
        self.last_uses = tuple(sorted(last))
        if len(last) == 1 and not missing:
            self.last_use = self.last_uses[0]
