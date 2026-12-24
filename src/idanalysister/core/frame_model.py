"""What one function does with its stack frame, for both engines.

Two questions need the whole function rather than one instruction:

* **Which cell is `[ebp-8]`?** Depends on what the register holds there,
  which `core.stack_positions` follows through the control-flow graph.
* **Can this local have been changed through a pointer?** Yes, if its
  address was taken and that point can reach the call or store in question.
  How *much* can have been changed depends on how large the local is. When
  the database has a type for it, that is the answer. When it hasn't,
  nothing in the binary separates `fill(&s)` followed by `s.d` from
  `fill(&x)` followed by an unrelated `y` next to it, so everything above
  the address counts as reachable.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from idanalysister.core.bitslice import int_of, origins_of
from idanalysister.core.cfg_model import CfgModel
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.insn_model import Instruction, Operand, OperandKind
from idanalysister.core.stack_positions import STACK, StackAddress, StackPositions, StackRange
from idanalysister.core.values import Symbolic, ValueLattice, unknown
from idanalysister.logging_ import get_logger

if TYPE_CHECKING:
    from idanalysister.adapters.ida_port import IdaPort
    from idanalysister.core.insn_cache import InstructionCache
    from idanalysister.locators.base import LocatorRegistry

__all__ = ["FRAME", "STACK", "FrameModel"]

_logger = get_logger("core.frame_model")

#: Offsets from the frame pointer, while nothing is known about where it
#: points. It may hold anything then, so these cells are like those of any
#: other pointer, and unrelated to the spaces of `core.stack_positions`.
FRAME = "frame"

#: Where the object at a stack address ends, if nothing says otherwise: local
#: variables stop short of the return address, the caller's side has no end
#: we know of.
_RETURN_ADDRESS = 0
_NO_END = 1 << 64


@dataclass(frozen=True)
class _TakenAddress:
    """`lea reg, [local]` or an equivalent: from here on, someone may write
    to `range`."""

    #: A hidden handler can already run at a call on the very first instruction.
    ea: int | None
    block_start: int
    range: StackRange
    #: It points below the return address, so not at the caller's arguments.
    is_local: bool


class FrameModel:
    def __init__(
        self,
        port: "IdaPort",
        cache: "InstructionCache",
        registry: "LocatorRegistry",
        cfg: CfgModel,
        func_ea: int,
    ):
        self.port = port
        self.registry = registry
        self.cfg = cfg
        self.func_ea = func_ea
        self.sp_reg = port.stack_pointer_reg()
        self.fp_reg = port.frame_pointer_reg()
        self.positions = StackPositions(port, cache, registry, cfg, func_ea)
        #: False if the scan failed or exceeded its budget. Every answer is then
        #: the cautious one.
        self.complete = self.positions.complete
        self._taken: list[_TakenAddress] = []
        if self.complete:
            self._scan()
        self.positions.release()

    # -- queries --------------------------------------------------------------------
    @property
    def taken_count(self) -> int:
        """Number of address-taking sites that a stack alias query may inspect."""
        return len(self._taken)

    def locate(self, reg: int | None, disp: int, ea: int) -> tuple[str, int] | None:
        """The stack cell `[reg+disp]` names at `ea`, as `(space, offset)`.

        `None` if `reg` is not known to point into the stack. The frame
        pointer is the exception: without a known position its cells are in
        `FRAME`."""
        address = self.positions.address_in(reg, ea)
        if address is not None and address.exact:
            return address.space, address.offset + disp
        if reg is not None and reg == self.sp_reg and ea == self.func_ea and address is None:
            entry = self.cfg.block_containing(ea)
            if entry is not None and not entry.pred_starts:
                # SP at the first instruction defines the coordinate origin,
                # even if the adapter has no stack delta for this head.
                return STACK, disp
        return (FRAME, disp) if reg is not None and reg == self.fp_reg else None

    def may_overlap(self, a: StackRange, b: StackRange) -> bool:
        """Whether two ranges can have a byte in common. Not meant for
        comparing `FRAME` with a stack space, see
        `frame_pointer_may_point_into_stack`."""
        return self.positions.may_overlap(a, b)

    def points_elsewhere(self, value: ValueLattice) -> bool:
        """A pointer derived from any writable input could have changed to point into this frame."""
        return int_of(value) is not None and all(
            self.port.is_read_only(origin, self.port.pointer_size()) for origin in origins_of(value)
        )

    def may_be_written_through_pointer(self, space: str, low: int, high: int, ea: int, below: int = 0) -> bool:
        """Whether code at `ea` may hold a pointer to the local at
        `[low, high)`: its address was taken somewhere that reaches `ea`.
        `below` is how far below the pointer the write in question goes
        (`mov [eax-8], ecx`)."""
        if not self.complete:
            return True
        wanted = StackRange(space, low, high)
        anywhere = space == FRAME and self.frame_pointer_may_point_into_stack(ea)
        for taken in self._taken:
            if taken.ea is not None and not self._reaches(taken.ea, taken.block_start, ea):
                continue
            if anywhere:
                return True
            reach = taken.range._replace(low=taken.range.low - below)
            if (reach.space == FRAME) != (space == FRAME):
                continue
            if space == STACK and low >= _RETURN_ADDRESS and taken.is_local:
                continue
            if reach.space == space and self.positions.restarts(space, taken.block_start):
                return True  # a pointer into the same space, of an earlier round
            if self.may_overlap(reach, wanted):
                return True
        return False

    def frame_pointer_may_point_into_stack(self, ea: int) -> bool:
        """Whether the frame pointer, its position at `ea` being unknown,
        may point into the stack all the same: it does on one of the paths
        here, or it has been given back a value it had earlier in this
        function (`popa`, `pop ebp`)."""
        return not self.complete or self.positions.address_in(self.fp_reg, ea) is not None

    # -- scan -----------------------------------------------------------------------
    def _scan(self) -> None:
        code = [
            (instr, block.start_ea) for block in self.cfg.blocks for instr in self.positions.instructions(block)
        ]
        self._record_handler_writes()
        checked = set().union(*(self._compared_with_stack_pointer(instr) for instr, _block in code))
        for instr, block_start in code:
            if instr.is_control_transfer:
                continue
            copies_fp = self._copies_register(instr, self.fp_reg)
            if not (instr.takes_address or copies_fp or self._copies_register(instr, self.sp_reg)):
                # A pointer adjusted in place can now name a different
                # variable, even below the address originally taken by lea.
                for op in instr.operands:
                    if (
                        op.kind is OperandKind.REG
                        and op.reg not in (self.sp_reg, self.fp_reg)
                        and instr.is_written(op.number)
                        and instr.is_read(op.number)
                    ):
                        address = self.positions.assigned_address(op.reg, block_start, instr.ea)
                        if address is not None:
                            self._record_range(
                                instr, block_start, address.space, address.offset, unbounded=not address.exact
                            )
                        elif self.positions.address_in(op.reg, instr.ea) and not self.positions.sets_constant(
                            instr, op.reg
                        ):
                            # A pointer stepping through a buffer in a loop,
                            # or moved by an amount only known at run time.
                            self._record_range(instr, block_start, STACK, 0, unbounded=True)
                continue
            destination = next(
                (op.reg for op in instr.operands if op.kind is OperandKind.REG and instr.is_written(op.number)), None
            )
            if destination is not None:
                if destination in (self.sp_reg, self.fp_reg) and not self._is_exchange(instr):
                    # Still under observation: `core.stack_positions` knows
                    # where these two point, and copies of them come by here.
                    continue
                if destination in checked and self._only_compared_with_stack_pointer(instr, block_start, destination):
                    continue
            self._record_taken_address(instr, block_start, copies_fp)

    def _record_handler_writes(self) -> None:
        """Locals set in code that nothing in the flow graph leads to:
        exception handlers. Any call may throw, and what it then runs is
        the same to its caller as a write through a pointer."""
        entry = self.cfg.block_containing(self.func_ea)
        if entry is None:
            return

        def remember(written: StackRange) -> None:
            self._taken.append(_TakenAddress(None, entry.start_ea, written, is_local=False))

        ordinary = self.cfg.blocks_after(entry.start_ea) | {entry.start_ea}
        for block in self.cfg.blocks:
            if block.start_ea in ordinary:
                continue
            for instr in self.positions.instructions(block):
                if instr.may_write_other_memory:
                    # An implicit store can land in either coordinate system.
                    remember(StackRange(STACK, -_NO_END, _NO_END))
                    remember(StackRange(FRAME, -_NO_END, _NO_END))
                    return
                for op in instr.operands:
                    if not op.is_memory or not instr.is_written(op.number) or op.segment_name:
                        continue
                    location = self.locate(op.reg, op.disp, instr.ea)
                    if location is None and op.reg != self.sp_reg:
                        continue
                    space, low = location or (STACK, 0)
                    dynamic = location is None or op.has_index or instr.is_repeated
                    written = (StackRange(space, -_NO_END, _NO_END) if dynamic
                               else StackRange(space, low, low + (op.dtype_size or self.port.pointer_size())))
                    remember(written)
                    if space == FRAME:
                        # In fragments with no prologue, ordinary accesses
                        # live in FRAME. The handler could also change a
                        # slot reached through SP in the main body.
                        remember(StackRange(STACK, -_NO_END, _NO_END))

    def _record_taken_address(self, instr: Instruction, block_start: int, copies_fp: bool) -> None:
        operand = next((op for op in instr.operands if op.is_memory), None) if instr.takes_address else None
        if operand is not None:
            reg, disp = operand.reg, operand.disp
            # In [ecx+esi], either operand can hold a pointer to a local.
            if operand.has_index and self.positions.address_in(reg, instr.ea) is None:
                if operand.index_reg == self.fp_reg or self.positions.address_in(operand.index_reg, instr.ea):
                    reg = operand.index_reg
        else:
            # `mov rdi, rsp` is the short form of `lea rdi, [rsp+0]`, and
            # `push ebp` passes whatever local `ebp` points to.
            reg, disp = (self.fp_reg if copies_fp else self.sp_reg), 0
        location = self.locate(reg, disp, instr.ea)
        address = self.positions.address_in(reg, instr.ea)
        indexed = operand is not None and operand.has_index
        if address is not None and not address.exact and (location is not None or disp < 0 or indexed):
            # A pointer into the stack, and no telling where. (For a general
            # register pointing upward from there, what was recorded when it
            # was set covers it.)
            everything = StackRange(STACK, -_NO_END, _NO_END)
            self._taken.append(_TakenAddress(instr.ea, block_start, everything, is_local=False))
        if location is None or (operand is None and location[0] == FRAME):
            return  # (the caller's frame pointer, being saved)
        space, low = location
        # Passing the classic frame pointer hands out the whole frame.
        whole_frame = operand is None and copies_fp and (space != STACK or low == -self.port.pointer_size())
        self._record_range(instr, block_start, space, low, unbounded=indexed or whole_frame)

    def _record_range(
        self, instr: Instruction, block_start: int, space: str, low: int, *, unbounded: bool
    ) -> None:
        if unbounded:
            low, high, is_local = -_NO_END, _NO_END, False
        else:
            is_local = space == FRAME or self._is_below_return_address(StackAddress(space, low))
            declared = self._declared_extent(space, low, instr.ea)
            if declared is not None:
                low, high = declared
            else:
                high = _RETURN_ADDRESS if space in (STACK, FRAME) and low < _RETURN_ADDRESS else _NO_END
        self._taken.append(_TakenAddress(instr.ea, block_start, StackRange(space, low, high), is_local))

    def _is_below_return_address(self, address: StackAddress) -> bool:
        highest = self.positions.highest_stack_offset(address)
        return highest is not None and highest < _RETURN_ADDRESS

    def _declared_extent(self, space: str, offset: int, ea: int) -> tuple[int, int] | None:
        """`[low, high)` of the variable the database declares at `offset`."""
        if space == FRAME:
            return None
        if space != STACK:
            # The database has one list of variables, positioned by IDA's
            # stack deltas. With a frame pointer in another space, the same
            # offset is two different cells.
            frame = self.positions.address_in(self.fp_reg, ea)
            if frame is None or frame.space != space:
                return None
        return self.port.declared_stack_variable(self.func_ea, offset)

    # -- recognizing instructions ---------------------------------------------------
    def _is_exchange(self, instr: Instruction) -> bool:
        return sum(op.kind is OperandKind.REG and instr.is_written(op.number) for op in instr.operands) > 1

    def _compared_with_stack_pointer(self, instr: Instruction) -> set[int]:
        """Registers that `instr` reads along with the stack pointer,
        writing neither."""
        regs = {op.reg for op in instr.operands if op.kind is OperandKind.REG}
        if self.sp_reg not in regs or any(instr.is_written(op.number) for op in instr.operands):
            return set()
        return regs - {self.sp_reg}

    def _only_compared_with_stack_pointer(self, taker: Instruction, block_start: int, reg: int) -> bool:
        """Whether the address `taker` puts in `reg` is used for nothing but
        comparisons with the stack pointer, and so is no pointer to
        anything. Debug builds check that a callee restored `esp` (`mov esi,
        esp` ... `cmp esi, esp`); stack probes compute where to stop (`lea
        eax, [esp-0A000h]` ... `cmp esp, eax`)."""
        seen: set[int] = set()
        pending = [(block_start, taker.ea)]
        while pending:
            start, after = pending.pop()
            block = self.cfg.block_at(start)
            replaced = False
            for instr in self.positions.instructions(block):
                if instr.ea <= after:
                    continue
                if reg in self._compared_with_stack_pointer(instr):
                    continue
                if instr.is_call and reg not in self.port.call_clobbered_registers():
                    continue
                if instr.is_call or reg in instr.implicit_reg_writes:
                    return False  # an argument, or `rep movsd`
                mentions = [op for op in instr.operands if self._mentions(op, reg)]
                if not mentions:
                    continue
                if any(op.kind is not OperandKind.REG or not instr.is_pure_definition_of(op.number) for op in mentions):
                    return False
                replaced = True
                break
            if replaced:
                continue
            for successor in self.cfg.successors(block):
                if successor.start_ea not in seen:
                    seen.add(successor.start_ea)
                    pending.append((successor.start_ea, -1))
        return True

    def _mentions(self, op: Operand, reg: int) -> bool:
        if op.kind is OperandKind.REG:
            return self.positions.parent_of(op.reg, op.dtype_size) == reg
        return op.is_memory and reg in (op.reg, op.index_reg)

    def _copies_register(self, instr: Instruction, reg: int | None) -> bool:
        if reg is None or not any(
            op.kind is OperandKind.REG and op.reg == reg and op.dtype_size in (0, self.port.pointer_size())
            for op in instr.operands
        ):
            return False
        if self._is_exchange(instr):
            return True
        locator = self.registry.match(instr)
        if locator is None:
            return False
        marker = Symbolic("<copied register>")

        def read(op: Operand) -> ValueLattice:
            if op.kind is OperandKind.REG and op.reg == reg:
                return marker
            return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE)

        try:
            return locator.copied_value(instr, read) == marker
        except Exception:
            _logger.exception("Locator %s raised in copied_value at %#x", locator.name, instr.ea)
            return False

    # -- reachability ---------------------------------------------------------------
    def _reaches(self, source: int, source_block: int, ea: int) -> bool:
        block = self.cfg.block_containing(ea)
        if block is None:
            return True
        if block.start_ea == source_block and source < ea:
            return True
        return block.start_ea in self.cfg.blocks_after(source_block)
