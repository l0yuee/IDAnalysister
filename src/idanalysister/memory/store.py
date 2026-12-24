"""Sparse little-endian byte storage for one independent CFG replay.

A missing stack byte has no definition. A missing absolute byte can be
read from the static database only until a possible alias invalidates the
image. A later definite write can replace any subset of those bytes.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from itertools import groupby
from typing import TYPE_CHECKING

from idanalysister.core.bitslice import adjust_argument, int_of
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.values import ArgumentValue, Concrete, ValueLattice, unknown
from idanalysister.memory.model import MemoryLocation
from idanalysister.memory.results import MemoryEvent, MemorySpan

if TYPE_CHECKING:
    from idanalysister.adapters.ida_port import IdaPort


class Stop(Exception):
    """A route cannot be completed under its declared limits."""

    def __init__(self, detail: str, reason: UnknownReason = UnknownReason.BUDGET_EXCEEDED):
        super().__init__(detail)
        self.failure = unknown(reason, detail)


@dataclass(slots=True)
class Budget:
    """All routes of a query draw from the same work limits."""

    steps: int
    max_bytes: int
    events: int
    work: int = 2 << 20
    reads: int = 16384
    cancelled: Callable[[], bool] | None = None

    def tick(self, count: int = 1) -> None:
        if self.cancelled and self.cancelled():
            raise Stop("cancelled")
        self.steps -= count
        if self.steps < 0:
            raise Stop("memory replay step limit")

    def charge(self, size: int) -> None:
        self.work -= size
        if self.work < 0:
            raise Stop("memory replay byte work limit")


@dataclass(frozen=True, slots=True)
class Cell:
    # An (entry-SP offset, byte index) pair denotes a fragment of a
    # symbolic stack pointer. Its actual address bytes remain unavailable.
    data: int | tuple[int, int] | None
    source: str
    ea: int | None = None
    assumptions: tuple[str, ...] = ()


_STATIC = tuple(Cell(i, "static_snapshot", assumptions=("static_memory_snapshot",)) for i in range(256))
_UNMAPPED = Cell(None, "unmapped")
_UNSET = Cell(None, "uninitialized")


def bytes_of(cells: list[Cell]) -> bytes | None:
    if any(type(cell.data) is not int for cell in cells):
        return None
    return bytes(cell.data for cell in cells)


def missing(cells: list[Cell]):
    if any(cell.data is None and cell.source not in ("unmapped", "uninitialized") for cell in cells):
        return unknown(UnknownReason.MUTATED_MEMORY_CONTENT, "write or possible alias left unknown bytes")
    if any(cell.source == "unmapped" for cell in cells):
        return unknown(UnknownReason.MEMORY_READ_FAILED, "database bytes unavailable")
    return unknown(UnknownReason.NO_DEFINITION_FOUND, "missing bytes or symbolic stack address")


def spans(cells: list[Cell], *, withheld: bool) -> tuple[MemorySpan, ...]:
    """Coalesce adjacent bytes, retaining the last writer and gaps."""
    def key(cell: Cell):
        return cell.source, cell.ea, cell.assumptions, type(cell.data) is int

    result = []
    offset = 0
    for (source, ea, assumptions, known), items in groupby(cells, key):
        if len(result) >= 16384:
            raise Stop("byte provenance span limit")
        group = list(items)
        data = bytes_of(group) if known and not withheld else None
        result.append(MemorySpan(offset, len(group), data, source, ea, assumptions))
        offset += len(group)
    return tuple(result)


class Store:
    def __init__(self, port: IdaPort, budget: Budget, owner: int):
        self.port = port
        self.budget = budget
        self.owner = owner
        self.bounds: dict[int, tuple[int, int] | None] = {}
        self.word = port.pointer_size()
        self.limit = 1 << (8 * self.word)
        self.entry_sp = ArgumentValue.seed(0, self.word)
        self.cells: dict[str, dict[int, Cell]] = {"stack": {}, "absolute": {}}
        self.clobber: Cell | None = None
        self.events: list[MemoryEvent] = []
        self.assumptions: set[str] = set()

    def record(
        self, ea: int, kind: str, direction: str, location: MemoryLocation | None, size: int | None,
        argument: int | None = None, summary: str = "", detail: str = "",
    ) -> None:
        self.budget.events -= 1
        if self.budget.events < 0:
            raise Stop("memory event limit")
        self.events.append(MemoryEvent(ea, kind, direction, location, size, argument, summary, detail))

    def invalidate(self, ea: int, kind: str, detail: str) -> None:
        self.cells["stack"].clear()
        self.cells["absolute"].clear()
        self.clobber = Cell(None, kind, ea)
        self.record(ea, kind, "out", None, None, detail=detail)

    def offset(self, base: MemoryLocation | None, delta: int, size: int = 0) -> MemoryLocation | None:
        if base is None:
            return None
        start = base.offset + delta
        if base.space == "stack":
            if not -self.limit // 2 <= start < self.limit // 2 or start + size > self.limit // 2:
                return None
        elif not 0 <= start < self.limit or start + size > self.limit or (size and not start):
            return None
        return MemoryLocation(base.space, start)

    def location(self, value: ValueLattice, delta: int = 0, size: int = 0) -> MemoryLocation | None:
        """Only the original SP and exact, full-width displacements are stack addresses."""
        if isinstance(value, ArgumentValue) and value.size == self.word and not value.bit_offset:
            if value.operation == "add" and value.source == self.entry_sp:
                return self.offset(MemoryLocation("stack", value.operand), delta, size)
            if value == self.entry_sp:
                return self.offset(MemoryLocation("stack", 0), delta, size)
        number = int_of(value)
        if type(number) is int and 0 <= number < self.limit and (number or not (size or delta)):
            return self.offset(MemoryLocation("absolute", number), delta, size)
        return None

    def pointer(self, location: MemoryLocation | None) -> ValueLattice:
        if location is None:
            return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "unknown pointer")
        if location.space == "stack":
            return adjust_argument(self.entry_sp, location.offset, self.word)
        return Concrete(location.offset)

    def within_object(self, base: MemoryLocation, start: MemoryLocation, size: int) -> bool:
        """Bound object-level operations by the declared pointee, including nested fields."""
        if not size or base.space != "stack":
            return True
        if base.offset not in self.bounds:
            self.bounds[base.offset] = self.port.declared_stack_variable(self.owner, base.offset)
        declared = self.bounds[base.offset]
        return declared is None or declared[0] <= start.offset and start.offset + size <= declared[1]

    def _snapshot(self, address: int, size: int) -> list[Cell]:
        # Split partially unmapped reads to keep valid prefixes of e.g.
        # a NUL-terminated string. Large entirely missing ranges stay cheap.
        self.budget.reads -= 1
        if self.budget.reads < 0:
            raise Stop("static read limit")
        data = self.port.read_bytes(address, size)
        if type(data) is bytes and len(data) == size:
            self.assumptions.add("static_memory_snapshot")
            return [_STATIC[byte] for byte in data]
        if size == 1:
            return [_UNMAPPED]
        if size >= 64 and not self.port.is_mapped(address) and not self.port.is_mapped(address + size - 1):
            return [_UNMAPPED] * size
        half = size // 2
        return self._snapshot(address, half) + self._snapshot(address + half, size - half)

    def read(self, location: MemoryLocation, size: int) -> list[Cell]:
        self.budget.charge(size)
        target = self.cells[location.space]
        data = []
        cursor = location.offset
        stop = cursor + size
        while cursor < stop:
            cell = target.get(cursor, self.clobber)
            if cell is None and location.space == "absolute":
                start = cursor
                while cursor < stop and cursor not in target:
                    cursor += 1
                data.extend(self._snapshot(start, cursor - start))
            else:
                data.append(cell or _UNSET)
                cursor += 1
        return data

    def scalar(self, location: MemoryLocation | None, size: int) -> ValueLattice:
        if not 0 < size <= 16 or self.offset(location, 0, size) is None:
            return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "unresolved scalar address or width")
        cells = self.read(location, size)
        raw = bytes_of(cells)
        if raw is not None:
            return Concrete(int.from_bytes(raw, "little"))
        if size == self.word and type(cells[0].data) is tuple:
            offset = cells[0].data[0]
            if all(cell.data == (offset, index) for index, cell in enumerate(cells)):
                return self.pointer(MemoryLocation("stack", offset))
        return missing(cells)

    def put(
        self, location: MemoryLocation, size: int, ea: int, kind: str,
        data: bytes | list[Cell] | ValueLattice | None,
    ) -> None:
        """A partial write replaces exactly the touched lanes, including unknown lanes."""
        self.budget.charge(size)
        if not size:
            return
        assumptions = tuple(sorted(self.assumptions))
        target = self.cells[location.space]
        start = location.offset
        if isinstance(data, ValueLattice):
            number = int_of(data)
            if type(number) is int:
                data = (number & ((1 << (8 * size)) - 1)).to_bytes(size, "little")
            else:
                pointer = self.location(data)
                if pointer and pointer.space == "stack" and size == self.word:
                    for index in range(size):
                        target[start + index] = Cell((pointer.offset, index), kind, ea, assumptions)
                    return
                data = None
        if data is None:
            cell = Cell(None, kind, ea, assumptions)
            for i in range(start, start + size):
                target[i] = cell
            return
        if len(data) != size:
            raise Stop("inconsistent write extent", UnknownReason.INTERNAL_ERROR)
        # A fill of one MiB needs one Cell, regardless of the number of bytes.
        shared = {}
        for index, byte in enumerate(data):
            value = byte.data if isinstance(byte, Cell) else byte
            if value not in shared:
                shared[value] = Cell(value, kind, ea, assumptions)
            target[start + index] = shared[value]
