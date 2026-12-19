"""Use the existing bounded type decoder over the replay's current bytes."""

from __future__ import annotations

from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.values import ValueLattice
from idanalysister.memory.model import MemoryLocation, MemoryRequest
from idanalysister.memory.store import Cell, Store, bytes_of, missing
from idanalysister.postproc.base import CallContext
from idanalysister.postproc.typed import Interpret, _Decoder, _Failure
from idanalysister.typespec.data import DataType


class _ObjectDecoder(_Decoder):
    """Each inline object starts at logical index 1, including stack objects.

    The index is never passed to the database. Pointer fields load from the
    reconstructed object and begin a new bounded window in the same Store.
    """

    def __init__(
        self, store: Store, location: MemoryLocation, cells: list[Cell], request: MemoryRequest,
        context: CallContext | None, target_ea: int,
    ):
        step = Interpret(request.data_type, store.budget.max_bytes, request.max_elements, request.max_depth)
        super().__init__(step, store.port, context, None)
        self.store = store
        self.origin = location
        self.cells = cells
        self.target_ea = target_ea

    def _range(self, address: int, size: int) -> None:
        if self.cells is not None and address - 1 + size > len(self.cells):
            raise _Failure("typed read exceeds requested object", UnknownReason.BUDGET_EXCEEDED)
        start = self.store.offset(self.origin, address - 1, size)
        if address < 1 or start is None:
            raise _Failure("address outside database width", UnknownReason.MEMORY_READ_FAILED)
        if not self.store.within_object(self.origin, start, size):
            raise _Failure("typed read exceeds declared stack object", UnknownReason.UNSUPPORTED_OPERAND_SHAPE)

    def _bytes(self, address: int, size: int, kind: str) -> bytes:
        self._range(address, size)
        self.remaining -= size
        if self.remaining < 0:
            raise _Failure("typed read byte limit", UnknownReason.BUDGET_EXCEEDED)
        offset = address - 1
        if self.cells is not None:
            cells = self.cells[offset:offset + size]
        else:
            cells = self.store.read(self.store.offset(self.origin, offset), size)
        raw = bytes_of(cells)
        if raw is None:
            reason = missing(cells)
            raise _Failure(reason.detail, reason.reason)
        return raw

    def _at(self, spec: DataType, address: int, depth: int):
        spec, depth = self._resolve(spec, depth)
        if spec.kind != "pointer":
            return super()._at(spec, address, depth)

        self._depth(depth + 1)
        self._range(address, self.word)
        self.remaining -= self.word
        if self.remaining < 0:
            raise _Failure("typed pointer read limit", UnknownReason.BUDGET_EXCEEDED)
        slot = self.store.offset(self.origin, address - 1)
        pointer = self.store.scalar(slot, self.word)
        target = self.store.location(pointer, size=1)
        if target is None:
            raise _Failure("unresolved or null object pointer", UnknownReason.MEMORY_READ_FAILED)
        self.store.record(self.target_ea, "dereference", "in", slot, self.word)
        before = self.origin, self.cells
        try:
            self.origin, self.cells = target, None
            return self._at(spec.element, 1, depth + 1)
        finally:
            self.origin, self.cells = before


def decode(
    store: Store, location: MemoryLocation, cells: list[Cell], request: MemoryRequest,
    context: CallContext | None, target_ea: int,
) -> ValueLattice:
    try:
        decoder = _ObjectDecoder(store, location, cells, request, context, target_ea)
        return decoder._at(request.data_type, 1, 0)
    except _Failure as error:
        return error.value
