"""Bounded interpretation of constants and static IDB data at one call site."""

from __future__ import annotations

from dataclasses import dataclass
from math import isfinite
from struct import pack, unpack
from typing import TYPE_CHECKING

from idanalysister.core.bitslice import origins_of, with_origins
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.values import Concrete, MemoryRef, Unknown, ValueKind, ValueLattice, unknown
from idanalysister.postproc.base import CallContext, ContextProcessor
from idanalysister.typespec.data import (
    ENCODINGS,
    MAX_BYTES,
    MAX_DEPTH,
    MAX_ELEMENTS,
    AggregateValue,
    DataType,
    bounded,
)

if TYPE_CHECKING:
    from idanalysister.adapters.ida_port import IdaPort
    from idanalysister.core.evidence import TraceRecorder


class _Failure(Exception):
    def __init__(self, detail: str, reason: UnknownReason = UnknownReason.UNSUPPORTED_OPERAND_SHAPE):
        self.value = unknown(reason, detail)


def _constant(value: ValueLattice) -> int | float:
    if isinstance(value, MemoryRef):
        value = value.value
    if isinstance(value, Unknown):
        raise _Failure(value.detail, value.reason)
    if not isinstance(value, Concrete) or type(value.value) not in (int, float):
        raise _Failure("expected a concrete scalar")
    return value.value


def _scalar(spec: DataType, raw: int | float) -> Concrete:
    if spec.kind == "float":
        fmt = "<f" if spec.size == 4 else "<d"
        if type(raw) is float:
            try:
                data = pack(fmt, raw)
            except OverflowError:
                raise _Failure("float out of range") from None
        else:
            data = (raw & ((1 << (8 * spec.size)) - 1)).to_bytes(spec.size, "little")
        number = unpack(fmt, data)[0]
        if not isfinite(number):
            raise _Failure("non-finite float")
        return Concrete(number, ValueKind.FLOAT)
    if type(raw) is not int:
        raise _Failure("expected an integer")
    bits = spec.size * 8
    value = raw & ((1 << bits) - 1)
    if spec.signed and value >> (bits - 1):
        value -= 1 << bits
    if spec.kind == "enum":
        for key, label in spec.values:
            if key == value:
                return Concrete(label, ValueKind.STRING)
    if spec.kind == "flags":
        rest = value
        labels = []
        for mask, label in spec.values:
            if (mask and rest & mask == mask) or not (mask or value):
                labels.append(label)
                rest &= ~mask
        if rest or not labels:
            labels.append(hex(rest))
        return Concrete(" | ".join(labels), ValueKind.STRING)
    return Concrete(value)


@dataclass(frozen=True)
class Interpret(ContextProcessor):
    """A stateless processing step. A fresh budget and type cache belong to each invocation."""

    data_type: DataType
    max_bytes: int = 65536
    max_elements: int = 1024
    max_depth: int = 8
    name = "typed"

    def __post_init__(self):
        if type(self.data_type) is not DataType:
            raise ValueError("expected a DataType")
        bounded(self.max_bytes, "max_bytes", 0, MAX_BYTES)
        bounded(self.max_elements, "max_elements", 0, MAX_ELEMENTS)
        bounded(self.max_depth, "max_depth", 0, MAX_DEPTH)

    def process_context(
        self, value: ValueLattice, port: IdaPort, context: CallContext | None, recorder: TraceRecorder | None
    ) -> ValueLattice:
        try:
            raw = _constant(value)
            decoder = _Decoder(self, port, context, recorder)
            result = decoder.decode(self.data_type, raw)
            origins = (*origins_of(value), *decoder.origins)
            return with_origins(result, origins) if origins else result
        except _Failure as exc:
            return exc.value
        except Exception:
            return unknown(UnknownReason.ADAPTER_ERROR, "could not access database data or type information")


class _Decoder:
    def __init__(
        self, step: Interpret, port: IdaPort, context: CallContext | None, recorder: TraceRecorder | None
    ):
        self.port = port
        self.context = context
        self.recorder = recorder
        self.remaining = step.max_bytes
        self.elements = step.max_elements
        self.max_depth = step.max_depth
        self.word = port.pointer_size()
        if type(self.word) is not int or self.word not in (4, 8):
            raise _Failure("unsupported pointer size")
        self.limit = 1 << (8 * self.word)
        self.named: dict[str, DataType] = {}
        self.spans: dict[tuple[int, int], int] = {}
        self.declarations = MAX_ELEMENTS * 2
        self.named_nodes = MAX_ELEMENTS * 2
        self.label_chars = MAX_BYTES
        # Track logical read starts once, even for strings decoded byte by
        # byte. Replay uses its own locations and never publishes this map.
        self.origins: dict[int, None] = {}

    def _depth(self, depth: int) -> None:
        if depth > self.max_depth:
            raise _Failure("type nesting limit", UnknownReason.BUDGET_EXCEEDED)

    def _charge_named(self, spec: DataType, depth: int) -> None:
        """Bound all retained declarations, including out-of-line targets and label maps."""
        self._depth(depth)
        self.named_nodes -= 1 + len(spec.values)
        if self.named_nodes < 0:
            raise _Failure("named type complexity limit", UnknownReason.BUDGET_EXCEEDED)
        if spec.element is not None:
            self._charge_named(spec.element, depth + 1)
        for _, _, field in spec.fields:
            self._charge_named(field, depth + 1)

    def _resolve(self, spec: DataType, depth: int) -> tuple[DataType, int]:
        self._depth(depth)
        while spec.kind == "named":
            depth += 1
            self._depth(depth)
            name = spec.name
            if name not in self.named:
                getter = getattr(self.port, "get_named_type", None)
                declared = getter(name) if getter else None
                if type(declared) is not DataType:
                    raise _Failure("missing or unsupported database type")
                self._charge_named(declared, depth)
                self.named[name] = declared
                if self.recorder:
                    self.recorder.record("named_type", detail=name)
            spec = self.named[name]
        return spec, depth

    def _span(self, spec: DataType, depth: int) -> int:
        """Compute inline stride before reading. A pointer's target is out of line."""
        self.declarations -= 1
        if self.declarations < 0:
            raise _Failure("type layout complexity limit", UnknownReason.BUDGET_EXCEEDED)
        spec, depth = self._resolve(spec, depth)
        key = id(spec), depth
        if key in self.spans:
            return self.spans[key]
        if spec.kind == "array":
            size = self._span(spec.element, depth + 1) * spec.count
        elif spec.kind == "struct":
            end = max(offset + self._span(field, depth + 1) for _, offset, field in spec.fields)
            size = spec.size or end
            if end > size:
                raise _Failure("field outside declared structure")
        elif spec.kind == "pointer":
            size = self.word
        elif spec.kind in ("buffer", "string"):
            size = spec.max_length
        else:
            size = spec.size
        self.spans[key] = size
        return size

    def _range(self, address: int, size: int) -> None:
        if type(address) is not int or address < 0 or address >= self.limit or address + size > self.limit:
            raise _Failure("address outside database width")
        if not address and size:
            raise _Failure("null data pointer", UnknownReason.MEMORY_READ_FAILED)

    def _bytes(self, address: int, size: int, kind: str) -> bytes:
        self._range(address, size)
        if size == 0:
            return b""
        if size > self.remaining:
            raise _Failure("typed read byte limit", UnknownReason.BUDGET_EXCEEDED)
        self.remaining -= size
        if self.recorder:
            self.recorder.record("memory_read", detail=kind, width=size, address=address)
        data = self.port.read_bytes(address, size)
        if type(data) is not bytes or len(data) != size:
            raise _Failure("incomplete static data", UnknownReason.MEMORY_READ_FAILED)
        if self.recorder:
            self.recorder.assume("static_memory_snapshot")
        return data

    def _buffer(self, spec: DataType, address: int) -> Concrete:
        if self.context is None or spec.length_from_arg == self.context.index:
            raise _Failure("buffer length requires a different argument in the same call")
        if self.recorder:
            self.recorder.record("argument_length", self.context.call_ea, f"arg{spec.length_from_arg}")
            if spec.length_from_arg < len(self.context.raw_assumptions):
                for code in self.context.raw_assumptions[spec.length_from_arg]:
                    self.recorder.assume(code, self.context.call_ea)
        sibling = self.context.argument(spec.length_from_arg)
        length = _constant(sibling)
        if type(length) is not int or length < 0:
            raise _Failure("expected a non-negative integer length")
        if length > spec.max_length:
            raise _Failure("buffer length exceeds max_length", UnknownReason.BUDGET_EXCEEDED)
        self.origins.update(dict.fromkeys(origins_of(sibling)))
        if length:
            self.origins[address] = None
        return Concrete(self._bytes(address, length, "buffer"), ValueKind.BYTES)

    def _string(self, spec: DataType, address: int) -> Concrete:
        unit = ENCODINGS[spec.encoding]
        data = bytearray()
        for offset in range(0, spec.max_length - unit + 1, unit):
            chunk = self._bytes(address + offset, unit, spec.encoding)
            if chunk == bytes(unit):
                try:
                    return Concrete(data.decode(spec.encoding), ValueKind.STRING)
                except UnicodeDecodeError:
                    raise _Failure("invalid string encoding") from None
            data.extend(chunk)
        raise _Failure("no string terminator within max_length", UnknownReason.BUDGET_EXCEEDED)

    def _aggregate(self, spec: DataType, address: int, depth: int) -> Concrete:
        self.elements -= len(spec.fields) if spec.kind == "struct" else spec.count
        if self.elements < 0:
            raise _Failure("aggregate element limit", UnknownReason.BUDGET_EXCEEDED)
        self._range(address, self._span(spec, depth))
        if spec.kind == "array":
            stride = self._span(spec.element, depth + 1)
            fields = ((i, i * stride, spec.element) for i in range(spec.count))
        else:
            fields = spec.fields
        items = tuple((key, self._at(field, address + offset, depth + 1)) for key, offset, field in fields)
        return Concrete(AggregateValue(spec.kind, items), ValueKind.AGGREGATE)

    def _at(self, spec: DataType, address: int, depth: int) -> Concrete:
        """Read an inline object. Only embedded pointers require loading an address first."""
        spec, depth = self._resolve(spec, depth)
        if spec.kind not in ("array", "struct", "buffer"):
            self.origins[address] = None
        if spec.kind == "pointer":
            address = int.from_bytes(self._bytes(address, self.word, spec.kind), "little")
            return self._at(spec.element, address, depth + 1)
        if spec.kind == "string":
            return self._string(spec, address)
        if spec.kind == "buffer":
            return self._buffer(spec, address)
        if spec.kind in ("array", "struct"):
            return self._aggregate(spec, address, depth)
        raw = int.from_bytes(self._bytes(address, spec.size, spec.kind), "little")
        result = _scalar(spec, raw)
        if result.kind is ValueKind.STRING:
            # A byte-sized enum can expand to a long user-defined label.
            self.label_chars -= len(result.value)
            if self.label_chars < 0:
                raise _Failure("aggregate label limit", UnknownReason.BUDGET_EXCEEDED)
        return result

    def decode(self, spec: DataType, raw: int | float) -> Concrete:
        spec, depth = self._resolve(spec, 0)
        if spec.kind in ("integer", "float", "enum", "flags"):
            return _scalar(spec, raw)
        if type(raw) is not int:
            raise _Failure("expected a data pointer")
        if spec.kind == "pointer":
            return self._at(spec.element, raw, depth + 1)
        return self._at(spec, raw, depth)
