"""Immutable descriptions of little-endian argument layouts and their decoded aggregates."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from math import isfinite
from struct import pack
from typing import Self

from idanalysister.core.values import Concrete, ValueKind

MAX_BYTES = 1 << 20
MAX_ELEMENTS = 4096
MAX_DEPTH = 16
ENCODINGS = {"utf-8": 1, "utf-16-le": 2, "utf-32-le": 4}


def bounded(value: int, label: str, low: int, high: int) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{label} must be an integer from {low} to {high}")
    return value


def _name(text: str) -> None:
    if type(text) is not str or not text or len(text) > 512 or "\0" in text:
        raise ValueError("expected a non-empty name of at most 512 characters")
    text.encode("utf-8")


def _mapping(values: Mapping, label: str) -> Mapping:
    if not isinstance(values, Mapping) or not 1 <= len(values) <= MAX_ELEMENTS:
        raise ValueError(f"expected 1 to {MAX_ELEMENTS} {label}")
    return values


@dataclass(frozen=True, slots=True)
class DataType:
    """A fixed layout or a bounded variable-length read. All sizes and offsets are bytes."""

    kind: str
    size: int | None = None
    signed: bool = False
    values: tuple[tuple[int, str], ...] = ()
    element: DataType | None = None
    count: int | None = None
    fields: tuple[tuple[str, int, DataType], ...] = ()
    encoding: str | None = None
    max_length: int | None = None
    length_from_arg: int | None = None
    name: str | None = None
    uses_local_types: bool = field(init=False, repr=False, compare=False)

    def __post_init__(self):
        if type(self.kind) is not str or type(self.signed) is not bool:
            raise ValueError("invalid data type or signedness")
        if type(self.values) is not tuple or type(self.fields) is not tuple:
            raise ValueError("immutable declarations required")
        if (
            (self.size is not None and self.kind not in ("integer", "enum", "flags", "float", "struct"))
            or (self.signed and self.kind not in ("integer", "enum"))
            or (self.values and self.kind not in ("enum", "flags"))
            or (self.element is not None and self.kind not in ("array", "pointer"))
            or (self.count is not None and self.kind != "array")
            or (self.fields and self.kind != "struct")
            or (self.encoding is not None and self.kind != "string")
            or (self.max_length is not None and self.kind not in ("buffer", "string"))
            or (self.length_from_arg is not None and self.kind != "buffer")
            or (self.name is not None and self.kind != "named")
        ):
            raise ValueError("unexpected option for this data type")
        if self.kind in ("integer", "enum", "flags", "float"):
            widths = (4, 8) if self.kind == "float" else (1, 2, 4, 8, 16)
            if type(self.size) is not int or self.size not in widths:
                raise ValueError(f"invalid {self.kind} byte width")
            if self.kind in ("flags", "enum"):
                bounded(len(self.values), "number of labels", 1, MAX_ELEMENTS)
                seen = set()
                bits = 8 * self.size - int(self.signed)
                for item in self.values:
                    if type(item) is not tuple or len(item) != 2:
                        raise ValueError("expected (number, label)")
                    key, label = item
                    bounded(key, "label value", -(1 << bits) if self.signed else 0, (1 << bits) - 1)
                    _name(label)
                    if key in seen:
                        raise ValueError("duplicate label value")
                    seen.add(key)
        elif self.kind in ("array", "pointer"):
            if type(self.element) is not DataType:
                raise ValueError("expected element DataType")
            if self.kind == "array":
                bounded(self.count, "element count", 1, MAX_ELEMENTS)
        elif self.kind == "struct":
            if self.size is not None:
                bounded(self.size, "struct size", 1, MAX_BYTES)
            bounded(len(self.fields), "field count", 1, MAX_ELEMENTS)
            seen = set()
            for item in self.fields:
                if type(item) is not tuple or len(item) != 3:
                    raise ValueError("expected (name, offset, data type)")
                key, offset, field = item
                _name(key)
                bounded(offset, "field offset", 0, (self.size or MAX_BYTES) - 1)
                if key in seen or type(field) is not DataType:
                    raise ValueError("invalid or duplicate field")
                seen.add(key)
        elif self.kind in ("string", "buffer"):
            bounded(self.max_length, "max_length", 1, MAX_BYTES)
            if self.kind == "string":
                if type(self.encoding) is not str or self.encoding not in ENCODINGS:
                    raise ValueError("expected utf-8, utf-16-le or utf-32-le")
            else:
                bounded(self.length_from_arg, "length_from_arg", 0, (1 << 53) - 1)
        elif self.kind == "named":
            _name(self.name)
        else:
            raise ValueError("unknown data type")
        # Compute once, bottom-up, even when layouts share nested declarations.
        depends = (
            self.kind == "named"
            or (self.element is not None and self.element.uses_local_types)
            or any(child.uses_local_types for _, _, child in self.fields)
        )
        object.__setattr__(self, "uses_local_types", depends)

    @classmethod
    def integer(cls, size: int, signed: bool = False) -> Self:
        return cls("integer", size=size, signed=signed)

    @classmethod
    def floating(cls, size: int) -> Self:
        return cls("float", size=size)

    @classmethod
    def enum(cls, size: int, values: Mapping[int, str], signed: bool = False) -> Self:
        return cls("enum", size=size, signed=signed, values=tuple(_mapping(values, "enum names").items()))

    @classmethod
    def flags(cls, size: int, values: Mapping[int, str]) -> Self:
        return cls("flags", size=size, values=tuple(_mapping(values, "flag names").items()))

    @classmethod
    def array(cls, element: DataType, count: int) -> Self:
        return cls("array", element=element, count=count)

    @classmethod
    def struct(cls, fields: Mapping[str, tuple[int, DataType]], size: int | None = None) -> Self:
        entries = []
        for key, pair in _mapping(fields, "fields").items():
            if type(pair) not in (tuple, list) or len(pair) != 2:
                raise ValueError("expected an offset and a field type")
            entries.append((key, *pair))
        return cls("struct", fields=tuple(entries), size=size)

    @classmethod
    def pointer(cls, target: DataType) -> Self:
        return cls("pointer", element=target)

    @classmethod
    def string(cls, encoding: str = "utf-8", max_length: int = 4096) -> Self:
        if type(encoding) is not str:
            raise ValueError("expected a UTF encoding")
        encoding = encoding.lower().replace("_", "-")
        encoding = {
            "utf8": "utf-8",
            "utf16": "utf-16-le",
            "utf-16": "utf-16-le",
            "utf-16le": "utf-16-le",
            "utf32": "utf-32-le",
            "utf-32": "utf-32-le",
            "utf-32le": "utf-32-le",
        }.get(encoding, encoding)
        return cls("string", encoding=encoding, max_length=max_length)

    @classmethod
    def buffer(cls, length_from_arg: int, max_length: int = 4096) -> Self:
        return cls("buffer", length_from_arg=length_from_arg, max_length=max_length)

    @classmethod
    def named(cls, name: str) -> Self:
        return cls("named", name=name)


@dataclass(frozen=True, slots=True)
class AggregateValue:
    """Ordered immutable, fully decoded fields or array elements."""

    kind: str
    items: tuple[tuple[int | str, Concrete], ...]

    def __getitem__(self, key: str | int) -> Concrete:
        for name, value in self.items:
            if type(name) is type(key) and name == key:
                return value
        raise KeyError(key)

    def as_tuple(self) -> tuple:
        """A safe report key distinguishing signed zero and equal bits of different kinds."""
        return self._convert(False)

    def to_dict(self) -> dict:
        """A bounded JSON-safe representation. No callbacks on arbitrary extension payloads."""
        return self._convert(True)

    def _convert(self, json: bool):
        remaining = MAX_ELEMENTS
        payload = MAX_BYTES * 2

        def scalar(item: Concrete, depth: int):
            nonlocal payload
            if type(item) is not Concrete or type(item.kind) is not ValueKind:
                raise TypeError("expected a concrete field")
            data = item.value
            if type(data) is AggregateValue:
                return visit(data, depth + 1)
            if type(data) in (str, bytes):
                payload -= len(data)
                if payload < 0:
                    raise ValueError("aggregate payload too large")
            if type(data) is float:
                if not isfinite(data):
                    raise ValueError("non-finite float")
                out = data if json else pack("!d", data)
            elif type(data) is int:
                if data.bit_length() > 128:
                    raise ValueError("integer field too wide")
                out = hex(data) if json and abs(data) >= 1 << 53 else data
            elif type(data) is bytes:
                out = {"encoding": "hex", "data": data.hex()} if json else data
            elif type(data) is str:
                data.encode("utf-8")
                out = data
            else:
                raise TypeError("unsupported aggregate field")
            return out if json else (item.kind, type(data), out)

        def visit(node: AggregateValue, depth: int):
            nonlocal remaining
            if (
                type(node.kind) is not str
                or node.kind not in ("array", "struct")
                or type(node.items) is not tuple
            ):
                raise TypeError("invalid aggregate")
            remaining -= len(node.items)
            if depth > MAX_DEPTH or remaining < 0:
                raise ValueError("aggregate exceeds size or nesting limit")
            fields = {}
            for i, entry in enumerate(node.items):
                if type(entry) is not tuple or len(entry) != 2:
                    raise TypeError("invalid aggregate entry")
                key, item = entry
                if node.kind == "struct":
                    _name(key)
                elif type(key) is not int or key != i:
                    raise ValueError("invalid array index")
                if key in fields:
                    raise ValueError("duplicate aggregate key")
                fields[key] = scalar(item, depth)
            if not json:
                return node.kind, tuple(fields.items())
            return {"kind": node.kind, "items": fields if node.kind == "struct" else list(fields.values())}

        return visit(self, 0)
