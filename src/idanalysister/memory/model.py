"""Bounded requests and explicit function contracts for object memory queries."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Self

from idanalysister.conventions.base import CallingConvention
from idanalysister.typespec.data import MAX_BYTES, MAX_DEPTH, MAX_ELEMENTS, DataType, bounded


def _index(number: int) -> int:
    return bounded(number, "argument index", 0, MAX_ELEMENTS - 1)


def _length(size: int | None, length_from_arg: int | None, element_size: int) -> None:
    if (size is None) == (length_from_arg is None):
        raise ValueError("supply exactly one of size (bytes) and length_from_arg")
    bounded(element_size, "element_size", 1, MAX_BYTES)
    if size is not None:
        bounded(size, "size", 0, MAX_BYTES)
        if element_size != 1:
            raise ValueError("fixed sizes are already in bytes")
    else:
        _index(length_from_arg)


@dataclass(frozen=True, slots=True)
class MemoryLocation:
    """An absolute address or a byte offset relative to the caller's entry SP."""

    space: str
    offset: int

    def __post_init__(self):
        if self.space == "stack":
            bounded(self.offset, "stack offset", -(1 << 63), (1 << 63) - 1)
        elif self.space == "absolute":
            bounded(self.offset, "address", 0, (1 << 64) - 1)
        else:
            raise ValueError("expected stack or absolute memory")

    def to_dict(self) -> dict:
        return {"space": self.space, "offset": hex(self.offset)}


@dataclass(frozen=True, slots=True)
class MemoryRequest:
    """One inline object, optionally selected by a pointer and a sibling count."""

    location: MemoryLocation | None = None
    arg_index: int | None = None
    size: int | None = None
    length_from_arg: int | None = None
    element_size: int = 1
    offset: int = 0
    data_type: DataType | None = None
    max_depth: int = 8
    max_elements: int = 1024

    def __post_init__(self):
        _length(self.size, self.length_from_arg, self.element_size)
        if (self.arg_index is None) == (self.location is None):
            raise ValueError("supply one location or pointer argument")
        if self.arg_index is not None:
            _index(self.arg_index)
            if self.arg_index == self.length_from_arg:
                raise ValueError("use a separate length argument")
        elif type(self.location) is not MemoryLocation or self.length_from_arg is not None:
            raise ValueError("fixed locations require a byte size")
        bounded(self.offset, "offset", -MAX_BYTES, MAX_BYTES)
        bounded(self.max_depth, "max_depth", 0, MAX_DEPTH)
        bounded(self.max_elements, "max_elements", 0, MAX_ELEMENTS)
        if self.data_type is not None and type(self.data_type) is not DataType:
            raise ValueError("expected a DataType")

    @classmethod
    def argument(cls, index: int, size: int | None = None, **options) -> Self:
        """Select a pointer argument at a call. A dynamic count is in elements."""
        return cls(arg_index=index, size=size, **options)

    @classmethod
    def stack(cls, offset: int, size: int, **options) -> Self:
        return cls(location=MemoryLocation("stack", offset), size=size, **options)

    @classmethod
    def absolute(cls, address: int, size: int, **options) -> Self:
        return cls(location=MemoryLocation("absolute", address), size=size, **options)


@dataclass(frozen=True, slots=True)
class MemoryEffect:
    """One ordered effect on a region based at a pointer argument.

    read preserves the bytes. write and inout invalidate the specified
    output unless exact replacement bytes are supplied. copy reads a
    second argument. fill repeats the low byte of a literal or argument.
    """

    kind: str
    argument: int
    size: int | None = None
    length_from_arg: int | None = None
    element_size: int = 1
    offset: int = 0
    source_arg: int | None = None
    source_offset: int = 0
    allow_overlap: bool = False
    value: int | None = None
    value_from_arg: int | None = None
    data: bytes | None = None

    def __post_init__(self):
        if type(self.kind) is not str or self.kind not in ("read", "write", "inout", "copy", "fill"):
            raise ValueError("unsupported memory effect")
        _index(self.argument)
        _length(self.size, self.length_from_arg, self.element_size)
        bounded(self.offset, "offset", -MAX_BYTES, MAX_BYTES)
        bounded(self.source_offset, "source_offset", -MAX_BYTES, MAX_BYTES)
        if type(self.allow_overlap) is not bool:
            raise ValueError("allow_overlap must be a boolean")
        if self.kind == "copy":
            _index(self.source_arg)
        elif self.source_arg is not None or self.source_offset or self.allow_overlap:
            raise ValueError("source and overlap options require a copy")
        if self.kind == "fill":
            if (self.value is None) == (self.value_from_arg is None):
                raise ValueError("a fill requires one byte or value argument")
            if self.value is not None:
                bounded(self.value, "fill byte", 0, 255)
            else:
                _index(self.value_from_arg)
        elif self.value is not None or self.value_from_arg is not None:
            raise ValueError("value options require a fill")
        if self.data is not None and (
            self.kind not in ("write", "inout") or type(self.data) is not bytes or self.size != len(self.data)
        ):
            raise ValueError("replacement data must match the fixed output size")
        if self.length_from_arg in (self.argument, self.source_arg) and self.length_from_arg is not None:
            raise ValueError("use a separate length argument")

    @property
    def required_args(self) -> int:
        return 1 + max(i for i in (
            self.argument, self.source_arg, self.value_from_arg, self.length_from_arg
        ) if i is not None)

    @property
    def direction(self) -> str:
        return {"read": "in", "inout": "inout"}.get(self.kind, "out")

    @classmethod
    def read(cls, argument: int, size: int | None = None, **options) -> Self:
        return cls("read", argument, size, **options)

    @classmethod
    def write(cls, argument: int, size: int | None = None, **options) -> Self:
        return cls("write", argument, size, **options)

    @classmethod
    def inout(cls, argument: int, size: int | None = None, **options) -> Self:
        return cls("inout", argument, size, **options)

    @classmethod
    def copy(cls, destination: int, source: int, size: int | None = None, **options) -> Self:
        return cls("copy", destination, size, source_arg=source, **options)

    @classmethod
    def fill(cls, destination: int, size: int | None = None, **options) -> Self:
        return cls("fill", destination, size, **options)


@dataclass(frozen=True, slots=True)
class MemorySummary:
    """A user-checked, exhaustive contract for a particular direct callee."""

    effects: tuple[MemoryEffect, ...]
    convention: CallingConvention | None = None
    num_args: int | None = None
    name: str = ""
    returns_arg: int | None = None
    stack_cleanup: int | None = None

    def __post_init__(self):
        if type(self.effects) is not tuple or len(self.effects) > 64 or any(
            type(effect) is not MemoryEffect for effect in self.effects
        ):
            raise ValueError("expected a tuple of up to 64 MemoryEffect entries")
        if self.convention is not None and not callable(getattr(self.convention, "slots", None)):
            raise ValueError("expected a calling convention")
        if self.returns_arg is not None:
            _index(self.returns_arg)
        if self.num_args is not None:
            bounded(self.num_args, "num_args", self.required_args, MAX_ELEMENTS)
        if self.stack_cleanup is not None:
            bounded(self.stack_cleanup, "stack_cleanup", 0, MAX_BYTES)
        if type(self.name) is not str or len(self.name) > 256 or "\0" in self.name:
            raise ValueError("invalid summary name")
        self.name.encode("utf-8")

    @property
    def required_args(self) -> int:
        return max(
            0 if self.returns_arg is None else self.returns_arg + 1,
            max((effect.required_args for effect in self.effects), default=0),
        )

    @classmethod
    def memcpy(cls, convention: CallingConvention | None = None) -> Self:
        return cls((MemoryEffect.copy(0, 1, length_from_arg=2),), convention, 3, "memcpy", returns_arg=0)

    @classmethod
    def memmove(cls, convention: CallingConvention | None = None) -> Self:
        return cls((MemoryEffect.copy(0, 1, length_from_arg=2, allow_overlap=True),),
                   convention, 3, "memmove", returns_arg=0)

    @classmethod
    def memset(cls, convention: CallingConvention | None = None) -> Self:
        return cls((MemoryEffect.fill(0, value_from_arg=1, length_from_arg=2),),
                   convention, 3, "memset", returns_arg=0)
