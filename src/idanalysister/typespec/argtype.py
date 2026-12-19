"""`ArgTypeSpec` — declares the type/post-processing of one argument index.

arg_types = {
    1: ArgTypeSpec.c_string(1, label="filename"),
    2: ArgTypeSpec.integer(2, hex_format=True),
}
report = extractor.extract_calls(func_ea, arg_types=arg_types)
"""

from __future__ import annotations

from dataclasses import dataclass, field

from idanalysister.postproc.base import PostProcessor, PostProcessorChain
from idanalysister.postproc.registry import create
from idanalysister.postproc.typed import Interpret
from idanalysister.typespec.data import DataType


@dataclass
class ArgTypeSpec:
    index: int
    postprocessors: PostProcessorChain = field(default_factory=PostProcessorChain)
    label: str | None = None
    type_name: str = "custom"

    @classmethod
    def typed(
        cls,
        index: int,
        data_type: DataType,
        label: str | None = None,
        *,
        max_bytes: int = 65536,
        max_elements: int = 1024,
        max_depth: int = 8,
    ) -> ArgTypeSpec:
        """Apply a bounded interpretation to the raw scalar or pointed-to bytes."""
        step = Interpret(data_type, max_bytes, max_elements, max_depth)
        return cls(index, PostProcessorChain([step]), label, data_type.kind)

    @classmethod
    def buffer(
        cls,
        index: int,
        length_from_arg: int,
        max_length: int = 4096,
        label: str | None = None,
    ) -> ArgTypeSpec:
        """Read a static buffer with the exact raw length supplied by another argument."""
        if index == length_from_arg:
            raise ValueError("a buffer cannot supply its own length")
        return cls.typed(index, DataType.buffer(length_from_arg, max_length), label, max_bytes=max_length)

    @classmethod
    def c_string(cls, index: int, label: str | None = None, max_len: int = 4096) -> "ArgTypeSpec":
        return cls(
            index=index,
            postprocessors=PostProcessorChain([create("c_string", max_len=max_len)]),
            label=label,
            type_name="c_string",
        )

    @classmethod
    def wide_string(cls, index: int, label: str | None = None, max_len: int = 4096) -> "ArgTypeSpec":
        return cls(
            index=index,
            postprocessors=PostProcessorChain([create("wide_string", max_len=max_len)]),
            label=label,
            type_name="wide_string",
        )

    @classmethod
    def integer(cls, index: int, hex_format: bool = False, label: str | None = None) -> "ArgTypeSpec":
        steps: list[PostProcessor] = [create("int")]
        if hex_format:
            steps.append(create("hex"))
        return cls(index=index, postprocessors=PostProcessorChain(steps), label=label, type_name="integer")

    @classmethod
    def custom(cls, index: int, *postprocessors: PostProcessor, label: str | None = None) -> "ArgTypeSpec":
        return cls(index=index, postprocessors=PostProcessorChain(list(postprocessors)), label=label)
