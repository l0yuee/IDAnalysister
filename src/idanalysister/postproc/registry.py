"""Name -> `PostProcessor` factory registry, for declarative (config-driven)
post-processor selection — see `config.schema` and `typespec.argtype`.
Custom post-processors (e.g. a project-specific decryption routine) are
added the same way the built-ins are: call `register_postprocessor` with a
unique name and a zero/keyword-arg constructor.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Callable

from idanalysister.postproc.base import PostProcessor
from idanalysister.postproc.builtins import CStringDeref, HexFormat, IntCast, StructFieldDeref, WideStringDeref

# Explicit extension snapshots must not inherit legacy process-global
# registrations, including replacements for a built-in constructor.
BUILTIN_PROCESSORS = MappingProxyType(
    {
        "c_string": CStringDeref,
        "wide_string": WideStringDeref,
        "hex": HexFormat,
        "int": IntCast,
        "struct_field": StructFieldDeref,
    }
)
_REGISTRY: dict[str, Callable[..., PostProcessor]] = dict(BUILTIN_PROCESSORS)


def register_postprocessor(name: str, factory: Callable[..., PostProcessor]) -> None:
    _REGISTRY[name] = factory


def create(name: str, **kwargs) -> PostProcessor:
    try:
        factory = _REGISTRY[name]
    except KeyError as exc:
        raise KeyError(f"Unknown post-processor {name!r}; available: {sorted(_REGISTRY)}") from exc
    return factory(**kwargs)
