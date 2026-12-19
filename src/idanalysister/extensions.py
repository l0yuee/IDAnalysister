"""Explicit, session-local extensions for instruction and argument analysis.

Only trusted Python code supplies factories. A configuration can select names
from a registry. It never names a Python module or entry point to import.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import KW_ONLY, dataclass, field
from types import MappingProxyType

from idanalysister.conventions.base import ArgSlot, CallingConvention, SlotKind
from idanalysister.conventions.templates import BUILTIN_TEMPLATES
from idanalysister.core.insn_model import Instruction, Operand, OperandKind
from idanalysister.locators.base import (
    Locator,
    LocatorOutcome,
    LocatorRegistry,
    ResolutionContext,
    default_registry,
)
from idanalysister.postproc.base import CallContext, ContextProcessor, PostProcessor, PostProcessorChain
from idanalysister.postproc.registry import BUILTIN_PROCESSORS
from idanalysister.typespec.argtype import ArgTypeSpec

__all__ = [
    "ArgSlot",
    "CallContext",
    "CallingConvention",
    "ContextProcessor",
    "ExtensionPack",
    "ExtensionRegistry",
    "Instruction",
    "Locator",
    "LocatorOutcome",
    "LocatorRegistry",
    "LocatorSpec",
    "Operand",
    "OperandKind",
    "PostProcessor",
    "PostProcessorChain",
    "ResolutionContext",
    "SlotKind",
]

_CONVENTIONS = MappingProxyType(dict(BUILTIN_TEMPLATES))


def _name(value: str) -> None:
    if type(value) is not str or not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_.-]{0,63}", value):
        raise ValueError("expected an ASCII extension name of 1 to 64 characters starting with a letter")


def _factories(value: Mapping) -> Mapping:
    if not isinstance(value, Mapping):
        raise TypeError("expected a mapping of names to factories")
    result = {}
    for name, factory in value.items():
        _name(name)
        if not callable(factory):
            raise TypeError(f"expected a callable factory for {name}")
        if name in result:
            raise ValueError(f"duplicate factory name {name}")
        result[name] = factory
    return MappingProxyType(result)


def _construct[T](kind: type[T], name: str, factory: Callable[..., T], options: dict) -> T:
    try:
        value = factory(**options)
    except Exception:
        # A constructor's exception might reproduce private configuration.
        raise ValueError(f"could not construct {kind.__name__} {name}") from None
    if not isinstance(value, kind):
        raise TypeError(f"factory {name} must produce a {kind.__name__}")
    return value


@dataclass(frozen=True, slots=True)
class LocatorSpec:
    """A zero-argument factory. Its locator's name must match this declaration."""

    name: str
    factory: Callable[[], Locator] = field(repr=False)
    priority: int = 0

    def __post_init__(self):
        _name(self.name)
        if not callable(self.factory):
            raise TypeError("expected a callable locator factory")
        if type(self.priority) is not int or not -(1 << 31) <= self.priority < 1 << 31:
            raise ValueError("locator priority must be a signed 32-bit integer")


@dataclass(frozen=True, slots=True, eq=False)
class ExtensionPack:
    """Reusable, version-labelled factory declarations copied from the caller."""

    name: str
    version: str
    _: KW_ONLY
    locators: tuple[LocatorSpec, ...] = ()
    postprocessors: Mapping[str, Callable[..., PostProcessor]] = field(default_factory=dict, repr=False)
    conventions: Mapping[str, Callable[[], CallingConvention]] = field(default_factory=dict, repr=False)

    def __post_init__(self):
        _name(self.name)
        if type(self.version) is not str or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._+-]{0,63}", self.version):
            raise ValueError("expected a version label of 1 to 64 ASCII characters")
        if type(self.locators) not in (tuple, list) or any(
            type(spec) is not LocatorSpec for spec in self.locators
        ):
            raise TypeError("locators must be a sequence of LocatorSpec declarations")
        if len({spec.name for spec in self.locators}) != len(self.locators):
            raise ValueError("duplicate locator in extension pack")
        object.__setattr__(self, "locators", tuple(self.locators))
        object.__setattr__(self, "postprocessors", _factories(self.postprocessors))
        object.__setattr__(self, "conventions", _factories(self.conventions))


@dataclass(frozen=True, slots=True, eq=False)
class ExtensionRegistry:
    """Immutable snapshots. Installing or removing packs returns a new snapshot.

    Names must be unique within each category, including built-ins. Factory
    execution is deferred until session creation or configuration resolution.
    Factories should return fresh objects and avoid shared mutable state.
    """

    packs: tuple[ExtensionPack, ...] = ()

    def __post_init__(self):
        if type(self.packs) not in (tuple, list) or any(type(pack) is not ExtensionPack for pack in self.packs):
            raise TypeError("packs must be a sequence of ExtensionPack declarations")
        object.__setattr__(self, "packs", tuple(self.packs))
        used = {
            "pack": set(),
            "locator": {locator.name for locator in default_registry().all()},
            "postprocessor": set(BUILTIN_PROCESSORS),
            "convention": set(_CONVENTIONS),
        }
        for pack in self.packs:
            for kind, names in (
                ("pack", (pack.name,)),
                ("locator", (spec.name for spec in pack.locators)),
                ("postprocessor", pack.postprocessors),
                ("convention", pack.conventions),
            ):
                for name in names:
                    if name in used[kind]:
                        raise ValueError(f"duplicate {kind} name {name}")
                    used[kind].add(name)

    def install(self, pack: ExtensionPack) -> ExtensionRegistry:
        """Validate the complete set of declarations without changing active sessions."""
        return ExtensionRegistry((*self.packs, pack))

    def without(self, name: str) -> ExtensionRegistry:
        """Remove one pack by exact name, leaving any earlier snapshots intact."""
        _name(name)
        remaining = tuple(pack for pack in self.packs if pack.name != name)
        if len(remaining) == len(self.packs):
            raise KeyError(f"unknown extension pack {name}")
        return ExtensionRegistry(remaining)

    def manifest(self) -> dict:
        """Return detached JSON-compatible metadata, excluding factories and options."""
        return {
            "builtins": {
                "locators": [item.name for item in default_registry().all()],
                "postprocessors": sorted(BUILTIN_PROCESSORS),
                "conventions": sorted(_CONVENTIONS),
            },
            "packs": [
                {
                    "name": pack.name,
                    "version": pack.version,
                    "locators": [{"name": spec.name, "priority": spec.priority} for spec in pack.locators],
                    "postprocessors": sorted(pack.postprocessors),
                    "conventions": sorted(pack.conventions),
                }
                for pack in self.packs
            ],
        }

    def locator_registry(self) -> LocatorRegistry:
        """Build a fresh dispatch table. Higher priorities win, ties keep insertion order."""
        registry = default_registry()
        for pack in self.packs:
            for spec in pack.locators:
                locator = _construct(Locator, spec.name, spec.factory, {})
                if type(locator.name) is not str or locator.name != spec.name:
                    raise ValueError(f"locator name does not match declaration {spec.name}")
                registry.register(locator, spec.priority)
        return registry

    def convention(self, name: str) -> CallingConvention:
        """Look up a built-in template or call the declared zero-argument factory."""
        _name(name)
        if name in _CONVENTIONS:
            return _CONVENTIONS[name]
        for pack in self.packs:
            if name in pack.conventions:
                return _construct(CallingConvention, name, pack.conventions[name], {})
        raise KeyError(f"unknown calling convention {name}")

    def create_postprocessor(self, name: str, /, **options) -> PostProcessor:
        """Construct one chain step from this snapshot's factories only."""
        _name(name)
        if name in BUILTIN_PROCESSORS:
            return _construct(PostProcessor, name, BUILTIN_PROCESSORS[name], options)
        for pack in self.packs:
            if name in pack.postprocessors:
                return _construct(PostProcessor, name, pack.postprocessors[name], options)
        raise KeyError(f"unknown post-processor {name}")

    def build_from_config(
        self, config: dict
    ) -> tuple[CallingConvention | None, int | None, dict[int, ArgTypeSpec]]:
        """Build the three arguments expected by the call extraction APIs."""
        from idanalysister.config.schema import build_from_config

        return build_from_config(config, extensions=self)
