"""Bounded, data-only manifests for incremental call-site analysis.

A checksum detects accidental modifications. Checkpoints remain local,
trusted project data. No code or object constructors come from a file.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, fields
from os import PathLike
from types import MappingProxyType
from typing import TYPE_CHECKING

from idanalysister.api.comparison import _leaf
from idanalysister.api.reading import MAX_FILE_BYTES, _ea, load_document, read_report
from idanalysister.api.results import ArgumentResult, BatchReport, CallSiteResult
from idanalysister.api.returns import ReturnPolicy
from idanalysister.conventions.base import ArgSlot, SlotKind
from idanalysister.conventions.custom_builder import _CustomConvention
from idanalysister.conventions.inference import PrototypeConvention
from idanalysister.conventions.templates import RegisterThenStackConvention
from idanalysister.core.aarch64_model import AArch64Instruction
from idanalysister.core.architecture import architecture_name
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.ida_types import ArgLocation, ArgPart, FunctionPrototype
from idanalysister.core.insn_model import Instruction, Operand, OperandKind
from idanalysister.core.values import Unknown
from idanalysister.core.x86_model import X86Instruction, X86Operand
from idanalysister.errors import WrongThreadError
from idanalysister.interproc.models import FunctionSpec
from idanalysister.locators.base import is_builtin_locator
from idanalysister.postproc.base import PostProcessorChain
from idanalysister.postproc.builtins import CStringDeref, HexFormat, IntCast, StructFieldDeref, WideStringDeref
from idanalysister.postproc.typed import Interpret
from idanalysister.typespec.argtype import ArgTypeSpec
from idanalysister.typespec.data import DataType
from idanalysister.version import __version__

if TYPE_CHECKING:
    from idanalysister.api.facade import ParamExtractor, _CallPlan

type SiteKey = tuple[int, int]
type CheckpointSource = dict | str | PathLike[str]
_MAX_ROWS = 1_000_000
_RETRY = (UnknownReason.ADAPTER_ERROR, UnknownReason.INTERNAL_ERROR, UnknownReason.ANALYSIS_CHANGED,
          UnknownReason.MEMORY_READ_FAILED)
_RECORDS = (
    ArgSlot, ArgLocation, ArgPart, FunctionPrototype, RegisterThenStackConvention, Instruction, AArch64Instruction, Operand,
    X86Instruction, X86Operand,
    ArgTypeSpec, DataType, Interpret, FunctionSpec, ReturnPolicy,
)


def encoded(data: object) -> str:
    text = json.dumps(data, allow_nan=False, ensure_ascii=False, separators=(",", ":"))
    if len(text.encode("utf-8")) + 1 > MAX_FILE_BYTES:
        raise ValueError("checkpoint exceeds 128 MiB")
    return text


def _digest(data) -> str:
    return hashlib.sha256(encoded(data).encode("utf-8")).hexdigest()


def identity(value: str) -> str:
    if type(value) is not str or not value.strip() or len(value) > 1024:
        raise ValueError("expected a non-empty database_id and profile_id of at most 1024 characters")
    return _digest(value)


def signature(value) -> str | None:
    """Only known declarative types can be reused. Never format or run extensions."""
    remaining = 65536

    def freeze(obj, depth: int):
        nonlocal remaining
        remaining -= 1
        if depth > 64 or remaining < 0:
            raise ValueError("signature complexity limit")
        cls = type(obj)
        if obj is None or cls is str or cls is bool or cls is int:
            return obj
        if cls is list or cls is tuple:
            return [freeze(item, depth + 1) for item in obj]
        if cls is dict or cls is MappingProxyType:
            if not all(type(k) is int for k in obj):
                raise ValueError("expected integer keys")
            return ["mapping", [[k, freeze(obj[k], depth + 1)] for k in sorted(obj)]]
        if cls is SlotKind or cls is OperandKind:
            return [cls.__name__, obj.name]
        if any(cls is supported for supported in _RECORDS):
            return [cls.__name__, [freeze(getattr(obj, field.name), depth + 1) for field in fields(cls)]]
        if cls is PrototypeConvention:
            parts = obj.prototype
        elif cls is _CustomConvention:
            parts = obj.name, obj._slot_specs, obj._register_names
        elif cls is PostProcessorChain:
            parts = obj.steps
        elif cls is CStringDeref or cls is WideStringDeref:
            parts = obj.max_len
        elif cls is StructFieldDeref:
            parts = obj.offset, obj.size, obj.signed
        elif cls is HexFormat or cls is IntCast:
            parts = ()
        else:
            raise ValueError("unrecognized extension")
        return [cls.__name__, freeze(parts, depth + 1)]

    try:
        return _digest(freeze(value, 0))
    except (ValueError, TypeError, AttributeError, OverflowError, RecursionError):
        return None


def environment(ex: ParamExtractor, trace: bool, engine: str) -> str | None:
    """Settings shared by every target. An opaque extension disables reuse."""
    locators = ex.registry.all()
    if not all(is_builtin_locator(item) for item in locators):
        return None
    return signature((
        __version__, "v3-evidence-v1", architecture_name(ex.port), ex.port.pointer_size(), ex.port.default_convention(),
        ex.max_steps, ex.max_blocks, ex.max_arguments, ex.max_evidence, ex.max_candidates,
        ex.analysis_mode.value, trace, engine, ex._hexrays is not None, ex.return_policy,
        tuple(type(item).__name__ for item in locators), ex.registry.generation,
    ))


def plan_signature(ex: ParamExtractor, target: int, plan: _CallPlan) -> str | None:
    try:
        prototype = ex.port.get_prototype(target)
    except WrongThreadError:
        raise
    except Exception:
        return None
    return signature((target, plan.trace_origin, plan.num_args, plan.convention, plan.slots, plan.arg_types, prototype))


@dataclass(frozen=True)
class Checkpoint:
    database: str
    profile: str
    settings: str | None
    revision: tuple[int | None, int, int]
    plans: dict[int, str | None]
    calls: dict[SiteKey, str | None]
    dependencies: dict[SiteKey, tuple[int, ...]]
    report: BatchReport

    def to_dict(self) -> dict:
        rows = []
        for site in self.report.call_sites:
            key = site.func_ea, site.call_ea
            deps = self.dependencies.get(key)
            rows.append([hex(site.func_ea), hex(site.call_ea), self.calls.get(key),
                         None if deps is None else [hex(ea) for ea in deps]])
        data = {
            "type": "IncrementalCheckpoint", "schema_version": 1,
            "database": self.database, "profile": self.profile, "settings": self.settings,
            "revision": list(self.revision),
            "plans": {hex(target): value for target, value in self.plans.items()},
            "calls": rows, "report": self.report.to_dict(),
        }
        data["checksum"] = _digest(data)
        return data


def _token(value, *, optional=False):
    if optional and value is None:
        return None
    if type(value) is not str or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
        raise ValueError("invalid checkpoint fingerprint")
    return value


def _read(data: dict) -> Checkpoint:
    if (data.get("type") != "IncrementalCheckpoint" or type(data.get("schema_version")) is not int
            or data["schema_version"] != 1):
        raise ValueError("unsupported checkpoint schema")
    if _token(data["checksum"]) != _digest({k: v for k, v in data.items() if k != "checksum"}):
        raise ValueError("checkpoint content changed")
    report = read_report(data["report"])
    if type(report) is not BatchReport:
        raise ValueError("expected a batch report in the checkpoint")
    revision = data["revision"]
    if type(revision) is not list or len(revision) != 3 or any(
        (type(v) is not int or v < 0 or v >= 1 << 64) and not (i == 0 and v is None)
        for i, v in enumerate(revision)
    ):
        raise ValueError("invalid checkpoint revision")
    if type(data["plans"]) is not dict or len(data["plans"]) > _MAX_ROWS:
        raise ValueError("invalid checkpoint target list")
    plans = {_ea(k): _token(v, optional=True) for k, v in data["plans"].items()}
    if len(plans) != len(data["plans"]):
        raise ValueError("duplicate checkpoint target")
    rows = data["calls"]
    if type(rows) is not list or len(rows) > _MAX_ROWS or len(rows) != report.call_count:
        raise ValueError("invalid checkpoint site count")
    calls, dependencies = {}, {}
    remaining = _MAX_ROWS
    for row, site in zip(rows, report.call_sites, strict=True):
        if type(row) is not list or len(row) != 4:
            raise ValueError("invalid checkpoint site entry")
        key = _ea(row[0]), _ea(row[1])
        if key != (site.func_ea, site.call_ea) or key in calls or site.func_ea not in plans:
            raise ValueError("checkpoint keys do not match report")
        calls[key] = _token(row[2], optional=True)
        if row[3] is not None:
            if type(row[3]) is not list or len(row[3]) > min(remaining, 4096):
                raise ValueError("invalid checkpoint dependencies")
            dependencies[key] = tuple(map(_ea, row[3]))
            remaining -= len(row[3])
            if tuple(sorted(set(dependencies[key]))) != dependencies[key]:
                raise ValueError("duplicate or unordered dependencies")
    return Checkpoint(_token(data["database"]), _token(data["profile"]),
                      _token(data["settings"], optional=True), tuple(revision), plans, calls, dependencies, report)


def load_checkpoint(source: CheckpointSource) -> Checkpoint:
    data = source if type(source) is dict else load_document(source)
    try:
        return _read(data)
    except (KeyError, IndexError, TypeError, OverflowError, RecursionError, AttributeError) as error:
        raise ValueError("invalid incremental checkpoint") from error


def _observed_values(item: ArgumentResult):
    yield item.raw_value
    yield item.processed_value
    for candidate in item.candidates:
        yield candidate.value
    if item.comparison:
        yield item.comparison.raw
        yield item.comparison.hexrays
    if item.return_trace:
        yield item.return_trace.value
        for step in item.return_trace.steps:
            yield step.value
            yield from step.arguments


def _retry(item: ArgumentResult, engine: str) -> bool:
    # A fallback can replace an adapter failure with a concrete value, or
    # hide a temporary secondary failure behind the original unknown. Neither
    # original is always present, especially when tracing is disabled.
    if engine == "fallback" and (item.source != "raw" or not item.raw_value.is_known):
        return True
    if engine == "compare" and (item.comparison is None or not item.comparison.hexrays.is_known):
        return True
    for value in _observed_values(item):
        leaf = _leaf(value)
        if leaf is None or type(leaf) is Unknown and leaf.reason in _RETRY:
            return True
    return any(event.kind == "error" for event in item.evidence)


def unchanged_site(old: CallSiteResult, count: int, caller: int | None, engine: str) -> bool:
    """Match owner and argument layout, retrying transient per-argument failures."""
    return caller is not None and old.caller_ea == caller and len(old.arguments) == count and all(
        item.index == i and not _retry(item, engine) for i, item in enumerate(old.arguments)
    )
