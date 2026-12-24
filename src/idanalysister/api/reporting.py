"""Versioned, JSON-safe snapshots of public analysis results.

Encode only the public fields of known types. A user-defined processor may
return arbitrary Python objects, whose repr can include private state.
"""

from __future__ import annotations

import json
import math
from contextlib import contextmanager
from os import PathLike
from pathlib import Path
from tempfile import NamedTemporaryFile

from idanalysister.api.comparison import EngineComparison
from idanalysister.api.results import (
    ArgumentResult, ArgumentTrackingResult, BatchFailure, BatchReport, CallSiteResult, ExtractionReport,
)
from idanalysister.conventions.base import EntrySlot
from idanalysister.core.bitslice import origins_of
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.evidence import ArgumentTrace
from idanalysister.core.tracking import ArgumentAccess, TrackedLocation
from idanalysister.core.values import (
    Concrete,
    MemoryRef,
    MutatedRegion,
    Symbolic,
    Unknown,
    ValueKind,
    ValueLattice,
)
from idanalysister.interproc.models import CallRelation, FunctionSummary, Transform, ValueRelation
from idanalysister.interproc.origins import OriginPath, OriginResult, OriginStep
from idanalysister.typespec import AggregateValue
from idanalysister.version import REPORT_SCHEMA_VERSION

_Result = (
    ExtractionReport | BatchReport | CallSiteResult | ArgumentResult | ArgumentTrackingResult
    | FunctionSummary | CallRelation | ValueRelation | OriginResult | OriginPath | OriginStep
)
_MAX_SAFE_INTEGER = (1 << 53) - 1
_MAX_DEREFERENCES = 64


def _text(text: str) -> str:
    if type(text) is not str:
        raise TypeError("expected text in a JSON string field")
    # IDA or extension output may contain an unpaired surrogate. Reject it
    # here, rather than after returning a string that cannot be saved.
    text.encode("utf-8")
    return text


def _count(number: int) -> int:
    if type(number) is not int or not 0 <= number <= _MAX_SAFE_INTEGER:
        raise ValueError("expected a non-negative, JSON-safe integer")
    return number


def _address(ea: int) -> str:
    if type(ea) is not int or ea < 0:
        raise ValueError("expected a non-negative integer address")
    return hex(ea)


def _payload(value: Concrete):
    data = value.value
    if value.kind is ValueKind.POINTER:
        return _address(data)
    if type(data) is AggregateValue and value.kind is ValueKind.AGGREGATE:
        return data.to_dict()
    if type(data) is int:
        return data if abs(data) <= _MAX_SAFE_INTEGER else hex(data)
    if type(data) in (bytes, bytearray):
        return {"encoding": "hex", "data": data.hex()}
    if type(data) is float:
        if not math.isfinite(data):
            raise ValueError("cannot export non-finite floating-point values")
        return data
    if type(data) is str:
        return _text(data)
    if data is None or type(data) is bool:
        return data
    raise TypeError("Concrete.value must be a JSON scalar, bytes or bytearray")


def _include_sources(record: dict, value: Concrete) -> None:
    if value.from_memory is not None:
        record["memory_origins"] = [_address(ea) for ea in origins_of(value)]


def _field_kinds(data: AggregateValue) -> list:
    # Keep the v1 payload readable. Explicit keys survive JSON object
    # reordering, and a field's kind need not describe its storage type.
    declarations = []
    for key, field in data.items:
        item = dict(key=key, kind=field.kind.name)
        _include_sources(item, field)
        if type(field.value) is AggregateValue:
            item["fields"] = _field_kinds(field.value)
        elif type(field.value) is int and abs(field.value) > _MAX_SAFE_INTEGER:
            item["integer_hex"] = True
        declarations.append(item)
    return declarations


def _value(value: ValueLattice, depth: int = 0) -> dict:
    if type(value) is Concrete:
        if type(value.kind) is not ValueKind:
            raise TypeError("expected a ValueKind")
        result = {"type": "Concrete", "kind": value.kind.name, "value": _payload(value)}
        _include_sources(result, value)
        if type(value.value) is AggregateValue:
            result["field_kinds"] = _field_kinds(value.value)
        if type(value.value) is int and value.kind is not ValueKind.POINTER and abs(value.value) > _MAX_SAFE_INTEGER:
            result["integer_hex"] = True
        elif type(value.value) is str and value.kind is ValueKind.INT and value.value.startswith(("0x", "-0x")):
            # An older extension may return formatted text with the default
            # kind. Do not reinterpret it as a large integer on re-import.
            result["integer_hex"] = False
        return result
    if type(value) is MemoryRef:
        if depth >= _MAX_DEREFERENCES:
            raise ValueError("memory reference chain too deep to export")
        return {
            "type": "MemoryRef",
            "addr": _address(value.addr),
            "value": _value(value.value, depth + 1),
        }
    if type(value) is Unknown:
        if type(value.reason) is not UnknownReason:
            raise TypeError("expected an UnknownReason")
        return {
            "type": "Unknown",
            "reason": value.reason.name,
            "detail": _text(value.detail),
        }
    if type(value) is Symbolic:
        return {"type": "Symbolic", "expr": _text(value.expr)}
    if type(value) is MutatedRegion:
        return {
            "type": "MutatedRegion",
            "base_expr": _text(value.base_expr),
            "via": _text(value.via),
        }
    raise TypeError("unsupported value type for JSON export")


def _trace(trace: ArgumentTrace | None) -> dict | None:
    if trace is None:
        return None
    if type(trace.is_complete) is not bool or type(trace.truncated) is not bool:
        raise TypeError("expected boolean trace flags")
    return {
        "evidence": [
            {
                "kind": _text(step.kind),
                "ea": None if step.ea is None else _address(step.ea),
                "detail": _text(step.detail),
                "width": None if step.width is None else _count(step.width),
                "address": None if step.address is None else _address(step.address),
                "depth": _count(step.depth),
            }
            for step in trace.evidence
        ],
        "assumptions": [_text(item) for item in trace.assumptions],
        "candidates": [
            {
                "value": _value(candidate.value),
                "origins": [_address(ea) for ea in candidate.origins],
            }
            for candidate in trace.candidates
        ],
        "is_complete": trace.is_complete,
        "truncated": trace.truncated,
        "steps_used": _count(trace.steps_used),
        "blocks_used": _count(trace.blocks_used),
    }


def _slot(location: EntrySlot | TrackedLocation) -> dict:
    offset = location.stack_offset
    if offset is not None:
        if type(offset) is not int:
            raise TypeError("expected a stack byte offset")
        if abs(offset) > _MAX_SAFE_INTEGER:
            offset = hex(offset)
    return {
        "reg": None if location.reg is None else _count(location.reg),
        "stack_offset": offset,
        "size": _count(location.size),
    }


def _location(location: TrackedLocation) -> dict:
    if type(location.is_original) is not bool:
        raise TypeError("expected a boolean origin flag")
    return {
        **_slot(location),
        "kind": _text(location.kind),
        "bit_offset": _count(location.bit_offset),
        "space": None if location.space is None else _text(location.space),
        "value": _value(location.value),
        "is_original": location.is_original,
    }


def _access(event: ArgumentAccess) -> dict:
    return {
        "ea": _address(event.ea),
        "mnemonic": _text(event.mnemonic),
        "location": _location(event.location),
        "role": _text(event.role),
        "operand_index": None if event.operand_index is None else _count(event.operand_index),
    }


def _flag(value: bool) -> bool:
    if type(value) is not bool:
        raise TypeError("expected a boolean flag")
    return value


def _transform(op: Transform) -> dict:
    if type(op) is not Transform or type(op.operand) is not int:
        raise TypeError("expected an integer scalar transformation")
    operand = op.operand if abs(op.operand) <= _MAX_SAFE_INTEGER else hex(op.operand)
    return {"operation": _text(op.operation), "size": _count(op.size), "operand": operand}


def _failure(value: Unknown | None) -> dict | None:
    if value is not None and type(value) is not Unknown:
        raise TypeError("expected an Unknown diagnostic")
    return None if value is None else _value(value)


def _entry(entry: EntrySlot | None) -> dict | None:
    if entry is None:
        return None
    if type(entry) is not EntrySlot:
        raise TypeError("expected an EntrySlot")
    return {"index": _count(entry.index), **_slot(entry)}


def _interprocedural(result: _Result) -> dict:
    if type(result) is FunctionSummary:
        return {
            "type": "FunctionSummary",
            "func_ea": _address(result.func_ea),
            "entries": [_entry(slot) for slot in result.entries],
            "calls": [_result(call, CallRelation) for call in result.calls],
            "return_value": _result(result.return_value, ValueRelation),
            "return_sites": [_address(ea) for ea in result.return_sites],
            "modified_arguments": [_count(i) for i in result.modified_arguments],
            "unknown_effects": _flag(result.unknown_effects),
            "is_wrapper": result.is_wrapper,
            "wrapper_target": None if result.wrapper_target is None else _address(result.wrapper_target),
            "failure": _failure(result.failure),
            "layout_failure": _failure(result.layout_failure),
        }
    if type(result) is CallRelation:
        return {
            "type": "CallRelation",
            "call_ea": _address(result.call_ea),
            "target_ea": None if result.target_ea is None else _address(result.target_ea),
            "arguments": [_result(arg, ValueRelation) for arg in result.arguments],
            "is_tail": _flag(result.is_tail),
            "failure": _failure(result.failure),
        }
    if type(result) is ValueRelation:
        return {
            "type": "ValueRelation",
            "value": _value(result.value),
            "size": _count(result.size),
            "arg_index": None if result.arg_index is None else _count(result.arg_index),
            "return_call_ea": None if result.return_call_ea is None else _address(result.return_call_ea),
            "source_size": None if result.source_size is None else _count(result.source_size),
            "transforms": [_transform(op) for op in result.transforms],
        }
    if type(result) is OriginResult:
        return {
            "type": "OriginResult",
            "call_ea": _address(result.call_ea),
            "arg_index": None if result.arg_index is None else _count(result.arg_index),
            "value": _value(result.value),
            "paths": [_result(path, OriginPath) for path in result.paths],
            "complete": _flag(result.complete),
            "truncated": _flag(result.truncated),
            "is_unique": _flag(result.is_unique),
            "candidates": [_value(v) for v in result.candidates],
        }
    if type(result) is OriginPath:
        return {
            "type": "OriginPath",
            "value": _value(result.value),
            "steps": [_result(step, OriginStep) for step in result.steps],
        }
    if type(result) is OriginStep:
        return {
            "type": "OriginStep",
            "call_ea": _address(result.call_ea),
            "caller_ea": None if result.caller_ea is None else _address(result.caller_ea),
            "func_ea": None if result.func_ea is None else _address(result.func_ea),
            "arg_index": None if result.arg_index is None else _count(result.arg_index),
            "value": _value(result.value),
            "depth": _count(result.depth),
            "tail_call": _flag(result.tail_call),
        }
    raise TypeError("expected a public analysis result")


def _result(result: _Result, expected: type | None = None) -> dict:
    if expected is not None and type(result) is not expected:
        raise TypeError("unexpected result type in report")
    if type(result) is ArgumentTrackingResult:
        if type(result.stack_complete) is not bool:
            raise TypeError("expected a boolean stack scan flag")
        return {
            "type": "ArgumentTrackingResult",
            "func_ea": _address(result.func_ea),
            "arg_index": _count(result.arg_index),
            "target_ea": _address(result.target_ea),
            "entry": None if result.entry is None else {"index": _count(result.entry.index), **_slot(result.entry)},
            "value": _value(result.value),
            "live_locations": [_location(loc) for loc in result.live_locations],
            "derived_values": [_location(loc) for loc in result.derived_values],
            "definitions": [_access(event) for event in result.definitions],
            "uses": [_access(event) for event in result.uses],
            "last_uses": [_address(ea) for ea in result.last_uses],
            "last_use": None if result.last_use is None else _address(result.last_use),
            "failure": None if result.failure is None else _value(result.failure),
            "stack_complete": result.stack_complete,
        }
    if type(result) is ArgumentResult:
        fields = {}
        if result.return_trace is not None:
            from idanalysister.api.returns import ReturnTrace

            if type(result.return_trace) is not ReturnTrace:
                raise TypeError("expected a ReturnTrace")
            fields["return_trace"] = result.return_trace.to_dict()
        if result.comparison is not None:
            pair = result.comparison
            if type(pair) is not EngineComparison:
                raise TypeError("expected an EngineComparison")
            fields["comparison"] = {
                "raw": _value(pair.raw),
                "hexrays": _value(pair.hexrays),
                "status": pair.status.value,
            }
        return {
            "type": "ArgumentResult",
            **fields,
            "index": _count(result.index),
            "raw_value": _value(result.raw_value),
            "processed_value": _value(result.processed_value),
            "label": None if result.label is None else _text(result.label),
            **({"type_name": _text(result.type_name)} if result.type_name is not None else {}),
            "source": _text(result.source),
            "is_known": result.is_known,
            "evidence_level": result.evidence_level.value,
            "trace": _trace(result.trace),
            "review": result.review.to_dict(),
        }
    if type(result) is CallSiteResult:
        return {
            "type": "CallSiteResult",
            "call_ea": _address(result.call_ea),
            **({"caller_ea": _address(result.caller_ea)} if result.caller_ea is not None else {}),
            "func_ea": _address(result.func_ea),
            "arguments": [_result(arg, ArgumentResult) for arg in result.arguments],
        }
    if type(result) in (ExtractionReport, BatchReport) and type(result.cancelled) is not bool:
        raise TypeError("expected a boolean cancellation flag")
    if type(result) is ExtractionReport:
        from idanalysister.api.review import QueryScope

        if result.scope is not None and type(result.scope) is not QueryScope:
            raise TypeError("expected a QueryScope")
        return {
            "type": "ExtractionReport",
            **({"scope": result.scope.to_dict()} if result.scope is not None else {}),
            "func_ea": _address(result.func_ea),
            "call_count": result.call_count,
            "call_sites": [_result(site, CallSiteResult) for site in result.call_sites],
            **({"cancelled": True, "complete": False} if result.cancelled else {}),
        }
    if type(result) is BatchReport:
        if any(type(f) is not BatchFailure for f in result.failures):
            raise TypeError("unexpected failure type in batch")
        return {
            "type": "BatchReport",
            "requested_targets": [_address(ea) for ea in result.requested_targets],
            "reports": [_result(r, ExtractionReport) for r in result.reports],
            "failures": [{"func_ea": _address(f.func_ea), "message": _text(f.message)} for f in result.failures],
            "call_count": result.call_count,
            "cancelled": result.cancelled,
            "complete": result.complete,
        }
    return _interprocedural(result)


def to_dict(result: _Result) -> dict:
    """Snapshot a result. The root identifies its type and JSON schema version."""
    return {"schema_version": REPORT_SCHEMA_VERSION, **_result(result)}


def to_json(result: _Result, *, indent: int | None = 2) -> str:
    """Return the same document as to_dict(), with non-ASCII text preserved."""
    if indent is not None and (type(indent) is not int or not 0 <= indent <= 32):
        raise ValueError("indent must be None or an integer between 0 and 32")
    return json.dumps(to_dict(result), ensure_ascii=False, allow_nan=False, indent=indent)


def export_json(result: _Result, path: str | PathLike[str], *, indent: int | None = 2) -> None:
    """Replace the destination only after a complete UTF-8 file has closed."""
    text = to_json(result, indent=indent)
    with _atomic_output(path) as out:
        out.write(text)
        out.write("\n")


@contextmanager
def _atomic_output(path: str | PathLike[str], *, encoding: str = "utf-8"):
    """Keep a failed export away from any existing user file."""
    target = Path(path)
    tmp = NamedTemporaryFile(mode="w", encoding=encoding, newline="", dir=target.parent, delete=False)
    try:
        with tmp:
            yield tmp
        Path(tmp.name).replace(target)
    except BaseException:
        Path(tmp.name).unlink(missing_ok=True)
        raise
