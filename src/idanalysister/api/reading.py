"""Data-only reader for public call snapshots. No type imports or extension dispatch from files."""
from __future__ import annotations

import json
import math
from os import fstat
from pathlib import Path
from stat import S_ISREG

from idanalysister.api.analysis import _key
from idanalysister.api.assessment import EvidenceLevel
from idanalysister.api.comparison import EngineComparison
from idanalysister.api.results import ArgumentResult, BatchFailure, BatchReport, CallSiteResult, ExtractionReport
from idanalysister.api.returns import ReturnStep, ReturnTrace
from idanalysister.api.review import QueryScope
from idanalysister.core.bitslice import with_origins
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.evidence import ArgumentTrace, Candidate, EvidenceStep
from idanalysister.core.values import Concrete, MemoryRef, MutatedRegion, Symbolic, Unknown, ValueKind
from idanalysister.typespec import AggregateValue
from idanalysister.typespec.data import MAX_DEPTH, MAX_ELEMENTS

type Report = ExtractionReport | BatchReport
MAX_FILE_BYTES = 128 * 1024 * 1024


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _finite(value):
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("non-finite JSON number")
    return number


def load_document(path: str | Path) -> dict:
    """Bound input before parsing. Accept UTF-8 JSON with or without BOM."""
    path = Path(path)
    if not path.is_file():
        raise ValueError("expected a regular JSON file of at most 128 MiB")
    with path.open("rb") as stream:
        info = fstat(stream.fileno())
        if not S_ISREG(info.st_mode) or not 0 <= info.st_size <= MAX_FILE_BYTES:
            raise ValueError("expected a regular JSON file of at most 128 MiB")
        # BufferedReader may allocate the entire requested size before reading.
        # Bound this to the actual document, even for many tiny checkpoint parts.
        raw = stream.read(info.st_size + 1)
    if len(raw) != info.st_size:
        raise ValueError("JSON document changed while reading")
    try:
        return _dict(json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_object, parse_constant=_finite,
                                parse_float=_finite))
    except (RecursionError, OverflowError, UnicodeError, json.JSONDecodeError) as error:
        raise ValueError("invalid UTF-8 JSON document") from error


def _dict(obj, kind=None):
    if type(obj) is not dict or (kind is not None and obj.get("type") != kind):
        raise ValueError("unexpected record type")
    return obj


def _list(obj, maximum=1_000_000):
    if type(obj) is not list or len(obj) > maximum:
        raise ValueError("invalid or oversized array")
    return obj


def _text(s):
    if type(s) is not str:
        raise ValueError("expected text")
    s.encode("utf-8")
    return s


def _number(n):
    if type(n) is not int or not 0 <= n < 2**53:
        raise ValueError("expected an unsigned count")
    return n


def _flag(b):
    if type(b) is not bool:
        raise ValueError("expected boolean")
    return b


def _hex(s, bits=64):
    if type(s) is not str or len(s) > bits // 4 + 3:
        raise ValueError("expected hexadecimal string")
    value = int(s, 16)
    if hex(value) != s or value.bit_length() > bits:
        raise ValueError("invalid hexadecimal integer")
    return value


def _ea(s):
    ea = _hex(s)
    if not 0 <= ea < 2**64 - 1:
        raise ValueError("invalid address")
    return ea


def _data_address(s):
    # Data values and attempted reads can carry an all-ones sentinel.
    # Only IDB instruction locations exclude BADADDR.
    address = _hex(s)
    if address < 0:
        raise ValueError("negative pointer value")
    return address


def _optional(f, v):
    return None if v is None else f(v)


def _bytes(payload):
    if _dict(payload).get("encoding") != "hex":
        raise ValueError("expected hex data")
    text = _text(payload["data"])
    value = bytes.fromhex(text)
    if value.hex() != text:
        raise ValueError("invalid hex payload")
    return value


def _concrete(payload, kind, data):
    value = Concrete(payload, kind)
    if "memory_origins" not in data:
        return value
    sources = tuple(_data_address(item) for item in _list(data["memory_origins"]))
    if not sources or len(set(sources)) != len(sources):
        raise ValueError("expected distinct memory origins")
    return with_origins(value, sources)


def _aggregate(data, kinds=None, depth=0):
    if depth > MAX_DEPTH:
        raise ValueError("aggregate too deep")
    kind = _dict(data)["kind"]
    items = data["items"]
    if kind == "struct":
        fields = _dict(items).items()
    elif kind == "array":
        fields = enumerate(_list(items, MAX_ELEMENTS))
    else:
        raise ValueError("unexpected aggregate")
    if len(items) > MAX_ELEMENTS or (kinds is not None and len(_list(kinds)) != len(items)):
        raise ValueError("inconsistent aggregate declaration")
    keyed = bool(kinds and type(kinds[0]) is dict)
    if keyed:
        keys = [_dict(item)["key"] for item in kinds]
        if kind == "array":
            if any(type(k) is not int or k != i for i, k in enumerate(keys)):
                raise ValueError("invalid field index")
        elif (any(type(key) is not str for key in keys) or set(keys) != set(items)):
            raise ValueError("invalid field name")
        fields = ((key, items[key]) for key in keys)
    result = []
    for i, (name, payload) in enumerate(fields):
        declared = kinds[i] if kinds is not None else None
        if keyed:
            scalar = ValueKind[_text(declared["kind"])]
            if "fields" in declared:
                if declared.keys() - {"key", "kind", "fields", "memory_origins"}:
                    raise ValueError("invalid nested field declaration")
                payload = _aggregate(payload, _list(declared["fields"], MAX_ELEMENTS), depth + 1)
            else:
                if declared.keys() - {"key", "kind", "integer_hex", "memory_origins"}:
                    raise ValueError("invalid scalar field declaration")
                if _flag(declared.get("integer_hex", False)):
                    payload = _hex(payload, 128)
                elif type(payload) is dict:
                    payload = _bytes(payload)
            result.append((name, _concrete(payload, scalar, declared)))
            continue
        if type(payload) is dict and "items" in payload:
            field = Concrete(_aggregate(payload, declared, depth + 1), ValueKind.AGGREGATE)
        else:
            # Old snapshots omitted field types. Preserve the displayed payload
            # without inferring that an integer represented a pointer.
            scalar = ValueKind[_text(declared)] if declared is not None else ValueKind.UNKNOWN_KIND
            if type(payload) is dict:
                payload = _bytes(payload)
            elif type(payload) is str and scalar in (ValueKind.INT, ValueKind.POINTER):
                payload = _hex(payload, 128)
            field = Concrete(payload, scalar)
        result.append((name, field))
    return AggregateValue(kind, tuple(result))


def _value(data, depth=0):
    if depth > 64:
        raise ValueError("memory nesting limit")
    tag = _dict(data)["type"]
    if tag != "Concrete" and "memory_origins" in data:
        raise ValueError("unexpected memory origins")
    if tag == "MemoryRef":
        return MemoryRef(_data_address(data["addr"]), _value(data["value"], depth + 1))
    if tag == "Unknown":
        return Unknown(UnknownReason[_text(data["reason"])], _text(data.get("detail", "")))
    if tag == "Symbolic":
        return Symbolic(_text(data["expr"]))
    if tag == "MutatedRegion":
        return MutatedRegion(_text(data["base_expr"]), _text(data["via"]))
    if tag != "Concrete":
        raise ValueError("unknown value record")
    kind = ValueKind[_text(data["kind"])]
    payload = data["value"]
    if kind is ValueKind.AGGREGATE:
        payload = _aggregate(payload, data.get("field_kinds"))
        payload.to_dict()  # Enforce the same cumulative budget as the writer.
    elif kind is ValueKind.POINTER:
        payload = _data_address(payload)
    elif _flag(data.get("integer_hex", False)):
        payload = _hex(payload, 4096)
    elif type(payload) is dict:
        payload = _bytes(payload)
    elif type(payload) is str:
        _text(payload)
        if "integer_hex" not in data and kind is ValueKind.INT and payload.startswith(("0x", "-0x")):
            # Legacy v1 used canonical hex for integers outside the safe
            # JSON number range. Noncanonical text remains extension output.
            try:
                value = _hex(payload, 4096)
            except ValueError:
                value = None
            if value is not None and abs(value) >= 2**53:
                payload = value
    elif payload is not None and type(payload) not in (float, int, bool):
        raise ValueError("invalid concrete payload")
    if type(payload) is float and not math.isfinite(payload):
        raise ValueError("non-finite scalar")
    return _concrete(payload, kind, data)


def _trace(data):
    events = tuple(EvidenceStep(_text(e["kind"]), _optional(_ea, e["ea"]), _text(e["detail"]),
                                _optional(_number, e["width"]), _optional(_data_address, e["address"]), _number(e["depth"]))
                   for e in _list(_dict(data)["evidence"]))
    candidates = tuple(Candidate(_value(c["value"]), tuple(map(_ea, _list(c["origins"]))))
                       for c in _list(data["candidates"]))
    return ArgumentTrace(events, tuple(map(_text, _list(data["assumptions"]))), candidates,
                         _flag(data["is_complete"]), _flag(data["truncated"]),
                         _number(data["steps_used"]), _number(data["blocks_used"]))


def _returns(data):
    original = _value(_dict(data)["original"])
    final = _value(data["value"])
    if not isinstance(original, Symbolic) or not isinstance(final, (Unknown, Concrete)):
        raise ValueError("invalid return trace")
    steps = tuple(ReturnStep(
        _ea(s["call_ea"]), _ea(s["func_ea"]), tuple(map(_value, _list(s["arguments"]))),
        _text(s["expression"]), _value(s["value"]), _number(s["depth"]), _flag(s["is_tail"]),
        tuple(map(_ea, _list(s["return_sites"]))),
    ) for s in _list(data["steps"]))
    result = ReturnTrace(original, final, steps)
    if (_flag(data.get("complete", result.complete)) != result.complete
            or _flag(data.get("truncated", result.truncated)) != result.truncated):
        raise ValueError("inconsistent return completeness")
    return result


def _argument(data):
    _dict(data, "ArgumentResult")
    comparison = None
    if (pair := data.get("comparison")) is not None:
        comparison = EngineComparison(_value(pair["raw"]), _value(pair["hexrays"]))
        if pair.get("status", comparison.status.value) != comparison.status.value:
            raise ValueError("inconsistent engine comparison")
    trace = _optional(_trace, data.get("trace"))
    if "evidence_level" not in data and trace:
        # A rich trace from a pre-evidence report has not been graded.
        trace = ArgumentTrace(trace.evidence, trace.assumptions, trace.candidates, False,
                              trace.truncated, trace.steps_used, trace.blocks_used)
    result = ArgumentResult(_number(data["index"]), _value(data["raw_value"]), _value(data["processed_value"]),
                            _optional(_text, data.get("label")), _text(data.get("source", "raw")), trace,
                            _optional(_text, data.get("type_name")), comparison,
                            _optional(_returns, data.get("return_trace")))
    if _flag(data.get("is_known", result.is_known)) != result.is_known:
        raise ValueError("inconsistent argument value status")
    if "evidence_level" in data and _text(data["evidence_level"]) != result.evidence_level.value:
        raise ValueError("inconsistent evidence level")
    if (result.evidence_level is EvidenceLevel.PROVEN
            and _key(result.candidates[0].value) != _key(result.raw_value)):
        raise ValueError("the only candidate contradicts the proven raw value")
    return result


def _site(data):
    _dict(data, "CallSiteResult")
    args = tuple(map(_argument, _list(data["arguments"])))
    if len({a.index for a in args}) != len(args):
        raise ValueError("duplicate argument index")
    return CallSiteResult(_ea(data["call_ea"]), _ea(data["func_ea"]), args, _optional(_ea, data.get("caller_ea")))


def _scope(data):
    _dict(data)
    return QueryScope(
        data["source"], data.get("convention"), data.get("num_args"), data.get("analysis_mode"),
        data.get("engine_mode"), data.get("tracing"), data.get("returns"),
        tuple(_list(data.get("filters", []))), tuple(_list(data.get("settings", []))),
    )


def _target(data):
    _dict(data, "ExtractionReport")
    target = _ea(data["func_ea"])
    sites = tuple(map(_site, _list(data["call_sites"])))
    if any(s.func_ea != target for s in sites) or len({s.call_ea for s in sites}) != len(sites):
        raise ValueError("duplicate or misplaced call")
    result = ExtractionReport(target, sites, _flag(data.get("cancelled", False)),
                              scope=_optional(_scope, data.get("scope")))
    _counts(result, data)
    return result


def _counts(report, data):
    if _number(data.get("call_count", report.call_count)) != report.call_count:
        raise ValueError("inconsistent number of calls")
    if _flag(data.get("complete", report.complete)) != report.complete:
        raise ValueError("inconsistent job completion")


def read_report(data: dict) -> Report:
    """Decode a v1 call, single-target or batch document into a report without running any analysis."""
    try:
        if type(_dict(data).get("schema_version")) is not int or data["schema_version"] != 1:
            raise ValueError("unsupported report schema")
        tag = data["type"]
        if tag == "CallSiteResult":
            site = _site(data)
            # A bare CallSiteResult carries no query ABI or layout. Do not
            # propagate a decision between two such imports on values alone.
            return ExtractionReport(site.func_ea, (site,), scope=QueryScope("single", settings=("layout=opaque",)))
        if tag == "ExtractionReport":
            return _target(data)
        _dict(data, "BatchReport")
        targets = tuple(map(_target, _list(data["reports"])))
        failures = tuple(BatchFailure(_ea(f["func_ea"]), _text(f["message"])) for f in _list(data["failures"]))
        requested = tuple(map(_ea, _list(data.get("requested_targets", []))))
        seen = {r.func_ea for r in targets}
        if len(seen) != len(targets) or len(set(requested)) != len(requested):
            raise ValueError("duplicate target")
        if requested and not (seen | {f.func_ea for f in failures}).issubset(requested):
            raise ValueError("unexpected target in batch")
        result = BatchReport(targets, failures, _flag(data["cancelled"]), requested)
        _counts(result, data)
        return result
    except (KeyError, IndexError, TypeError, OverflowError, RecursionError, AttributeError) as error:
        raise ValueError("invalid call report") from error


def load_report(path: str | Path) -> Report:
    """Read a local report exported by a 1.x or 2.x extractor."""
    return read_report(load_document(path))
