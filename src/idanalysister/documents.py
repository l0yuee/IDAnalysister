"""Data-only validation for versioned path, memory, discovery and joint evidence."""
from __future__ import annotations

import json
import math
from pathlib import Path

from idanalysister.api.paths import _GAPS, CallPaths, PathCombination, PathEvidence, _leaf
from idanalysister.api.reading import (
    MAX_FILE_BYTES, _dict, _ea, _flag, _hex, _list, _number, _optional, _returns, _site, _text, _value, load_document,
)
from idanalysister.api.reporting import _atomic_output
from idanalysister.core.bitslice import int_of
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.merge import join
from idanalysister.core.path_conditions import BranchDecision
from idanalysister.core.values import Concrete, Unknown, ValueKind
from idanalysister.discovery.models import (
    DiscoveredCall, DiscoveryGap, DiscoveryReport, DiscoveryTarget, TargetEvidence,
)
from idanalysister.memory import MemoryEvent, MemoryLocation, MemoryPath, MemoryReport, MemorySpan
from idanalysister.memory.model import _index, _length
from idanalysister.typespec.data import MAX_BYTES, bounded


def _encode(data, *, ordered=False) -> str:
    try:
        text = json.dumps(data, sort_keys=not ordered, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
        if len(text.encode("utf-8")) + 1 > MAX_FILE_BYTES:
            raise ValueError("document exceeds 128 MiB")
        return text
    except (TypeError, RecursionError, OverflowError, UnicodeError) as exc:
        raise ValueError("expected bounded plain JSON data") from exc


def _copy(data):
    """Bound the expanded tree before serializing in-memory data with shared children."""
    remaining = MAX_FILE_BYTES
    nodes = 4_000_000
    shared = 4096
    active, seen = set(), set()

    def visit(item, depth):
        nonlocal remaining, nodes, shared
        nodes -= 1
        remaining -= 1
        kind = type(item)
        if depth > 160 or nodes < 0 or remaining < 0:
            raise ValueError("document exceeds expansion limits")
        if kind in (dict, list):
            key = id(item)
            if key in active:
                raise ValueError("cyclic document")
            if key in seen:
                shared -= 1
                if shared < 0:
                    raise ValueError("too many shared subtrees")
            seen.add(key)
            active.add(key)
            if kind is list:
                result = [visit(value, depth + 1) for value in _list(item)]
            else:
                result = {}
                for name, value in item.items():
                    remaining -= len(_text(name))
                    result[name] = visit(value, depth + 1)
            active.remove(key)
            return result
        if kind is str:
            remaining -= len(_text(item))
        elif kind is int:
            remaining -= item.bit_length() // 4
        elif not (kind in (bool, type(None)) or kind is float and math.isfinite(item)):
            raise ValueError("expected plain JSON data")
        if remaining < 0:
            raise ValueError("oversized document")
        return item

    return visit(data, 0)


def _failure(d):
    result = _value(d)
    if not isinstance(result, Unknown):
        raise ValueError("missing diagnostic")
    return result


def _values(items):
    return tuple(map(_value, _list(items, 65536)))


def _addresses(items):
    return tuple(map(_ea, _list(items)))


def _strings(items):
    return tuple(map(_text, _list(items)))


def _decisions(items):
    return tuple(
        BranchDecision(_ea(row["ea"]), _text(row["kind"]), _optional(_flag, row["taken"]),
                       _optional(_ea, row["target"]), _optional(_ea, row["condition_ea"]),
                       _text(row["detail"]), _flag(row["verified"]))
        for row in _list(items)
    )


def _path(d):
    path = PathEvidence(_number(d["path_id"]), _addresses(d["blocks"]), _decisions(d["decisions"]),
                        tuple(map(_addresses, _list(d["origins"]))), _values(d["values"]),
                        _strings(d["assumptions"]), _text(d["reason"]), _flag(d["verified"]))
    if len(path.origins) != len(path.values):
        raise ValueError("path origin count does not match argument count")
    if path.verified and (path.reason or path.assumptions or not all(row.verified for row in path.decisions)
                          or any(not isinstance(_leaf(v), Concrete) for v in path.values)):
        raise ValueError("unverified evidence on a verified path")
    return path


def _paths(d):
    groups = []
    for group in _list(d["combinations"]):
        paths = tuple(map(_path, _list(group["paths"])))
        if not paths or any(path.reason for path in paths):
            raise ValueError("empty combination")
        values = paths[0].values
        for path in paths[1:]:
            values = tuple(join(a, b) for a, b in zip(path.values, values, strict=True))
        if not all(v.is_known for v in values):
            raise ValueError("inconsistent path combination")
        groups.append(PathCombination(values, paths))
    excluded = tuple(map(_path, _list(d["excluded"])))
    unresolved = tuple(map(_path, _list(d["unresolved"])))
    ids = [path.path_id for group in groups for path in group.paths]
    ids.extend(path.path_id for path in (*excluded, *unresolved))
    if set(ids) != set(range(1, len(ids) + 1)):
        raise ValueError("duplicate or missing path identifier")
    if any(not p.reason for p in (*excluded, *unresolved)):
        raise ValueError("missing path diagnosis")
    return CallPaths(_ea(d["call_ea"]), _ea(d["func_ea"]), tuple(groups), excluded, unresolved, _strings(d["limits"]))


def _location(d):
    if d is not None:
        return MemoryLocation(_text(d["space"]), _hex(d["offset"]))


def _memory_path(d):
    size = _optional(_number, d["size"])
    if size is not None and size > MAX_BYTES:
        raise ValueError("oversized memory object")
    spans = []
    end = 0
    for span in _list(d["spans"]):
        data = _optional(bytes.fromhex, span["data_hex"])
        start, count = _number(span["offset"]), _number(span["size"])
        if (not count or (data is not None and len(data) != count) or start != end
                or size is None or start + count > size):
            raise ValueError("invalid memory span")
        end = start + count
        spans.append(MemorySpan(start, count, data, _text(span["source"]),
                                _optional(_ea, span["ea"]), _strings(span["assumptions"])))
    events = tuple(
        MemoryEvent(_ea(event["ea"]), _text(event["kind"]), _text(event["direction"]), _location(event["location"]),
                    _optional(_number, event["size"]), _optional(_number, event["argument"]),
                    _text(event["summary"]), _text(event["detail"]))
        for event in _list(d["events"])
    )
    path = MemoryPath(_addresses(d["blocks"]), _location(d["location"]), size, _value(d["raw_value"]),
                      _value(d["value"]), tuple(spans), events, _strings(d["assumptions"]))
    if (spans or path.location is not None and size is not None) and end != size:
        raise ValueError("memory spans do not cover the object")
    raw = path.raw_value
    if isinstance(raw, Concrete):
        if (raw.kind is not ValueKind.BYTES or path.location is None or size != end
                or any(span.data is None for span in spans)
                or raw.value != b"".join(span.data for span in spans)):
            raise ValueError("raw memory disagrees with the recorded spans")
    elif not isinstance(raw, Unknown) or (spans and all(span.data is not None for span in spans)):
        raise ValueError("inconsistent unknown memory")
    if _encode(path.to_dict()) != _encode(d):
        raise ValueError("malformed memory path")
    return path


def _memory(d):
    return MemoryReport(_ea(d["target_ea"]), _optional(_number, d["arg_index"]), _flag(d["after_call"]),
                        tuple(map(_memory_path, _list(d["paths"]))), tuple(map(_failure, _list(d["failures"]))))


def _candidate(d):
    return TargetEvidence(_text(d["kind"]), _addresses(d["origin_eas"]), _optional(_ea, d["slot_ea"]),
                          _addresses(d["thunk_eas"]), _addresses(d["blocks"]), _flag(d["verified"]),
                          _values(d["arguments"]),
                          tuple((_ea(x["ea"]), _optional(_flag, x["taken"])) for x in _list(d["decisions"])))


def _gap(g):
    return DiscoveryGap(_failure(g["failure"]), _addresses(g["origin_eas"]), _optional(_ea, g["slot_ea"]),
                        _optional(_text, g["import_name"]), _addresses(g["blocks"]), _addresses(g["thunk_eas"]))


def _call(d):
    targets = []
    seen = set()
    ea = _ea(d["call_ea"])
    for t in _list(d["targets"]):
        target = _ea(t["func_ea"])
        result = _optional(_site, t["result"])
        if target in seen or result and (result.call_ea != ea or result.func_ea != target):
            raise ValueError("duplicate or inconsistent discovery target")
        seen.add(target)
        targets.append(DiscoveryTarget(target, tuple(map(_candidate, _list(t["evidence"]))),
                                       result, _optional(_failure, t["failure"])))
    gaps = tuple(map(_gap, _list(d["unresolved"])))
    return DiscoveredCall(ea, _optional(_ea, d["caller_ea"]), _flag(d["is_tail"]), _flag(d["indirect"]),
                          tuple(targets), gaps)


def _discovery(d):
    caller = _ea(d["caller_ea"])
    calls = tuple(map(_call, _list(d["call_sites"])))
    if len({c.call_ea for c in calls}) != len(calls) or any(c.caller_ea != caller for c in calls):
        raise ValueError("inconsistent caller scan")
    return DiscoveryReport(caller, calls, _optional(_failure, d["scan_failure"]))


def _request(d):
    """Validate exactly the serializable part of a memory request."""
    index = _optional(_index, _dict(d)["arg_index"])
    count = d["length_from_arg"]
    _length(d["size"], count, d["element_size"])
    bounded(d["offset"], "offset", -MAX_BYTES, MAX_BYTES)
    if count is not None and index in (None, count):
        raise ValueError("expected distinct pointer and length arguments")
    return d


def _joint_memory(row, request, values, blocks):
    if row["memory"] is None:
        if request is not None and not row["reason"]:
            raise ValueError("missing requested memory")
        return
    if request is None:
        raise ValueError("memory without a request")
    memory = _memory_path(row["memory"])
    if memory.blocks != blocks or not set(memory.assumptions).issubset(row["assumptions"]):
        raise ValueError("object evidence does not belong to this route")
    length = request["size"]
    count, index = request["length_from_arg"], request["arg_index"]
    if count is not None:
        observed = int_of(values[count])
        if observed is None:
            raise ValueError("unresolved length with object data")
        length = observed * request["element_size"] if observed >= 0 else None
    if memory.size != length:
        raise ValueError("object size disagrees with the request")
    if index is not None:
        pointer = int_of(values[index])
        if pointer is not None and memory.location is not None and (
                memory.location.space != "absolute" or memory.location.offset != pointer + request["offset"]):
            raise ValueError("object address disagrees with its argument")
    if not row["reason"] and (not memory.raw_value.is_known or not memory.value.is_known):
        raise ValueError("unexplained memory gap")


def _joint_returns(p):
    expected = list(p["raw_values"])
    for item in _list(p["returns"]):
        _ea(item["call_ea"])
        _ea(item["func_ea"])
        if item["source"] not in ("explicit", "prototype"):
            raise ValueError("unknown signature source")
        trace = _optional(_returns, item["trace"])
        failure = _optional(_failure, item["failure"])
        if (trace is None and failure is None or trace is not None and (
                trace.failure != failure or _encode(trace.to_dict()) != _encode(item["trace"]))):
            raise ValueError("inconsistent return trace")
        for index in _list(item.get("used_by", [])):
            if (_number(index) >= len(expected) or trace is None or not trace.complete
                    or expected[index] != item["trace"]["original"]):
                raise ValueError("invalid return substitution")
            expected[index] = item["trace"]["value"]
    if _encode(expected) != _encode(p["values"]):
        raise ValueError("missing evidence for substituted argument")


def _joint(d):
    _ea(d["call_ea"])
    for key in ("complete", "verified", "evidence_complete", "is_unique", "truncated"):
        _flag(d[key])
    if bool(_strings(d["limits"])) != d["truncated"]:
        raise ValueError("inconsistent joint limits")
    _number(d["steps_used"])
    request = _optional(_request, d["request"])
    for item in _list(d["excluded"]):
        _addresses(item["blocks"])
        _text(item["reason"])
    for item in _list(d["unresolved"]):
        if "failure" in _dict(item):
            _gap(item)
        else:
            _text(item["reason"])
            if "target" in item:
                _ea(item["target"])
            if "blocks" in item:
                _addresses(item["blocks"])
    for i, p in enumerate(_list(d["paths"]), 1):
        if _number(p["path_id"]) != i:
            raise ValueError("invalid joint path identifier")
        blocks = _addresses(p["blocks"])
        _ea(p["target"])
        _text(p["reason"])
        proof = _optional(_candidate, p["target_evidence"])
        decisions = _decisions(p["decisions"])
        if proof and proof.blocks != blocks:
            raise ValueError("target evidence belongs to a different route")
        for origins in _list(p["origins"]):
            _addresses(origins)
        assumptions = _strings(p["assumptions"])
        verified = ("linear_fallback" not in assumptions and all(item.verified for item in decisions)
                    and (proof is None or proof.verified))
        if _flag(p["verified"]) != verified:
            raise ValueError("inconsistent branch evidence")
        values = _values(p["values"])
        if len(_values(p["raw_values"])) != len(values) or len(values) != len(p["origins"]):
            raise ValueError("inconsistent argument count")
        if _flag(p["evidence_complete"]) and (p["reason"] or any(
                not isinstance(_leaf(v), Concrete) for v in values)):
            raise ValueError("incomplete arguments marked complete")
        _joint_returns(p)
        _joint_memory(p, request, values, blocks)
    paths = d["paths"]
    complete = bool(paths) and not d["limits"] and not d["unresolved"] and all(
        _GAPS.isdisjoint(p["assumptions"]) for p in paths)
    evidence = complete and all(p["evidence_complete"] for p in paths)
    unique = evidence and all((p["target"], p["values"]) == (paths[0]["target"], paths[0]["values"]) for p in paths)
    if (d["complete"] != complete or d["verified"] != (complete and all(p["verified"] for p in paths))
            or d["evidence_complete"] != evidence or d["is_unique"] != unique):
        raise ValueError("inconsistent joint summary")


def _changes(d):
    from idanalysister.memory.changes import _field
    from idanalysister.memory.store import Budget, Stop

    _ea(d["before_ea"])
    _ea(d["after_ea"])
    _request(d)
    _flag(d["after_call"])
    _number(d["steps_used"])
    rows = _list(d["paths"], 4096)
    failures = _list(d["failures"])
    truncated = _flag(d["truncated"])
    complete = bool(rows) and not failures and not truncated
    exhausted = False
    for issue in failures:
        if issue == {"reason": "ANALYSIS_CHANGED"}:
            if rows:
                raise ValueError("stale observations")
            exhausted = truncated
        else:
            exhausted |= _failure(issue).reason is UnknownReason.BUDGET_EXCEEDED
    budget = Budget(100000, 1 << 20, 100000)
    for p in rows:
        blocks = _addresses(p["blocks"])
        before, after = _optional(_memory_path, p["before"]), _memory_path(p["after"])
        if after.blocks != blocks or (d["size"] is not None and after.size != d["size"]):
            raise ValueError("observation does not match request")
        fields = _list(p["fields"])
        if _text(p["reason"]):
            complete = False
            if before is not None or fields:
                raise ValueError("comparison without an earlier observation")
            continue
        if (before is None or before.location is None or after.size is None or not fields
                or not before.blocks or before.blocks != blocks[:len(before.blocks)]):
            raise ValueError("missing object comparison")
        if (before.location != after.location or before.size != after.size
                or fields[0]["name"] is not None or fields[0]["offset"] != 0 or fields[0]["size"] != after.size):
            raise ValueError("field spans different ranges")
        limited = any(isinstance(v, Unknown) and v.reason is UnknownReason.BUDGET_EXCEEDED
                      for v in (before.value, after.value))
        if _flag(p["truncated"]) != limited:
            raise ValueError("inconsistent field truncation")
        exhausted |= limited
        for field in fields:
            try:
                expected = _field(before, after, _optional(_text, field["name"]), _number(field["offset"]),
                                  _optional(_number, field["size"]), budget)
            except Stop as exc:
                raise ValueError("oversized field comparison") from exc
            if _encode(expected) != _encode(field):
                raise ValueError("inconsistent field comparison")
    if _flag(d["complete"]) != complete or truncated != exhausted:
        raise ValueError("inconsistent comparison coverage")


_READERS = {"CallPaths": _paths, "MemoryReport": _memory, "DiscoveryReport": _discovery, "DiscoveredCall": _call}


def read_evidence(data: dict) -> dict:
    """Check records and derived totals, returning a detached dictionary for offline display."""
    try:
        doc = _copy(_dict(data))
        encoded = _encode(doc)
        if _number(doc["schema_version"]) != 1:
            raise ValueError("unsupported evidence version")
        kind = _text(doc["type"])
        if kind == "JointCall":
            _joint(doc)
        elif kind == "MemoryChanges":
            _changes(doc)
        elif kind in _READERS:
            if _encode(_READERS[kind](doc).to_dict()) != encoded:
                raise ValueError("inconsistent evidence or summary fields")
        else:
            raise ValueError("unsupported evidence type")
        return doc
    except (KeyError, IndexError, AttributeError, TypeError, RecursionError, OverflowError) as exc:
        raise ValueError("invalid evidence record") from exc


def load_evidence(path: str | Path) -> dict:
    """Read a local standalone query without initializing IDA or running an extension."""
    return read_evidence(load_document(path))


def save_evidence(data: dict, path: str | Path) -> None:
    """Atomically replace a standalone evidence document after validating it."""
    text = _encode(read_evidence(data), ordered=True)
    with _atomic_output(path) as out:
        out.write(text + "\n")
