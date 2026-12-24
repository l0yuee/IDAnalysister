"""Compare two observations of the same object along one incoming route at a time."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import replace

from idanalysister.api.facade import ParamExtractor, _check_ea, _named
from idanalysister.api.reporting import _value
from idanalysister.conventions.base import CallingConvention
from idanalysister.core.cfg_model import CfgModel
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.values import Unknown
from idanalysister.memory.contracts import direct_target
from idanalysister.memory.counted import Infeasible
from idanalysister.memory.decode import _ObjectDecoder
from idanalysister.memory.engine import _contracts, _observe, _routes, _run
from idanalysister.memory.model import MemoryRequest, MemorySummary
from idanalysister.memory.replay import Replay
from idanalysister.memory.store import Budget, Stop
from idanalysister.postproc.typed import _Failure
from idanalysister.typespec.data import MAX_BYTES, MAX_ELEMENTS, bounded


def _parts(snapshot, offset, size):
    """Keep unknown spans instead of converting missing bytes to zeros."""
    chunks = []
    end = offset + size
    for span in snapshot.spans:
        lo, hi = max(span.offset, offset), min(span.offset + span.size, end)
        if lo >= hi:
            continue
        data = None if span.data is None else span.data[lo - span.offset:hi - span.offset]
        chunks.append(replace(span, offset=lo, size=hi - lo, data=data))
    known = sum(s.size for s in chunks if s.data is not None)
    data = None if known != size else b"".join(s.data for s in chunks).hex()
    return {"data_hex": data, "known_bytes": known, "spans": [s.to_dict() for s in chunks]}


def _field(before, after, name, offset, size, budget):
    budget.tick()
    if size is None or offset + size > after.size:
        return {"name": name, "offset": offset, "size": size, "change": "unknown_extent"}
    budget.charge(size * 2 + len(before.spans) + len(after.spans) + len(after.events))
    left, right = _parts(before, offset, size), _parts(after, offset, size)
    known = left["data_hex"] is not None, right["data_hex"] is not None
    if all(known):
        change = ("changed" if left["data_hex"] != right["data_hex"] else
                  "source_changed" if left["spans"] != right["spans"] else "unchanged")
    elif known[0]:
        change = "invalidated"
    elif known[1]:
        change = "defined"
    else:
        change = "partial" if left["known_bytes"] or right["known_bytes"] else "unknown"
    start = replace(after.location, offset=after.location.offset + offset)
    # Decoding the earlier snapshot may have appended dereference events.
    # Discard only the actual common replay prefix, never later writes.
    shared = 0
    for earlier, later in zip(before.events, after.events, strict=False):
        if earlier != later:
            break
        shared += 1
    history = [event.to_dict() for event in after.events[shared:]
               if event.direction in ("out", "inout") and event.overlaps(start, size)]
    return {"name": name, "offset": offset, "size": size, "change": change,
            "before": left, "after": right, "writes": history}


def _compare_route(ex, owner, route, before, after, request, contracts, budget, convention, count, post, linear):
    state = Replay(ex, owner, budget)
    _run(state, route, after, contracts, linear)
    target = direct_target(after)
    current = _observe(state, route, after, request, contracts.get(target), convention, count, target, post)
    row = {"blocks": list(map(hex, current.blocks)), "before": None, "after": current.to_dict(),
           "fields": [], "reason": ""}
    where = next((i for i, b in enumerate(route) if b.start_ea <= before.ea < b.end_ea), None)
    if where is None or (where == len(route) - 1 and before.ea > after.ea):
        row["reason"] = "earlier observation not on this route"
    elif current.location is None or current.size is None:
        row["reason"] = "object address or size unavailable"
    else:
        # The later call selects the object. Read that exact range at
        # the earlier point, even if the pointer was not assigned yet.
        prefix = route[:where + 1]
        initial = Replay(ex, owner, budget)
        _run(initial, prefix, before, contracts, linear)
        fixed = replace(request, location=current.location, size=current.size, arg_index=None,
                        length_from_arg=None, element_size=1, offset=0)
        original = _observe(initial, prefix, before, fixed, None, None, None, None, False)
        row["before"] = original.to_dict()
        row["fields"].append(_field(original, current, None, 0, current.size, budget))
        if request.data_type is not None:
            # Resolve named types with the same depth/complexity limits
            # as the actual byte decoder, without a second memory read.
            try:
                decoder = _ObjectDecoder(state.store, current.location, [], request, None, after.ea)
                layout, depth = decoder._resolve(request.data_type, 0)
                for name, offset, field in layout.fields:
                    size = decoder._span(field, depth + 1)
                    row["fields"].append(_field(original, current, name, offset, size, budget))
            except _Failure as error:
                row["layout_failure"] = _value(error.value)
        row["truncated"] = any(isinstance(v, Unknown) and v.reason is UnknownReason.BUDGET_EXCEEDED
                               for v in (original.value, current.value))
    return row


def compare_memory(
    extractor: ParamExtractor, before_ea: int, after_ea: int, request: MemoryRequest, *,
    summaries: Mapping[int, MemorySummary] | None = None,
    convention: CallingConvention | str | None = None, num_args: int | None = None,
    after_call: bool = False, max_steps: int = 10000, max_paths: int = 64,
    max_bytes: int = 65536, cancelled: Callable[[], bool] | None = None,
) -> dict:
    """Select an object at after_ea, then inspect the same range before before_ea."""
    _check_ea("before_ea", before_ea)
    _check_ea("after_ea", after_ea)
    if type(request) is not MemoryRequest or type(after_call) is not bool:
        raise TypeError("expected a MemoryRequest and boolean after_call")
    if cancelled is not None and not callable(cancelled):
        raise TypeError("expected a cancellation callback")
    bounded(max_steps, "max_steps", 0, 100000)
    bounded(max_paths, "max_paths", 0, 4096)
    bounded(max_bytes, "max_bytes", 0, MAX_BYTES)
    if num_args is not None:
        bounded(num_args, "num_args", 0, min(extractor.max_arguments, MAX_ELEMENTS))
    contracts = _contracts(summaries)
    convention = _named(convention)
    revision = extractor._sync_database(), extractor.registry.generation
    owner = extractor.port.get_func_start(after_ea)
    if owner is None or owner != extractor.port.get_func_start(before_ea):
        raise ValueError("expected two instruction heads in the same function")
    before, after = extractor.cache.get(before_ea), extractor.cache.get(after_ea)
    if any(insn is None or insn.ea != ea or not extractor.port.is_instruction_head(ea)
           for ea, insn in ((before_ea, before), (after_ea, after))):
        raise ValueError("expected two instruction heads")
    if after_call and not after.is_call:
        raise ValueError("after_call requires a call")
    if request.arg_index is not None and (not after.is_call or direct_target(after) is None):
        raise ValueError("argument selection requires a direct call")
    budget = Budget(max_steps, max_bytes, min(max_paths * extractor.max_evidence, 100000), cancelled=cancelled)
    paths, failures = [], []
    truncated = False
    try:
        blocks = extractor.port.get_flowchart_blocks(owner)
        if len(blocks) > 20000:
            raise Stop("memory graph block limit")
        cfg = CfgModel(owner, blocks)
        for route in _routes(cfg, after_ea, budget, max_paths):
            try:
                row = _compare_route(extractor, owner, route, before, after, request, contracts, budget,
                                     convention, num_args, after_call, cfg.is_empty())
            except Infeasible:
                continue
            truncated |= row.get("truncated", False)
            paths.append(row)
    except Stop as exc:
        failures.append(_value(exc.failure))
        truncated |= exc.failure.reason is UnknownReason.BUDGET_EXCEEDED
    if revision != (extractor._sync_database(), extractor.registry.generation):
        paths.clear()
        failures = [{"reason": "ANALYSIS_CHANGED"}]
    complete = bool(paths) and not failures and not truncated and not any(row["reason"] for row in paths)
    return {"type": "MemoryChanges", "schema_version": 1, "before_ea": hex(before_ea),
            "arg_index": request.arg_index, "length_from_arg": request.length_from_arg,
            "element_size": request.element_size, "size": request.size, "offset": request.offset,
            "after_ea": hex(after_ea), "after_call": after_call, "paths": paths, "failures": failures,
            "complete": complete, "truncated": truncated, "steps_used": min(max_steps, max_steps - budget.steps)}
