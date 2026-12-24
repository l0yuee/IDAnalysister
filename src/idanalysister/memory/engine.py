"""Plan a memory query, enumerate incoming routes and publish only supported answers."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterator, Mapping
from typing import TYPE_CHECKING

from idanalysister.api.assessment import AnalysisMode
from idanalysister.conventions.base import CallingConvention
from idanalysister.core.architecture import architecture_name
from idanalysister.core.cfg_model import CfgModel
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.engine_forward import STEPS_PER_BACKWARD_STEP
from idanalysister.core.ida_types import BasicBlockInfo
from idanalysister.core.insn_model import Instruction, OperandKind
from idanalysister.core.values import Concrete, ValueKind, unknown
from idanalysister.errors import ConventionError, WrongThreadError
from idanalysister.logging_ import get_logger
from idanalysister.memory.contracts import Bindings, bind, direct_target, execute_call
from idanalysister.memory.counted import Infeasible, guard, repeat
from idanalysister.memory.decode import decode
from idanalysister.memory.model import MemoryRequest, MemorySummary
from idanalysister.memory.replay import Replay
from idanalysister.memory.results import MemoryPath, MemoryReport
from idanalysister.memory.store import Budget, Stop, bytes_of, missing, spans
from idanalysister.postproc.base import CallContext
from idanalysister.typespec.data import MAX_BYTES, MAX_ELEMENTS, bounded

if TYPE_CHECKING:
    from idanalysister.api.facade import ParamExtractor

_logger = get_logger("memory.engine")


def _routes(
    cfg: CfgModel, target: int, budget: Budget, max_paths: int,
) -> Iterator[tuple[BasicBlockInfo, ...]]:
    """Walk incoming edges without recursion or exponential queue allocation."""
    if cfg.is_empty():
        budget.tick()
        if not max_paths:
            raise Stop("memory path limit")
        yield (BasicBlockInfo(cfg.func_ea, target + 1, (), ()),)
        return
    end = cfg.block_containing(target)
    if end is None:
        raise Stop("target outside caller flowchart", UnknownReason.NO_DEFINITION_FOUND)
    ordered = sorted(cfg.blocks, key=lambda block: block.start_ea)
    if any(a.end_ea > b.start_ea for a, b in zip(ordered, ordered[1:])):
        raise Stop("overlapping memory analysis blocks", UnknownReason.INDIRECT_CONTROL_FLOW)
    incoming = defaultdict(set)
    seen = set()
    edges = 0
    for block in cfg.blocks:
        if block.start_ea in seen:
            raise Stop("ambiguous block identity", UnknownReason.INDIRECT_CONTROL_FLOW)
        seen.add(block.start_ea)
        edges += len(block.succ_starts) + len(block.pred_starts)
        if edges > 200000 or len(block.succ_starts) > 4096 or len(block.pred_starts) > 4096:
            raise Stop("memory graph edge limit")
        if len(set(block.pred_starts)) != len(block.pred_starts):
            raise Stop("duplicate incoming edge", UnknownReason.INDIRECT_CONTROL_FLOW)
        for successor in block.succ_starts:
            incoming[successor].add(block.start_ea)
    active = set()
    route = []
    count = 0
    work = [(end, False)]
    while work:
        block, exiting = work.pop()
        if exiting:
            active.remove(block.start_ea)
            route.pop()
            continue
        budget.tick()
        if not block or block.end_ea <= block.start_ea:
            raise Stop("missing incoming block", UnknownReason.INDIRECT_CONTROL_FLOW)
        if block.start_ea in active:
            raise Stop("loop reaches memory query", UnknownReason.LOOP_NON_CONVERGENT)
        if set(block.pred_starts) != incoming[block.start_ea]:
            raise Stop("inconsistent incoming edges", UnknownReason.INDIRECT_CONTROL_FLOW)
        route.append(block)
        active.add(block.start_ea)
        work.append((block, True))
        if block.start_ea == cfg.func_ea:
            count += 1
            if count > max_paths:
                raise Stop("memory path limit")
            yield tuple(reversed(route))
            if block.pred_starts:
                raise Stop("entry block has a back edge", UnknownReason.LOOP_NON_CONVERGENT)
            continue
        if not block.pred_starts:
            raise Stop("route does not start at function entry", UnknownReason.NO_DEFINITION_FOUND)
        if len(work) + len(block.pred_starts) > 20000:
            raise Stop("memory graph work limit")
        # Only a single-block loop outside the observation point can be
        # summarized. Its count and all writes are checked in _run.
        parents = tuple(p for p in block.pred_starts if p != block.start_ea)
        if not parents or (block is end and len(parents) != len(block.pred_starts)):
            raise Stop("loop reaches memory query", UnknownReason.LOOP_NON_CONVERGENT)
        work.extend((cfg.block_at(start), False) for start in reversed(parents))


def _run(
    state: Replay, route: tuple[BasicBlockInfo, ...], target: Instruction,
    summaries: dict[int, MemorySummary], linear: bool,
) -> None:
    if linear:
        state.store.assumptions.add("linear_without_flowchart")
    for index, block in enumerate(route):
        if block.start_ea in block.pred_starts:
            if index + 1 >= len(route):
                raise Stop("observation inside loop", UnknownReason.LOOP_NON_CONVERGENT)
            repeat(state, block, route[index + 1].start_ea)
            continue
        end = target.ea if block is route[-1] else block.end_ea
        previous = None
        for insn in state.ex.cache.iter_range(block.start_ea, end):
            state.store.budget.tick()
            if insn is None or insn.next_ea > end:
                raise Stop("invalid instruction boundary", UnknownReason.ADAPTER_ERROR)
            if insn.is_call:
                execute_call(state, insn, summaries.get(direct_target(insn)))
            else:
                if insn.is_control_transfer:
                    if linear or insn.next_ea != block.end_ea or index + 1 >= len(route):
                        raise Stop("unverified transfer within block", UnknownReason.INDIRECT_CONTROL_FLOW)
                    _check_edge(insn, block, route[index + 1].start_ea)
                    guard(state, previous, insn, route[index + 1].start_ea)
                state.execute(insn)
            previous = insn


def _check_edge(insn: Instruction, block: BasicBlockInfo, following: int) -> None:
    """Even symmetric successor/predecessor lists can omit a decoded edge."""
    destination = next((op.addr for op in insn.operands if op.kind is OperandKind.NEAR), None)
    conditional = insn.mnem.startswith(("j", "b.", "loop")) or insn.mnem in ("cbz", "cbnz", "tbz", "tbnz")
    if insn.mnem == "jmp":
        if destination == following:
            return
    elif conditional:
        successors = set(block.succ_starts)
        if destination is None and len(successors) > 1:
            return
        if destination is not None and successors == {insn.next_ea, destination}:
            return
    raise Stop("incomplete or inconsistent control-flow edge", UnknownReason.INDIRECT_CONTROL_FLOW)


def _observe(
    state: Replay, route: tuple[BasicBlockInfo, ...], target: Instruction,
    request: MemoryRequest, summary: MemorySummary | None, convention: CallingConvention | None,
    num_args: int | None, func_ea: int | None, after_call: bool,
    *, pinned: Bindings | None = None,
) -> MemoryPath:
    store = state.store
    blocks = tuple(block.start_ea for block in route)
    bindings = Bindings()
    context = None
    if request.arg_index is not None or (after_call and summary) or num_args is not None:
        required = max((i + 1 for i in (request.arg_index, request.length_from_arg) if i is not None), default=0)
        if summary:
            if after_call:
                required = max(required, summary.required_args)
                if convention is not None and summary.convention is not None and convention != summary.convention:
                    raise ValueError("convention conflicts with the memory summary")
                if num_args is not None and summary.num_args is not None and num_args != summary.num_args:
                    raise ValueError("num_args conflicts with the memory summary")
            if convention is None:
                convention = summary.convention
            if num_args is None:
                num_args = summary.num_args
        if direct_target(target) is None:
            store.assumptions.add("explicit_indirect_target")
        bindings = pinned or bind(state, func_ea, required, convention, num_args, tail=not target.is_call)
        context = CallContext(target.ea, func_ea, -1 if request.arg_index is None else request.arg_index, bindings.args)
    size = bindings.extent(store, request)
    base = request.location
    if request.arg_index is not None:
        base = bindings.pointer(store, request.arg_index, 0, 1 if size else 0)
    location = store.offset(base, request.offset, size or 0)
    if base is not None and base.space == "absolute" and base.offset == 0 and (size or request.offset):
        location = None
    strict = state.ex.analysis_mode is AnalysisMode.STRICT
    address_assumed = bool(store.assumptions) and request.arg_index is not None
    if after_call:
        execute_call(state, target, summary, bindings)
    if location is None or size is None:
        reason = "unresolved length" if size is None else "unresolved, null or out-of-range object address"
        failure = unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, reason)
        if strict and address_assumed:
            location = None
        return MemoryPath(blocks, location, size, failure, failure, (), tuple(store.events), tuple(sorted(store.assumptions)))
    if not store.within_object(base, location, size) or not store.within_object(location, location, size):
        raise Stop("requested range exceeds declared stack object", UnknownReason.UNSUPPORTED_OPERAND_SHAPE)
    for space, low, high in state.loop_ranges:
        if space != location.space or low < location.offset or high > location.offset + size:
            raise Stop("loop write outside requested object", UnknownReason.LOOP_NON_CONVERGENT)
    cells = store.read(location, size)
    data = bytes_of(cells)
    raw = Concrete(data, ValueKind.BYTES) if data is not None else missing(cells)
    value = raw if request.data_type is None else decode(store, location, cells, request, context, target.ea)
    withheld = bool(store.assumptions) and strict
    if withheld:
        failure = unknown(UnknownReason.UNVERIFIED_EVIDENCE, "strict memory analysis withheld assumed content")
        if raw.is_known:
            raw = failure
        if value.is_known:
            value = failure
        if address_assumed:
            location = None
    elif strict and not raw.is_known and value.is_known:
        value = unknown(UnknownReason.UNVERIFIED_EVIDENCE, "strict analysis requires all requested bytes")
    return MemoryPath(
        blocks, location, size, raw, value, spans(cells, withheld=withheld),
        tuple(store.events), tuple(sorted(store.assumptions)),
    )


def _contracts(summaries: Mapping[int, MemorySummary] | None) -> dict[int, MemorySummary]:
    from idanalysister.api.facade import _check_ea

    contracts = {}
    if summaries is not None:
        if not isinstance(summaries, Mapping) or len(summaries) > MAX_ELEMENTS:
            raise ValueError("expected at most 4096 function summaries")
        for address, summary in summaries.items():
            _check_ea("summary target", address)
            if type(summary) is not MemorySummary:
                raise TypeError("expected a MemorySummary")
            contracts[address] = summary
    return contracts


def trace(
    ex: ParamExtractor, target_ea: int, request: MemoryRequest, *,
    summaries: Mapping[int, MemorySummary] | None, convention: CallingConvention | None,
    num_args: int | None, func_ea: int | None, after_call: bool,
    max_steps: int | None, max_paths: int, max_bytes: int,
) -> MemoryReport:
    from idanalysister.api.facade import _check_ea

    _check_ea("target_ea", target_ea)
    if type(request) is not MemoryRequest:
        raise TypeError("expected a MemoryRequest")
    if type(after_call) is not bool:
        raise ValueError("after_call must be a boolean")
    if func_ea is not None:
        _check_ea("func_ea", func_ea)
    if num_args is not None:
        bounded(num_args, "num_args", 0, min(ex.max_arguments, MAX_ELEMENTS))
    if max_steps is None:
        max_steps = min(ex.max_steps * STEPS_PER_BACKWARD_STEP, 100000)
    bounded(max_steps, "max_steps", 0, 100000)
    bounded(max_paths, "max_paths", 0, 4096)
    bounded(max_bytes, "max_bytes", 0, MAX_BYTES)
    contracts = _contracts(summaries)

    revision = ex._sync_database()
    paths, failures = [], []
    try:
        architecture = architecture_name(ex.port)
        if {"x86": 4, "x86_64": 8, "aarch64": 8}.get(architecture) != ex.port.pointer_size():
            raise Stop("unsupported architecture or pointer size", UnknownReason.UNSUPPORTED_OPERAND_SHAPE)
        target = ex.cache.get(target_ea)
        if target is None or target.ea != target_ea or not ex.port.is_instruction_head(target_ea):
            raise ValueError("target_ea must be a decodable instruction head")
        if after_call and not target.is_call:
            raise ValueError("after_call requires a call")
        if request.arg_index is not None or num_args is not None or func_ea is not None or convention is not None:
            if not target.is_call and target.mnem != "jmp":
                raise ValueError("call arguments require a call or a tail jump")
            direct = direct_target(target)
            if direct is None and func_ea is None:
                raise ValueError("func_ea is required for an indirect target")
            if direct is not None and func_ea is not None and func_ea != direct and direct not in ex._stubs_of(func_ea):
                raise ValueError("func_ea conflicts with direct target")
            if not target.is_call:
                callee = func_ea if func_ea is not None else direct
                if ex.port.get_func_start(target_ea) == callee or ex.port.get_func_start(callee) not in (None, callee):
                    raise ValueError("a tail jump must target another function's entry")
        if func_ea is None:
            func_ea = direct_target(target)
        owner = ex.port.get_func_start(target_ea)
        if owner is None:
            raise Stop("no containing function", UnknownReason.NO_DEFINITION_FOUND)
        blocks = ex.port.get_flowchart_blocks(owner)
        if len(blocks) > 20000:
            raise Stop("memory graph block limit")
        cfg = CfgModel(owner, blocks)
        budget = Budget(max_steps, max_bytes, min(max_paths * ex.max_evidence, 100000))
        for route in _routes(cfg, target_ea, budget, max_paths):
            state = Replay(ex, owner, budget)
            try:
                _run(state, route, target, contracts, cfg.is_empty())
            except Infeasible:
                continue
            paths.append(_observe(
                state, route, target, request, contracts.get(func_ea), convention, num_args, func_ea, after_call,
            ))
    except Stop as stopped:
        failures.append(stopped.failure)
    except (ValueError, ConventionError, WrongThreadError):
        raise
    except Exception:
        _logger.exception("Memory replay failed at %#x", target_ea)
        failures.append(unknown(UnknownReason.ADAPTER_ERROR, "memory query adapter failed"))
    if revision != ex._sync_database():
        paths = []
        failures = [unknown(UnknownReason.ANALYSIS_CHANGED, "database or registry changed during memory replay")]
    return MemoryReport(target_ea, request.arg_index, after_call, tuple(paths), tuple(failures))
