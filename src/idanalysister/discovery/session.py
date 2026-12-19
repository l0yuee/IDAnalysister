"""Bounded discovery within one database revision and one caller."""

from __future__ import annotations

from collections import deque
from dataclasses import replace
from typing import TYPE_CHECKING

from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.engine_backward import BackwardResolver
from idanalysister.core.insn_model import Instruction, OperandKind
from idanalysister.core.path_conditions import Choices, check_conditions
from idanalysister.core.path_replay import Route, RouteSearch, WorkLimit
from idanalysister.core.values import unknown
from idanalysister.discovery.address import Address, AddressReader, Fork, Missing
from idanalysister.discovery.arguments import Source, analyze_target
from idanalysister.discovery.models import DiscoveredCall, DiscoveryGap, DiscoveryReport
from idanalysister.logging_ import get_logger

if TYPE_CHECKING:
    from idanalysister.api.facade import ParamExtractor
    from idanalysister.interproc.models import FunctionSpec


_logger = get_logger("discovery.session")


def _changed():
    return unknown(UnknownReason.ANALYSIS_CHANGED, "database or locator registry changed during discovery")


def _limit(detail: str):
    return unknown(UnknownReason.BUDGET_EXCEEDED, detail)


def _indirect(call: Instruction) -> bool:
    op = call.operand(0)
    return op is None or op.kind not in (OperandKind.NEAR, OperandKind.FAR)


class _Search(RouteSearch):
    def __init__(self, session: DiscoverySession):
        super().__init__(session.resolver, session.max_paths, 1)
        self.session = session

    def charge(self, cost: int = 1) -> None:
        super().charge(cost)
        self.session.charge(cost)


class _Site:
    def __init__(self, session: DiscoverySession, call: Instruction, owner: int | None):
        self.session = session
        self.call = call
        self.owner = owner
        self.indirect = _indirect(call)
        self.sources: dict[int, list[Source]] = {}
        self.gaps: list[DiscoveryGap] = []
        self.paths = 0

    def _gap(self, reason: UnknownReason, detail: str, blocks: tuple[int, ...] = ()) -> None:
        self.gaps.append(DiscoveryGap(unknown(reason, detail), (self.call.ea,), blocks=blocks))

    def _read(self, route: Route | None, choices: Choices) -> None:
        decisions = ()
        verified = True
        if route is not None:
            self.session.charge(1 + sum(map(len, route.code)))
            conditions, contradiction = check_conditions(
                self.session.ex.port, route.blocks, route.code, choices
            )
            if contradiction:
                return
            decisions = tuple((d.ea, d.taken) for d in conditions.decisions)
            verified = not route.linear and all(d.verified for d in conditions.decisions)
        reader = AddressReader(self.session, self.call, route, choices)

        def accept(pointer: Address, indexed: bool = False) -> None:
            target, proof = reader.target(pointer, indexed=indexed)
            if target not in self.sources and len(self.sources) >= self.session.max_targets:
                raise WorkLimit
            proof = replace(proof, verified=verified and proof.verified, decisions=decisions)
            self.sources.setdefault(target, []).append(Source(proof, route, choices))

        address = reader.pointer()
        if not address.count:
            accept(address)
            return
        # A declared array bounds enumeration, not the effective index. Even
        # a single distinct entry cannot establish which element was loaded.
        self.gaps.append(
            DiscoveryGap(
                unknown(UnknownReason.NO_DEFINITION_FOUND, "unverified pointer-table index"),
                tuple(reader.origins),
                address.value,
                blocks=reader.blocks,
            )
        )
        for i in range(min(address.count, 256)):
            reader.thunks.clear()
            try:
                accept(reader.read_slot(address.value + i * reader.word, address.before), indexed=True)
            except Missing as exc:
                self.gaps.append(exc.gap)
        if address.count > 256:
            raise WorkLimit

    def _route(self, route: Route) -> None:
        if self.paths == self.session.max_paths:
            raise WorkLimit
        if route.problem:
            self.paths += 1
            self._gap(UnknownReason.INDIRECT_CONTROL_FLOW, route.problem, route.starts)
            return
        if route.linear:
            self._gap(UnknownReason.UNVERIFIED_EVIDENCE, "linear fallback without a flow chart", route.starts)
        pending: deque[Choices] = deque([{}])
        while pending:
            if self.paths >= self.session.max_paths:
                raise WorkLimit
            choices = pending.popleft()
            try:
                self._read(route, choices)
            except Fork as fork:
                if fork.key in choices or len(pending) >= self.session.max_paths:
                    raise WorkLimit
                pending.extend({**choices, fork.key: choice} for choice in (0, 1))
                continue
            except Missing as exc:
                self.gaps.append(exc.gap)
            self.paths += 1

    def _discover(self) -> None:
        self.session.charge()
        if not self.indirect and not self.session.analyze:
            op = self.call.operand(0)
            thunk = getattr(self.session.ex.port, "thunk_target", lambda _: None)
            if op.kind is not OperandKind.NEAR or type(op.addr) is not int or thunk(op.addr) is None:
                self._read(None, {})
                return
        search = _Search(self.session)
        if self.owner is not None and not self.session.consistent(self.owner):
            self._gap(UnknownReason.INDIRECT_CONTROL_FLOW, "inconsistent caller edges")
        for route in search.routes(self.call):
            self._route(route)
        if search.limits:
            self._gap(UnknownReason.BUDGET_EXCEEDED, "route limits: " + ", ".join(search.limits))

    def run(self) -> DiscoveredCall:
        try:
            self._discover()
        except Missing as exc:
            self.gaps.append(exc.gap)
        except WorkLimit:
            self._gap(UnknownReason.BUDGET_EXCEEDED, "target, path, table or work limit")
        except Exception:
            _logger.exception("Target discovery failed for transfer at %#x", self.call.ea)
            self._gap(UnknownReason.ADAPTER_ERROR, "target discovery failed")
        if not self.sources and not self.gaps:
            self._gap(UnknownReason.NO_DEFINITION_FOUND, "no consistent target route")
        targets = tuple(
            analyze_target(
                self.session,
                self.call,
                self.owner,
                ea,
                sources,
                indirect=self.indirect,
                incomplete=bool(self.gaps),
            )
            for ea, sources in sorted(self.sources.items())
        )
        return DiscoveredCall(
            self.call.ea,
            self.owner,
            not self.call.is_call,
            self.indirect,
            targets,
            tuple(self.gaps),
        )


class DiscoverySession:
    def __init__(
        self,
        ex: ParamExtractor,
        signatures: dict[int, FunctionSpec],
        analyze: bool,
        max_targets: int,
        max_paths: int,
        max_steps: int,
    ):
        self.ex = ex
        self.port = ex.port
        self.signatures = signatures
        self.analyze = analyze
        self.max_targets = max_targets
        self.max_paths = max_paths
        self.remaining = max_steps
        self.revision = ex._sync_database()
        # The ordinary resolver drops old CFGs on a slot lookup. A target
        # query may issue no lookups, so it needs a fresh CFG cache.
        self.resolver = BackwardResolver(ex.port, ex.cache, ex.registry, ex.max_steps, ex.max_blocks)
        self._graphs: dict[int, bool] = {}

    def charge(self, cost: int = 1) -> None:
        self.remaining -= cost
        if self.remaining < 0:
            raise WorkLimit

    def consistent(self, owner: int) -> bool:
        # Backward enumeration cannot notice an edge that appears only in
        # the successor list. Such a missing alternative forbids uniqueness.
        if owner not in self._graphs:
            blocks = self.resolver._cfg_for(owner).blocks
            self.charge(len(blocks))
            for block in blocks:
                self.charge(len(block.pred_starts) + len(block.succ_starts))
            starts = {b.start_ea for b in blocks}
            outgoing = {(b.start_ea, s) for b in blocks for s in b.succ_starts}
            incoming = {(p, b.start_ea) for b in blocks for p in b.pred_starts}
            self._graphs[owner] = len(starts) == len(blocks) and outgoing == incoming
        return self._graphs[owner]

    def _transfer(self, call: Instruction, owner: int | None) -> bool:
        if call.is_call:
            return True
        if call.mnem != "jmp":
            return False
        if owner is None:
            return True
        op = call.operand(0)
        if not _indirect(call) and type(op.addr) is int:
            return self.port.get_func_start(op.addr) != owner
        cfg = self.resolver._cfg_for(owner)
        block = cfg.block_containing(call.ea)
        if block is None:
            return True
        # Switch dispatches and internal branches can look like tail jumps.
        return not any(b.start_ea < b.end_ea for b in cfg.successors(block))

    def single(self, ea: int) -> DiscoveredCall:
        call = self.ex.cache.get(ea)
        owner = self.port.get_func_start(ea)
        if (
            call is None
            or call.ea != ea
            or call.size <= 0
            or not self.port.is_instruction_head(ea)
            or not self._transfer(call, owner)
        ):
            raise ValueError("call_ea must identify a call or a non-local unconditional jump")
        result = _Site(self, call, owner).run()
        if self.revision != self.ex._sync_database():
            return replace(result, targets=(), unresolved=(DiscoveryGap(_changed()),))
        return result

    def scan(self, caller: int, include_direct: bool, max_sites: int) -> DiscoveryReport:
        if self.port.get_func_start(caller) != caller:
            raise ValueError("caller_ea must be a function entry")
        sites = []
        failure = None
        try:
            cfg = self.resolver._cfg_for(caller)
            entry = cfg.block_at(caller)
            if entry is None:
                failure = unknown(UnknownReason.INDIRECT_CONTROL_FLOW, "missing caller flow chart")
            else:
                if not self.consistent(caller):
                    failure = unknown(UnknownReason.INDIRECT_CONTROL_FLOW, "inconsistent caller edges")
                end = -1
                for start in sorted(cfg.reverse_postorder(entry)):
                    block = cfg.block_at(start)
                    if block.start_ea == block.end_ea and block is not entry:
                        continue
                    if start < end or block.end_ea <= start or self.port.get_func_start(start) != caller:
                        failure = unknown(
                            UnknownReason.INDIRECT_CONTROL_FLOW, "invalid or overlapping caller block"
                        )
                        break
                    end = block.end_ea
                    for call in self.ex.cache.iter_range(start, end):
                        self.charge()
                        if call is None or call.next_ea > end or self.port.get_func_start(call.ea) != caller:
                            failure = unknown(
                                UnknownReason.UNSUPPORTED_INSTRUCTION, "undecodable caller block"
                            )
                            break
                        if not self._transfer(call, caller) or (not include_direct and not _indirect(call)):
                            continue
                        if len(sites) >= max_sites:
                            raise WorkLimit
                        sites.append(_Site(self, call, caller).run())
                        if self.remaining < 0:
                            raise WorkLimit
        except WorkLimit:
            failure = _limit("call site or discovery work limit")
        except Exception:
            _logger.exception("Caller scan failed for %#x", caller)
            failure = unknown(UnknownReason.ADAPTER_ERROR, "caller scan failed")
        if self.revision != self.ex._sync_database():
            return DiscoveryReport(caller, (), _changed())
        return DiscoveryReport(caller, tuple(sites), failure)
