"""Opt-in call-level raw argument combinations with common path evidence."""

from __future__ import annotations

import json
from collections import deque
from dataclasses import dataclass
from typing import TYPE_CHECKING

from idanalysister.api.assessment import AnalysisMode
from idanalysister.conventions.base import SlotKind
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.evidence import describe
from idanalysister.core.merge import join
from idanalysister.core.path_conditions import BranchDecision, Choices, check_conditions
from idanalysister.core.path_replay import PathResolver, Route, RouteSearch, WorkLimit
from idanalysister.core.values import Concrete, MemoryRef, Unknown, ValueLattice, unknown
from idanalysister.errors import WrongThreadError
from idanalysister.logging_ import get_logger

if TYPE_CHECKING:
    from idanalysister.api.facade import ParamExtractor, _CallPlan
    from idanalysister.conventions.base import CallingConvention
    from idanalysister.core.insn_model import Instruction

_logger = get_logger("api.paths")
_GAPS = frozenset({"linear_fallback", "unresolved_pointers_distinct"})


@dataclass(frozen=True)
class PathEvidence:
    """One entry-to-call history. Origin tuples use argument index order."""

    path_id: int
    blocks: tuple[int, ...]
    decisions: tuple[BranchDecision, ...] = ()
    origins: tuple[tuple[int, ...], ...] = ()
    values: tuple[ValueLattice, ...] = ()
    assumptions: tuple[str, ...] = ()
    reason: str = ""
    verified: bool = False


@dataclass(frozen=True)
class PathCombination:
    """Equal raw value tuples coalesced without discarding their histories."""

    values: tuple[ValueLattice, ...]
    paths: tuple[PathEvidence, ...]


@dataclass(frozen=True)
class CallPaths:
    """Coverage and feasibility are deliberately separate observations."""

    call_ea: int
    func_ea: int
    combinations: tuple[PathCombination, ...]
    excluded: tuple[PathEvidence, ...]
    unresolved: tuple[PathEvidence, ...]
    limits: tuple[str, ...]

    @property
    def truncated(self) -> bool:
        return bool(self.limits)

    @property
    def complete(self) -> bool:
        return (
            bool(self.combinations) and not self.truncated and not self.unresolved
            and all(_GAPS.isdisjoint(p.assumptions) for group in self.combinations for p in group.paths)
        )

    @property
    def is_unique(self) -> bool:
        return self.complete and len(self.combinations) == 1

    def to_dict(self) -> dict:
        """JSON-ready, with the same value and address encoding as ordinary reports."""
        from idanalysister.api.reporting import _value

        def path(p: PathEvidence) -> dict:
            return {
                "path_id": p.path_id,
                "blocks": [hex(ea) for ea in p.blocks],
                "decisions": [
                    {
                        "ea": hex(d.ea), "kind": d.kind, "taken": d.taken,
                        "target": None if d.target is None else hex(d.target),
                        "condition_ea": None if d.condition_ea is None else hex(d.condition_ea),
                        "detail": d.detail, "verified": d.verified,
                    }
                    for d in p.decisions
                ],
                "origins": [[hex(ea) for ea in origins] for origins in p.origins],
                "values": [_value(v) for v in p.values],
                "assumptions": list(p.assumptions), "reason": p.reason, "verified": p.verified,
            }

        return {
            "type": "CallPaths", "schema_version": 1,
            "call_ea": hex(self.call_ea), "func_ea": hex(self.func_ea),
            "complete": self.complete, "truncated": self.truncated, "is_unique": self.is_unique,
            "limits": list(self.limits),
            "combinations": [
                {"values": [_value(v) for v in g.values], "paths": [path(p) for p in g.paths]}
                for g in self.combinations
            ],
            "excluded": [path(p) for p in self.excluded],
            "unresolved": [path(p) for p in self.unresolved],
        }

    def to_json(self, *, indent: int | None = 2) -> str:
        if indent is not None and (type(indent) is not int or not 0 <= indent <= 32):
            raise ValueError("invalid JSON indentation")
        return json.dumps(self.to_dict(), ensure_ascii=False, allow_nan=False, indent=indent)

    def export_json(self, path, *, indent: int | None = 2) -> None:
        from idanalysister.api.reporting import _atomic_output

        with _atomic_output(path) as out:
            out.write(self.to_json(indent=indent) + "\n")


def _leaf(value: ValueLattice) -> ValueLattice:
    while isinstance(value, MemoryRef):
        value = value.value
    return value


class _Query:
    def __init__(
        self, ex: ParamExtractor, call: Instruction, target: int, explicit: bool, plan: _CallPlan,
        max_paths: int, max_combinations: int, max_loop_visits: int,
    ):
        self.ex = ex
        self.call = call
        self.target = target
        self.explicit = explicit
        self.plan = plan
        self.resolver = PathResolver(ex.port, ex.cache, ex.registry, ex.max_steps, ex.resolver._max_blocks)
        self.search = RouteSearch(self.resolver, max_paths, max_loop_visits)
        self.max_combinations = max_combinations
        self.accepted: list[PathCombination] = []
        self.excluded: list[PathEvidence] = []
        self.unresolved: list[PathEvidence] = []
        self.count = 0

    def _accept(self, path: PathEvidence) -> None:
        for i, candidate in enumerate(self.accepted):
            self.search.charge(len(path.values) + 1)
            unified = tuple(join(a, b) for a, b in zip(path.values, candidate.values, strict=True))
            if all(v.is_known for v in unified):
                self.accepted[i] = PathCombination(unified, candidate.paths + (path,))
                return
        if len(self.accepted) == self.max_combinations:
            self.search.limits["max_combinations"] = None
            raise WorkLimit
        self.accepted.append(PathCombination(path.values, (path,)))

    def _replay(self, route: Route, choices: Choices) -> PathEvidence | None:
        self.search.charge(1 + sum(map(len, route.code)))
        conditions, contradiction = check_conditions(self.ex.port, route.blocks, route.code, choices)
        decisions = tuple(conditions.decisions)
        if contradiction:
            self.excluded.append(PathEvidence(self.count + 1, route.starts, decisions, reason=contradiction))
            return None

        self.resolver.prepare(route, choices)
        origins = []
        values = []
        assumptions: dict[str, None] = {}
        if route.linear:
            assumptions["linear_fallback"] = None
        if self.explicit:
            assumptions["explicit_indirect_target"] = None
        reason = ""
        truncated = False
        for slot in self.plan.slots:
            self.search.charge()
            recorder = self.ex._trace_slot(self.call.ea, self.target, self.call, self.plan, slot, self.explicit)
            value = self.resolver.trace_once(
                recorder,
                lambda slot=slot: self.ex._resolve_slot(
                    self.call.ea, slot, not self.call.is_call, resolver=self.resolver
                ),
            )
            if self.resolver.fork is not None:
                return None
            if (
                isinstance(value, Unknown) and value.reason is UnknownReason.NO_DEFINITION_FOUND
                and slot.kind is SlotKind.REGISTER and slot.reg is not None and not slot.floating
            ):
                fixed = conditions.fixed_register(slot.reg, slot.size or 0)
                if fixed is not None:
                    recorder.assume("branch_constraint", self.call.ea)
                    value = Concrete(fixed)
            trace = recorder.finish()
            if trace.truncated:
                truncated = True
                self.search.limits["max_evidence"] = None
            if (
                self.ex.analysis_mode is AnalysisMode.STRICT and (trace.assumptions or trace.truncated)
                and not isinstance(_leaf(value), Unknown)
            ):
                value = unknown(UnknownReason.UNVERIFIED_EVIDENCE, "strict mode withheld a path value")
            for assumption in trace.assumptions:
                assumptions[assumption] = None
            origins.append(tuple(dict.fromkeys(
                event.ea for event in trace.evidence if event.kind == "definition" and event.ea is not None
            )))
            values.append(value)
            failure = _leaf(value)
            if isinstance(failure, Unknown):
                if failure.reason is UnknownReason.BUDGET_EXCEEDED:
                    self.search.limits["resolution"] = None
                if not reason:
                    reason = f"arg{slot.index}: {describe(failure)}"
        reason = reason or self.resolver.unsupported
        verified = (
            not reason and not assumptions and all(d.verified for d in decisions)
            and all(isinstance(_leaf(v), Concrete) for v in values)
            and not truncated
        )
        return PathEvidence(
            self.count + 1, route.starts, decisions, tuple(origins), tuple(values),
            tuple(assumptions), reason, verified,
        )

    def _explore(self, route: Route) -> None:
        if route.problem:
            self.count += 1
            self.unresolved.append(PathEvidence(self.count, route.starts, reason=route.problem))
            return
        pending: deque[Choices] = deque([{}])
        while pending:
            choices = pending.popleft()
            excluded = len(self.excluded)
            path = self._replay(route, choices)
            if path is not None:
                if path.reason:
                    self.unresolved.append(path)
                else:
                    self._accept(path)
            elif len(self.excluded) == excluded:
                # All argument lookups, including nested parts and memory
                # addresses, consult the same per-occurrence decisions.
                key = self.resolver.fork
                for option in (0, 1):
                    if len(pending) + self.count >= self.search.max_paths:
                        self.search.limits["max_paths"] = None
                        break
                    pending.append({**choices, key: option})
                continue
            self.count += 1

    def run(self) -> CallPaths:
        try:
            if self.plan.slots is None:
                self.unresolved.append(PathEvidence(1, (), reason="cannot determine argument locations"))
            else:
                for route in self.search.routes(self.call):
                    if self.count >= self.search.max_paths:
                        self.search.limits["max_paths"] = None
                        break
                    self._explore(route)
        except WorkLimit:
            pass
        except WrongThreadError:
            raise
        except Exception:
            _logger.exception("Could not analyze all paths to %#x", self.call.ea)
            self.unresolved.append(PathEvidence(self.count + 1, (), reason="path analysis interrupted"))
        return CallPaths(
            self.call.ea, self.target, tuple(self.accepted), tuple(self.excluded),
            tuple(self.unresolved), tuple(self.search.limits),
        )


class PathQueries:
    """Additional raw path query shared by the API and IDA review views."""

    def extract_paths(
        self: ParamExtractor,
        call_ea: int,
        func_ea: int | str | None = None,
        convention: CallingConvention | str | None = None,
        num_args: int | None = None,
        *,
        max_paths: int = 64,
        max_combinations: int = 32,
        max_loop_visits: int = 1,
    ) -> CallPaths:
        """Replay the complete argument tuple on common, bounded paths.

        No decompiler, cross-function substitution or postprocessor is run.
        An accepted history without verified predicates is explicitly tentative.
        """
        for name, value, maximum in (
            ("max_paths", max_paths, 4096),
            ("max_combinations", max_combinations, 4096),
            ("max_loop_visits", max_loop_visits, 16),
        ):
            if type(value) is not int or not 1 <= value <= maximum:
                raise ValueError(f"{name} must be an integer between 1 and {maximum}")
        from idanalysister.api.facade import _named

        stamp = self._sync_database(), self.registry.generation
        call, target, explicit = self._validated_transfer(call_ea, self._address(func_ea))
        plan = self._prepare_call(target, _named(convention), num_args, None, True, "raw")
        report = _Query(self, call, target, explicit, plan, max_paths, max_combinations, max_loop_visits).run()
        if stamp != (self._sync_database(), self.registry.generation):
            changed = PathEvidence(1, (), reason="ANALYSIS_CHANGED: database or locators changed during path analysis")
            return CallPaths(call_ea, target, (), (), (changed,), ())
        return report


extract_paths = PathQueries.extract_paths

__all__ = ["BranchDecision", "CallPaths", "PathCombination", "PathEvidence", "PathQueries", "extract_paths"]
