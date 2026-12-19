"""Apply a candidate's own ABI on the same histories that supplied its address."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING

from idanalysister.api.assessment import AnalysisMode
from idanalysister.api.paths import PathEvidence, _Query
from idanalysister.api.results import ArgumentResult, CallSiteResult
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.evidence import ArgumentTrace, Candidate, EvidenceStep
from idanalysister.core.merge import join, join_all
from idanalysister.core.path_conditions import Choices
from idanalysister.core.path_replay import Route, WorkLimit
from idanalysister.core.values import unknown
from idanalysister.discovery.models import DiscoveryTarget, TargetEvidence
from idanalysister.errors import ConventionError
from idanalysister.interproc.models import FunctionSpec
from idanalysister.logging_ import get_logger

if TYPE_CHECKING:
    from idanalysister.core.insn_model import Instruction
    from idanalysister.discovery.session import DiscoverySession


_logger = get_logger("discovery.arguments")


@dataclass(frozen=True)
class Source:
    evidence: TargetEvidence
    route: Route | None
    choices: Choices


def _argument(
    session: DiscoverySession,
    call: Instruction,
    target: int,
    index: int,
    rows: list[tuple[TargetEvidence, PathEvidence]],
    incomplete: bool,
) -> ArgumentResult:
    ex = session.ex
    candidates: list[Candidate] = []
    assumptions: dict[str, None] = {}
    events = [EvidenceStep("discovery_target", call.ea, "candidate-specific signature", address=target)]
    values = []
    complete = not incomplete
    truncated = False
    for proof, path in rows:
        session.charge(1 + len(candidates))
        value = path.values[index]
        values.append(value)
        if not proof.verified:
            assumptions["unverified_target_path"] = None
        for item in path.assumptions:
            assumptions[item] = None
        if not value.is_known:
            complete = False
            continue
        origins = path.origins[index]
        for origin in origins:
            if len(events) >= ex.max_evidence:
                truncated = True
                break
            events.append(EvidenceStep("definition", origin))
        for i, other in enumerate(candidates):
            merged = join(other.value, value)
            if merged.is_known:
                both = tuple(dict.fromkeys(other.origins + origins))
                if len(both) > ex.max_evidence:
                    truncated = True
                candidates[i] = Candidate(merged, both[: ex.max_evidence])
                break
        else:
            if len(candidates) < ex.max_candidates:
                candidates.append(Candidate(value, origins))
            else:
                truncated = True
    if incomplete:
        assumptions["incomplete_target_set"] = None
    if len(events) > ex.max_evidence:
        truncated = True
    trace = ArgumentTrace(
        tuple(events[: ex.max_evidence]),
        tuple(assumptions),
        tuple(candidates),
        complete and not truncated,
        truncated,
    )
    merged = join_all(values)
    if ex.analysis_mode is AnalysisMode.STRICT and merged.is_known and (assumptions or truncated):
        merged = unknown(UnknownReason.UNVERIFIED_EVIDENCE, "strict mode withheld a candidate value")
    return ArgumentResult(index, merged, merged, trace=trace)


def _replay(
    session: DiscoverySession,
    query: _Query,
    sources: list[Source],
    incomplete: bool,
) -> list[tuple[TargetEvidence, PathEvidence]]:
    """All pins are local to one path. A conditional target also pins argument recovery."""
    rows: list[tuple[TargetEvidence, PathEvidence]] = []
    for source in sources:
        route = source.route
        if route is None:
            raise ConventionError("no route for target-specific arguments")
        pending: deque[Choices] = deque([source.choices])
        length = sum(map(len, route.code))
        while pending:
            choices = pending.popleft()
            if len(rows) + len(pending) >= session.max_paths:
                raise WorkLimit
            session.charge((1 + length) * (1 + query.plan.num_args))
            excluded = len(query.excluded)
            path = query._replay(route, choices)
            if query.search.limits:
                raise WorkLimit
            if path is None:
                if len(query.excluded) > excluded:
                    continue
                key = query.resolver.fork
                if key is None or key in choices:
                    raise ConventionError("could not pin the argument choices")
                pending.extend({**choices, key: selected} for selected in (0, 1))
                continue
            if query.resolver.unsupported:
                raise ConventionError("unsupported conditional argument")
            proof = source.evidence
            verified = proof.verified and all(decision.verified for decision in path.decisions)
            if session.ex.analysis_mode is AnalysisMode.STRICT and (incomplete or not verified):
                withheld = unknown(
                    UnknownReason.UNVERIFIED_EVIDENCE, "strict mode withheld an unverified target path"
                )
                path = replace(path, values=tuple(withheld if v.is_known else v for v in path.values))
            proof = replace(
                proof,
                verified=verified,
                arguments=path.values,
                decisions=tuple((d.ea, d.taken) for d in path.decisions),
            )
            rows.append((proof, path))
    if not rows:
        raise ConventionError("no consistent argument route")
    return rows


def analyze_target(
    session: DiscoverySession,
    call: Instruction,
    owner: int | None,
    target: int,
    sources: list[Source],
    *,
    indirect: bool,
    incomplete: bool,
) -> DiscoveryTarget:
    bare = DiscoveryTarget(target, tuple(s.evidence for s in sources))
    if not session.analyze:
        return bare
    try:
        session.charge()
        sig = session.signatures.get(target, FunctionSpec())
        plan = session.ex._prepare_call(target, sig.convention, sig.num_args, None, True, "raw")
        if plan.slots is None or plan.num_args > 256:
            raise ConventionError("unavailable or oversized target signature")
        query = _Query(session.ex, call, target, indirect, plan, session.max_paths, session.max_paths, 1)
        rows = _replay(session, query, sources, incomplete)
        args = tuple(_argument(session, call, target, i, rows, incomplete) for i in range(plan.num_args))
        result = CallSiteResult(call.ea, target, args, caller_ea=owner)
        return DiscoveryTarget(target, tuple(proof for proof, _ in rows), result)
    except WorkLimit:
        failure = unknown(UnknownReason.BUDGET_EXCEEDED, "target argument budget exhausted")
    except ConventionError:
        failure = unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "no usable signature or argument layout")
    except Exception:
        _logger.exception("Argument analysis failed at %#x for candidate %#x", call.ea, target)
        failure = unknown(UnknownReason.INTERNAL_ERROR, "target argument analysis failed")
    return replace(bare, failure=failure)
