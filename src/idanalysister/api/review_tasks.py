"""Offline, deterministic work lists built from existing evidence and decisions."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import TYPE_CHECKING

from idanalysister.api.assessment import EvidenceLevel
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.values import Symbolic

if TYPE_CHECKING:
    from idanalysister.api.workbench import Position


@dataclass(frozen=True, slots=True)
class ReviewCause:
    """One shared diagnostic and the affected call and argument positions."""

    kind: str
    detail: str
    ea: int | None
    positions: tuple[Position, ...]

    @property
    def calls(self) -> int:
        return len({key[:2] for key in self.positions})

    def to_dict(self) -> dict:
        return dict(kind=self.kind, detail=self.detail, ea=None if self.ea is None else hex(self.ea),
                    calls=self.calls, positions=[[hex(t), hex(c), i] for t, c, i in self.positions])


_RANK = ("CONFLICT", "NEEDS_REVIEW", "UNKNOWN", "MULTIPLE", "PARTIAL", "SYMBOLIC", "ASSUMPTION_BASED", "PROVEN")


def positions(book, report, status, tag):
    from idanalysister.api.workbench import DECISIONS

    if status not in (None, "all", *DECISIONS) or (tag is not None and (type(tag) is not str or not tag)):
        raise ValueError("invalid review filter")
    groups = {k: [] for k in _RANK}
    for site in report.call_sites:
        pair = site.func_ea, site.call_ea
        if book.current.sites.get(pair) is not site:
            raise ValueError("query does not belong to the current review snapshot")
        for arg in (None, *site.arguments):
            key = (*pair, None if arg is None else arg.index)
            note = book.note(*key)
            if tag and (not note or tag not in note.tags):
                continue
            decision = book.status(*key) if note else "pending"
            rank = ("PROVEN" if arg is None else
                    "CONFLICT" if arg.has_conflict else arg.evidence_level.name)
            if decision == "needs_review" and rank != "CONFLICT":
                rank = "NEEDS_REVIEW"
            if status in (None, "pending"):
                # A whole-call verdict is separate from its argument verdicts.
                if decision in ("confirmed", "rejected") or (rank == "PROVEN" and not note):
                    continue
                if status == "pending" and decision != status:
                    continue
            elif status != "all" and decision != status:
                continue
            elif status == "all" and arg is None and not note and site.arguments:
                continue
            groups[rank].append(key)
    return tuple(key for rows in groups.values() for key in rows)


def _facts(site, arg):
    review = arg.review
    failure = arg.return_trace.failure if arg.return_trace else None
    reason = review.reason or review.raw_reason or (failure.reason if failure is not None else None)
    if review.stop_ea is not None:
        yield "stop", reason.name if reason else "evidence", review.stop_ea
    if review.limits or reason is UnknownReason.BUDGET_EXCEEDED:
        for limit in review.limits or ("analysis budget",):
            yield "budget", limit, None
    if any(a in ("platform_convention", "guessed_prototype", "prototype_extension") for a in arg.assumptions):
        yield "signature", "verify target declaration", site.func_ea
    direct = tuple(dict.fromkeys(s.address for s in arg.evidence if s.kind == "definition" and s.address is not None))
    if not arg.return_trace and isinstance(arg.raw_value, Symbolic):
        for ea in direct:
            yield "helper", "symbolic return dependency", ea
    if arg.return_trace:
        for step in arg.return_trace.steps:
            yield "helper", "return dependency", step.func_ea
            if step.expression == "signature":
                yield "signature", "verify helper declaration", step.func_ea
        if failure and not arg.return_trace.steps and failure.detail in (
            "no argument count or usable prototype", "missing or guessed function signature",
            "incomplete argument declaration", "undeclared return width",
        ):
            # Failure can precede construction of a ReturnStep. Use only structured
            # direct-call definitions. Never parse a possible address from free text.
            for ea in direct:
                yield "helper", "return dependency", ea
                yield "signature", "verify helper declaration", ea
            if not direct:
                yield "signature", "missing helper declaration", None
    if arg.has_conflict:
        yield "conflict", "engine disagreement", site.func_ea
    if reason is not None and review.stop_ea is None:
        yield "reason", reason.name, None


def causes(book, report):
    groups = defaultdict(list)
    for key in positions(book, report, None, None):
        site = book.current.sites[key[:2]]
        arg = site.argument(key[2]) if key[2] is not None else None
        reasons = tuple(dict.fromkeys(_facts(site, arg))) if arg else ()
        if not reasons:
            level = arg.evidence_level if arg else None
            detail = level.name if level and level != EvidenceLevel.PROVEN else "review decision"
            reasons = (("review", detail, site.func_ea),)
        for fact in reasons:
            groups[fact].append(key)
    rows = [ReviewCause(*fact, tuple(keys)) for fact, keys in groups.items()]
    return tuple(sorted(rows, key=lambda item: (-item.calls, item.kind, item.detail, item.ea or 0)))
