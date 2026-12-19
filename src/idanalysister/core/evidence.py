"""Bounded, opt-in provenance for a single raw call argument.

An alternative is obtained by re-running the *whole* query with one choice
fixed at each explored fork. An immediate seen while resolving a load's
address, or before an extension or arithmetic operation, must never be
reported as the final argument. No replay result replaces the primary pass.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Callable

from idanalysister.core.merge import join
from idanalysister.core.values import Concrete, MemoryRef, Unknown, ValueLattice


@dataclass(frozen=True)
class EvidenceStep:
    kind: str
    ea: int | None = None
    detail: str = ""
    width: int | None = None  # bytes
    address: int | None = None  # referenced memory, if known
    depth: int = 0


@dataclass(frozen=True)
class Candidate:
    """A raw alternative and its supporting definition addresses."""

    value: ValueLattice
    origins: tuple[int, ...] = ()


@dataclass(frozen=True)
class ArgumentTrace:
    evidence: tuple[EvidenceStep, ...] = ()
    assumptions: tuple[str, ...] = ()
    candidates: tuple[Candidate, ...] = ()
    is_complete: bool = False
    truncated: bool = False
    steps_used: int = 0
    blocks_used: int = 0


# A fork is identified by its kind and instruction or block address. All
# recursive lookups during one replay must agree on the same predecessor.
type _Key = tuple[str, int]
type _Choices = dict[_Key, int]
_MAX_REPLAYS = 64


def describe(value: ValueLattice) -> str:
    """Keep the nested failure reason visible even for an unreadable pointer."""
    while isinstance(value, MemoryRef):
        value = value.value
    if isinstance(value, Unknown):
        return f"{value.reason.name}: {value.detail}" if value.detail else value.reason.name
    if isinstance(value, Concrete) and type(value.value) is int:
        return f"Concrete({value.value:#x})"
    if isinstance(value, Concrete) and type(value.value) is float:
        return f"Concrete({value.value!r})"
    return type(value).__name__


class TraceRecorder:
    """Mutable scratch space. Only the frozen snapshot leaves the query."""

    def __init__(self, max_evidence: int = 128, max_candidates: int = 8):
        self._limit = max_evidence
        self._max_candidates = max_candidates
        self._events: list[EvidenceStep] = []
        self._assumptions: dict[str, None] = {}
        self._candidates: list[Candidate] = []
        self._complete = False
        self._truncated = False
        self._choices: _Choices = {}
        self._fork: tuple[_Key, tuple[int, ...]] | None = None
        self._origins: dict[int, None] = {}
        self.depth = 0
        self.current_ea: int | None = None
        self.steps_used = 0
        self.blocks_used = 0

    def record(
        self,
        kind: str,
        ea: int | None = None,
        detail: str = "",
        *,
        width: int | None = None,
        address: int | None = None,
    ) -> None:
        if kind == "definition" and ea is not None and len(self._origins) < self._limit:
            self._origins[ea] = None
        if len(self._events) < self._limit:
            self._events.append(EvidenceStep(kind, ea, detail, width, address, self.depth))
        else:
            self._truncated = True

    @property
    def assumptions(self) -> tuple[str, ...]:
        return tuple(self._assumptions)

    def assume(self, code: str, ea: int | None = None) -> None:
        if code not in self._assumptions:
            self._assumptions[code] = None
            self.record("assumption", ea, code)

    def fail(self, detail: str, ea: int | None = None) -> None:
        self._complete = False
        self.record("error", ea, detail)

    def choose(self, kind: str, ea: int, options: tuple[int, ...]) -> int | None:
        """Return a pinned choice on a replay, otherwise preserve normal semantics."""
        if not options:
            return None
        key = (kind, ea)
        if key in self._choices:
            return self._choices[key]
        if self._fork is None:
            self._fork = key, options
        self.record(kind, ea, f"{len(options)} alternatives")
        return None

    def _accept(self, value: ValueLattice) -> None:
        origins = tuple(self._origins)
        for i, candidate in enumerate(self._candidates):
            merged = join(candidate.value, value)
            if merged.is_known:
                unique = tuple(dict.fromkeys(candidate.origins + origins))
                if len(unique) > self._limit:
                    self._truncated = True
                self._candidates[i] = Candidate(merged, unique[: self._limit])
                return
        if len(self._candidates) >= self._max_candidates:
            self._complete = False
            self._truncated = True
            self.record("limit", detail="distinct candidate limit")
            return
        self._candidates.append(Candidate(value, origins))

    def refine_return(self, original: ValueLattice, value: ValueLattice, origins: tuple[int, ...]) -> bool:
        """Replace only a uniquely traced, complete direct-return candidate."""
        if (
            not self._complete or self._truncated or len(self._candidates) != 1
            or self._candidates[0].value != original
        ):
            return False
        combined = tuple(dict.fromkeys(self._candidates[0].origins + origins))
        if len(combined) > self._limit:
            self._truncated = True
        self._candidates[0] = Candidate(value, combined[:self._limit])
        return True

    def explore(self, primary: ValueLattice, run: Callable[[], ValueLattice]) -> None:
        """Breadth first, with an independent cap on attempts and queued work."""
        self.record("raw", detail=describe(primary))
        self._complete = True
        pending: deque[_Choices] = deque()
        remaining = min(_MAX_REPLAYS, 4 * self._max_candidates)
        value = primary
        while True:
            if value.is_known:
                self._accept(value)
            elif self._fork is None:
                self._complete = False
            else:
                key, options = self._fork
                capacity = remaining - len(pending)
                if len(options) > capacity:
                    self._complete = False
                    self._truncated = True
                    self.record("limit", key[1], "candidate replay limit")
                for option in options[:capacity]:
                    pending.append({**self._choices, key: option})
            if not pending:
                return
            self._choices = pending.popleft()
            self._fork = None
            self._origins.clear()
            remaining -= 1
            _, ea = next(reversed(self._choices))
            path = ", ".join(f"{k}@{addr:#x}={opt:#x}" for (k, addr), opt in self._choices.items())
            self.record("path", ea, path)
            value = run()
            self.record("alternative", ea, describe(value))

    def finish(self) -> ArgumentTrace:
        gaps = {"linear_fallback", "unresolved_pointers_distinct"}
        complete = self._complete and bool(self._candidates) and gaps.isdisjoint(self._assumptions)
        return ArgumentTrace(
            tuple(self._events),
            tuple(self._assumptions),
            tuple(self._candidates),
            complete,
            self._truncated,
            self.steps_used,
            self.blocks_used,
        )
