"""Memoizes instruction decoding and cross-reference lookups.

Backward/forward walks repeatedly re-decode the same handful of addresses
(e.g. re-visiting a loop header, or re-querying a call site's neighborhood);
this cache is what keeps single call-site extraction within the <100ms
target and satisfies the "cache instruction decode + xref results"
non-functional requirement. It is owned by one `IdaPort` for the lifetime of
an analysis session (see `api.facade.ParamExtractor`) and is a bounded LRU so
long interactive sessions don't grow memory unboundedly.
"""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Iterator
from typing import TypeVar

from idanalysister.adapters.ida_port import IdaPort
from idanalysister.core.insn_model import Instruction

_K = TypeVar("_K")
_V = TypeVar("_V")


class InstructionCache:
    def __init__(self, port: IdaPort, max_entries: int = 4096):
        self._port = port
        self._max_entries = max_entries
        self._insn_cache: OrderedDict[int, Instruction | None] = OrderedDict()
        self._xref_cache: OrderedDict[int, tuple[int, ...]] = OrderedDict()
        #: Bumped by every `invalidate`. Whoever caches something derived
        #: from instructions (a resolver's control-flow graphs, say)
        #: compares this to know its copy is stale.
        self.generation = 0

    def get(self, ea: int) -> Instruction | None:
        cached = self._lookup(self._insn_cache, ea)
        if cached is not _SENTINEL:
            return cached
        insn = self._port.decode_at(ea)
        self._store(self._insn_cache, ea, insn)
        return insn

    def iter_range(self, start_ea: int, end_ea: int) -> Iterator[Instruction | None]:
        """Walk a half-open block, skipping gaps but never an undecodable head.

        A single final None signals that the rest of the walk is unreliable.
        """
        ea = start_ea
        while ea < end_ea:
            instr = self.get(ea)
            if instr is None:
                if self._port.prev_head(ea + 1, ea) == ea:
                    yield None
                    return
                ea = self._next_head(ea, end_ea)
                continue
            if instr.ea != ea or instr.size <= 0:
                yield None
                return
            yield instr
            ea = instr.next_ea

    def _next_head(self, ea: int, end_ea: int) -> int:
        """Find the first head after a gap using the port's previous-head
        primitive. Never decode every byte of a sparse address range."""
        low = ea + 1
        high = self._port.prev_head(end_ea, low)
        if high is None or not low <= high < end_ea:
            return end_ea
        while low < high:
            mid = (low + high) // 2
            head = self._port.prev_head(mid + 1, low)
            if head is None or not low <= head <= mid:
                low = mid + 1
            else:
                high = head
        return low

    def code_refs_to(self, ea: int) -> tuple[int, ...]:
        cached = self._lookup(self._xref_cache, ea)
        if cached is not _SENTINEL:
            return cached
        refs = self._port.code_refs_to(ea)
        self._store(self._xref_cache, ea, refs)
        return refs

    def invalidate(self, ea: int | None = None) -> None:
        """Drop cached entries. `None` flushes everything; call this if the
        underlying IDB changes during a long-lived session."""
        self.generation += 1
        if ea is None:
            self._insn_cache.clear()
            self._xref_cache.clear()
            return
        self._insn_cache.pop(ea, None)
        # Xrefs are indexed by *destination*. A patched call at ea may
        # affect both its old and its new target, even a cached empty list.
        self._xref_cache.clear()

    def _lookup(self, cache: OrderedDict[_K, _V], key: _K) -> _V:
        if key not in cache:
            return _SENTINEL  # type: ignore[return-value]
        cache.move_to_end(key)
        return cache[key]

    def _store(self, cache: OrderedDict[_K, _V], key: _K, value: _V) -> None:
        cache[key] = value
        cache.move_to_end(key)
        if len(cache) > self._max_entries:
            cache.popitem(last=False)


class _Sentinel:
    __slots__ = ()

    def __repr__(self) -> str:  # pragma: no cover - cosmetic
        return "<not cached>"


_SENTINEL = _Sentinel()
