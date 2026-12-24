"""Invalidate at query boundaries, never during a resolver walk."""

from __future__ import annotations

import weakref
from contextlib import contextmanager

from idanalysister.adapters.ida_port import IdaPort
from idanalysister.adapters.idb_events import TypeEvent
from idanalysister.core.insn_cache import InstructionCache
from idanalysister.errors import WrongThreadError
from idanalysister.logging_ import get_logger

_logger = get_logger("api.revision")


class _Events:
    epoch = 0
    local_types = 0
    dirty = False
    decompiling_for: int | None = None

    def notify(self, type_ea: int | TypeEvent | None = None) -> None:
        # Hex-Rays can annotate the caller and global data while resolving
        # an argument. Those annotations dirty caches, but do not change
        # this callee's prototype, reference list or instruction stream.
        # IDA 9.4 also emits local_types_changed repeatedly while loading
        # decompiler types on first use. Outside this scope it is an edit.
        # The database counter and targeted prototype events always apply.
        self.dirty = True
        if type_ea is TypeEvent.LOCAL_TYPES:
            self.local_types += 1
        if type_ea is None or self.decompiling_for is None or type_ea == self.decompiling_for:
            self.epoch += 1


class RevisionGuard:
    def __init__(self, port: IdaPort, cache: InstructionCache, *, enabled: bool):
        self._port = port
        self._cache = cache
        self._generation = cache.generation
        self._last = None
        self._reliable = True
        self._closed = False
        self._detach = None
        self._counter = getattr(port, "database_revision", None) if enabled else None
        self._ensure_main_thread = getattr(port, "ensure_main_thread", None)
        # Hooks must not hold the extractor, guard or cache alive. They
        # only update local flags while IDA is mutating the database.
        self._events = _Events()

        observe = getattr(port, "watch_database", None)
        if enabled and observe is not None:
            try:
                unsubscribe = observe(self._events.notify)
                if unsubscribe is not None:
                    self._detach = weakref.finalize(self, unsubscribe)
            except WrongThreadError:
                raise
            except Exception:
                _logger.exception("Database notifications unavailable, disabling cross-query cache reuse")
                self._reliable = False

    @contextmanager
    def decompiling(self, func_ea: int):
        previous = self._events.decompiling_for
        self._events.decompiling_for = func_ea
        try:
            yield
        finally:
            self._events.decompiling_for = previous

    @property
    def local_types_revision(self) -> int:
        return self._events.local_types

    def sync(self) -> tuple[int | None, int]:
        if self._closed:
            raise RuntimeError("ParamExtractor is closed")
        if self._ensure_main_thread is not None:
            self._ensure_main_thread()
        try:
            number = self._counter() if self._counter is not None else 0
        except WrongThreadError:
            raise
        except Exception:
            _logger.exception("Could not read database change counter")
            number = None
        if self._generation != self._cache.generation:
            # Manual invalidation is an edit boundary even for a legacy port.
            self._events.epoch += 1
        current = number, self._events.epoch
        changed = self._last is not None and current != self._last
        if not self._reliable or number is None or changed or self._events.dirty:
            self._events.dirty = False
            self._cache.invalidate()
            clear = getattr(self._port, "clear_cached_metadata", None)
            if clear is not None:
                clear()
        self._last = current
        self._generation = self._cache.generation
        return current

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._cache.invalidate()
            if self._detach is not None:
                self._detach()
