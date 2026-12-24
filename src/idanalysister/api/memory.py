"""Optional, bounded object reconstruction queries for ParamExtractor."""

from __future__ import annotations

from collections.abc import Mapping

from idanalysister.conventions.base import CallingConvention
from idanalysister.memory import MemoryReport, MemoryRequest, MemorySummary


class MemoryQueries:
    def trace_memory(
        self,
        target_ea: int,
        request: MemoryRequest,
        *,
        summaries: Mapping[int, MemorySummary] | None = None,
        convention: CallingConvention | str | None = None,
        num_args: int | None = None,
        func_ea: int | str | None = None,
        after_call: bool = False,
        max_steps: int | None = None,
        max_paths: int = 64,
        max_bytes: int = 65536,
    ) -> MemoryReport:
        """Reconstruct one byte range at target_ea using independent CFG routes.

        By default observe the state *before* the target instruction.
        after_call applies a declared callee contract to the original argument
        bindings. func_ea can supply an assumed indirect target. Declaration
        errors are exceptions, incomplete analysis is an explicit Unknown.
        """
        from idanalysister.api.facade import _named
        from idanalysister.memory.engine import trace

        return trace(
            self, target_ea, request, summaries=summaries, convention=_named(convention), num_args=num_args,
            func_ea=self._address(func_ea), after_call=after_call, max_steps=max_steps,
            max_paths=max_paths, max_bytes=max_bytes,
        )
