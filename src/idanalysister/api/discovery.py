"""Find direct and indirect transfers inside a selected caller function."""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING

from idanalysister.discovery.models import (
    DiscoveredCall,
    DiscoveryGap,
    DiscoveryReport,
    DiscoveryScore,
    DiscoveryTarget,
    TargetEvidence,
)
from idanalysister.interproc.models import FunctionSpec
from idanalysister.interproc.queries import _limit, _specs

if TYPE_CHECKING:
    from idanalysister.api.facade import ParamExtractor

__all__ = [
    "DiscoveryQueries",
    "DiscoveredCall",
    "DiscoveryGap",
    "DiscoveryReport",
    "DiscoveryScore",
    "DiscoveryTarget",
    "TargetEvidence",
]


def _query(
    ex: ParamExtractor,
    signatures: Mapping[int, FunctionSpec] | None,
    analyze: bool,
    max_targets: int,
    max_paths: int,
    max_steps: int,
):
    from idanalysister.discovery.session import DiscoverySession

    _limit("max_targets", max_targets, 1, 256)
    _limit("max_paths", max_paths, 1, 4096)
    _limit("max_steps", max_steps, 0, 1 << 20)
    if type(analyze) is not bool:
        raise ValueError("analyze must be a boolean")
    return DiscoverySession(ex, _specs(signatures), analyze, max_targets, max_paths, max_steps)


class DiscoveryQueries:
    def discover_call(
        self: ParamExtractor,
        call_ea: int,
        *,
        signatures: Mapping[int, FunctionSpec] | None = None,
        analyze: bool = False,
        max_targets: int = 16,
        max_paths: int = 64,
        max_steps: int = 4096,
    ) -> DiscoveredCall:
        """Find a call's target set with source locations and unresolved alternatives."""
        from idanalysister.api.facade import _check_ea

        _check_ea("call_ea", call_ea)
        query = _query(self, signatures, analyze, max_targets, max_paths, max_steps)
        return query.single(call_ea)

    def discover_calls(
        self: ParamExtractor,
        caller_ea: int | str,
        *,
        signatures: Mapping[int, FunctionSpec] | None = None,
        analyze: bool = False,
        include_direct: bool = True,
        max_targets: int = 16,
        max_sites: int = 1024,
        max_paths: int = 64,
        max_steps: int = 4096,
    ) -> DiscoveryReport:
        """Inspect reachable transfers originating in one caller, with bounded work."""
        from idanalysister.api.facade import _check_ea

        caller_ea = self._address(caller_ea)
        _check_ea("caller_ea", caller_ea)
        _limit("max_sites", max_sites, 1, 65536)
        if type(include_direct) is not bool:
            raise ValueError("include_direct must be a boolean")
        query = _query(self, signatures, analyze, max_targets, max_paths, max_steps)
        return query.scan(caller_ea, include_direct, max_sites)
