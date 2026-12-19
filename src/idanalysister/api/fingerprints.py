"""Stable, bounded hints for identifying corresponding call sites across builds."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass
from itertools import combinations
from typing import TYPE_CHECKING

from idanalysister.api.analysis import _by_address
from idanalysister.api.checkpoints import SiteKey, signature
from idanalysister.api.results import BatchReport, ExtractionReport
from idanalysister.core.architecture import architecture_name
from idanalysister.core.cfg_model import CfgModel
from idanalysister.core.insn_model import Instruction
from idanalysister.typespec.data import bounded

if TYPE_CHECKING:
    from idanalysister.api.facade import ParamExtractor


def label(value: str, *, required: bool = False) -> str:
    if type(value) is not str or len(value) > 1024 or "\0" in value or (required and not value.strip()):
        raise ValueError("invalid build identity or fingerprint field")
    value.encode("utf-8")
    return value


@dataclass(frozen=True, slots=True)
class SiteFingerprint:
    """Optional stable names, local instruction context and a caller-structure signature."""

    target: str = ""
    caller: str = ""
    context: tuple[str, ...] = ()
    structure: str = ""

    def __post_init__(self):
        label(self.target)
        label(self.caller)
        label(self.structure)
        if type(self.context) is not tuple or len(self.context) > 65:
            raise ValueError("expected up to 65 context entries")
        for key in self.context:
            label(key, required=True)

    def _pieces(self):
        return {
            key: value for key, value in (
                ("target", self.target), ("caller", self.caller), ("context", self.context),
                ("structure", self.structure),
            ) if value
        }

    def buckets(self):
        """A lone symbol or call shape cannot justify even a suggested association."""
        return combinations(self._pieces().items(), 2)

    def agreement(self, other: SiteFingerprint) -> tuple[str, ...]:
        right = other._pieces()
        return tuple(name for name, value in self._pieces().items() if right.get(name) == value)

    def to_dict(self) -> dict:
        return dict(target=self.target, caller=self.caller, context=list(self.context), structure=self.structure)

    @classmethod
    def from_dict(cls, data: dict) -> SiteFingerprint:
        if type(data) is not dict or type(data.get("context")) is not list:
            raise ValueError("invalid site fingerprint")
        return cls(data.get("target", ""), data.get("caller", ""), tuple(data["context"]), data.get("structure", ""))


def _shape(insn: Instruction) -> str:
    """Keep addressing forms and widths. Drop literals, register IDs and absolute addresses."""
    ops = []
    for op in insn.operands:
        indexing = "+idx" if op.has_index else ""
        access = ("r" if insn.is_read(op.number) else "") + ("w" if insn.is_written(op.number) else "")
        ops.append(f"{op.kind.name}{indexing}/{op.dtype_size}/{access}")
    return (getattr(insn, "native_mnem", "") or insn.mnem) + "(" + ",".join(ops) + ")"


def _function_features(ex: ParamExtractor, owner: int, heads: set[int], window: int):
    """One bounded scan per caller. No quadratic previous-head walk on large batches."""
    blocks = ex.port.get_flowchart_blocks(owner)
    if not blocks or len(blocks) > 20000:
        return {}
    cfg = CfgModel(owner, blocks)
    starts = {b.start_ea for ea in heads if (b := cfg.block_containing(ea)) is not None}
    shape = signature((architecture_name(ex.port), tuple(sorted(
        (len(block.pred_starts), len(block.succ_starts)) for block in blocks
    ))))
    result = {}
    remaining = 100000
    for block in blocks:
        if block.start_ea not in starts:
            continue
        context = []
        structure = signature((shape, len(block.pred_starts), len(block.succ_starts))) or ""
        for insn in ex.cache.iter_range(block.start_ea, block.end_ea):
            remaining -= 1
            if remaining < 0:
                return result
            if insn is None:
                break
            context.append(_shape(insn))
            if insn.ea in heads:
                result[insn.ea] = tuple(context), structure
            if insn.is_control_transfer:
                context.clear()
            elif len(context) > window:
                context.pop(0)
    return result


def fingerprint_calls(
    ex: ParamExtractor, report: ExtractionReport | BatchReport, *,
    window: int = 5, names: Mapping[int, str] | None = None,
) -> dict[SiteKey, SiteFingerprint]:
    """Collect hints while the corresponding database is open. Missing context stays missing."""
    from idanalysister.api.facade import _check_ea

    bounded(window, "window", 0, 64)
    if names is not None and not isinstance(names, Mapping):
        raise TypeError("expected an address-to-name mapping")
    symbols = {}
    for ea, name in (names or {}).items():
        _check_ea("symbol", ea)
        symbols[ea] = label(name, required=True)
    revision = ex._sync_database()
    sites = _by_address(report.call_sites)
    groups = defaultdict(set)
    owners = {}
    for key, site in sites.items():
        owner = ex.port.get_func_start(site.call_ea)
        call = ex.cache.get(site.call_ea)
        if (call is None or not ex._matches_reference(call, site.func_ea)
                or (site.caller_ea is not None and site.caller_ea != owner)):
            raise ValueError("call report does not correspond to the current database")
        owners[key] = owner
        if owner is not None:
            groups[owner].add(site.call_ea)
    features = {}
    for owner, heads in groups.items():
        features.update(_function_features(ex, owner, heads, window))
    result = {}
    for key, site in sites.items():
        context, structure = features.get(site.call_ea, ((), ""))
        result[key] = SiteFingerprint(
            symbols.get(site.func_ea, ""), symbols.get(owners[key], ""), context, structure,
        )
    if revision != ex._sync_database():
        raise RuntimeError("database or locator registry changed during fingerprint capture")
    return result
