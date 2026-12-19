"""Public query boundary for the opt-in interprocedural analysis."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import replace
from typing import TYPE_CHECKING

from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.values import unknown
from idanalysister.interproc.models import FunctionSpec, FunctionSummary
from idanalysister.interproc.origins import OriginResult, trace
from idanalysister.interproc.session import AnalysisSession, failed_summary
from idanalysister.logging_ import get_logger

if TYPE_CHECKING:
    from idanalysister.api.facade import ParamExtractor
    from idanalysister.conventions.base import CallingConvention

_logger = get_logger("interproc.queries")


def _limit(name: str, n: int, low: int, high: int) -> None:
    if type(n) is not int or not low <= n <= high:
        raise ValueError(f"{name} must be an integer from {low} to {high}")


def _validate(spec: FunctionSpec) -> None:
    if not isinstance(spec, FunctionSpec):
        raise TypeError("expected a FunctionSpec per address")
    if spec.num_args is not None:
        _limit("num_args", spec.num_args, 0, 256)
    if spec.return_size is not None and (
        type(spec.return_size) is not int or spec.return_size not in (0, 1, 2, 4, 8)
    ):
        raise ValueError("return_size must be 0, 1, 2, 4 or 8 bytes")
    if spec.convention is not None and not callable(getattr(spec.convention, "slots", None)):
        raise TypeError("expected a calling convention with slots()")


def _specs(signatures: Mapping[int, FunctionSpec] | None) -> dict[int, FunctionSpec]:
    from idanalysister.api.facade import _check_ea

    if signatures is None:
        return {}
    if not isinstance(signatures, Mapping):
        raise TypeError("signatures must map function entry addresses to FunctionSpec")
    plans = {}
    for ea, spec in signatures.items():
        _check_ea("signature address", ea)
        _validate(spec)
        plans[ea] = spec
    return plans


def _override(plans: dict[int, FunctionSpec], target: int, overrides: FunctionSpec) -> None:
    current = plans.get(target, FunctionSpec())
    plans[target] = replace(
        current,
        **{key: value for key, value in vars(overrides).items() if value is not None},
    )


def summarize(
    extractor: ParamExtractor,
    func_ea: int,
    convention: CallingConvention | None,
    num_args: int | None,
    return_size: int | None,
    signatures: Mapping[int, FunctionSpec] | None,
) -> FunctionSummary:
    from idanalysister.api.facade import _check_ea

    _check_ea("func_ea", func_ea)
    plans = _specs(signatures)
    direct = FunctionSpec(convention, num_args, return_size)
    _validate(direct)
    _override(plans, func_ea, direct)
    revision = extractor._sync_database()
    try:
        session = AnalysisSession(extractor, plans, max_functions=1)
        result = session.summary(func_ea)
        if revision == extractor._sync_database():
            return result
        failure = unknown(UnknownReason.ANALYSIS_CHANGED, "analysis changed during summary")
        return failed_summary(func_ea, failure, result.return_value.size)
    except Exception:
        _logger.exception("Cannot start a summary at %#x", func_ea)
        return failed_summary(func_ea, unknown(UnknownReason.ADAPTER_ERROR, "summary setup failed"), 0)


def origin(
    extractor: ParamExtractor,
    call_ea: int,
    index: int | None,
    max_depth: int,
    convention: CallingConvention | None,
    num_args: int | None,
    return_size: int | None,
    signatures: Mapping[int, FunctionSpec] | None,
    max_paths: int,
    caller_chain: Sequence[int] | None,
    max_functions: int,
) -> OriginResult:
    from idanalysister.api.facade import _check_ea, _direct_target

    _check_ea("call_ea", call_ea)
    _limit("max_depth", max_depth, 0, 16)
    _limit("max_paths", max_paths, 1, 4096)
    _limit("max_functions", max_functions, 1, 1024)
    if index is not None:
        _limit("arg_index", index, 0, 255)
    if caller_chain is not None:
        if not isinstance(caller_chain, (tuple, list)) or len(caller_chain) > 16:
            raise ValueError("caller_chain must be a list or tuple of at most 16 call addresses")
        for ea in caller_chain:
            _check_ea("caller_chain address", ea)
    chain = tuple(caller_chain or ())
    plans = _specs(signatures)
    direct = FunctionSpec(convention, num_args, return_size)
    _validate(direct)
    revision = extractor._sync_database()
    try:
        insn = extractor._transfer_at(call_ea)
        target = _direct_target(insn) if insn is not None else None
        hint = None
        if type(target) is int:
            _override(plans, target, direct)
            if index is not None:
                hint = (target, index)
        session = AnalysisSession(extractor, plans, max_functions=max_functions, hint=hint)
        result = trace(session, call_ea, index, max_depth=max_depth, max_paths=max_paths, caller_chain=chain)
        if revision == extractor._sync_database():
            return result
        failure = unknown(UnknownReason.ANALYSIS_CHANGED, "analysis changed during origin trace")
    except Exception:
        _logger.exception("Cannot trace call at %#x", call_ea)
        failure = unknown(UnknownReason.INTERNAL_ERROR, "origin trace failed")
    return OriginResult(call_ea, index, failure, (), False, False)
