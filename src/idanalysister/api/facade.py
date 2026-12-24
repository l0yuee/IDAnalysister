"""Public entry point: `ParamExtractor`.

Most analysis tasks are one or two lines:

    extractor = ParamExtractor()
    report = extractor.extract_calls(func_ea, convention=CDECL, num_args=2)
    for site in report.call_sites:
        print(hex(site.call_ea), [a.raw_value for a in site.arguments])

`ParamExtractor` is the composition root: it owns one `IdaPort`, one
`InstructionCache`, one `LocatorRegistry`, and one `BackwardResolver` bound
to them. Different `ParamExtractor` instances never share mutable state, so
registering a custom locator on one session cannot affect another (see
`locators.extension_points`).
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from functools import cached_property
from typing import TYPE_CHECKING

from idanalysister.api.assessment import AnalysisMode, restrict
from idanalysister.api.batch import BatchJob, BatchProgress, BatchTarget, requests
from idanalysister.api.comparison import EngineComparison, backend_value, check_mode
from idanalysister.api.memory import MemoryQueries
from idanalysister.api.incremental import IncrementalQueries
from idanalysister.api.discovery import DiscoveryQueries
from idanalysister.api.paths import PathQueries
from idanalysister.api.results import ArgumentResult, ArgumentTrackingResult, BatchReport, CallSiteResult, ExtractionReport
from idanalysister.api.revision import RevisionGuard
from idanalysister.api.review import QueryScope
from idanalysister.api.returns import ReturnPolicy, resolve_returns
from idanalysister.conventions import inference
from idanalysister.conventions.base import ArgSlot, CallingConvention, EntrySlot, SlotKind, validate_entry_slots
from idanalysister.conventions.templates import by_name
from idanalysister.core.architecture import architecture_name, stack_return_size
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.engine_backward import BackwardResolver
from idanalysister.core.evidence import TraceRecorder, describe
from idanalysister.core.insn_cache import InstructionCache
from idanalysister.core.insn_model import Instruction, OperandKind
from idanalysister.core.tracking import TrackingHistory
from idanalysister.core.values import Unknown, ValueLattice, unknown
from idanalysister.errors import ConventionError, WrongThreadError
from idanalysister.extensions import ExtensionRegistry
from idanalysister.interproc import queries
from idanalysister.interproc.models import FunctionSpec, FunctionSummary
from idanalysister.interproc.origins import OriginResult
from idanalysister.locators.base import LocatorRegistry, default_registry, is_builtin_locator
from idanalysister.logging_ import get_logger
from idanalysister.postproc.base import CallContext, PostProcessorChain

if TYPE_CHECKING:
    from idanalysister.adapters.ida_port import IdaPort
    from idanalysister.typespec.argtype import ArgTypeSpec

_logger = get_logger("api.facade")


@dataclass(frozen=True)
class _CallPlan:
    """Shared by all sites in a batch, including convention selection."""

    convention: CallingConvention
    num_args: int
    slots: list[ArgSlot] | None
    arg_types: dict[int, ArgTypeSpec] | None
    trace_origin: str | None
    engine_mode: str
    target: int
    return_policy: ReturnPolicy | None

    @cached_property
    def settings_token(self) -> str:
        from idanalysister.api.checkpoints import signature

        token = signature((self.convention, self.slots, self.arg_types, self.trace_origin))
        return token if token is not None else "opaque"

    @cached_property
    def return_token(self) -> str:
        from idanalysister.api.checkpoints import signature

        # Both helpers and the target move with the same image. Preserve
        # their relative positions as well as every declared signature.
        relative = {ea - self.target: spec for ea, spec in self.return_policy.signatures.items()}
        return signature(relative) or "opaque"

    def metadata(self, index: int) -> dict[str, str]:
        """Best-effort annotations even for calls where slot resolution failed."""
        fields = {}
        try:
            spec = self.arg_types.get(index) if self.arg_types else None
            for key in ("label", "type_name"):
                item = getattr(spec, key, None)
                if type(item) is str:
                    fields[key] = item
        except Exception:
            _logger.exception("Invalid annotation for argument %d", index)
        return fields


def _check_ea(name: str, ea: int) -> None:
    if type(ea) is not int or not 0 <= ea < (1 << 64) - 1:
        raise ValueError(f"{name} must be a valid address")


#: Longest chain of stubs (an import's, an incremental linker's) to follow.
_MAX_STUB_DEPTH = 4


def _named(convention: CallingConvention | str | None) -> CallingConvention | None:
    if not isinstance(convention, str):
        return convention
    try:
        return by_name(convention)
    except KeyError as exc:
        raise ConventionError(str(exc.args[0])) from None


def _direct_target(call: Instruction) -> int | None:
    # In 'call [address]', the address names a pointer slot, not the callee.
    op = call.operand(0)
    return op.addr if op and op.kind in (OperandKind.NEAR, OperandKind.FAR) else None


def _convention_name(convention: CallingConvention) -> str:
    """An extension's display property should not influence its analysis."""
    try:
        name = convention.name
    except Exception:
        name = None
    return name if type(name) is str else type(convention).__name__


class ParamExtractor(MemoryQueries, PathQueries, IncrementalQueries, DiscoveryQueries):
    def __init__(
        self,
        port: "IdaPort | None" = None,
        registry: LocatorRegistry | None = None,
        max_steps: int = 200,
        max_blocks: int = 64,
        cache_size: int = 4096,
        use_hexrays_fallback: bool = False,
        *,
        max_evidence: int = 128,
        max_candidates: int = 8,
        max_arguments: int = 65536,
        auto_invalidate: bool = True,
        engine_mode: str | None = None,
        analysis_mode: AnalysisMode | str = AnalysisMode.BALANCED,
        extensions: ExtensionRegistry | None = None,
        return_policy: ReturnPolicy | None = None,
    ):
        self._analysis_mode = AnalysisMode(analysis_mode)
        if return_policy is not None and not isinstance(return_policy, ReturnPolicy):
            raise TypeError("return_policy must be a ReturnPolicy")
        self.return_policy = return_policy
        if type(use_hexrays_fallback) is not bool:
            raise ValueError("use_hexrays_fallback must be a boolean")
        for name, limit in (("max_steps", max_steps), ("max_blocks", max_blocks), ("cache_size", cache_size)):
            if type(limit) is not int or limit < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        if extensions is not None:
            if not isinstance(extensions, ExtensionRegistry):
                raise TypeError("extensions must be an ExtensionRegistry")
            if registry is not None:
                raise ValueError("pass registry or extensions, not both")
            registry = extensions.locator_registry()
        self._extensions = extensions
        if engine_mode is None:
            engine_mode = "fallback" if use_hexrays_fallback else "raw"
        self.engine_mode = check_mode(engine_mode)
        if use_hexrays_fallback and engine_mode != "fallback":
            raise ValueError("use_hexrays_fallback=True requires engine_mode='fallback'")
        if type(auto_invalidate) is not bool:
            raise ValueError("auto_invalidate must be a boolean")
        for name, limit in (("max_evidence", max_evidence), ("max_candidates", max_candidates),
                            ("max_arguments", max_arguments)):
            if type(limit) is not int or limit <= 0:
                raise ValueError(f"{name} must be a positive integer")
        self.max_evidence = max_evidence
        self.max_candidates = max_candidates
        self.max_arguments = max_arguments
        self.port = port if port is not None else _default_port()
        self.registry = registry if registry is not None else default_registry()
        self._locator_generation = -1
        self._locator_signature = "opaque"
        self.max_steps = max_steps
        self.max_blocks = max_blocks
        self.cache = InstructionCache(self.port, max_entries=cache_size)
        self._guard = RevisionGuard(self.port, self.cache, enabled=auto_invalidate)
        self.resolver = BackwardResolver(self.port, self.cache, self.registry, max_steps, max_blocks)
        self.use_hexrays_fallback = engine_mode == "fallback"
        self._hexrays = None
        self._hexrays_checked = False
        self._stubs: dict[int, frozenset[int]] = {}
        self._stubs_revision = None
        self._mode(engine_mode)

    @property
    def analysis_mode(self) -> AnalysisMode:
        """Session policy for call-site arguments. Tracking queries are independent."""
        return self._analysis_mode

    @analysis_mode.setter
    def analysis_mode(self, mode: AnalysisMode | str) -> None:
        """Select the evidence policy for the next query, retaining the database watcher."""
        self._analysis_mode = AnalysisMode(mode)

    @property
    def extensions(self) -> ExtensionRegistry | None:
        """The extension snapshot used for locators and configuration."""
        return self._extensions

    def build_from_config(self, config: dict) -> tuple[CallingConvention | None, int | None, dict[int, ArgTypeSpec]]:
        """Build a call specification using this session's extension snapshot."""
        from idanalysister.config.schema import build_from_config

        if isinstance(config, dict) and config.get("type") == "AnalysisConfig":
            from idanalysister.config.portable import unwrap_config

            unwrap_config(config, architecture=architecture_name(self.port))
        return build_from_config(config, extensions=self.extensions)

    def _mode(self, mode: str | None) -> str:
        mode = check_mode(self.engine_mode if mode is None else mode)
        if mode != "raw" and not self._hexrays_checked:
            from idanalysister.adapters.hexrays_backend import HexraysBackend, available

            self._hexrays = HexraysBackend() if available() else None
            self._hexrays_checked = True
            if self._hexrays is None:
                _logger.info("Hex-Rays unavailable for the requested engine mode")
        return mode

    def _sync_database(self):
        revision = self._guard.sync(), self.registry.generation
        # A missing change counter or a dirty type cache can invalidate
        # instructions without changing the externally visible revision.
        if self.cache.generation != self._stubs_revision:
            self._stubs_revision = self.cache.generation
            self._stubs.clear()
        return revision

    def _address(self, function: int | str | None) -> int | None:
        """`function` itself, or the address of what has this name."""
        if not isinstance(function, str):
            return function
        self._sync_database()
        ea = self.port.address_of_name(function)
        if ea is None:
            similar = self.port.names_like(function)
            hint = f"; did you mean {', '.join(similar)}?" if similar else ""
            raise ValueError(
                f"func_ea must be a valid address or the name of a function; "
                f"nothing is named {function!r} in this database{hint}"
            )
        return ea

    def _stubs_of(self, target: int) -> frozenset[int]:
        """Functions that do nothing but jump to `target`, directly or
        through one another. Calling one of them is calling `target`."""
        if target not in self._stubs:
            found: set[int] = set()
            pending = {target}
            for _ in range(_MAX_STUB_DEPTH):
                pending = {s for ea in pending for s in self.port.stubs_of(ea) if s != target and s not in found}
                if not pending:
                    break
                found.update(pending)
            self._stubs[target] = frozenset(found)
        return self._stubs[target]

    def _references_to(self, target: int) -> tuple[int, ...]:
        """Transfers to `target`, those through stubs included. The jump
        that makes up a stub passes on what its callers passed; it is only
        of interest if there are none."""
        direct = set(self.cache.code_refs_to(target))
        stubs = self._stubs_of(target)
        if not stubs:
            return tuple(sorted(direct))
        # Suppress a stub's jump only if that particular stub has an
        # incoming transfer. A sibling stub or a call directly to the
        # destination says nothing about this stub's coverage.
        refs = direct.copy()
        forwarded = set()
        for stub in stubs:
            incoming = self.cache.code_refs_to(stub)
            refs.update(incoming)
            for ea in incoming:
                call = self._transfer_at(ea)
                if (call is not None and self._matches_reference(call, target)
                        and _direct_target(call) in (None, stub) and self._caller(ea) != stub):
                    forwarded.add(stub)
                    break
        reached = {ref for ref in refs if self._caller(ref) not in forwarded}
        return tuple(sorted(reached or direct))

    def close(self) -> None:
        """Detach this session's observers. Safe to call repeatedly."""
        self._guard.close()

    def __enter__(self) -> ParamExtractor:
        self._sync_database()
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def start_batch(
        self, targets: Iterable[int | str | BatchTarget], convention: CallingConvention | str | None = None,
        num_args: int | None = None, arg_types: dict[int, ArgTypeSpec] | None = None, *, trace: bool = False,
        engine_mode: str | None = None,
    ) -> BatchJob:
        """Create a resumable job. No target is analyzed until step() or run()."""
        return BatchJob(self, requests(self, targets, convention, num_args, arg_types), trace=trace,
                        engine_mode=engine_mode)

    def extract_batch(
        self, targets: Iterable[int | str | BatchTarget], convention: CallingConvention | str | None = None,
        num_args: int | None = None, arg_types: dict[int, ArgTypeSpec] | None = None, *,
        trace: bool = False, cancel: Callable[[], bool] | None = None,
        on_progress: Callable[[BatchProgress], None] | None = None,
        engine_mode: str | None = None,
    ) -> BatchReport:
        """Analyze targets in order, isolating each target's preparation failures."""
        job = self.start_batch(targets, convention, num_args, arg_types, trace=trace, engine_mode=engine_mode)
        return job.run(cancel=cancel, on_progress=on_progress)

    # -- 3.1: call-site argument extraction ------------------------------------------
    def extract_calls(
        self,
        func_ea: int | str,
        convention: CallingConvention | str | None = None,
        num_args: int | None = None,
        arg_types: "dict[int, ArgTypeSpec] | None" = None,
        *,
        trace: bool = False,
        cancel: Callable[[], bool] | None = None,
        on_progress: Callable[[BatchProgress], None] | None = None,
        engine_mode: str | None = None,
    ) -> ExtractionReport:
        """Analyze IDA's known references, optionally recording evidence per argument.

        `func_ea` can be the function's name, and `convention` that of a
        built-in template, here and in the other methods that take them."""
        func_ea = self._address(func_ea)
        _check_ea("func_ea", func_ea)
        target = BatchTarget(func_ea, _named(convention), num_args, arg_types)
        job = BatchJob(self, (target,), trace=trace, strict=True, engine_mode=engine_mode)
        result = job.run(cancel=cancel, on_progress=on_progress)
        return result.reports[0] if result.reports else ExtractionReport(func_ea, (), cancelled=True)

    def extract_call(
        self,
        call_ea: int,
        func_ea: int | str | None = None,
        convention: CallingConvention | str | None = None,
        num_args: int | None = None,
        arg_types: "dict[int, ArgTypeSpec] | None" = None,
        *,
        trace: bool = False,
        engine_mode: str | None = None,
    ) -> CallSiteResult:
        """Analyze one call or tail jump without enumerating other callers.

        Direct code operands identify the target. For indirect transfers,
        pass the assumed callee as `func_ea`. Invalid call sites, conflicting
        targets and missing indirect targets raise `ValueError`. Argument
        resolution failures still return `Unknown` values.
        """
        return self._single(call_ea, func_ea, convention, num_args, arg_types, trace, engine_mode)[0]

    def extract_call_report(
        self, call_ea: int, func_ea: int | str | None = None, convention: CallingConvention | str | None = None,
        num_args: int | None = None, arg_types: "dict[int, ArgTypeSpec] | None" = None, *,
        trace: bool = False, engine_mode: str | None = None,
    ) -> ExtractionReport:
        """Analyze one transfer and retain the resolved settings and single-site scope."""
        result, plan = self._single(call_ea, func_ea, convention, num_args, arg_types, trace, engine_mode)
        return ExtractionReport(result.func_ea, (result,), scope=self._scope(plan, "single"))

    def _single(self, call_ea, func_ea, convention, num_args, arg_types, trace, engine_mode):
        revision = self._sync_database()
        call, func_ea, explicit = self._validated_transfer(call_ea, self._address(func_ea))
        plan = self._prepare_call(func_ea, _named(convention), num_args, arg_types, trace, self._mode(engine_mode))
        result = self._extract_one_call_safe(call_ea, func_ea, plan, call, explicit_target=explicit)
        if revision != self._sync_database():
            failure = unknown(UnknownReason.ANALYSIS_CHANGED, "analysis changed during call extraction")
            result = self._failed_call(call_ea, func_ea, plan, failure)
        return result, plan

    def _validated_transfer(self, call_ea: int, func_ea: int | None) -> tuple[Instruction, int, bool]:
        """Validate a single transfer after synchronizing the database revision."""
        _check_ea("call_ea", call_ea)
        if func_ea is not None:
            _check_ea("func_ea", func_ea)
        call = self._transfer_at(call_ea)
        if call is None or not self.port.is_instruction_head(call_ea):
            raise ValueError(f"call_ea {call_ea:#x} is not a decodable instruction head")
        if not call.is_call and call.mnem != "jmp":
            raise ValueError(f"call_ea {call_ea:#x} is not a call or tail jump")
        direct = _direct_target(call)
        if direct is not None:
            _check_ea("direct target", direct)
            if func_ea is None:
                func_ea = direct
            elif direct != func_ea and direct not in self._stubs_of(func_ea):
                raise ValueError(f"func_ea conflicts with direct target {direct:#x}")
        elif func_ea is None:
            raise ValueError("func_ea is required for an indirect call or jump")
        if not call.is_call:
            owner = self.port.get_func_start(func_ea)
            if call_ea == func_ea or self.port.get_func_start(call_ea) == func_ea or owner not in (None, func_ea):
                raise ValueError("a tail jump must target another function's entry")
        return call, func_ea, direct is None

    # -- 3.3: intra-function forward resolution ---------------------------------------
    def _entry_slots(self, convention: CallingConvention, count: int) -> tuple[EntrySlot | None, ...]:
        method = getattr(convention, "entry_slots", None)
        if method is None:
            # Older duck-typed conventions only implement caller-side slots.
            entries = CallingConvention.entry_slots(convention, count, self.port)
        else:
            entries = method(count, self.port)
        return tuple(validate_entry_slots(entries, count, self.port))

    def entry_layout(
        self, func_ea: int | str, convention: CallingConvention | str | None = None, num_args: int | None = None,
    ) -> tuple[EntrySlot | None, ...]:
        """Callee-entry slots, indexed by argument. None denotes an ambiguous slot."""
        func_ea = self._address(func_ea)
        _check_ea("func_ea", func_ea)
        self._sync_database()
        resolved, count = self._resolve_convention(func_ea, _named(convention), num_args)
        try:
            return self._entry_slots(resolved, count)
        except (ConventionError, WrongThreadError):
            raise
        except Exception as exc:
            raise ConventionError("failed to determine the entry layout") from exc

    def resolve_argument_at(
        self,
        func_ea: int | str,
        arg_index: int,
        target_ea: int,
        convention: CallingConvention | str | None = None,
        num_args: int | None = None,
    ) -> ValueLattice:
        """Value in the argument's entry location immediately before target_ea."""
        return self._forward(func_ea, arg_index, target_ea, convention, num_args, None).value

    def track_argument(
        self, func_ea: int | str, arg_index: int, target_ea: int,
        convention: CallingConvention | str | None = None, num_args: int | None = None,
    ) -> ArgumentTrackingResult:
        """Track the argument's identity across registers and stack locations."""
        if type(arg_index) is not int or not 0 <= arg_index < 1 << 53:
            raise ValueError("arg_index must be a non-negative JSON-safe integer")
        return self._forward(func_ea, arg_index, target_ea, convention, num_args, TrackingHistory(arg_index))

    def _forward(
        self, func_ea: int | str, arg_index: int, target_ea: int, convention: CallingConvention | str | None,
        num_args: int | None, history: TrackingHistory | None,
    ) -> ArgumentTrackingResult:
        from idanalysister.core.engine_forward import STEPS_PER_BACKWARD_STEP, ForwardSymbolicEngine

        func_ea = self._address(func_ea)
        _check_ea("func_ea", func_ea)
        _check_ea("target_ea", target_ea)
        self._sync_database()
        resolved, count = self._resolve_convention(func_ea, _named(convention), num_args)
        entry = None

        def failed(value: Unknown) -> ArgumentTrackingResult:
            return ArgumentTrackingResult(func_ea, arg_index, target_ea, entry, value, failure=value)

        if type(arg_index) is not int or not 0 <= arg_index < count:
            return failed(unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "argument index out of range"))
        try:
            entries = self._entry_slots(resolved, count)
            entry = entries[arg_index]
        except (ConventionError, WrongThreadError):
            raise
        except Exception:
            _logger.exception("Could not resolve entry layout")
            return failed(unknown(UnknownReason.INTERNAL_ERROR, "entry layout extension failed"))
        if entry is None:
            return failed(unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "no unambiguous entry location"))
        engine = ForwardSymbolicEngine(
            self.port, self.cache, self.registry, max_instructions=self.max_steps * STEPS_PER_BACKWARD_STEP
        )
        try:
            value = engine.resolve_at(
                func_ea, arg_index, target_ea, entry.reg, entry.size,
                stack_offset=entry.stack_offset, history=history,
            )
        except WrongThreadError:
            raise
        except Exception:
            _logger.exception("Forward resolution failed for arg %d of %#x at %#x", arg_index, func_ea, target_ea)
            return failed(unknown(UnknownReason.INTERNAL_ERROR, "forward analysis failed"))
        if history is None:
            return ArgumentTrackingResult(func_ea, arg_index, target_ea, entry, value)
        if not history.complete:
            return failed(value)
        return ArgumentTrackingResult(
            func_ea, arg_index, target_ea, entry, value,
            live_locations=history.live_locations, derived_values=history.derived_values,
            definitions=history.definitions, uses=history.uses, last_uses=history.last_uses,
            last_use=history.last_use, stack_complete=history.stack_complete,
        )

    # -- Bounded interprocedural queries --------------------------------------------------
    def summarize_function(
        self, func_ea: int | str, convention: CallingConvention | str | None = None, num_args: int | None = None, *,
        return_size: int | None = None, signatures: Mapping[int, FunctionSpec] | None = None,
    ) -> FunctionSummary:
        """Report local input, forwarding, write and return relationships."""
        return queries.summarize(self, self._address(func_ea), _named(convention), num_args, return_size, signatures)

    def trace_origin(
        self, call_ea: int, arg_index: int, max_depth: int = 3, *,
        convention: CallingConvention | str | None = None, num_args: int | None = None,
        signatures: Mapping[int, FunctionSpec] | None = None, max_paths: int = 64,
        caller_chain: Sequence[int] | None = None, max_functions: int = 128,
    ) -> OriginResult:
        """Trace one argument through direct callers and bound return values."""
        if arg_index is None:
            raise ValueError("arg_index must be an integer")
        return queries.origin(self, call_ea, arg_index, max_depth, _named(convention), num_args, None,
                              signatures, max_paths, caller_chain, max_functions)

    def trace_return(
        self, call_ea: int, max_depth: int = 3, *,
        convention: CallingConvention | str | None = None, num_args: int | None = None,
        return_size: int | None = None, signatures: Mapping[int, FunctionSpec] | None = None,
        max_paths: int = 64, caller_chain: Sequence[int] | None = None, max_functions: int = 128,
    ) -> OriginResult:
        """Resolve a scalar return under the bindings of this particular call."""
        return queries.origin(self, call_ea, None, max_depth, _named(convention), num_args, return_size,
                              signatures, max_paths, caller_chain, max_functions)

    # -- internals ------------------------------------------------------------------------
    def _scope(self, plan: _CallPlan, source: str = "known_references") -> QueryScope:
        # Same values need not mean the same rules. Describe the effective
        # dispatch order without invoking any extension or storing local paths.
        if self._locator_generation != self.registry.generation:
            from idanalysister.api.checkpoints import signature

            locators = self.registry.all()
            self._locator_signature = "opaque"
            if all(is_builtin_locator(item) for item in locators):
                self._locator_signature = signature(tuple(type(item).__name__ for item in locators)) or "opaque"
            self._locator_generation = self.registry.generation
        settings = [f"architecture={architecture_name(self.port)}", f"steps={self.max_steps}", f"blocks={self.max_blocks}",
                    f"events={self.max_evidence}", f"candidates={self.max_candidates}",
                    f"arguments={self.max_arguments}", f"locators={self._locator_signature}", f"layout={plan.settings_token}"]
        if plan.trace_origin in ("platform", "prototype"):
            settings.append(f"convention_origin={plan.trace_origin}")
        if plan.return_policy is not None:
            policy = plan.return_policy
            settings.append(f"returns={policy.max_depth}/{policy.max_functions}/{policy.max_steps}/{policy.max_paths}")
            settings.append(f"signatures={plan.return_token}")
        return QueryScope(source, _convention_name(plan.convention), plan.num_args, self.analysis_mode.value,
                          plan.engine_mode, plan.trace_origin is not None, plan.return_policy is not None,
                          settings=tuple(settings))

    def _transfer_at(self, ea: int) -> Instruction | None:
        try:
            return self.cache.get(ea)
        except WrongThreadError:
            raise
        except Exception:
            _logger.exception("Failed to decode transfer at %#x", ea)
            return None

    def _matches_reference(self, call: Instruction | None, target: int) -> bool:
        # A user-added xref or one awaiting reanalysis after a patch
        # cannot override the destination encoded by a direct transfer.
        if call is None:
            return True  # retain undecodable references for diagnostics
        if not call.is_call:
            if call.mnem != "jmp" or call.ea == target or self._caller(call.ea) == target:
                return False
        direct = _direct_target(call)
        return direct is None or direct == target or direct in self._stubs_of(target)

    def _prepare_call(
        self,
        func_ea: int,
        convention: CallingConvention | None,
        num_args: int | None,
        arg_types: dict[int, ArgTypeSpec] | None,
        trace: bool,
        engine_mode: str,
    ) -> _CallPlan:
        if type(trace) is not bool:
            raise ValueError("trace must be a boolean")
        resolved, count = self._resolve_convention(func_ea, convention, num_args)
        origin = None
        if trace or self.analysis_mode is not AnalysisMode.BALANCED:
            if convention is not None:
                origin = "explicit"
            elif isinstance(resolved, inference.PrototypeConvention):
                origin = "prototype"
            else:
                origin = "platform"
        return _CallPlan(resolved, count, self._argument_slots(resolved, count), arg_types, origin, engine_mode,
                         func_ea, self.return_policy)

    def _resolve_convention(
        self, func_ea: int, convention: CallingConvention | None, num_args: int | None
    ) -> tuple[CallingConvention, int]:
        if num_args is not None and (type(num_args) is not int or num_args < 0):
            raise ConventionError("num_args must be a non-negative integer")
        if convention is None:
            inferred = inference.infer(func_ea, self.port)
            if inferred is not None and num_args and not inferred.arg_count and inferred._template(self.port) is None:
                inferred = None
            convention = inferred or self._default_convention(func_ea, num_args)
        if num_args is None:
            if isinstance(convention, inference.PrototypeConvention):
                num_args = convention.arg_count
            else:
                raise ConventionError(
                    f"num_args must be specified for template-based convention {_convention_name(convention)!r} "
                    f"(no recognized prototype for function {func_ea:#x})"
                )
        # Slot lists are allocated before the instruction budget starts.
        # A prototype may also require looking beyond a requested prefix.
        counts = [num_args]
        if isinstance(convention, inference.PrototypeConvention):
            counts.append(convention.arg_count)
        if any(type(n) is not int or n < 0 or n > self.max_arguments for n in counts):
            raise ConventionError(f"argument count must be between 0 and {self.max_arguments}")
        return convention, num_args

    def _default_convention(self, func_ea: int, num_args: int | None) -> CallingConvention:
        name = self.port.default_convention()
        if name is None:
            raise ConventionError(
                f"no recognized prototype for function {func_ea:#x}, and this database does not say which "
                f"calling convention applies; pass `convention` explicitly (e.g. MS_X64 or SYSV_X64)"
                + ("" if num_args is not None else " together with `num_args`")
            )
        return by_name(name)

    def _argument_slots(self, convention: CallingConvention, num_args: int) -> list[ArgSlot] | None:
        """All call sites share one layout. Keep explicit configuration
        errors visible, but contain unexpected extension failures."""
        try:
            slots = convention.slots(num_args, self.port)
            if len(slots) != num_args or any(type(slot.index) is not int or slot.index != i for i, slot in enumerate(slots)):
                raise ConventionError("expected one ordered slot per argument")
            return slots
        except (ConventionError, WrongThreadError):
            raise
        except Exception:
            _logger.exception("Failed to determine argument slots")
            return None

    def _extract_one_call_safe(
        self,
        call_ea: int,
        func_ea: int,
        plan: _CallPlan,
        call: Instruction | None,
        *,
        explicit_target: bool = False,
    ) -> CallSiteResult:
        detail = "could not determine argument slots"
        if plan.slots is not None or plan.engine_mode == "compare":
            try:
                return self._extract_one_call(call_ea, func_ea, plan, call, explicit_target)
            except WrongThreadError:
                raise
            except Exception:
                _logger.exception("Failed to extract arguments at call site %#x", call_ea)
                detail = "call-site extraction failed"
        failure = unknown(UnknownReason.INTERNAL_ERROR, detail=detail)
        return self._failed_call(call_ea, func_ea, plan, failure)

    def _failed_call(self, call_ea: int, func_ea: int, plan: _CallPlan, failure: Unknown) -> CallSiteResult:
        trace = None
        if plan.trace_origin:
            recorder = self._new_recorder()
            recorder.fail(failure.detail, call_ea)
            trace = recorder.finish()
        fallback_args = tuple(
            ArgumentResult(index=i, raw_value=failure, processed_value=failure, trace=trace, **plan.metadata(i))
            for i in range(plan.num_args)
        )
        return CallSiteResult(call_ea, func_ea, fallback_args, caller_ea=self._caller(call_ea))

    def _caller(self, ea: int) -> int | None:
        """Missing or malformed caller metadata must not discard resolved arguments."""
        try:
            owner = self.port.get_func_start(ea)
            if type(owner) is int and 0 <= owner < (1 << 64) - 1:
                return owner
        except WrongThreadError:
            raise
        except Exception:
            _logger.exception("Failed to identify the caller at %#x", ea)
        return None

    def _new_recorder(self) -> TraceRecorder:
        return TraceRecorder(max_evidence=self.max_evidence, max_candidates=self.max_candidates)

    def _trace_slot(
        self,
        call_ea: int,
        func_ea: int,
        call: Instruction | None,
        plan: _CallPlan,
        slot: ArgSlot,
        explicit_target: bool,
    ) -> TraceRecorder:
        rec = self._new_recorder()
        rec.record("convention", call_ea, f"{plan.trace_origin}: {_convention_name(plan.convention)}")
        if plan.trace_origin == "platform":
            rec.assume("platform_convention", call_ea)
        if isinstance(plan.convention, inference.PrototypeConvention):
            if plan.convention.guessed:
                rec.assume("guessed_prototype", call_ea)
            if slot.index >= plan.convention.arg_count:
                rec.assume("prototype_extension", call_ea)
        if call is None:
            rec.assume("undecoded_transfer", call_ea)
            rec.record("error", call_ea, "could not decode transfer instruction")
        elif _direct_target(call) is None:
            rec.record("indirect_target", call_ea, "explicit" if explicit_target else "xref", address=func_ea)
            rec.assume("explicit_indirect_target" if explicit_target else "indirect_xref_target", call_ea)
        elif _direct_target(call) != func_ea:
            rec.record("jump_stub", call_ea, "forwarded to requested target", address=_direct_target(call))
        if slot.kind is SlotKind.COMPOSITE:
            location = f"composite ({len(slot.parts)} parts)"
        elif slot.kind is SlotKind.REGISTER:
            location = f"register {slot.reg}"
        elif slot.kind is SlotKind.STACK_PUSH:
            location = f"push position {slot.stack_push_position}"
        else:
            location = f"stack offset {slot.stack_offset}"
        rec.record("slot", call_ea, f"arg{slot.index}: {location}" + (" (float)" if slot.floating else ""), width=slot.size)
        if call and not call.is_call and slot.kind is not SlotKind.REGISTER:
            if stack_return_size(self.port) == 0:
                rec.record("tail_call", call_ea, "link register, no stacked return address")
            else:
                rec.record("tail_call", call_ea, "skip return address", width=self.port.pointer_size())
        return rec

    def _by_place(self, places: dict, slots: list[ArgSlot]) -> dict[int, ValueLattice]:
        """What the decompiler found where each slot is. Its prototype may
        have more or other arguments than the convention in use, so the
        same index can be another argument."""
        word = self.port.pointer_size()
        found = {}
        for slot in slots:
            if slot.kind is SlotKind.COMPOSITE:
                # No single location proves a match for a split argument.
                continue
            if slot.kind is SlotKind.REGISTER:
                place = "register", slot.reg
            elif slot.kind is SlotKind.STACK_PUSH:
                if type(slot.stack_push_position) is not int:
                    continue
                place = "stack", slot.stack_push_position * word
            else:
                place = "stack", slot.stack_offset
            if type(place[1]) is not int or place[1] < 0:
                continue
            size, value = places.get(place, (0, None))
            if (value is not None and type(size) is int and size > 0
                    and (size == slot.size if slot.size is not None else size <= word)):
                found[slot.index] = value
        return found

    def _try_hexrays(
        self, call_ea: int, num_args: int, slots: list[ArgSlot] | None = None
    ) -> tuple[dict[int, ValueLattice], str]:
        """A secondary backend failure must not discard the primary answers."""
        if self._hexrays is None:
            return {}, "unavailable"
        try:
            values = self._hexrays.resolve_call_args(call_ea, num_args)
            if values is None:
                return {}, "no result"
            places = getattr(values, "places", None)
            if places is not None:
                values = {} if slots is None else self._by_place(places, slots)
            if type(values) is not dict:
                return {}, "invalid backend result"
            # True, 1.0 and non-standard equality hooks can alias an integer
            # index in a Python dict. Copy only validated positional keys.
            clean = {i: v for i, v in values.items() if type(i) is int and 0 <= i < num_args}
            return clean, "no result"
        except WrongThreadError:
            raise
        except Exception:
            _logger.exception("Hex-Rays argument lookup failed at %#x", call_ea)
            return {}, "backend failure"

    def _postprocess(
        self, raw: ValueLattice, chain: PostProcessorChain, recorder: TraceRecorder | None, context: CallContext
    ) -> ValueLattice:
        # Existing extensions can override run(value, port). Never retry them
        # with a different signature, since processing can have side effects.
        try:
            if getattr(type(chain), "run", None) is PostProcessorChain.run:
                return chain.run(raw, self.port, recorder=recorder, context=context)
            if recorder:
                recorder.assume("custom_processor")
            result = chain.run(raw, self.port)
            if not isinstance(result, ValueLattice):
                raise TypeError("expected ValueLattice from post-processing")
        except WrongThreadError:
            raise
        except Exception:
            _logger.exception("Post-processor chain failed")
            result = unknown(UnknownReason.INTERNAL_ERROR, detail="post-processor chain failed")
        if recorder:
            recorder.record("postprocess", detail=f"{type(chain).__name__} -> {describe(result)}")
        return result

    def _extract_one_call(
        self,
        call_ea: int,
        func_ea: int,
        plan: _CallPlan,
        call: Instruction | None,
        explicit_target: bool,
    ) -> CallSiteResult:
        is_tail_call = None if call is None else not call.is_call
        # Resolve the entire instruction-level snapshot before any
        # decompilation, database reads by type decoders or custom processors.
        primary = []
        for index in range(plan.num_args):
            recorder = None
            if plan.slots is None:
                raw = unknown(UnknownReason.INTERNAL_ERROR, "could not determine argument slots")
                if plan.trace_origin:
                    recorder = self._new_recorder()
                    recorder.fail(raw.detail, call_ea)
                primary.append((raw, recorder))
                continue
            slot = plan.slots[index]
            try:
                if plan.trace_origin:
                    recorder = self._trace_slot(call_ea, func_ea, call, plan, slot, explicit_target)
                if recorder is None:
                    raw = self._resolve_slot(call_ea, slot, is_tail_call)
                else:
                    raw = self.resolver.trace_resolution(
                        recorder, lambda slot=slot: self._resolve_slot(call_ea, slot, is_tail_call)
                    )
                if not isinstance(raw, ValueLattice):
                    raise TypeError("expected ValueLattice from slot resolution")
            except WrongThreadError:
                raise
            except Exception:
                _logger.exception("Failed to resolve argument %d at %#x", index, call_ea)
                raw = unknown(UnknownReason.INTERNAL_ERROR, detail="slot resolution failed")
                if recorder:
                    recorder.fail(raw.detail, call_ea)
            primary.append((raw, recorder))

        return_traces = None
        if plan.return_policy is not None:
            primary, return_traces = resolve_returns(self, call_ea, func_ea, plan, primary)
        if plan.engine_mode == "raw" and plan.arg_types is None and self.analysis_mode is not AnalysisMode.STRICT:
            # The raw result is already final. No secondary engine, policy
            # restriction or sibling-dependent interpretation remains.
            args = tuple(
                ArgumentResult(i, raw, raw, trace=rec.finish() if rec else None,
                               return_trace=return_traces[i] if return_traces is not None else None)
                for i, (raw, rec) in enumerate(primary)
            )
            return CallSiteResult(call_ea, func_ea, args, caller_ea=self._caller(call_ea))

        compare = plan.engine_mode == "compare"
        secondary = {}
        status = "unavailable"
        if primary and (compare or (plan.engine_mode == "fallback" and any(not v.is_known for v, _ in primary))):
            with self._guard.decompiling(func_ea):
                secondary, status = self._try_hexrays(call_ea, plan.num_args, plan.slots)

        selected = []
        for index, (raw, recorder) in enumerate(primary):
            source = "raw"
            comparison = None
            if compare or (plan.engine_mode == "fallback" and not raw.is_known):
                # Retain both independently known answers on a disagreement,
                # but never fill a gap with a value that cannot fit the slot.
                slot = plan.slots[index] if plan.slots is not None and not raw.is_known else None
                fallback = backend_value(secondary.get(index), status, substitute_for=slot)
            if compare:
                comparison = EngineComparison(raw, fallback)
                raw, source = comparison.select()
                if recorder:
                    if source == "hexrays":
                        recorder.assume("decompiler_only", call_ea)
                    recorder.record("engine_compare", call_ea, comparison.status.value)
            elif plan.engine_mode == "fallback" and not raw.is_known:
                if recorder:
                    if fallback.is_known:
                        recorder.assume("decompiler_only", call_ea)
                    recorder.record("hexrays_fallback", call_ea, f"{describe(raw)} -> {describe(fallback)}")
                if fallback.is_known:
                    raw = fallback
                    source = "hexrays_fallback"
            if self.analysis_mode is AnalysisMode.STRICT:
                raw = restrict(raw, recorder)
            selected.append((raw, source, recorder, comparison))

        # Only postprocessors need the sibling context. Keep its assumptions
        # independent of anything learned during interpretation.
        values = assumptions = ()
        if plan.arg_types is not None:
            values = tuple(item[0] for item in selected)
            if plan.trace_origin:
                assumptions = tuple(item[2].assumptions if item[2] else () for item in selected)
        arguments = []
        for index, (raw, source, recorder, comparison) in enumerate(selected):
            processed = raw
            try:
                spec = plan.arg_types.get(index) if plan.arg_types else None
                # A disagreement must never turn into a known value via an extension.
                if spec is not None and source != "conflict" and (
                    self.analysis_mode is not AnalysisMode.STRICT or raw.is_known
                ):
                    context = CallContext(call_ea, func_ea, index, values, raw_assumptions=assumptions)
                    processed = self._postprocess(raw, spec.postprocessors, recorder, context)
                    if self.analysis_mode is AnalysisMode.STRICT:
                        processed = restrict(processed, recorder)
            except WrongThreadError:
                raise
            except Exception:
                _logger.exception("Invalid type specification for argument %d", index)
                processed = unknown(UnknownReason.INTERNAL_ERROR, "invalid type specification")
                if recorder:
                    recorder.record("postprocess", call_ea, "invalid type specification")
            arguments.append(
                ArgumentResult(
                    index=index,
                    raw_value=raw,
                    processed_value=processed,
                    source=source,
                    comparison=comparison,
                    return_trace=return_traces[index] if return_traces is not None else None,
                    trace=recorder.finish() if recorder else None,
                    **plan.metadata(index),
                )
            )
        return CallSiteResult(call_ea, func_ea, tuple(arguments), caller_ea=self._caller(call_ea))

    def _resolve_slot(
        self, call_ea: int, slot: ArgSlot, is_tail_call: bool | None, *, resolver: BackwardResolver | None = None,
    ) -> ValueLattice:
        resolver = self.resolver if resolver is None else resolver
        if is_tail_call and stack_return_size(self.port) == 0:
            is_tail_call = False  # AAPCS64 uses X30, no stacked return address.
        if slot.kind is SlotKind.COMPOSITE or slot.floating:
            from idanalysister.core.argument_slots import resolve_special_slot

            return resolve_special_slot(resolver, call_ea, slot, is_tail_call)
        if slot.size is not None and (type(slot.size) is not int or slot.size not in (1, 2, 4, 8, 16)):
            return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "invalid argument width")
        # A slot describes the stack as `call` finds it. `jmp target` runs
        # with the return address already in place — on top, below the
        # first stack argument — so everything is one slot further up.
        if slot.kind is SlotKind.REGISTER:
            if type(slot.reg) is not int or not 0 <= slot.reg < 1 << 32:
                return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, detail="unresolved register name")
            if slot.size is not None:
                view = self.port.register_view(slot.reg, slot.size)
                if (view is None and slot.size > self.port.pointer_size()) or (
                    view is not None and (view.bit_size != slot.size * 8
                                          or view.bit_offset + view.bit_size > view.parent_bit_size)
                ):
                    return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "invalid argument register width")
            return resolver.resolve_register(slot.reg, call_ea, slot.size or 0)
        if is_tail_call is None:
            return unknown(UnknownReason.ADAPTER_ERROR, detail="cannot determine stack layout without call opcode")
        if slot.kind is SlotKind.STACK_PUSH:
            if type(slot.stack_push_position) is not int or slot.stack_push_position < 0:
                return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, detail="unresolved push position")
            return resolver.resolve_pushed_argument(slot.stack_push_position + is_tail_call, call_ea, slot.size)
        if slot.kind is SlotKind.STACK_OFFSET:
            if type(slot.stack_offset) is not int or slot.stack_offset < 0:
                return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, detail="unresolved stack offset")
            size = self.port.pointer_size()
            offset = slot.stack_offset + (stack_return_size(self.port) if is_tail_call else 0)
            if offset + (slot.size or size) > 1 << (size * 8):
                return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "stack offset out of range")
            return resolver.resolve_argument_slot(
                offset, call_ea, slot.size or size, allow_padding=not slot.size
            )
        return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE)


def _default_port() -> "IdaPort":
    from idanalysister.adapters.ida_port_impl import IdaPortImpl

    return IdaPortImpl()
