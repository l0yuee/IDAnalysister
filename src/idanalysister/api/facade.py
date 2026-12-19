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
from typing import TYPE_CHECKING

from idanalysister.api.batch import BatchJob, BatchProgress, BatchTarget, requests
from idanalysister.api.results import ArgumentResult, ArgumentTrackingResult, BatchReport, CallSiteResult, ExtractionReport
from idanalysister.api.revision import RevisionGuard
from idanalysister.conventions import inference
from idanalysister.conventions.base import ArgSlot, CallingConvention, EntrySlot, SlotKind, validate_entry_slots
from idanalysister.conventions.templates import by_name
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.engine_backward import BackwardResolver
from idanalysister.core.evidence import TraceRecorder, describe
from idanalysister.core.insn_cache import InstructionCache
from idanalysister.core.insn_model import Instruction, OperandKind
from idanalysister.core.tracking import TrackingHistory
from idanalysister.core.values import Unknown, ValueLattice, unknown
from idanalysister.errors import ConventionError
from idanalysister.interproc import queries
from idanalysister.interproc.models import FunctionSpec, FunctionSummary
from idanalysister.interproc.origins import OriginResult
from idanalysister.locators.base import LocatorRegistry, default_registry
from idanalysister.logging_ import get_logger
from idanalysister.postproc.base import PostProcessorChain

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


class ParamExtractor:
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
    ):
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
        self.max_steps = max_steps
        self.cache = InstructionCache(self.port, max_entries=cache_size)
        self._guard = RevisionGuard(self.port, self.cache, enabled=auto_invalidate)
        self.resolver = BackwardResolver(self.port, self.cache, self.registry, max_steps, max_blocks)
        self.use_hexrays_fallback = use_hexrays_fallback
        self._hexrays = None
        if use_hexrays_fallback:
            from idanalysister.adapters.hexrays_backend import HexraysBackend, available

            self._hexrays = HexraysBackend() if available() else None
            if self._hexrays is None:
                _logger.info("use_hexrays_fallback requested but Hex-Rays is unavailable; raw engine only")

    def _sync_database(self):
        return self._guard.sync(), self.registry.generation

    def close(self) -> None:
        """Detach this session's observers. Safe to call repeatedly."""
        self._guard.close()

    def __enter__(self) -> ParamExtractor:
        self._sync_database()
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def start_batch(
        self, targets: Iterable[int | BatchTarget], convention: CallingConvention | None = None,
        num_args: int | None = None, arg_types: dict[int, ArgTypeSpec] | None = None, *, trace: bool = False,
    ) -> BatchJob:
        """Create a resumable job. No target is analyzed until step() or run()."""
        return BatchJob(self, requests(targets, convention, num_args, arg_types), trace=trace)

    def extract_batch(
        self, targets: Iterable[int | BatchTarget], convention: CallingConvention | None = None,
        num_args: int | None = None, arg_types: dict[int, ArgTypeSpec] | None = None, *,
        trace: bool = False, cancel: Callable[[], bool] | None = None,
        on_progress: Callable[[BatchProgress], None] | None = None,
    ) -> BatchReport:
        """Analyze targets in order, isolating each target's preparation failures."""
        job = self.start_batch(targets, convention, num_args, arg_types, trace=trace)
        return job.run(cancel=cancel, on_progress=on_progress)

    # -- 3.1: call-site argument extraction ------------------------------------------
    def extract_calls(
        self,
        func_ea: int,
        convention: CallingConvention | None = None,
        num_args: int | None = None,
        arg_types: "dict[int, ArgTypeSpec] | None" = None,
        *,
        trace: bool = False,
        cancel: Callable[[], bool] | None = None,
        on_progress: Callable[[BatchProgress], None] | None = None,
    ) -> ExtractionReport:
        """Analyze IDA's known references, optionally recording evidence per argument."""
        _check_ea("func_ea", func_ea)
        target = BatchTarget(func_ea, convention, num_args, arg_types)
        job = BatchJob(self, (target,), trace=trace, strict=True)
        result = job.run(cancel=cancel, on_progress=on_progress)
        return result.reports[0] if result.reports else ExtractionReport(func_ea, (), cancelled=True)

    def extract_call(
        self,
        call_ea: int,
        func_ea: int | None = None,
        convention: CallingConvention | None = None,
        num_args: int | None = None,
        arg_types: "dict[int, ArgTypeSpec] | None" = None,
        *,
        trace: bool = False,
    ) -> CallSiteResult:
        """Analyze one call or tail jump without enumerating other callers.

        Direct code operands identify the target. For indirect transfers,
        pass the assumed callee as `func_ea`. Invalid call sites, conflicting
        targets and missing indirect targets raise `ValueError`. Argument
        resolution failures still return `Unknown` values.
        """
        _check_ea("call_ea", call_ea)
        self._sync_database()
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
            if func_ea is not None and direct != func_ea:
                raise ValueError(f"func_ea conflicts with direct target {direct:#x}")
            func_ea = direct
        elif func_ea is None:
            raise ValueError("func_ea is required for an indirect call or jump")
        if not call.is_call:
            owner = self.port.get_func_start(func_ea)
            if call_ea == func_ea or self.port.get_func_start(call_ea) == func_ea or owner not in (None, func_ea):
                raise ValueError("a tail jump must target another function's entry")
        plan = self._prepare_call(func_ea, convention, num_args, arg_types, trace)
        return self._extract_one_call_safe(call_ea, func_ea, plan, call, explicit_target=direct is None)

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
        self, func_ea: int, convention: CallingConvention | None = None, num_args: int | None = None,
    ) -> tuple[EntrySlot | None, ...]:
        """Callee-entry slots, indexed by argument. None denotes an ambiguous slot."""
        _check_ea("func_ea", func_ea)
        self._sync_database()
        resolved, count = self._resolve_convention(func_ea, convention, num_args)
        try:
            return self._entry_slots(resolved, count)
        except ConventionError:
            raise
        except Exception as exc:
            raise ConventionError("failed to determine the entry layout") from exc

    def resolve_argument_at(
        self,
        func_ea: int,
        arg_index: int,
        target_ea: int,
        convention: CallingConvention | None = None,
        num_args: int | None = None,
    ) -> ValueLattice:
        """Value in the argument's entry location immediately before target_ea."""
        return self._forward(func_ea, arg_index, target_ea, convention, num_args, None).value

    def track_argument(
        self, func_ea: int, arg_index: int, target_ea: int,
        convention: CallingConvention | None = None, num_args: int | None = None,
    ) -> ArgumentTrackingResult:
        """Track the argument's identity across registers and stack locations."""
        if type(arg_index) is not int or not 0 <= arg_index < 1 << 53:
            raise ValueError("arg_index must be a non-negative JSON-safe integer")
        return self._forward(func_ea, arg_index, target_ea, convention, num_args, TrackingHistory(arg_index))

    def _forward(
        self, func_ea: int, arg_index: int, target_ea: int, convention: CallingConvention | None,
        num_args: int | None, history: TrackingHistory | None,
    ) -> ArgumentTrackingResult:
        from idanalysister.core.engine_forward import STEPS_PER_BACKWARD_STEP, ForwardSymbolicEngine

        _check_ea("func_ea", func_ea)
        _check_ea("target_ea", target_ea)
        self._sync_database()
        resolved, count = self._resolve_convention(func_ea, convention, num_args)
        entry = None

        def failed(value: Unknown) -> ArgumentTrackingResult:
            return ArgumentTrackingResult(func_ea, arg_index, target_ea, entry, value, failure=value)

        if type(arg_index) is not int or not 0 <= arg_index < count:
            return failed(unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "argument index out of range"))
        try:
            entries = self._entry_slots(resolved, count)
            entry = entries[arg_index]
        except ConventionError:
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
        self, func_ea: int, convention: CallingConvention | None = None, num_args: int | None = None, *,
        return_size: int | None = None, signatures: Mapping[int, FunctionSpec] | None = None,
    ) -> FunctionSummary:
        """Report local input, forwarding, write and return relationships."""
        return queries.summarize(self, func_ea, convention, num_args, return_size, signatures)

    def trace_origin(
        self, call_ea: int, arg_index: int, max_depth: int = 3, *,
        convention: CallingConvention | None = None, num_args: int | None = None,
        signatures: Mapping[int, FunctionSpec] | None = None, max_paths: int = 64,
        caller_chain: Sequence[int] | None = None, max_functions: int = 128,
    ) -> OriginResult:
        """Trace one argument through direct callers and bound return values."""
        if arg_index is None:
            raise ValueError("arg_index must be an integer")
        return queries.origin(self, call_ea, arg_index, max_depth, convention, num_args, None,
                              signatures, max_paths, caller_chain, max_functions)

    def trace_return(
        self, call_ea: int, max_depth: int = 3, *,
        convention: CallingConvention | None = None, num_args: int | None = None,
        return_size: int | None = None, signatures: Mapping[int, FunctionSpec] | None = None,
        max_paths: int = 64, caller_chain: Sequence[int] | None = None, max_functions: int = 128,
    ) -> OriginResult:
        """Resolve a scalar return under the bindings of this particular call."""
        return queries.origin(self, call_ea, None, max_depth, convention, num_args, return_size,
                              signatures, max_paths, caller_chain, max_functions)

    # -- internals ------------------------------------------------------------------------
    def _transfer_at(self, ea: int) -> Instruction | None:
        try:
            return self.cache.get(ea)
        except Exception:
            _logger.exception("Failed to decode transfer at %#x", ea)
            return None

    @staticmethod
    def _matches_reference(call: Instruction | None, target: int) -> bool:
        # A user-added xref or one awaiting reanalysis after a patch
        # cannot override the destination encoded by a direct transfer.
        if call is None:
            return True  # retain undecodable references for diagnostics
        return (call.is_call or call.mnem == "jmp") and _direct_target(call) in (None, target)

    def _prepare_call(
        self,
        func_ea: int,
        convention: CallingConvention | None,
        num_args: int | None,
        arg_types: dict[int, ArgTypeSpec] | None,
        trace: bool,
    ) -> _CallPlan:
        if type(trace) is not bool:
            raise ValueError("trace must be a boolean")
        resolved, count = self._resolve_convention(func_ea, convention, num_args)
        origin = None
        if trace:
            if convention is not None:
                origin = "explicit"
            elif isinstance(resolved, inference.PrototypeConvention):
                origin = "prototype"
            else:
                origin = "platform"
        return _CallPlan(resolved, count, self._argument_slots(resolved, count), arg_types, origin)

    def _resolve_convention(
        self, func_ea: int, convention: CallingConvention | None, num_args: int | None
    ) -> tuple[CallingConvention, int]:
        if num_args is not None and (type(num_args) is not int or num_args < 0):
            raise ConventionError("num_args must be a non-negative integer")
        if convention is None:
            inferred = inference.infer(func_ea, self.port)
            if inferred is not None and num_args and not inferred.arg_count:
                # The caller knows of arguments the prototype doesn't have
                # (`int f()`), so the prototype can't say where they are.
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
            if len(slots) != num_args or any(slot.index != i for i, slot in enumerate(slots)):
                raise ConventionError("expected one ordered slot per argument")
            return slots
        except ConventionError:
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
        if plan.slots is not None:
            try:
                return self._extract_one_call(call_ea, func_ea, plan, call, explicit_target)
            except Exception:
                _logger.exception("Failed to extract arguments at call site %#x", call_ea)
                detail = "call-site extraction failed"
        failure = unknown(UnknownReason.INTERNAL_ERROR, detail=detail)
        trace = None
        if plan.trace_origin:
            recorder = self._new_recorder()
            recorder.fail(detail, call_ea)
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
            rec.record("error", call_ea, "could not decode transfer instruction")
        elif _direct_target(call) is None:
            rec.record("indirect_target", call_ea, "explicit" if explicit_target else "xref", address=func_ea)
            rec.assume("explicit_indirect_target" if explicit_target else "indirect_xref_target", call_ea)
        if slot.kind is SlotKind.REGISTER:
            location = f"register {slot.reg}"
        elif slot.kind is SlotKind.STACK_PUSH:
            location = f"push position {slot.stack_push_position}"
        else:
            location = f"stack offset {slot.stack_offset}"
        rec.record("slot", call_ea, f"arg{slot.index}: {location}", width=slot.size)
        if call and not call.is_call and slot.kind is not SlotKind.REGISTER:
            rec.record("tail_call", call_ea, "skip return address", width=self.port.pointer_size())
        return rec

    def _try_hexrays(self, call_ea: int, num_args: int) -> tuple[dict[int, ValueLattice], str]:
        """A secondary backend failure must not discard the primary answers."""
        if self._hexrays is None:
            return {}, "unavailable"
        try:
            values = self._hexrays.resolve_call_args(call_ea, num_args)
            if values is None:
                return {}, "no result"
            if not isinstance(values, dict):
                return {}, "invalid backend result"
            return values, "no result"
        except Exception:
            _logger.exception("Hex-Rays fallback failed at %#x", call_ea)
            return {}, "backend failure"

    def _postprocess(
        self, raw: ValueLattice, chain: PostProcessorChain, recorder: TraceRecorder | None
    ) -> ValueLattice:
        # Existing extensions can override run(value, port). Never retry them
        # with a different signature, since processing can have side effects.
        try:
            if recorder and getattr(type(chain), "run", None) is PostProcessorChain.run:
                return chain.run(raw, self.port, recorder=recorder)
            result = chain.run(raw, self.port)
            if not isinstance(result, ValueLattice):
                raise TypeError("expected ValueLattice from post-processing")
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
        # Resolved lazily: decompiling a function is expensive, so it only
        # happens if the raw walk actually left an argument unresolved.
        hexrays_args = None
        hexrays_status = ""
        arguments = []
        assert plan.slots is not None
        for slot in plan.slots:
            recorder = None
            if plan.trace_origin:
                recorder = self._trace_slot(call_ea, func_ea, call, plan, slot, explicit_target)
            try:
                if recorder is None:
                    raw = self._resolve_slot(call_ea, slot, is_tail_call)
                else:
                    raw = self.resolver.trace_resolution(
                        recorder, lambda slot=slot: self._resolve_slot(call_ea, slot, is_tail_call)
                    )
                if not isinstance(raw, ValueLattice):
                    raise TypeError("expected ValueLattice from slot resolution")
            except Exception:
                _logger.exception("Failed to resolve argument %d at %#x", slot.index, call_ea)
                raw = unknown(UnknownReason.INTERNAL_ERROR, detail="slot resolution failed")
                if recorder:
                    recorder.fail(raw.detail, call_ea)
            source = "raw"
            if not raw.is_known and self.use_hexrays_fallback:
                if hexrays_args is None:
                    with self._guard.decompiling(func_ea):
                        hexrays_args, hexrays_status = self._try_hexrays(call_ea, plan.num_args)
                fallback_value = hexrays_args.get(slot.index)
                status = hexrays_status
                if fallback_value is not None and not isinstance(fallback_value, ValueLattice):
                    status = "invalid backend result"
                    fallback_value = None
                if recorder:
                    if fallback_value is not None:
                        status = describe(fallback_value)
                    recorder.record("hexrays_fallback", call_ea, f"{describe(raw)} -> {status}")
                if fallback_value is not None and fallback_value.is_known:
                    raw = fallback_value
                    source = "hexrays_fallback"
            spec = plan.arg_types.get(slot.index) if plan.arg_types else None
            processed = self._postprocess(raw, spec.postprocessors, recorder) if spec is not None else raw
            arguments.append(
                ArgumentResult(
                    index=slot.index,
                    raw_value=raw,
                    processed_value=processed,
                    source=source,
                    trace=recorder.finish() if recorder else None,
                    **plan.metadata(slot.index),
                )
            )
        return CallSiteResult(call_ea, func_ea, tuple(arguments), caller_ea=self._caller(call_ea))

    def _resolve_slot(self, call_ea: int, slot: ArgSlot, is_tail_call: bool | None) -> ValueLattice:
        # A slot describes the stack as `call` finds it. `jmp target` runs
        # with the return address already in place — on top, below the
        # first stack argument — so everything is one slot further up.
        if slot.kind is SlotKind.REGISTER:
            if slot.reg is None:
                return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, detail="unresolved register name")
            return self.resolver.resolve_register(slot.reg, call_ea, slot.size or 0)
        if is_tail_call is None:
            return unknown(UnknownReason.ADAPTER_ERROR, detail="cannot determine stack layout without call opcode")
        if slot.kind is SlotKind.STACK_PUSH:
            if slot.stack_push_position is None or slot.stack_push_position < 0:
                return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, detail="unresolved push position")
            return self.resolver.resolve_pushed_argument(slot.stack_push_position + is_tail_call, call_ea, slot.size)
        if slot.kind is SlotKind.STACK_OFFSET:
            if slot.stack_offset is None:
                return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, detail="unresolved stack offset")
            size = self.port.pointer_size()
            offset = slot.stack_offset + (size if is_tail_call else 0)
            return self.resolver.resolve_argument_slot(
                offset, call_ea, slot.size or size, allow_padding=not slot.size
            )
        return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE)


def _default_port() -> "IdaPort":
    from idanalysister.adapters.ida_port_impl import IdaPortImpl

    return IdaPortImpl()
