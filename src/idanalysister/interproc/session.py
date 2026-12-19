"""One bounded query. Only context-free layouts and summaries are memoized."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING

from idanalysister.conventions.base import ArgSlot, EntrySlot, SlotKind, validate_entry_slots
from idanalysister.conventions.inference import PrototypeConvention
from idanalysister.conventions.templates import (
    BUILTIN_TEMPLATES, MS_X64, RegisterThenStackConvention, validate_architecture,
)
from idanalysister.core.architecture import architecture_name, stack_return_size
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.engine_forward import STEPS_PER_BACKWARD_STEP
from idanalysister.core.values import Unknown, unknown
from idanalysister.errors import ConventionError
from idanalysister.interproc.models import FunctionSpec, FunctionSummary, ValueRelation
from idanalysister.interproc.transport import valid_specials
from idanalysister.logging_ import get_logger

if TYPE_CHECKING:
    from idanalysister.adapters.ida_port import IdaPort
    from idanalysister.api.facade import ParamExtractor

_logger = get_logger("interproc.session")


@dataclass(frozen=True)
class Layout:
    entries: tuple[EntrySlot | None, ...]
    slots: tuple[ArgSlot, ...]
    return_size: int
    failure: Unknown | None = None
    return_supported: bool = True
    convention_name: str | None = None
    returns_void: bool = False
    stack_complete: bool = False
    has_home_space: bool = False


def _caller_range(slot: ArgSlot, port: IdaPort) -> EntrySlot | None:
    """Translate a caller location into the coordinate system of the overlap validator."""
    if not isinstance(slot, ArgSlot) or type(slot.index) is not int:
        raise ConventionError("invalid argument slot")
    if slot.floating or slot.kind is SlotKind.COMPOSITE:
        return None
    word = port.pointer_size()
    size = word if slot.size is None else slot.size
    if type(size) is not int or size not in (1, 2, 4, 8):
        return None
    if slot.kind is SlotKind.REGISTER:
        if type(slot.reg) is not int or not 0 <= slot.reg < 1 << 32 or size > word:
            return None
        if slot.size is None:
            view = port.register_view(slot.reg)
            if view is not None:
                size = view.bit_size // 8
        return EntrySlot(slot.index, slot.reg, None, size)
    if slot.kind in (SlotKind.STACK_PUSH, SlotKind.STACK_OFFSET):
        push = slot.kind is SlotKind.STACK_PUSH
        if push and architecture_name(port) == "aarch64":
            return None
        position = slot.stack_push_position if push else slot.stack_offset
        if type(position) is int and position >= 0:
            offset = stack_return_size(port) + position * (word if push else 1)
            if offset + size <= 1 << (word * 8):
                return EntrySlot(slot.index, None, offset, size)
    return None


def failed_summary(ea: int, failure: Unknown, size: int) -> FunctionSummary:
    return FunctionSummary(ea, (), (), ValueRelation(failure, size), unknown_effects=True, failure=failure)


class AnalysisSession:
    """Scope function-level facts to one signature set, database and registry revision."""

    def __init__(
        self,
        extractor: ParamExtractor,
        signatures: Mapping[int, FunctionSpec],
        *,
        max_functions: int,
        hint: tuple[int, int] | None = None,
    ):
        self.extractor = extractor
        self._specs = signatures
        self._hint = hint
        self._word = extractor.port.pointer_size()
        if type(self._word) is not int or self._word not in (4, 8):
            raise ValueError("expected a 32-bit or 64-bit database")
        self._layouts: dict[int, Layout] = {}
        self._summaries: dict[int, FunctionSummary] = {}
        self._xrefs: dict[int, tuple[int, ...]] = {}
        self._max_functions = max_functions
        self.max_arguments = min(extractor.max_arguments, 256)
        self.max_instructions = min(extractor.max_steps * STEPS_PER_BACKWARD_STEP, 20000)

    def callers(self, func_ea: int) -> tuple[int, ...]:
        if func_ea not in self._xrefs:
            refs = self.extractor.cache.code_refs_to(func_ea)
            # Keep a sentinel over the traversal's upper limit so a huge
            # list of references cannot appear complete after truncation.
            if len(refs) > 65536:
                ordered = tuple(refs[:65537])
            elif all(type(ea) is int for ea in refs):
                ordered = tuple(sorted(set(refs)))
            else:
                ordered = tuple(refs)
            self._xrefs[func_ea] = ordered
        return self._xrefs[func_ea]

    def _layout(self, ea: int) -> Layout:
        ex = self.extractor
        spec = self._specs.get(ea, FunctionSpec())
        specified = spec.num_args is not None and spec.return_size is not None and spec.convention is not None
        if isinstance(spec.convention, PrototypeConvention):
            proto = spec.convention.prototype
        else:
            proto = None if specified else ex.port.get_prototype(ea)
        width = spec.return_size
        returns_void = width == 0
        if width is None and proto is not None and not proto.guessed:
            returns_void = proto.returns_void
            width = 0 if returns_void else proto.return_size
        if width is None:
            width = self._word
        supported = type(width) is int and width in (1, 2, 4, 8) and width <= self._word
        width = width if supported else self._word
        convention = spec.convention
        count = spec.num_args if spec.num_args is not None or proto is None else proto.arg_count
        # A query for argument i supplies a lower bound for the initial
        # destination only. Never extend that bound to arbitrary callers.
        hinted = count is None and self._hint is not None and self._hint[0] == ea and proto is None
        if hinted:
            count = self._hint[1] + 1
        if convention is None and proto is not None and (proto.arg_count or not count):
            convention = PrototypeConvention(proto)
        if count is None:
            return Layout(
                (),
                (),
                width,
                unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "no argument count or usable prototype"),
                supported,
            )
        limits = (count, convention.arg_count) if isinstance(convention, PrototypeConvention) else (count,)
        if any(type(n) is not int or n < 0 or n > self.max_arguments for n in limits):
            return Layout(
                (),
                (),
                width,
                unknown(UnknownReason.BUDGET_EXCEEDED, "function signature exceeds argument limit"),
                supported,
            )
        try:
            if convention is None:
                convention = ex._default_convention(ea, count)
            if isinstance(convention, RegisterThenStackConvention) and convention.stack_arg_size != self._word:
                raise ConventionError("convention does not match the database word size")
            if isinstance(convention, RegisterThenStackConvention):
                validate_architecture(convention.name, ex.port)
            # A requested prefix may overlap a later parameter in the declaration.
            total = max(limits)
            raw = ex._argument_slots(convention, total)
            if raw is None:
                raise ConventionError("unknown slots")
            ranges = validate_entry_slots(
                [_caller_range(s, ex.port) for s in raw], total, ex.port, slots=raw, caller=True
            )
            entries = ex._entry_slots(convention, count)
            # Extension display names cannot grant register preservation
            # or caller-cleanup guarantees.
            name = next((k for k, template in BUILTIN_TEMPLATES.items() if convention is template), None)
            has_home_space = convention is MS_X64
            # A prefix suffices to observe a requested argument. It does
            # not bound what the callee could overwrite on the stack.
            complete = not hinted and all(ranges)
            if isinstance(convention, PrototypeConvention):
                complete = complete and not convention.prototype.is_variadic and count >= convention.arg_count
                template = convention._template(ex.port)
                name = template.name if template is not None else None
                has_home_space = template is MS_X64
                # A recognized ABI can reject a seemingly valid caller
                # offset, e.g. an MS x64 argument inside the home space.
                if template is not None:
                    for i, entry in enumerate(entries):
                        if entry is None:
                            ranges[i] = None
                            complete = False
                else:
                    complete = False
            elif proto is not None and spec.num_args is None:
                complete = complete and not proto.is_variadic
            # A split or floating input has no ordinary scalar entry seed.
            # Preserve only independently validated physical locations.
            specials = valid_specials(ex.port, raw, ranges)
            slots = tuple(
                s if ranges[i] or i in specials else ArgSlot(i, SlotKind.REGISTER)
                for i, s in enumerate(raw[:count])
            )
            return Layout(
                entries,
                slots,
                width,
                return_supported=supported,
                convention_name=name,
                returns_void=returns_void,
                stack_complete=complete,
                has_home_space=has_home_space and architecture_name(ex.port) == "x86_64",
            )
        except ConventionError:
            return Layout(
                (),
                (),
                width,
                unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "invalid or missing calling convention"),
                supported,
            )

    def layout(self, ea: int) -> Layout:
        if ea not in self._layouts:
            # Callees need a layout even when no step enters their body.
            if len(self._layouts) >= 4096:
                return Layout((), (), self._word, unknown(UnknownReason.BUDGET_EXCEEDED, "layout limit"), False)
            try:
                self._layouts[ea] = self._layout(ea)
            except Exception:
                _logger.exception("Cannot obtain the layout of %#x", ea)
                self._layouts[ea] = Layout(
                    (), (), self._word, unknown(UnknownReason.ADAPTER_ERROR, "layout lookup failed"), False
                )
        return self._layouts[ea]

    def _analyze(self, func_ea: int) -> FunctionSummary:
        from idanalysister.interproc.summary import analyze

        return analyze(self, func_ea)

    def summary(self, func_ea: int) -> FunctionSummary:
        if func_ea in self._summaries:
            return self._summaries[func_ea]
        if len(self._summaries) >= self._max_functions:
            return failed_summary(
                func_ea, unknown(UnknownReason.BUDGET_EXCEEDED, "summary function limit"), self._word
            )
        try:
            if self.extractor.port.get_func_start(func_ea) != func_ea:
                result = failed_summary(
                    func_ea,
                    unknown(UnknownReason.NO_DEFINITION_FOUND, "not a recognized function entry"),
                    self._word,
                )
            else:
                result = self._analyze(func_ea)
        except Exception:
            _logger.exception("Failed to summarize %#x", func_ea)
            result = failed_summary(
                func_ea, unknown(UnknownReason.INTERNAL_ERROR, "function analysis failed"), self._word
            )
        self._summaries[func_ea] = result
        return result
