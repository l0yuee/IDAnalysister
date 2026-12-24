"""Concrete `IdaPort` backed by IDA's public `ida_*` Python modules.

The separate UI layer deals with IDA windows. Failed database reads are
logged and yield the documented fallback. Incorrect thread use raises
`WrongThreadError` so that it cannot look like an empty set of results.
"""

from __future__ import annotations

import difflib
import functools
from dataclasses import replace
from typing import Callable, TypeVar

from idanalysister.adapters import aarch64, ida_sdk
from idanalysister.adapters.ida_operand_decode import (
    address_size,
    direct_operand_index,
    has_vector_index,
    memory_operand_addressing,
    rex_bits,
    sign_extend,
    undecorated,
    unsigned_of_width,
)
from idanalysister.adapters.ida_port import IdaPort
from idanalysister.adapters.x86_implicit import (
    ACCUMULATOR_EXTENSIONS,
    allocates_stack,
    enters_kernel,
    has_unsized_store,
    implicit_register_writes,
    is_no_op,
    is_repeated,
    lowers_first_operand,
    popped_before_addressing,
    store_size,
    writes_unflagged_operand,
)
from idanalysister.core.ida_types import ArgLocation, ArgPart, BasicBlockInfo, FunctionPrototype, RegisterView
from idanalysister.core.insn_model import Instruction, Operand, OperandKind
from idanalysister.core.x86_model import X86Instruction, X86Operand, only_pushes_its_address
from idanalysister.errors import WrongThreadError
from idanalysister.logging_ import get_logger

_logger = get_logger("adapters.ida_port_impl")

_T = TypeVar("_T")

#: Segment-override register names relevant to argument passing (TLS access).
#: Anything else (cs/ds/ss/es) is the processor's default and not surfaced as
#: an explicit `segment_name` on the operand.
_TLS_SEGMENT_NAMES = ("fs", "gs")

#: 32- and 64-bit names of the registers `adapters.x86_implicit` refers to by
#: their width-independent ones.
_REGISTER_PREFIX = {4: "e", 8: "r"}

_CC_NAME_BY_CONST: dict[int, str] | None = None


def _safe(default: _T | Callable[[], _T] = None) -> Callable:
    """Log SDK read failures and use the fallback, except for thread errors."""

    def decorator(fn: Callable[..., _T]) -> Callable[..., _T]:
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            try:
                return fn(*args, **kwargs)
            except WrongThreadError:
                raise
            except Exception as exc:
                _check_thread(exc)
                _logger.exception("IDA adapter call failed: %s", fn.__qualname__)
                return default() if callable(default) else default

        return wrapper

    return decorator


def _empty_tuple() -> tuple:
    return ()


def _check_thread(exc: Exception) -> None:
    """Every IDA function fails on any thread but the main one. Treating
    that like one failed lookup would give a report without call sites."""
    if isinstance(exc, RuntimeError) and "main thread" in str(exc).lower():
        raise WrongThreadError(_THREAD_MESSAGE) from exc


_THREAD_MESSAGE = "IDA can only be used from its main thread. Wrap the call in ida_kernwin.execute_sync(...)"


#: How far into a function to look for a register argument being read.
_ENTRY_SCAN_INSTRUCTIONS = 40


class IdaPortImpl(IdaPort):
    """`IdaPort` implementation for use inside a running IDA / `idalib`
    session with a loaded database."""

    def __init__(self) -> None:
        # (reg, size) -> RegisterView | None. Register layout is fixed for
        # the lifetime of a database, and `register_view` is consulted for
        # every operand of every decoded instruction.
        self._register_views: dict[tuple[int, int], RegisterView | None] = {}
        self._call_clobbered: frozenset[int] | None = None
        self._implicit_writes: dict[tuple, tuple[int, ...]] = {}
        self._segment_names: dict[int, str] | None = None
        self._import_names: dict[int, str] | None = None
        self._architecture: str | None = None
        # target of a call -> register it returns its return address in
        self._address_thunks: dict[int, int | None] = {}
        self._arm_registers: dict[str, int] | None = None

    def ensure_main_thread(self) -> None:
        """Check before a cache hit can bypass the SDK's own thread checks."""
        try:
            import ida_pro
        except ImportError:
            return
        check = getattr(ida_pro, "is_main_thread", None)
        if check is not None and not check():
            raise WrongThreadError(_THREAD_MESSAGE)

    @_safe(default="unknown")
    def architecture(self) -> str:
        if self._architecture is None:
            import ida_ida

            processor = ida_ida.inf_get_procname().lower()
            if processor == "metapc":
                self._architecture = "x86_64" if ida_ida.inf_is_64bit() and not ida_sdk.only_32_bit_code() else "x86"
            elif processor in ("arm", "aarch64") and ida_ida.inf_is_64bit() and not ida_ida.inf_is_be():
                self._architecture = "aarch64"
            else:
                self._architecture = "unknown"
        return self._architecture

    def _arm_gpr(self) -> dict[str, int]:
        if self._arm_registers is None:
            import ida_idp

            self._arm_registers = aarch64.registers(ida_idp.str2reg)
        return self._arm_registers

    @_safe(default=None)
    def database_revision(self) -> int | None:
        import ida_ida

        return ida_ida.inf_get_database_change_count()

    def watch_database(self, notify: Callable[..., None]) -> Callable[[], None]:
        from idanalysister.adapters.idb_events import subscribe

        return subscribe(notify)

    def clear_cached_metadata(self) -> None:
        self._register_views.clear()
        self._call_clobbered = None
        self._implicit_writes.clear()
        self._segment_names = None
        self._import_names = None
        self._architecture = self._arm_registers = None
        self._address_thunks.clear()

    # -- instruction decoding -------------------------------------------------
    @_safe(default=None)
    def decode_at(self, ea: int) -> Instruction | None:
        insn = self._raw_instruction(ea)
        return None if insn is None else self._convert_instruction(insn)

    @staticmethod
    def _raw_instruction(ea: int):
        import ida_ua

        insn = ida_ua.insn_t()
        return insn if ida_ua.decode_insn(insn, ea) > 0 else None

    @_safe(default=False)
    def is_instruction_head(self, ea: int) -> bool:
        import ida_bytes

        return ida_bytes.is_code(ida_bytes.get_full_flags(ea))

    @_safe(default=None)
    def prev_head(self, ea: int, min_ea: int) -> int | None:
        import ida_bytes
        import ida_idaapi

        prev_ea = ida_bytes.prev_head(ea, min_ea)
        if prev_ea == ida_idaapi.BADADDR:
            return None
        return prev_ea

    # -- cross references -------------------------------------------------------
    @_safe(default=_empty_tuple)
    def code_refs_to(self, ea: int) -> tuple[int, ...]:
        import idautils
        import ida_xref

        # fl_CN/fl_CF: ordinary `call` instructions. fl_JN/fl_JF: a `jmp`
        # straight to the function's entry point from outside it — the
        # standard compiler pattern for a tail call (the last statement in
        # a function calling another is folded from `call X; ret` into
        # `jmp X`) or a thunk/import stub whose entire body is one jump.
        # Both are genuine call sites: the caller's own function set up
        # the arguments identically either way, so omitting jump-type
        # xrefs here would silently under-report call sites relative to
        # what IDA's own xref graph (and UI) already knows about.
        # A jump from *inside* the function back to its own start is the
        # exception: that is a loop whose head is the entry point.
        refs = []
        for xref in idautils.XrefsTo(ea, 0):
            if xref.type in (ida_xref.fl_CN, ida_xref.fl_CF):
                refs.append(xref.frm)
            elif xref.type in (ida_xref.fl_JN, ida_xref.fl_JF) and self.get_func_start(xref.frm) != ea:
                refs.append(xref.frm)
            elif xref.type == getattr(ida_xref, "dr_R", None) and self.import_name(ea) is not None:
                # A call through a declared import slot can have only a
                # data reference. Ordinary reads and table indices are not
                # evidence for a transfer through this particular slot.
                transfer = self.decode_at(xref.frm)
                if (transfer is not None and (transfer.is_call or transfer.mnem == "jmp")
                        and _absolute_slot(transfer) == ea):
                    refs.append(xref.frm)
        return tuple(sorted(set(refs)))

    @_safe(default=_empty_tuple)
    def stubs_of(self, ea: int) -> tuple[int, ...]:
        import idautils

        # An import has a slot in a table that stubs jump through, so what
        # refers to the function may be that slot.
        sources = {xref.frm for xref in idautils.XrefsTo(ea, 0)}
        slots = [source for source in sources if self.get_func_start(source) is None]
        for slot in slots:
            sources.update(xref.frm for xref in idautils.XrefsTo(slot, 0))
        starts = {self.get_func_start(source) for source in sources} - {None, ea}
        return tuple(sorted(start for start in starts if self._stands_for(start, ea)))

    def _stands_for(self, start: int, ea: int) -> bool:
        """Whether all that the function at `start` does is jump to `ea`.
        IDA marks such functions for imports, not all of the others."""
        # A thunk annotation describes a destination. An adjustor thunk
        # may still change an argument before reaching that destination.
        jump = self.decode_at(start)
        for _ in range(4):
            if jump is None or jump.mnem not in ("endbr32", "endbr64", "nop"):
                break
            jump = self.decode_at(jump.next_ea)
        if jump is None or jump.mnem != "jmp":
            return False
        end = self.get_func_end(start)
        if end is None or jump.next_ea > end:
            return False
        marked = self.thunk_target(start)
        if jump.next_ea != end and marked is None:
            return False
        target = jump.operand(0)
        if target is not None and target.kind is OperandKind.NEAR:
            return target.addr == ea
        slot = _absolute_slot(jump)
        if slot is None:
            return False
        if slot == ea:
            return self.import_name(ea) is not None or (marked is not None and marked[1] == ea)
        # A writable import slot can change independently of the target
        # address reported in IDA's thunk metadata.
        if marked is None or marked[0] != ea or self.import_name(slot) is not None:
            return False
        width = self.pointer_size()
        return self.is_read_only(slot, width) and self.read_int(slot, width) == ea

    # -- names --------------------------------------------------------------------
    @_safe(default=None)
    def address_of_name(self, name: str) -> int | None:
        import ida_idaapi
        import ida_name
        import idautils

        for candidate in (name, "__imp_" + name, "_" + name, "." + name):
            ea = ida_name.get_name_ea(ida_idaapi.BADADDR, candidate)
            if ea != ida_idaapi.BADADDR:
                return ea
        # `_TlsGetValue@4`, and `__imp__TlsGetValue@4` for the slot of the
        # import, through which calls may go directly as well.
        matches = [(other, ea) for ea, other in idautils.Names() if undecorated(other) == name]
        # An import slot and its stub can describe the same function.
        # Different byte counts or calling conventions cannot be conflated.
        if len({other.removeprefix("__imp_") for other, _ in matches}) > 1:
            return None
        return min(matches, key=lambda match: not match[0].startswith("__imp_"))[1] if matches else None

    def name_matches(self, names: set[str]) -> tuple[tuple[int, str], ...]:
        """Return every matching spelling so a caller can distinguish ambiguity from absence."""
        import idautils

        matches = []
        for ea, spelling in idautils.Names():
            base = spelling.removeprefix("__imp_")
            if (spelling in names or base in names or base.removeprefix("_") in names
                    or base.removeprefix(".") in names or undecorated(spelling) in names):
                matches.append((ea, spelling))
        return tuple(matches)

    @_safe(default=_empty_tuple)
    def names_like(self, name: str) -> tuple[str, ...]:
        import idautils

        wanted = name.strip("_").lower()
        names = [other for _ea, other in idautils.Names()]
        found = [other for other in names if wanted and wanted in other.lower()]
        # (Nothing contains a misspelled name.)
        return tuple(sorted(found, key=len)[:5] or difflib.get_close_matches(name, names, 5))

    # -- functions / control flow ------------------------------------------------
    @_safe(default=False)
    def is_read_only(self, addr: int, size: int) -> bool:
        import ida_bytes
        import ida_segment

        if type(addr) is not int or addr < 0 or type(size) is not int or not 0 < size <= 1 << 20:
            return False
        segment = ida_sdk.segment_info(addr)
        perm = ida_sdk.permissions(segment)
        return bool(
            segment is not None and segment.start_ea <= addr and addr + size <= segment.end_ea
            and perm & ida_segment.SEGPERM_READ and not perm & ida_segment.SEGPERM_WRITE
            and all(ida_bytes.is_loaded(ea) for ea in range(addr, addr + size))
        )

    @_safe(default=None)
    def pointer_table_count(self, addr: int) -> int | None:
        import ida_bytes

        flags = ida_bytes.get_full_flags(addr)
        word = self.pointer_size()
        if (
            ida_bytes.get_item_head(addr) != addr or not ida_bytes.is_data(flags)
            or not ida_bytes.is_off0(flags) or ida_bytes.get_data_elsize(addr, flags) != word
        ):
            return None
        size = ida_bytes.get_item_size(addr)
        return size // word if size > 0 and size % word == 0 else None

    @_safe(default=None)
    def import_name(self, slot_ea: int) -> str | None:
        import ida_nalt

        if self._import_names is None:
            names: dict[int, str] = {}
            remaining = 65536

            def collect(ea, name, ordinal):
                nonlocal remaining
                remaining -= 1
                if type(name) is str and name:
                    names[ea] = name[:512]
                elif type(ordinal) is int:
                    names[ea] = f"ordinal {ordinal}"
                return remaining > 0

            for index in range(min(4096, ida_nalt.get_import_module_qty())):
                if remaining <= 0:
                    break
                ida_nalt.enum_import_names(index, collect)
            self._import_names = names
        return self._import_names.get(slot_ea)

    @_safe(default=None)
    def thunk_target(self, func_ea: int) -> tuple[int | None, int | None] | None:
        import ida_funcs
        import ida_idaapi

        if (hasattr(ida_funcs, "calc_thunk_function_target") and hasattr(ida_funcs, "get_func_entry_info")
                and hasattr(ida_funcs, "func_entry_info_t")):
            func = ida_sdk.function_info(func_ea)
            if func is None or func.start_ea != func_ea or not func.get_flags() & ida_funcs.FUNC_THUNK:
                return None
            raw = ida_funcs.calc_thunk_function_target(func)
        else:
            func = ida_funcs.get_func(func_ea)
            if func is None or func.start_ea != func_ea or not func.flags & ida_funcs.FUNC_THUNK:
                return None
            raw = ida_funcs.calc_thunk_func_target(func)
        target, slot = raw if isinstance(raw, (tuple, list)) else (raw, None)

        def valid(ea):
            return ea if type(ea) is int and 0 <= ea < ida_idaapi.BADADDR else None

        return valid(target), valid(slot)

    @_safe(default=None)
    def get_func_start(self, ea: int) -> int | None:
        import ida_funcs

        if hasattr(ida_funcs, "get_func_start"):
            import ida_idaapi

            start = ida_funcs.get_func_start(ea)
            return None if start == ida_idaapi.BADADDR else start
        pfn = ida_funcs.get_func(ea)
        return pfn.start_ea if pfn else None

    @_safe(default=None)
    def get_func_end(self, ea: int) -> int | None:
        pfn = ida_sdk.function_info(ea)
        return pfn.end_ea if pfn else None

    @_safe(default=_empty_tuple)
    def get_flowchart_blocks(self, func_ea: int) -> tuple[BasicBlockInfo, ...]:
        import ida_funcs
        import ida_gdl

        if hasattr(ida_gdl, "qflow_chart_ea_t"):
            start = self.get_func_start(func_ea)
            return () if start is None else self._with_outside_entries(ida_sdk.address_blocks(start), start)
        pfn = ida_funcs.get_func(func_ea)
        if pfn is None:
            return ()
        flowchart = ida_gdl.FlowChart(f=pfn)
        blocks = []
        for block in flowchart:
            succ_starts = tuple(sorted({succ.start_ea for succ in block.succs()}))
            pred_starts = tuple(sorted({pred.start_ea for pred in block.preds()}))
            blocks.append(
                BasicBlockInfo(
                    start_ea=block.start_ea,
                    end_ea=block.end_ea,
                    succ_starts=succ_starts,
                    pred_starts=pred_starts,
                )
            )
        return self._with_outside_entries(tuple(blocks), pfn.start_ea)

    def _with_outside_entries(self, blocks: tuple[BasicBlockInfo, ...], func_ea: int) -> tuple[BasicBlockInfo, ...]:
        """Mark unrepresented calls, shared tails and indirect entries.

        A missing predecessor stops a walk that depends on that edge.
        """
        import ida_idaapi

        lost_jump = any(self._is_unresolved_jump(block) for block in blocks if block.start_ea < block.end_ea)
        starts = {block.start_ea for block in blocks}
        completed = []
        for block in blocks:
            # IDA represents a tail transfer out of the function by an
            # empty exit node. Other callers of its destination cannot
            # supply a path through the function currently being analysed.
            if block.start_ea == func_ea or block.start_ea >= block.end_ea:
                completed.append(block)
                continue
            source = self._outside_entry(block, func_ea, lost_jump)
            # A local call or an address-taking instruction can itself
            # start a block. Do not mistake that reference for a CFG edge.
            if source in starts:
                source = ida_idaapi.BADADDR
            if source is not None and source not in block.pred_starts:
                block = replace(block, pred_starts=tuple(sorted((*block.pred_starts, source))))
            completed.append(block)
        return tuple(completed)

    def _is_unresolved_jump(self, block: BasicBlockInfo) -> bool:
        if block.succ_starts:
            return False
        last = self.prev_head(block.end_ea, block.start_ea)
        jump = None if last is None else self.decode_at(last)
        target = None if jump is None or jump.mnem != "jmp" else jump.operand(0)
        return target is not None and target.kind not in (OperandKind.NEAR, OperandKind.FAR)

    def _outside_entry(self, block: BasicBlockInfo, func_ea: int, lost_jump: bool) -> int | None:
        import ida_idaapi
        import ida_xref

        # "Far" references leave out the flow from the instruction before.
        source = ida_xref.get_first_fcref_to(block.start_ea)
        while source != ida_idaapi.BADADDR:
            if self.get_func_start(source) != func_ea:
                return source
            instr = self.decode_at(source)
            if instr is not None and instr.is_call and not only_pushes_its_address(instr):
                return source
            source = ida_xref.get_next_fcref_to(block.start_ea, source)
        if lost_jump:
            # Its address is stored somewhere: a target for that jump.
            source = ida_xref.get_first_dref_to(block.start_ea)
            return None if source == ida_idaapi.BADADDR else source
        return None

    # -- memory reads -------------------------------------------------------------
    @_safe(default=None)
    def read_int(self, addr: int, size: int, signed: bool = False) -> int | None:
        if size <= 0:
            return None
        raw = self.read_bytes(addr, size)
        if raw is None:
            return None
        return int.from_bytes(raw, byteorder="little", signed=signed)

    @_safe(default=None)
    def read_bytes(self, addr: int, size: int) -> bytes | None:
        import ida_bytes

        out = bytearray()
        for offset in range(size):
            cur = addr + offset
            if not ida_bytes.is_loaded(cur):
                return None
            out.append(ida_bytes.get_byte(cur))
        return bytes(out)

    @_safe(default=None)
    def read_cstring(self, addr: int, max_len: int = 4096) -> str | None:
        import ida_bytes

        raw = bytearray()
        for offset in range(max_len):
            cur = addr + offset
            if not ida_bytes.is_loaded(cur):
                return None
            byte_value = ida_bytes.get_byte(cur)
            if byte_value == 0:
                try:
                    return raw.decode("utf-8")
                except UnicodeDecodeError:
                    return raw.decode("latin-1")
            raw.append(byte_value)
        return None

    @_safe(default=None)
    def read_wstring(self, addr: int, max_len: int = 4096) -> str | None:
        import ida_bytes

        raw = bytearray()
        offset = 0
        while offset < max_len * 2:
            cur = addr + offset
            if not ida_bytes.is_loaded(cur) or not ida_bytes.is_loaded(cur + 1):
                return None
            lo = ida_bytes.get_byte(cur)
            hi = ida_bytes.get_byte(cur + 1)
            if lo == 0 and hi == 0:
                return raw.decode("utf-16-le", errors="replace")
            raw.append(lo)
            raw.append(hi)
            offset += 2
        return None

    # -- calling convention / type info -------------------------------------------
    @_safe(default=None)
    def get_named_type(self, name: str):
        from idanalysister.adapters.ida_decl import named_type

        return named_type(name, self.pointer_size())

    @_safe(default=None)
    def get_prototype(self, func_ea: int) -> FunctionPrototype | None:
        import ida_nalt
        import ida_typeinf

        tif = ida_typeinf.tinfo_t()
        guessed = not ida_nalt.get_tinfo(tif, func_ea)
        if guessed:
            certainty = ida_typeinf.guess_tinfo(tif, func_ea)
            if not certainty:
                return None
            if certainty == ida_typeinf.GUESS_FUNC_TRIVIAL and self._takes_register_arguments(func_ea):
                # This guess counts stack arguments only.
                return None
        if tif.is_funcptr():
            # The type of an import table slot.
            tif = tif.get_pointed_object()
        if not tif.is_func():
            return None

        details = ida_typeinf.func_type_data_t()
        hidden = 0  # arguments in `details` that the source code doesn't show
        indirect_result = False
        aapcs64 = self.architecture() == "aarch64"
        if not tif.get_func_details(details):
            details, hidden = _details_with_result_pointer(tif, aapcs64=aapcs64)
            if details is None:
                # Where its arguments are is beyond IDA, but how many there
                # are isn't. Falling back to a template would give each the
                # value of another one.
                details = ida_typeinf.func_type_data_t()
                if not tif.get_func_details(details, ida_typeinf.GTD_NO_ARGLOCS):
                    return None
                return FunctionPrototype(
                    calling_convention="aapcs64" if aapcs64 else _calling_convention_name(details.get_cc()),
                    arg_locations=(),
                    is_variadic=_is_variadic(details.get_cc()),
                    arg_count=len(details),
                    guessed=guessed,
                    return_size=0,
                )
            indirect_result = True

        if guessed and not len(details):
            # A guess that found no arguments found nothing: it is not
            # evidence that the function takes none.
            return None

        cc_name = "aapcs64" if aapcs64 else _calling_convention_name(details.get_cc())
        locations = []
        for index in range(len(details) - hidden):
            arg = details[index + hidden]
            loc = arg.argloc
            size = arg.type.get_size()
            if size == ida_typeinf.BADSIZE:
                size = None
            floating = arg.type.is_floating()
            if aapcs64 and (arg.type.is_udt() or arg.type.is_array() or size not in (1, 2, 4, 8)
                            or floating and size not in (4, 8)):
                # An HFA/HVA or other aggregate is not a scalar just
                # because its total size is that of a machine word.
                continue
            if loc.is_reg1() and not loc.regoff():
                reg = loc.reg1()
                locations.append(
                    ArgLocation(
                        index=index,
                        is_register=True,
                        reg=reg,
                        reg_name=_reg_name(reg),
                        size=size,
                        floating=floating,
                    )
                )
            elif loc.is_stkoff():
                locations.append(
                    ArgLocation(
                        index=index,
                        is_register=False,
                        stack_offset=loc.stkoff(),
                        size=size,
                        floating=floating,
                    )
                )
            else:
                parts = self._argument_parts(loc, size)
                if parts:
                    locations.append(ArgLocation(index, False, size=size, parts=parts, floating=floating))
                else:
                    _logger.debug("Unsupported location for %s arg %d", hex(func_ea), index)

        if indirect_result:
            width, is_void = 0, False  # a struct, written through that pointer
        else:
            width, is_void = (None, False) if guessed else self._scalar_return_info(details)
        return FunctionPrototype(
            calling_convention=cc_name,
            arg_locations=tuple(locations),
            is_variadic=_is_variadic(details.get_cc()),
            arg_count=len(details) - hidden,
            guessed=guessed,
            return_size=width,
            returns_void=is_void,
        )

    @_safe(default=())
    def _argument_parts(self, loc, size: int | None) -> tuple[ArgPart, ...]:
        """IDA numbers the low register first in a pair. Scattered
        locations encode offsets in bytes, even for a mixed stack layout.
        Keep each SWIG owner alive while reading its borrowed fragments.
        """
        if type(size) is not int or not 2 <= size <= 16:
            return ()
        if loc.is_reg2() and size in (2, 4, 8, 16):
            half = size // 2
            return (ArgPart(0, half, reg=loc.reg1()), ArgPart(half, half, reg=loc.reg2()))
        if not loc.is_scattered():
            return ()
        fragments = loc.scattered()
        if not 2 <= len(fragments) <= 16:
            return ()
        result = []
        for piece in fragments:
            if piece.is_reg1() and not piece.regoff():
                result.append(ArgPart(piece.off, piece.size, reg=piece.reg1()))
            elif piece.is_stkoff():
                result.append(ArgPart(piece.off, piece.size, stack_offset=piece.stkoff()))
            else:
                return ()
        return tuple(result)

    @_safe(default=(0, False))
    def _scalar_return_info(self, details) -> tuple[int, bool]:
        """Only the low part of EAX/RAX. Never treat a void function as an identity."""
        result = details.rettype
        if result.is_void():
            return 0, True
        if not (result.is_integral() or result.is_ptr() or result.is_enum()):
            return 0, False
        if not details.retloc.is_reg1() or details.retloc.regoff():
            return 0, False
        width = result.get_size()
        if width not in (1, 2, 4, 8) or width > self.pointer_size():
            return 0, False
        view = self.register_view(details.retloc.reg1(), width)
        if (
            view is None or view.parent != self.return_value_reg() or view.bit_offset
            or view.bit_size != 8 * width
        ):
            return 0, False
        return width, False

    @_safe(default=None)
    def default_convention(self) -> str | None:
        import ida_ida

        arch = self.architecture()
        if arch == "aarch64":
            return "aapcs64"
        if arch not in ("x86", "x86_64"):
            return None
        if self.pointer_size() != 8:
            return "cdecl"
        return {
            ida_ida.f_PE: "ms_x64",
            ida_ida.f_COFF: "ms_x64",
            ida_ida.f_ELF: "sysv_x64",
            ida_ida.f_MACHO: "sysv_x64",
        }.get(ida_ida.inf_get_filetype())

    # -- stack frame ----------------------------------------------------------------
    @_safe(default=None)
    def get_sp_delta(self, func_ea: int, ea: int) -> int | None:
        import ida_frame
        import ida_funcs

        if hasattr(ida_frame, "get_func_spd"):
            start = self.get_func_start(func_ea)
            return None if start is None else ida_frame.get_func_spd(start, ea)
        pfn = ida_funcs.get_func(func_ea)
        if pfn is None:
            return None
        return ida_frame.get_spd(pfn, ea)

    @_safe(default=None)
    def declared_stack_variable(self, func_ea: int, offset: int) -> tuple[int, int] | None:
        import ida_frame
        import ida_funcs
        import ida_typeinf

        frame = ida_typeinf.tinfo_t()
        if hasattr(frame, "get_function_frame") and hasattr(ida_frame, "frame_off_retaddr_ea"):
            import ida_idaapi

            if not frame.get_function_frame(func_ea):
                return None
            return_address = ida_frame.frame_off_retaddr_ea(func_ea)
            if return_address == ida_idaapi.BADADDR:
                return None
        else:
            pfn = ida_funcs.get_func(func_ea)
            if pfn is None or not frame.get_func_frame(pfn):
                return None
            return_address = ida_frame.frame_off_retaddr(pfn)
        members = ida_typeinf.udt_type_data_t()
        if not frame.get_udt_details(members):
            return None
        # IDA measures frame members from the lowest local; the stack
        # pointer at entry points at the return address.
        for member in members:
            low = member.offset // 8 - return_address
            high = low + member.size // 8
            if low <= offset < high:
                return (low, high) if _is_declared(member.type) and not member.is_special_member() else None
        return None

    # -- address bitness / pointer size ------------------------------------------------
    @_safe(default=8)
    def pointer_size(self) -> int:
        import ida_ida

        if ida_ida.inf_is_64bit():
            return 4 if self.architecture() == "x86" else 8
        if ida_ida.inf_is_32bit_exactly():
            return 4
        return 8

    @_safe(default=False)
    def is_mapped(self, addr: int) -> bool:
        import ida_bytes

        return ida_bytes.is_loaded(addr)

    # -- architectural register roles ------------------------------------------------
    @_safe(default=None)
    def stack_pointer_reg(self) -> int | None:
        if self.architecture() == "aarch64":
            return self.register_by_name("sp")
        return self.register_by_name("rsp" if self.pointer_size() == 8 else "esp")

    @_safe(default=None)
    def frame_pointer_reg(self) -> int | None:
        if self.architecture() == "aarch64":
            return self.register_by_name("fp")
        return self.register_by_name("rbp" if self.pointer_size() == 8 else "ebp")

    @_safe(default=None)
    def register_by_name(self, name: str) -> int | None:
        import ida_idp

        if self.architecture() == "aarch64":
            return self._arm_gpr().get(name.lower())
        reg = ida_idp.str2reg(name)
        return reg if reg >= 0 else None

    @_safe(default=None)
    def register_size_by_name(self, name: str) -> int | None:
        import ida_idp

        if self.architecture() == "aarch64":
            return aarch64.register_size(self._arm_gpr(), name)
        reg = self.register_by_name(name)
        if reg is None:
            return None
        if name.lower().startswith("xmm"):
            return 16
        # Ask for the exact spelling, starting with byte registers: the
        # IDP may give the same name for several sizes of a dedicated AL/AH.
        for width in (1, 2, 4, 8):
            if (ida_idp.get_reg_name(reg, width) or "").lower() == name.lower():
                return width
        return None

    @_safe(default=frozenset)
    def call_clobbered_registers(self) -> frozenset[int]:
        if self._call_clobbered is None:
            if self.architecture() == "aarch64":
                self._call_clobbered = aarch64.volatile(self._arm_gpr())
                return self._call_clobbered
            if self.pointer_size() == 8:
                # Volatile under both the Microsoft x64 and System V AMD64
                # ABIs. rsi/rdi are volatile on System V only, so they need
                # a file type that says it applies; a raw binary doesn't.
                names = ("rax", "rcx", "rdx", "r8", "r9", "r10", "r11")
                if self.default_convention() == "sysv_x64":
                    names += ("rsi", "rdi")
            else:
                # Volatile under cdecl, stdcall, fastcall and thiscall
                # alike; ebx/esi/edi/ebp are callee-saved in all four.
                names = ("eax", "ecx", "edx")
            # Scalar vector results cannot be propagated through an
            # intervening call. A custom ABI may also clobber XMM6+.
            names += tuple(f"xmm{i}" for i in range(32))
            regs = {self.register_by_name(name) for name in names}
            self._call_clobbered = frozenset(r for r in regs if r is not None)
        return self._call_clobbered

    @_safe(default=None)
    def register_view(self, reg: int, size_bytes: int = 0) -> RegisterView | None:
        if (reg, size_bytes) in self._register_views:
            return self._register_views[(reg, size_bytes)]

        if self.architecture() == "aarch64":
            view = aarch64.register_view(self._arm_gpr(), reg, size_bytes)
            self._register_views[(reg, size_bytes)] = view
            return view

        import ida_bitrange
        import ida_idp

        view = None
        # `get_reg_name` needs the width to pick between ax/eax/rax, which
        # all share one register number; an explicit operand size is used
        # when we have one, otherwise the widest name that resolves wins.
        widths = (size_bytes,) if size_bytes else (8, 4, 2, 1)
        for width in widths:
            name = ida_idp.get_reg_name(reg, width)
            if not name:
                continue
            # IDA reports 128 bits for any size requested of XMM. Map
            # YMM/ZMM writes to the same identity and model low lanes
            # explicitly. A scalar write can never define a wider lane.
            vector = name.lower()
            if vector.startswith(("xmm", "ymm", "zmm")) and vector[3:].isdigit():
                parent = self.register_by_name("xmm" + vector[3:])
                lane = size_bytes or {"x": 16, "y": 32, "z": 64}[vector[0]]
                if parent is not None and lane in (1, 2, 4, 8, 16, 32, 64):
                    view = RegisterView(parent, 0, lane * 8, 512, write_defines_parent=lane == 64)
                break
            bitrange = ida_bitrange.bitrange_t()
            parent_name = ida_idp.get_reg_info(name, bitrange)
            if not parent_name:
                # No sub-register relationship known: the register stands
                # alone and the operand size is its full width.
                bits = width * 8
                view = RegisterView(reg, 0, bits, bits, write_defines_parent=True)
                break
            parent = ida_idp.str2reg(parent_name)
            if parent is None or parent < 0:
                break
            parent_bits = self._register_bit_width(parent_name)
            # A bitrange of (0, 0) is IDA's way of saying "the whole
            # register", not "zero bits wide".
            bit_size = bitrange.bitsize() or parent_bits
            bit_offset = bitrange.bitoff()
            whole = bit_offset == 0 and bit_size >= parent_bits
            view = RegisterView(
                parent=parent,
                bit_offset=bit_offset,
                bit_size=bit_size,
                parent_bit_size=parent_bits,
                write_defines_parent=whole or self._write_zero_extends(bit_offset, bit_size, parent_bits),
            )
            break

        self._register_views[(reg, size_bytes)] = view
        return view

    @staticmethod
    def _write_zero_extends(bit_offset: int, bit_size: int, parent_bits: int) -> bool:
        """x86-64's rule: any instruction with a 32-bit destination operand
        zeroes the upper 32 bits of the 64-bit register, so `mov ecx, 5`
        *does* fully define `rcx`. Without this, virtually every x86-64
        argument setup would be reported as a partial write."""
        return bit_offset == 0 and bit_size == 32 and parent_bits == 64

    @_safe(default=32)
    def _register_bit_width(self, name: str) -> int:
        import ida_idp

        reg = ida_idp.str2reg(name)
        if reg is None or reg < 0:
            return self.pointer_size() * 8
        for width in (8, 4, 2, 1):
            if ida_idp.get_reg_name(reg, width) == name:
                return width * 8
        return self.pointer_size() * 8

    @_safe(default=None)
    def return_value_reg(self) -> int | None:
        if self.architecture() == "aarch64":
            return self.register_by_name("x0")
        return self.register_by_name("rax" if self.pointer_size() == 8 else "eax")

    # -- instruction conversion ------------------------------------------------------
    def _convert_instruction(self, insn) -> Instruction:
        import ida_idp
        import ida_ua

        chg_bits = (
            ida_idp.CF_CHG1,
            ida_idp.CF_CHG2,
            ida_idp.CF_CHG3,
            ida_idp.CF_CHG4,
            ida_idp.CF_CHG5,
            ida_idp.CF_CHG6,
            ida_idp.CF_CHG7,
            ida_idp.CF_CHG8,
        )
        use_bits = (
            ida_idp.CF_USE1,
            ida_idp.CF_USE2,
            ida_idp.CF_USE3,
            ida_idp.CF_USE4,
            ida_idp.CF_USE5,
            ida_idp.CF_USE6,
            ida_idp.CF_USE7,
            ida_idp.CF_USE8,
        )
        feature = insn.get_canon_feature()

        mnem = (insn.get_canon_mnem() or "").lower()
        is_x86 = ida_idp.ph_get_id() == ida_idp.PLFM_386
        if not is_x86:
            if self.architecture() == "aarch64":
                return aarch64.convert_instruction(insn, self._arm_gpr())
            raise ValueError("unsupported processor family")
        operands = []
        written = []
        read = []
        for number in range(8):
            op = insn.ops[number]
            if op.type == ida_ua.o_void:
                continue
            operand = self._convert_operand(insn, op, number)
            changed = bool(feature & chg_bits[number])
            if is_x86:
                changed = changed or writes_unflagged_operand(mnem, number)
                operand = self._correct_memory_operand(operand, mnem)
            operands.append(operand)
            written.append(changed)
            read.append(bool(feature & use_bits[number]))
        if is_x86:
            self._complete_operands(mnem, operands, written, read)

        # x86 conditional jumps and `loop` have none of the feature bits, but
        # do have a code address as operand.
        is_control_transfer = bool(feature & (ida_idp.CF_CALL | ida_idp.CF_JUMP | ida_idp.CF_STOP)) or any(
            op.kind in (OperandKind.NEAR, OperandKind.FAR) for op in operands
        )
        repeated = is_x86 and is_repeated(mnem, insn.auxpref)
        call_target = None
        if mnem.startswith("call") and operands and operands[0].kind is OperandKind.NEAR:
            call_target = operands[0].addr
        thunk_reg = None if call_target is None else self._return_address_register(call_target)
        implicit_writes = self._implicit_register_writes(insn, mnem, repeated, operands) if is_x86 else ()
        facts = {}  # that few instructions have
        if thunk_reg is not None:
            facts["call_results"] = ((thunk_reg, insn.ea + insn.size),)
            implicit_writes = tuple(sorted({*implicit_writes, thunk_reg}))
        if is_x86 and enters_kernel(mnem):
            facts["enters_kernel"] = True
        if call_target is not None and self._allocates_stack(call_target):
            facts["moves_stack_pointer"] = True
        local_target = None if call_target is None else self._local_target(insn.ea, call_target)
        if local_target is not None:
            facts["local_call_target"] = local_target
        return (X86Instruction if facts else Instruction)(
            ea=insn.ea,
            mnem=mnem,
            itype=insn.itype,
            size=insn.size,
            operands=tuple(operands),
            operand_written=tuple(written),
            operand_read=tuple(read),
            is_control_transfer=is_control_transfer,
            implicit_reg_writes=implicit_writes,
            is_repeated=repeated or (is_x86 and has_unsized_store(mnem)),
            takes_address=is_x86 and mnem == "lea",
            lowers_destination=is_x86
            and bool(operands)
            and operands[0].kind is OperandKind.REG
            and lowers_first_operand(mnem, operands[-1].kind is OperandKind.IMMEDIATE),
            stack_destination_adjusted=is_x86 and popped_before_addressing(mnem)
            and bool(operands) and operands[0].is_memory and operands[0].reg == self.stack_pointer_reg(),
            **facts,
        )

    def _complete_operands(self, mnem: str, operands: list, written: list, read: list) -> None:
        """Correct what the operands of an x86 instruction say, and add
        those that IDA leaves out."""
        if mnem in ACCUMULATOR_EXTENSIONS:
            to_size, from_size = ACCUMULATOR_EXTENSIONS[mnem]
            accumulator = self.register_by_name(_REGISTER_PREFIX[self.pointer_size()] + "ax")
            source = self.register_by_name("al") if from_size == 1 else accumulator
            operands[:] = [
                Operand(kind=OperandKind.REG, number=0, reg=accumulator, dtype_size=to_size),
                Operand(kind=OperandKind.REG, number=1, reg=source, dtype_size=from_size),
            ]
            written[:], read[:] = [True, False], [False, True]
            return
        if len(operands) != 2 or operands[0].kind is not OperandKind.REG:
            return
        first, second = operands
        if mnem == "lea" and second.address_size == 4:
            # The result is cut off after 32 bits, like that of a 32-bit
            # `lea`, which clears the upper half of the register as well.
            first = operands[0] = replace(first, dtype_size=min(first.dtype_size, 4))
            second = operands[1] = replace(second, address_size=0)
        same = second.kind is OperandKind.REG and first.reg == second.reg
        own_address = second.is_memory and second.reg == first.reg and not second.has_index and second.disp == 0
        if is_no_op(mnem, same, first.dtype_size, self.pointer_size(), own_address):
            written[:] = [False] * len(written)

    @_safe(default=None)
    def _return_address_register(self, target: int) -> int | None:
        """The register in which the function at `target` returns its own
        return address: `mov ebx, [esp]; ret`, which position-independent
        32-bit code calls to learn where it is."""
        if target not in self._address_thunks:
            # Looking through decode_at here recursively probes arbitrary
            # chains of functions that start with another call.
            entry = self._raw_instruction(target)
            result = None
            if entry is not None and (entry.get_canon_mnem() or "").lower() == "mov":
                load = self._convert_instruction(entry)
                dst, src = load.operand(0), load.operand(1)
                sp = self.stack_pointer_reg()
                if (
                    dst is not None and dst.kind is OperandKind.REG and dst.reg not in (None, sp)
                    and src is not None and src.is_memory and sp is not None and src.reg == sp
                    and src.segment_reg is None and src.segment_name is None
                    and src.disp == 0 and not src.has_index
                    and dst.dtype_size == src.dtype_size == self.pointer_size()
                ):
                    after = self._raw_instruction(load.next_ea)
                    if after is not None and (after.get_canon_mnem() or "").lower() in ("ret", "retn"):
                        result = dst.reg
            self._address_thunks[target] = result
        return self._address_thunks[target]

    def _allocates_stack(self, target: int) -> bool:
        import ida_name

        return self.pointer_size() == 4 and allocates_stack(ida_name.get_name(target) or "")

    def _local_target(self, ea: int, target: int) -> int | None:
        func_ea = self.get_func_start(ea)
        return target if func_ea is not None and target != func_ea and self.get_func_start(target) == func_ea else None

    def _takes_register_arguments(self, func_ea: int) -> bool:
        """Whether the 32-bit function at `func_ea` reads ecx, edx or eax
        before setting it, as a `__fastcall` or `__thiscall` function does."""
        if self.pointer_size() != 4:
            return False
        ecx = self.register_by_name("ecx")
        candidates = {ecx, self.register_by_name("edx"), self.register_by_name("eax")} - {None}
        ea = func_ea
        for _ in range(_ENTRY_SCAN_INSTRUCTIONS):
            instr = self.decode_at(ea)
            if instr is None or not candidates or self.get_func_start(ea) != func_ea:
                return False
            pushed = instr.operand(0) if instr.is_push else None
            if pushed is not None and pushed.kind is OperandKind.REG and pushed.reg == ecx:
                # MSVC's `push ecx` makes room for a local. A push through
                # that register still consumes its incoming pointer.
                ea = instr.next_ea
                continue
            cleared = instr.mnem in ("xor", "sub") and len({(op.kind, op.reg) for op in instr.operands}) == 1
            for op in instr.operands:
                if op.kind is OperandKind.REG:
                    view = self.register_view(op.reg, op.dtype_size)
                    is_read = instr.is_read(op.number) and not cleared
                    if is_read and view is not None and view.parent in candidates:
                        return True
                elif op.is_memory and (op.reg in candidates or op.index_reg in candidates):
                    return True
            if instr.is_control_transfer:
                return False
            for op in instr.operands:
                if op.kind is OperandKind.REG and instr.is_written(op.number):
                    view = self.register_view(op.reg, op.dtype_size)
                    if view is not None and view.write_defines_parent:
                        candidates.discard(view.parent)
            candidates.difference_update(instr.implicit_reg_writes)
            ea = instr.next_ea
        return False

    def _correct_memory_operand(self, op: Operand, mnem: str) -> Operand:
        """Undo what would mislead the analysis: sizes that are too small, a
        displacement that counts from the stack pointer's new value rather
        than its old one, and a frame pointer in the index's place
        (`[ecx+ebp-8]` is an element of a local)."""
        if not op.is_memory:
            return op
        size = store_size(mnem, op.dtype_size, self.pointer_size())
        if size != op.dtype_size:
            op = replace(op, dtype_size=size)
        if op.reg is not None and op.reg == self.stack_pointer_reg() and popped_before_addressing(mnem):
            op = replace(op, disp=op.disp + (op.dtype_size or self.pointer_size()))
        fp_reg = self.frame_pointer_reg()
        if op.index_reg is not None and op.index_reg == fp_reg and op.scale == 1:
            if op.reg is not None and op.reg not in (fp_reg, self.stack_pointer_reg()):
                op = replace(op, reg=fp_reg, index_reg=op.reg)
        return op

    def _implicit_register_writes(self, insn, mnem: str, repeated: bool, operands: list[Operand]) -> tuple[int, ...]:
        import ida_ua

        first = insn.ops[0]
        key = (
            mnem,
            repeated,
            first.type == ida_ua.o_reg and not first.flags & ida_ua.OF_SHOW,
            operands[1].dtype_size if len(operands) > 1 else 0,
        )
        if key not in self._implicit_writes:
            prefix = _REGISTER_PREFIX[self.pointer_size()]
            if mnem == "vzeroall" or mnem.startswith(("fxrstor", "xrstor")):
                names = (f"xmm{i}" for i in range(32))
            else:
                names = (name if name.startswith("r") else prefix + name for name in implicit_register_writes(*key))
            registers = (self.register_by_name(name) for name in names)
            self._implicit_writes[key] = tuple(reg for reg in registers if reg is not None)
        return self._implicit_writes[key]

    def _convert_operand(self, insn, op, number: int) -> Operand:
        import ida_ua

        dtype_size = ida_ua.get_dtype_size(op.dtype)
        segment_reg, segment_name = self._segment_override(insn)
        auxpref = getattr(insn, "auxpref", 0)
        rex = rex_bits(getattr(insn, "insnpref", 0), auxpref)
        vector_index = has_vector_index(insn.get_canon_mnem() or "")

        if op.type == ida_ua.o_reg:
            return Operand(kind=OperandKind.REG, number=number, reg=op.reg, dtype_size=dtype_size)

        if op.type == ida_ua.o_imm:
            return Operand(
                kind=OperandKind.IMMEDIATE,
                number=number,
                # IDA widens every immediate to a sign-extended 64-bit uval_t;
                # narrow it back to what the operand actually holds, so a 32-bit
                # `push -4` reads as 0xFFFFFFFC rather than 0xFFFFFFFFFFFFFFFC.
                imm_value=unsigned_of_width(op.value, dtype_size),
                dtype_size=dtype_size,
            )

        if op.type == ida_ua.o_mem:
            # `table[ecx*4]` is `o_mem` too, with the index only in the SIB byte.
            index_reg, scale = direct_operand_index(
                bool(op.specflag1), op.specflag2, rex, vector_index
            )
            return Operand(
                kind=OperandKind.MEM_DIRECT,
                number=number,
                addr=op.addr,
                index_reg=index_reg,
                scale=scale,
                dtype_size=dtype_size,
                segment_reg=segment_reg,
                segment_name=segment_name,
            )

        if op.type in (ida_ua.o_phrase, ida_ua.o_displ):
            # `op.reg`/`op.phrase` is NOT the base register when a SIB byte is
            # present — see `adapters.ida_operand_decode` for what it actually
            # holds and why taking it at face value silently turns
            # `[ebx+ecx*4]` into a stack-pointer-relative access.
            base_reg, index_reg, scale = memory_operand_addressing(
                op.reg,
                bool(op.specflag1),
                op.specflag2,
                rex,
                vector_index,
            )
            narrowed = address_size(auxpref, self.pointer_size())
            if narrowed == 2:
                # `[bx+si]`: IDA gives these the numbers of other registers.
                base_reg = index_reg = None
            is_displ = op.type == ida_ua.o_displ
            fields = dict(
                kind=OperandKind.MEM_DISPL if is_displ else OperandKind.MEM_PHRASE,
                number=number,
                reg=base_reg,
                index_reg=index_reg,
                scale=scale,
                disp=sign_extend(op.addr) if is_displ else 0,
                dtype_size=dtype_size,
                segment_reg=segment_reg,
                segment_name=segment_name,
            )
            return X86Operand(**fields, address_size=narrowed) if narrowed else Operand(**fields)

        if op.type == ida_ua.o_far:
            return Operand(kind=OperandKind.FAR, number=number, addr=op.addr, dtype_size=dtype_size)

        if op.type == ida_ua.o_near:
            return Operand(kind=OperandKind.NEAR, number=number, addr=op.addr, dtype_size=dtype_size)

        return Operand(kind=OperandKind.SPECIAL, number=number, dtype_size=dtype_size)

    def _segment_override(self, insn) -> tuple[int | None, str | None]:
        """The segment register an `fs:`/`gs:` prefix names (TLS access), as
        `(register number, name)`. `insn.segpref` holds the register's number
        in the same numbering `str2reg` uses, or 0 without a prefix. Other
        overrides are not surfaced: cs/ds/ss/es have a base of 0 in any flat
        memory model."""
        import ida_idp

        if self._segment_names is None:
            numbers = {name: ida_idp.str2reg(name) for name in _TLS_SEGMENT_NAMES}
            self._segment_names = {number: name for name, number in numbers.items() if number > 0}
        name = self._segment_names.get(getattr(insn, "segpref", 0))
        return (None, None) if name is None else (insn.segpref, name)


def _absolute_slot(transfer: Instruction) -> int | None:
    target = transfer.operand(0)
    if (target is not None and target.kind is OperandKind.MEM_DIRECT and not target.has_index
            and target.segment_reg is None and target.segment_name is None):
        return target.addr
    return None


def _reg_name(reg: int) -> str | None:
    try:
        import ida_idp

        name = ida_idp.get_reg_name(reg, 8)
        return name or None
    except Exception:  # pragma: no cover - best-effort naming only
        return None


def _calling_convention_name(cc: int) -> str:
    """Label for the raw `callcnv_t`. IDA's `argloc_t` decides the declared
    locations. For additional arguments, x86 inference uses this name and
    x86-64 inference uses the ABI indicated by the file type."""

    import ida_typeinf

    global _CC_NAME_BY_CONST
    if _CC_NAME_BY_CONST is None:
        _CC_NAME_BY_CONST = {
            ida_typeinf.CM_CC_CDECL: "cdecl",
            # IDA labels ordinary variadic functions separately. On x86
            # the unnamed arguments follow the same stack layout as cdecl.
            ida_typeinf.CM_CC_ELLIPSIS: "cdecl",
            ida_typeinf.CM_CC_STDCALL: "stdcall",
            ida_typeinf.CM_CC_PASCAL: "pascal",
            ida_typeinf.CM_CC_FASTCALL: "fastcall",
            ida_typeinf.CM_CC_THISCALL: "thiscall",
            ida_typeinf.CM_CC_SWIFT: "swift",
            ida_typeinf.CM_CC_GOLANG: "golang",
        }

    masked = cc & ida_typeinf.CM_CC_MASK
    return _CC_NAME_BY_CONST.get(masked, "unknown")


def _is_declared(tif) -> bool:
    """Whether a stack variable of this type was declared by someone. IDA
    also makes up types: `_DWORD` or `double` from the size and kind of one
    access, `_BYTE[8]` for what it didn't understand when decompiling."""
    if tif.is_array():
        tif = tif.get_array_element()
        return _is_declared(tif) if tif.is_array() else not tif.is_partial()
    return not tif.is_partial() and not tif.is_floating()


def _is_variadic(cc: int) -> bool:
    import ida_typeinf

    # CM_CC_ELLIPSIS is one enumerated value of the CM_CC_MASK field (0x40
    # within 0xF0), not a standalone flag bit — testing it with `&` would
    # also report stdcall (0x50), pascal (0x60), fastcall (0x70) and golang
    # (0xB0) as variadic.
    return (cc & ida_typeinf.CM_CC_MASK) == ida_typeinf.CM_CC_ELLIPSIS


def _details_with_result_pointer(tif, *, aapcs64: bool):
    """Recompute argument locations for an indirect aggregate return.

    Return the new details and the number of synthetic leading arguments.
    AAPCS64 reserves X8 for the result pointer, leaving X0–X7 and the
    ordinary stack arguments unchanged. The temporary scalar return type
    is only for the SDK's location calculation.
    """
    import ida_typeinf

    nothing = None, 0
    plain = ida_typeinf.func_type_data_t()
    if not tif.get_func_details(plain, ida_typeinf.GTD_NO_ARGLOCS) or not plain.rettype.is_udt():
        return nothing
    if (plain.get_cc() & ida_typeinf.CM_CC_MASK) == ida_typeinf.CM_CC_THISCALL:
        return nothing  # compilers disagree on whether it or `this` is in ecx
    pointer = ida_typeinf.tinfo_t()
    if not pointer.create_ptr(plain.rettype):
        return nothing
    if not aapcs64:
        result = ida_typeinf.funcarg_t()
        result.type = pointer
        plain.insert(plain.begin(), result)
    plain.rettype = pointer
    explicit = ida_typeinf.tinfo_t()
    details = ida_typeinf.func_type_data_t()
    if not explicit.create_func(plain) or not explicit.get_func_details(details):
        return nothing
    return details, 0 if aapcs64 else 1
