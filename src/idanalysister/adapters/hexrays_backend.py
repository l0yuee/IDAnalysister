"""Optional Hex-Rays microcode backend — an opt-in fallback/cross-check for
call-site argument extraction, never the primary or default engine.

Rationale (see `document/architecture.md` for the full discussion): the
Hex-Rays decompiler requires a separate license per target architecture and
is not guaranteed present in every deployment, so it cannot be a hard
dependency without silently breaking the "cover every x86/x86-64 form"
requirement on installs without it. It is also an *optimizing* layer —
`mba_t` microcode has already undergone constant propagation and
simplification, which can obscure exactly which raw instruction form
produced a value, something the framework's raw `core.engine_backward`
path is built to preserve with precise provenance. Hex-Rays therefore only
supplements the raw engines. Fallback mode only retries unknowns. Compare
mode collects independent answers for all arguments and exposes disagreements
before interpretation. Neither mode discards the instruction-level trace.

This module is the only place `ida_hexrays` is imported; availability is
probed defensively so its absence never affects the raw path.

Scope: `resolve_call_args` (cross-checking 3.1 call-site extraction) is
fully implemented. Forward (3.3) cross-checking via microcode is a
documented extension point, not implemented here — reproducing
`core.engine_forward`'s fixpoint semantics against `mba_t` block/instruction
structures is substantial additional surface for a secondary, optional
backend; `resolve_forward` reports this explicitly via `UnknownReason`
rather than attempting a best-effort implementation that could not be
exercised against a live decompiler session while writing it.
"""

from __future__ import annotations

import math
import struct

from idanalysister.adapters.ida_operand_decode import unsigned_of_width
from idanalysister.adapters import ida_sdk
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.values import Concrete, MemoryRef, ValueKind, ValueLattice, unknown
from idanalysister.logging_ import get_logger

_logger = get_logger("adapters.hexrays_backend")


def available() -> bool:
    """Whether `ida_hexrays` can be imported and initialized in the current
    IDA session (requires a licensed decompiler for the target
    architecture). Never raises."""
    try:
        import ida_hexrays

        return bool(ida_hexrays.init_hexrays_plugin())
    except Exception:
        return False


class CallArguments(dict):
    """Arguments by index in the decompiler's prototype, which need not be
    the caller's. `places` has the size and value of each by where it is
    passed: `("register", number)` or `("stack", offset)`."""

    def __init__(self, values, places):
        super().__init__(values)
        self.places: dict[tuple[str, int], tuple[int, ValueLattice]] = places


class HexraysBackend:
    """Read call arguments without retaining a live decompiler object.

    A failed lookup or decompilation leaves the instruction results usable.
    """

    def resolve_call_args(self, call_ea: int, num_args: int) -> dict[int, ValueLattice] | None:
        try:
            return self._resolve_call_args_impl(call_ea, num_args)
        except Exception:
            _logger.exception("Hex-Rays call-arg resolution failed at %#x", call_ea)
            return None

    def resolve_forward(self, func_ea: int, arg_index: int, target_ea: int) -> ValueLattice:
        return unknown(
            UnknownReason.UNSUPPORTED_OPERAND_SHAPE,
            detail="Hex-Rays forward (3.3) cross-check is not implemented; use ForwardSymbolicEngine",
        )

    def _resolve_call_args_impl(self, call_ea: int, num_args: int) -> dict[int, ValueLattice] | None:
        import ida_funcs
        import ida_hexrays

        # `cfunc` owns the microcode: everything read from `cfunc.mba` is
        # only valid for as long as this reference is alive.
        if hasattr(ida_hexrays, "decompile_function") and hasattr(ida_funcs, "get_func_start"):
            import ida_idaapi

            start = ida_funcs.get_func_start(call_ea)
            if start is None or start == ida_idaapi.BADADDR:
                return None
            cfunc = ida_hexrays.decompile_function(start, None, ida_hexrays.DECOMP_NO_WAIT)
        else:
            pfn = ida_funcs.get_func(call_ea)
            if pfn is None:
                return None
            cfunc = ida_hexrays.decompile_func(pfn, None, ida_hexrays.DECOMP_NO_WAIT)
        if cfunc is None or cfunc.mba is None:
            return None
        return self._read_call_args(cfunc.mba, call_ea, num_args)

    def _read_call_args(self, mba, call_ea: int, num_args: int) -> dict[int, ValueLattice] | None:
        """Convert the (resolved, constant-propagated) arguments of the call
        at `call_ea`, or return `None` if the microcode has no such call.

        By the time the microcode is final a call is usually nested inside
        another instruction (`mov call $target<...>, eax`), so this visits
        sub-instructions too rather than just each block's top level."""
        import ida_hexrays

        convert = self._mop_to_value

        class CallFinder(ida_hexrays.minsn_visitor_t):
            result: dict[int, ValueLattice] | None = None

            def visit_minsn(self) -> int:
                insn = self.curins
                if insn.ea != call_ea or insn.opcode not in (ida_hexrays.m_call, ida_hexrays.m_icall):
                    return 0
                if insn.d.t != ida_hexrays.mop_f or insn.d.f is None:
                    return 0
                args = insn.d.f.args
                values, places = {}, {}
                occupied = set()
                ranges = []
                for index in range(len(args)):
                    arg = args[index]
                    value = convert(arg)
                    if index < num_args:
                        values[index] = value
                    loc = arg.argloc
                    if loc.is_reg1():
                        place = ("register", loc.reg1())
                        partial = bool(loc.regoff())
                    elif loc.is_stkoff():
                        place = ("stack", loc.stkoff())
                        partial = False
                        ranges.append((place[1], place[1] + arg.size))
                    else:
                        continue
                    # A partial register or two descriptions for one
                    # physical slot cannot establish its whole value.
                    if partial or place in occupied:
                        places.pop(place, None)
                    else:
                        places[place] = arg.size, value
                    occupied.add(place)
                # Stack arguments can overlap even with distinct offsets.
                # In offset order the furthest prior end detects containment
                # as well as overlap chains. Keep adjacent ranges independent.
                last = end = None
                for offset, stop in sorted(ranges):
                    if end is not None and offset < end:
                        places.pop(("stack", last), None)
                        places.pop(("stack", offset), None)
                    if end is None or stop > end:
                        last, end = offset, stop
                self.result = CallArguments(values, places)
                return 1  # stop visiting

        finder = CallFinder()
        mba.for_all_insns(finder)
        return finder.result

    @staticmethod
    def _mop_to_value(mop) -> ValueLattice:
        import ida_hexrays

        try:
            if mop.t == ida_hexrays.mop_n and mop.nnn is not None:
                if type(mop.size) is not int or mop.size not in (1, 2, 4, 8) or type(mop.nnn.value) is not int:
                    return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "unsupported microcode integer width")
                value = mop.nnn.value
                # Widened to 64 bits, as everywhere else in IDA.
                return Concrete(unsigned_of_width(value, mop.size), ValueKind.INT)
            if mop.t == getattr(ida_hexrays, "mop_fn", None) and mop.fpc is not None:
                size = mop.size
                if type(size) is not int or size not in (4, 8) or mop.fpc.nbytes != size:
                    return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "unsupported microcode float width")
                number = mop.fpc.fnum.float
                if type(number) is not float or not math.isfinite(number):
                    return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "non-finite microcode float")
                if size == 4:
                    number = struct.unpack("<f", struct.pack("<f", number))[0]
                return Concrete(number, ValueKind.FLOAT)
            if mop.t == ida_hexrays.mop_a and mop.a is not None and mop.a.t == ida_hexrays.mop_v:
                return Concrete(mop.a.g, ValueKind.POINTER)
            if mop.t == ida_hexrays.mop_v:
                return HexraysBackend._global_contents(mop.g, mop.size)
            if mop.t == ida_hexrays.mop_r:
                return unknown(
                    UnknownReason.UNSUPPORTED_OPERAND_SHAPE,
                    detail="argument left in a register by Hex-Rays optimization; no constant available",
                )
        except Exception:
            _logger.exception("Failed to convert Hex-Rays mop to a value")
        return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, detail="unsupported Hex-Rays operand kind")

    @staticmethod
    def _global_contents(addr: int, size: int) -> ValueLattice:
        """`mop_v` is the *contents* of a global when the call happens. The
        database only has what it contained in the file, and the decompiler
        left it as a variable because it couldn't rule out a write; so that
        is the answer only where nothing can be written."""
        import ida_bytes
        import ida_segment

        if not 0 < size <= 8:
            return unknown(UnknownReason.MEMORY_READ_FAILED, detail=f"invalid scalar width {size}")
        for ea in range(addr, addr + size):
            if not ida_bytes.is_loaded(ea):
                return unknown(UnknownReason.MEMORY_READ_FAILED, detail=f"no data at {ea:#x}")
            perm = ida_sdk.permissions(ida_sdk.segment_info(ea))
            if not perm or perm & ida_segment.SEGPERM_WRITE:
                return unknown(
                    UnknownReason.MUTATED_MEMORY_CONTENT,
                    detail=f"global at {addr:#x} may be writable at the time of the call",
                )
        raw = ida_bytes.get_bytes(addr, size)
        if raw is None or len(raw) != size:
            return unknown(UnknownReason.MEMORY_READ_FAILED, detail=f"no data at {addr:#x}")
        return MemoryRef(addr=addr, value=Concrete(int.from_bytes(raw, "little"), ValueKind.INT))
