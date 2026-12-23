"""The entire `ida_*` surface the framework touches, behind one interface.

All analysis access to the database goes through `IdaPort`, injected by the
composition root (`api.facade.ParamExtractor`). See `adapters.ida_port_impl`
for the concrete implementation backed by real IDA modules, and
`adapters.fake_port` for the in-memory test double used by `tests/unit`.

Every method is documented as returning `None` (or an empty tuple) on
failure rather than raising — implementations are expected to catch and log
underlying `ida_*` exceptions themselves, so the analysis core never has to
guard against them.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from typing import TYPE_CHECKING

from idanalysister.core.ida_types import BasicBlockInfo, FunctionPrototype, RegisterView
from idanalysister.core.insn_model import Instruction

if TYPE_CHECKING:
    from idanalysister.typespec import DataType


class IdaPort(ABC):
    def architecture(self) -> str:
        """Instruction family. Existing x86 adapters only need to expose bitness."""
        return "x86_64" if self.pointer_size() == 8 else "x86"

    def database_revision(self) -> int | None:
        """Monotone IDB change counter. Legacy ports can still invalidate manually.

        Return None if a supported counter could not be read. Queries will
        then start with empty caches.
        """
        return 0

    def watch_database(self, notify: Callable[..., None]) -> Callable[[], None] | None:
        """Return an optional unsubscribe function. Call notify() on any edit,
        notify(ea) for type information on a data item, function or its frame,
        or notify(TypeEvent.LOCAL_TYPES) for a local type library notification."""
        return None

    def clear_cached_metadata(self) -> None:
        """Drop database-specific adapter state. Stateless ports need no action."""

    # -- instruction decoding -------------------------------------------------
    @abstractmethod
    def decode_at(self, ea: int) -> Instruction | None:
        """Decode the instruction at `ea`. Returns `None` if decoding fails
        or `ea` is not the start of a valid instruction."""

    def is_instruction_head(self, ea: int) -> bool:
        """Extra boundary check for user-provided call addresses. Override
        when `decode_at` can also decode inside an existing instruction."""
        return True

    @abstractmethod
    def prev_head(self, ea: int, min_ea: int) -> int | None:
        """Address of the previous instruction head strictly before `ea`,
        not going below `min_ea` (typically the owning function's start).
        Returns `None` if there is none."""

    # -- cross references -------------------------------------------------------
    @abstractmethod
    def code_refs_to(self, ea: int) -> tuple[int, ...]:
        """Addresses of all instructions that transfer control to `ea` from
        another function: calls, and jumps to its entry point (a tail call
        or a thunk). A jump to `ea` from within the function that starts
        there is a loop, not a call site, and is left out."""

    # -- optional call-target facts -----------------------------------------------
    def is_read_only(self, addr: int, size: int) -> bool:
        """True only for a fully loaded span with known read-only permissions."""
        return False

    def pointer_table_count(self, addr: int) -> int | None:
        """Number of entries in one declared pointer array at its first byte."""
        return None

    def import_name(self, slot_ea: int) -> str | None:
        """The declared import at this slot, independent of its runtime contents."""
        return None

    def thunk_target(self, func_ea: int) -> tuple[int | None, int | None] | None:
        """For a marked thunk, return (direct target, pointer slot). A slot wins."""
        return None

    def stubs_of(self, ea: int) -> tuple[int, ...]:
        """Functions that do nothing but jump to `ea`: other names for it."""
        return ()

    # -- names --------------------------------------------------------------------
    # Only for looking functions up. The analysis depends on neither.
    def address_of_name(self, name: str) -> int | None:
        """Address of the function or import called `name`, or `None`."""
        return None

    def names_like(self, name: str) -> tuple[str, ...]:
        """A few names in the database that resemble `name`."""
        return ()

    # -- functions / control flow ------------------------------------------------
    @abstractmethod
    def get_func_start(self, ea: int) -> int | None:
        """Start address of the function containing `ea`, or `None`."""

    @abstractmethod
    def get_func_end(self, ea: int) -> int | None:
        """End address (exclusive) of the function containing `ea`, or `None`."""

    @abstractmethod
    def get_flowchart_blocks(self, func_ea: int) -> tuple[BasicBlockInfo, ...]:
        """Basic blocks of the function starting at `func_ea`, each carrying
        its predecessor/successor block start addresses, in a stable order.
        Empty tuple if the function cannot be analyzed."""

    # -- memory reads (always the value stored at the address, never just the address) --
    @abstractmethod
    def read_int(self, addr: int, size: int, signed: bool = False) -> int | None:
        """Read a little-endian integer of `size` bytes (1/2/4/8) at `addr`."""

    @abstractmethod
    def read_bytes(self, addr: int, size: int) -> bytes | None:
        """Read `size` raw bytes at `addr`, or `None` if unmapped/unavailable."""

    @abstractmethod
    def read_cstring(self, addr: int, max_len: int = 4096) -> str | None:
        """Read a NUL-terminated narrow string at `addr`, or `None` on
        failure (unmapped memory, or no terminator within `max_len`)."""

    @abstractmethod
    def read_wstring(self, addr: int, max_len: int = 4096) -> str | None:
        """Read a NUL-terminated UTF-16LE string at `addr`, or `None`."""

    # -- calling convention / type info -------------------------------------------
    def get_named_type(self, name: str) -> DataType | None:
        """Optional bounded snapshot of a database type. Older adapters may omit this."""
        return None

    @abstractmethod
    def get_prototype(self, func_ea: int) -> FunctionPrototype | None:
        """The recognized function prototype (calling convention + per
        argument locations) if IDA already has one for `func_ea`, else
        `None`."""

    def default_convention(self) -> str | None:
        """Name of the built-in convention template (see
        `conventions.templates`) to assume for a function without a
        prototype, or `None` if the database doesn't say which ABI applies.
        On 32-bit x86 that is `"cdecl"`. On x86-64 it depends on the
        operating system, so this default implementation doesn't guess."""
        if self.architecture() == "aarch64" and self.pointer_size() == 8:
            return "aapcs64"
        return "cdecl" if self.pointer_size() == 4 else None

    # -- stack frame ----------------------------------------------------------------
    @abstractmethod
    def get_sp_delta(self, func_ea: int, ea: int) -> int | None:
        """Cumulative stack-pointer delta at `ea` relative to the entry of
        the function starting at `func_ea` — used to normalize
        `[esp+N]`/`[rsp+N]` references taken at different points in a
        backward walk to a single frame-relative offset."""

    def declared_stack_variable(self, func_ea: int, offset: int) -> tuple[int, int] | None:
        """`[low, high)` of the local variable containing `offset`, if the
        database has a *type* for it; all relative to the stack pointer at
        function entry, so locals are negative. This bounds what a pointer
        to the local can be used to change. Variables an analyzer created
        from the accesses it saw don't count: a struct then appears as one
        variable per field. `None` if there is no such variable."""
        return None

    # -- address bitness / pointer size ------------------------------------------------
    @abstractmethod
    def pointer_size(self) -> int:
        """Size in bytes of a pointer in the current database (4 or 8)."""

    @abstractmethod
    def is_mapped(self, addr: int) -> bool:
        """Whether `addr` has data backing it in the IDB."""

    # -- architectural register roles ------------------------------------------------
    @abstractmethod
    def stack_pointer_reg(self) -> int | None:
        """Processor register number of the stack pointer (esp/rsp), used to
        recognize `[esp+N]`/`[rsp+N]`-style stack writes generically."""

    @abstractmethod
    def frame_pointer_reg(self) -> int | None:
        """Processor register number of the conventional frame pointer
        (ebp/rbp), if the architecture has one."""

    @abstractmethod
    def register_by_name(self, name: str) -> int | None:
        """Processor register number for `name` (e.g. `"ecx"`, `"rdx"`),
        used by calling-convention templates to name registers portably."""

    def register_size_by_name(self, name: str) -> int | None:
        """Width in bytes of a named register view, when known. Custom
        conventions can name `cx` and `ecx` even when their numbers agree."""
        return None

    @abstractmethod
    def call_clobbered_registers(self) -> frozenset[int]:
        """Registers whose value is *not* preserved across a `call` under
        every calling convention plausible for this database.

        The file type usually leaves one ABI: rsi and rdi are listed for a
        64-bit ELF or Mach-O file. Where it doesn't (a raw 64-bit binary),
        this is the intersection, not the union: a register listed here is
        unambiguously destroyed by any callee, so a backward walk must not
        carry a value across a call through it. A register left out is
        merely not *known* to be preserved. Empty if the architecture is
        unknown."""

    @abstractmethod
    def register_view(self, reg: int, size_bytes: int = 0) -> RegisterView | None:
        """Resolve `(register number, operand size)` to the part of a
        canonical register it names — see `core.ida_types.RegisterView`.
        `size_bytes` of 0 means "whatever width this register number
        denotes on its own". Returns `None` if the register is unknown, in
        which case callers must fall back to raw number comparison."""

    @abstractmethod
    def return_value_reg(self) -> int | None:
        """Processor register number conventionally holding a function's
        integer/pointer return value (eax/rax), used to recognize "prior
        call's return value used as an argument" data flow (requirement
        3.1 form #8) even though a `call` instruction has no explicit
        register operand naming it."""
