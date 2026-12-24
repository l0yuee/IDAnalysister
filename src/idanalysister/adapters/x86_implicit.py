"""What x86 instructions change that IDA's operand information leaves out.

IDA's `CF_CHG*` bits describe operands. A register that is written as a
side effect — `edx` by `mul ecx`, `ebx` by `cpuid`, `edi` by `stosd`, `esp`
by `pop` — appears in none of them, so an analysis relying on operands alone
steps over the instruction and reports whatever the register held before.
The same goes for the few instructions whose bits are missing (`lar`), and
for memory operands larger than IDA says (`fnstenv` stores 28 bytes, not 1).

Free of any `ida_*` import so that `tests/unit` covers the table without an
IDA installation; `adapters.ida_port_impl` turns the names into register
numbers and is the only caller. Mnemonics are IDA's canonical ones (`stos`
for `stosb`/`stosw`/`stosd`/`stosq`).

Listing a register too many costs precision (an `Unknown` where a value was
possible). Leaving one out costs correctness. When in doubt, list it.
"""

from __future__ import annotations

#: The general-purpose registers, by their width-independent names.
_ALL = ("ax", "cx", "dx", "bx", "sp", "bp", "si", "di")

_WRITES: dict[str, tuple[str, ...]] = {
    # sign extension into dx
    # (cbw/cwde/cdqe: see `ACCUMULATOR_EXTENSIONS`)
    "cwd": ("dx",),
    "cdq": ("dx",),
    "cqo": ("dx",),
    # BCD and flag/accumulator transfers
    "aaa": ("ax",),
    "aad": ("ax",),
    "aam": ("ax",),
    "aas": ("ax",),
    "daa": ("ax",),
    "das": ("ax",),
    "lahf": ("ax",),
    "salc": ("ax",),
    "setalc": ("ax",),  # IDA's name for it
    "xlat": ("ax",),
    # compare-and-exchange loads the old value into the accumulator
    "cmpxchg": ("ax",),
    "cmpxchg8b": ("ax", "dx"),
    "cmpxchg16b": ("ax", "dx"),
    # identification, counters, model-specific registers
    "cpuid": ("ax", "cx", "dx", "bx"),
    "rdtsc": ("ax", "dx"),
    "rdtscp": ("ax", "dx", "cx"),
    "rdmsr": ("ax", "dx"),
    "rdpmc": ("ax", "dx"),
    "rdpkru": ("ax", "dx"),
    "rdpru": ("ax", "dx"),
    "xgetbv": ("ax", "dx"),
    # string instructions advance their pointers
    "stos": ("di",),
    "scas": ("di",),
    "ins": ("di",),
    "movs": ("si", "di"),
    "cmps": ("si", "di"),
    "lods": ("ax", "si"),
    "outs": ("si",),
    "pcmpestri": ("cx",),
    "pcmpistri": ("cx",),
    "vpcmpestri": ("cx",),
    "vpcmpistri": ("cx",),
    # kernel, hypervisor and enclave entry
    "syscall": ("ax", "cx", "r11"),
    "sysenter": ("ax", "cx", "dx"),
    "int": ("ax",),
    "vmcall": ("ax",),
    "vmmcall": ("ax",),
    "getsec": ("ax", "cx", "dx", "bx"),
    "encls": ("ax", "cx", "dx", "bx"),
    "enclu": ("ax", "cx", "dx", "bx"),
    "enclv": ("ax", "cx", "dx", "bx"),
    "pconfig": ("ax",),
    "xbegin": ("ax",),
    # stack
    "push": ("sp",),
    "pop": ("sp",),
}

#: Each of these exists in several widths (`pushf`/`pushfw`/`pushfd`, ...).
_WRITES_BY_PREFIX: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("pushf", ("sp",)),
    ("popf", ("sp",)),
    ("pusha", ("sp",)),
    ("popa", _ALL),
    ("enterw", _ALL),  # the 16-bit forms: all that is known is that bp and sp change
    ("leavew", _ALL),
    ("enter", ("sp", "bp")),
    ("leave", ("sp", "bp")),
    ("ret", ("sp",)),
    ("iret", ("sp",)),
    # VIA PadLock
    ("xstore", ("ax", "dx", "di")),
    ("xcrypt", ("ax", "cx", "dx", "bx", "si", "di")),
    ("xsha", ("ax", "cx", "si", "di")),
    ("montmul", ("ax", "cx", "dx", "si")),
)

#: `cbw`, `cwde` and `cdqe` as `(bytes written, bytes read)` of the
#: accumulator. IDA's operand has the width of the source.
ACCUMULATOR_EXTENSIONS = {"cbw": (2, 1), "cwde": (4, 2), "cdqe": (8, 4)}

#: Instructions that hand control to a kernel, hypervisor or enclave, which
#: may write through the pointers it is given.
_KERNEL_ENTRIES = frozenset({"syscall", "sysenter", "int", "vmcall", "vmmcall", "enclu", "encls", "enclv"})

#: Helpers through which compilers move the stack pointer by a run-time
#: amount. (`__chkstk` of 64-bit code leaves it alone.)
_STACK_ALLOCATORS = frozenset({"alloca_probe", "alloca_probe_8", "alloca_probe_16", "chkstk", "alloca"})

#: Operands that are written although IDA does not flag them.
_UNFLAGGED_WRITES = {"lar": 0, "movdiri": 0, "ins": 0}

#: Bytes stored by instructions whose memory operand IDA gives a smaller
#: size. With a 16-bit operand prefix some store less; that is ignored.
_STORE_SIZES = {
    "fstenv": 28,
    "fnstenv": 28,
    "fsave": 108,
    "fnsave": 108,
}
_DESCRIPTOR_TABLE_STORES = ("sgdt", "sidt")

#: Stores whose length depends on the processor (`xsave`), or that do not
#: go to the address in the operand at all (`bndstx`).
_UNSIZED_STORES = ("xsave", "bndstx")

#: Instructions a `rep`/`repe`/`repne` prefix repeats, counting down `cx`.
#: On anything else the same prefix byte means something different (`pause`,
#: `xrelease`, branch hints).
_STRING_INSTRUCTIONS = frozenset({"stos", "scas", "ins", "movs", "cmps", "lods", "outs"})

#: `insn_t.auxpref` bits of IDA's x86 module (`aux_rep`, `aux_repne`).
_AUX_REP = 0x2
_AUX_REPNE = 0x4


def is_repeated(mnem: str, auxpref: int) -> bool:
    """Whether `mnem` is a string instruction with a repeat prefix."""
    return mnem in _STRING_INSTRUCTIONS and bool(auxpref & (_AUX_REP | _AUX_REPNE))


def has_unsized_store(mnem: str) -> bool:
    """Whether the length of what `mnem` stores is not known."""
    return mnem.startswith(_UNSIZED_STORES)


def writes_unflagged_operand(mnem: str, number: int) -> bool:
    """Whether `mnem` writes operand `number` without IDA saying so."""
    return _UNFLAGGED_WRITES.get(mnem) == number


def store_size(mnem: str, reported: int, pointer_size: int) -> int:
    """Bytes that `mnem` accesses at its memory operand, which IDA
    `reported` as that many."""
    if mnem.startswith("fxsave"):
        return 512
    if mnem in _DESCRIPTOR_TABLE_STORES:
        return pointer_size + 2
    return _STORE_SIZES.get(mnem, reported)


def enters_kernel(mnem: str) -> bool:
    return mnem in _KERNEL_ENTRIES


def allocates_stack(function_name: str) -> bool:
    """Whether a 32-bit function of this name returns with the stack
    pointer lowered by the amount it was asked for."""
    name, sep, size = function_name.lstrip("_").partition("@")
    return name in _STACK_ALLOCATORS and (not sep or size.isdigit())


def is_no_op(mnem: str, same_register: bool, size: int, pointer_size: int, is_own_address: bool = False) -> bool:
    """Whether `mnem` is padding that leaves its operands as they were:
    `xchg ax, ax`, and `lea esi, [esi+0]` (`is_own_address`). A 32-bit
    `xchg eax, eax` in 64-bit code isn't: it clears the upper half."""
    if mnem == "xchg":
        return same_register and (size != 4 or pointer_size == 4)
    return mnem == "lea" and is_own_address and size == pointer_size


def popped_before_addressing(mnem: str) -> bool:
    """Whether `[esp+N]` in this instruction means the stack pointer after
    the instruction has moved it, as it does for `pop [esp+N]`."""
    return mnem == "pop"


def lowers_first_operand(mnem: str, by_constant: bool) -> bool:
    """See `Instruction.lowers_destination`. `sub esp, 20h` is not meant:
    there the new value is known exactly."""
    return mnem == "and" or (mnem == "sub" and not by_constant)


def implicit_register_writes(
    mnem: str, repeated: bool = False, hidden_accumulator: bool = False, source_size: int = 0
) -> tuple[str, ...]:
    """Width-independent names (`"dx"` for dl/dx/edx/rdx) of the registers
    `mnem` changes beyond its operands.

    `hidden_accumulator` says that operand 0 is an accumulator IDA added but
    does not display, which is how `imul ecx` (result in edx:eax) differs
    from `imul ecx, eax` (result in ecx). `source_size` is the size in bytes
    of the other operand: byte-sized multiplication and division stay within
    `ax`.
    """
    if mnem in ("mul", "div", "idiv") or (mnem == "imul" and hidden_accumulator):
        return ("ax",) if source_size == 1 else ("ax", "dx")
    writes = _WRITES.get(mnem)
    if writes is None:
        writes = next((regs for prefix, regs in _WRITES_BY_PREFIX if mnem.startswith(prefix)), ())
    return writes + ("cx",) if repeated else writes
