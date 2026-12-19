"""In-memory `IdaPort` test double.

Unit tests build a `FakeIdaPort` by hand: register instructions in program
order, optionally with explicit basic-block boundaries/edges for branchy
control-flow tests, a byte-addressable memory image for dereference tests,
and function prototypes for calling-convention-inference tests. No `ida_*`
import anywhere in this module — that is the entire point.
"""

from __future__ import annotations

from bisect import bisect_left

from idanalysister.adapters import aarch64
from idanalysister.adapters.ida_port import IdaPort
from idanalysister.core.ida_types import BasicBlockInfo, FunctionPrototype, RegisterView
from idanalysister.core.insn_model import Instruction
from idanalysister.typespec import DataType


class FakeIdaPort(IdaPort):
    #: A small fixed register namespace so tests can build instructions
    #: without needing a real IDA session. Numbering is arbitrary but
    #: internally consistent (matches neither real x86 nor x64 IDP register
    #: numbers) — tests refer to registers by name via `register_by_name`.
    DEFAULT_REGISTERS: dict[str, int] = {
        "eax": 0, "ax": 0, "rax": 0,
        "ecx": 1, "cx": 1, "rcx": 1,
        "edx": 2, "dx": 2, "rdx": 2,
        "ebx": 3, "bx": 3, "rbx": 3,
        "esp": 4, "sp": 4, "rsp": 4,
        "ebp": 5, "bp": 5, "rbp": 5,
        "esi": 6, "si": 6, "rsi": 6,
        "edi": 7, "di": 7, "rdi": 7,
        "r8": 8, "r8d": 8,
        "r9": 9, "r9d": 9,
        "r10": 10, "r10d": 10,
        "r11": 11, "r11d": 11,
        # 8-bit views carry their own register numbers, exactly as on real
        # x86 (al=16..bl=19, ah=20..bh=23) — the whole point is that a
        # write to `al` does *not* look like a write to `eax` by number.
        "al": 16, "cl": 17, "dl": 18, "bl": 19,
        "ah": 20, "ch": 21, "dh": 22, "bh": 23,
        "gs": 100,
        "fs": 101,
        **{f"xmm{i}": 200 + i for i in range(32)},
        **{f"ymm{i}": 240 + i for i in range(32)},
        **{f"zmm{i}": 280 + i for i in range(32)},
    }

    #: Register numbers of the 8-bit views, mapped to (parent, bit offset).
    SUB_REGISTERS: dict[int, tuple[int, int]] = {
        16: (0, 0), 17: (1, 0), 18: (2, 0), 19: (3, 0),
        20: (0, 8), 21: (1, 8), 22: (2, 8), 23: (3, 8),
    }

    def __init__(
        self, *, pointer_size: int = 8, registers: dict[str, int] | None = None, architecture: str | None = None,
    ):
        if architecture is not None and (
            architecture not in ("x86", "x86_64", "aarch64")
            or pointer_size != (4 if architecture == "x86" else 8)
        ):
            raise ValueError("architecture and pointer_size are inconsistent")
        self._revision = 0
        self._pointer_size = pointer_size
        self._architecture = architecture or ("x86_64" if pointer_size == 8 else "x86")
        if self._architecture == "aarch64":
            self._registers = aarch64.registers(registers.get if registers is not None else None)
        else:
            self._registers = dict(registers) if registers is not None else dict(self.DEFAULT_REGISTERS)
        self._vectors = {
            reg: (self._registers.get("xmm" + name[3:], reg), {"x": 16, "y": 32, "z": 64}[name[0]])
            for name, reg in self._registers.items()
            if name.startswith(("xmm", "ymm", "zmm")) and name[3:].isdigit()
        }
        self._volatile_vectors = frozenset(parent for parent, _ in self._vectors.values())
        self._instructions: dict[int, Instruction] = {}
        self._heads: list[int] | None = None
        self._memory: dict[int, int] = {}  # byte-addressable: addr -> 0..255
        self._read_only: set[int] = set()
        self._tables: dict[int, int] = {}
        self._imports: dict[int, str] = {}
        self._thunks: dict[int, tuple[int | None, int | None]] = {}
        self._func_bounds: dict[int, tuple[int, int]] = {}  # func_ea -> (start, end)
        self._blocks: dict[int, tuple[BasicBlockInfo, ...]] = {}  # func_ea -> blocks
        self._prototypes: dict[int, FunctionPrototype] = {}
        self._named_types: dict[str, DataType] = {}
        self._sp_deltas: dict[tuple[int, int], int] = {}  # (func_ea, ea) -> delta
        self._stack_variables: dict[int, list[tuple[int, int]]] = {}  # func_ea -> [(low, high)]
        self._default_convention: str | None = None

    # -- fixture-building API -----------------------------------------------------
    def add_instruction(self, insn: Instruction, *, pre: bool = False, post: bool = False) -> None:
        if self._architecture == "aarch64":
            insn = aarch64.normalize(insn, self._registers, pre=pre, post=post)
        elif pre or post:
            raise ValueError("indexed writeback requires AArch64")
        self._revision += 1
        self._instructions[insn.ea] = insn
        self._heads = None

    def add_instructions(self, insns: list[Instruction]) -> None:
        for insn in insns:
            self.add_instruction(insn)

    def set_function(
        self,
        func_ea: int,
        end_ea: int,
        blocks: tuple[BasicBlockInfo, ...] = (),
    ) -> None:
        self._func_bounds[func_ea] = (func_ea, end_ea)
        self._revision += 1
        self._blocks[func_ea] = blocks

    def set_memory(self, addr: int, data: bytes) -> None:
        self._revision += 1
        for offset, byte_value in enumerate(data):
            self._memory[addr + offset] = byte_value

    def set_read_only(self, addr: int, size: int, enabled: bool = True) -> None:
        """Declare segment permissions independently from fixture bytes."""
        if (
            type(addr) is not int or addr < 0 or type(size) is not int or not 0 < size <= 1 << 20
            or addr + size > 1 << (8 * self.pointer_size()) or type(enabled) is not bool
        ):
            raise ValueError("expected a valid address, bounded span and boolean permission")
        span = range(addr, addr + size)
        if enabled:
            self._read_only.update(span)
        else:
            self._read_only.difference_update(span)
        self._revision += 1

    def set_pointer_table(self, addr: int, targets: tuple[int, ...] | list[int], *, read_only: bool = True) -> None:
        """Declare the exact array bounds. Ordinary set_memory writes no metadata."""
        word = self.pointer_size()
        if not isinstance(targets, (list, tuple)) or not 1 <= len(targets) <= 65536:
            raise ValueError("expected 1 to 65536 pointer entries")
        if any(type(ea) is not int or not 0 <= ea < 1 << (8 * word) for ea in targets):
            raise ValueError("pointer does not fit the database")
        self.set_read_only(addr, word * len(targets), read_only)
        self.set_memory(addr, b"".join(ea.to_bytes(word, "little") for ea in targets))
        self._tables[addr] = len(targets)

    def set_import(self, slot_ea: int, name: str) -> None:
        if type(name) is not str or not name:
            raise ValueError("expected a nonempty import name")
        self._imports[slot_ea] = name
        self._revision += 1

    def set_thunk(self, func_ea: int, target: int | None = None, *, slot_ea: int | None = None) -> None:
        self._thunks[func_ea] = (target, slot_ea)
        self._revision += 1

    def set_named_type(self, name: str, declaration: DataType) -> None:
        self._named_types[name] = declaration
        self._revision += 1

    def get_named_type(self, name: str) -> DataType | None:
        return self._named_types.get(name)

    def set_prototype(self, func_ea: int, proto: FunctionPrototype) -> None:
        self._revision += 1
        self._prototypes[func_ea] = proto

    def set_sp_delta(self, func_ea: int, ea: int, delta: int) -> None:
        self._revision += 1
        self._sp_deltas[(func_ea, ea)] = delta

    def declare_stack_variable(self, func_ea: int, low: int, high: int) -> None:
        self._revision += 1
        self._stack_variables.setdefault(func_ea, []).append((low, high))

    def set_default_convention(self, name: str | None) -> None:
        self._revision += 1
        self._default_convention = name

    # -- IdaPort implementation ----------------------------------------------------
    def architecture(self) -> str:
        return self._architecture

    def database_revision(self) -> int:
        return self._revision

    def decode_at(self, ea: int) -> Instruction | None:
        return self._instructions.get(ea)

    def prev_head(self, ea: int, min_ea: int) -> int | None:
        if self._heads is None:
            self._heads = sorted(self._instructions)
        i = bisect_left(self._heads, ea)
        return self._heads[i - 1] if i and self._heads[i - 1] >= min_ea else None

    #: Mnemonics treated as genuine call sites, mirroring
    #: IdaPortImpl.code_refs_to's fl_CN/fl_CF/fl_JN/fl_JF: ordinary calls,
    #: plus a bare unconditional `jmp` straight to the target (tail calls /
    #: thunks). Conditional jumps (jz, jge, ...) are intra-function control
    #: flow, not call sites, so they're deliberately excluded — as is a
    #: `jmp` back to the start of its own function.
    _CALL_SITE_MNEMONICS = ("call", "jmp")

    def code_refs_to(self, ea: int) -> tuple[int, ...]:
        refs = []
        for src_ea, insn in self._instructions.items():
            if not insn.mnem.startswith(self._CALL_SITE_MNEMONICS):
                continue
            if not insn.is_call and self.get_func_start(src_ea) == ea:
                continue
            if any(op.addr == ea for op in insn.operands if op.addr is not None):
                refs.append(src_ea)
        return tuple(sorted(refs))

    def get_func_start(self, ea: int) -> int | None:
        for start, end in self._func_bounds.values():
            if start <= ea < end:
                return start
        return None

    def is_read_only(self, addr: int, size: int) -> bool:
        return (
            type(addr) is int and type(size) is int and 0 < size <= 1 << 20
            and all(ea in self._read_only and ea in self._memory for ea in range(addr, addr + size))
        )

    def pointer_table_count(self, addr: int) -> int | None:
        return self._tables.get(addr)

    def import_name(self, slot_ea: int) -> str | None:
        return self._imports.get(slot_ea)

    def thunk_target(self, func_ea: int) -> tuple[int | None, int | None] | None:
        return self._thunks.get(func_ea)

    def get_func_end(self, ea: int) -> int | None:
        for start, end in self._func_bounds.values():
            if start <= ea < end:
                return end
        return None

    def get_flowchart_blocks(self, func_ea: int) -> tuple[BasicBlockInfo, ...]:
        return self._blocks.get(func_ea, ())

    def read_int(self, addr: int, size: int, signed: bool = False) -> int | None:
        if size <= 0:
            return None
        raw = self.read_bytes(addr, size)
        if raw is None:
            return None
        return int.from_bytes(raw, byteorder="little", signed=signed)

    def read_bytes(self, addr: int, size: int) -> bytes | None:
        out = bytearray()
        for offset in range(size):
            byte_value = self._memory.get(addr + offset)
            if byte_value is None:
                return None
            out.append(byte_value)
        return bytes(out)

    def read_cstring(self, addr: int, max_len: int = 4096) -> str | None:
        raw = bytearray()
        for offset in range(max_len):
            byte_value = self._memory.get(addr + offset)
            if byte_value is None:
                return None
            if byte_value == 0:
                try:
                    return raw.decode("utf-8")
                except UnicodeDecodeError:
                    return raw.decode("latin-1")
            raw.append(byte_value)
        return None

    def read_wstring(self, addr: int, max_len: int = 4096) -> str | None:
        raw = bytearray()
        offset = 0
        while offset < max_len * 2:
            lo = self._memory.get(addr + offset)
            hi = self._memory.get(addr + offset + 1)
            if lo is None or hi is None:
                return None
            if lo == 0 and hi == 0:
                return raw.decode("utf-16-le", errors="replace")
            raw.append(lo)
            raw.append(hi)
            offset += 2
        return None

    def get_prototype(self, func_ea: int) -> FunctionPrototype | None:
        return self._prototypes.get(func_ea)

    def default_convention(self) -> str | None:
        return self._default_convention or super().default_convention()

    def get_sp_delta(self, func_ea: int, ea: int) -> int | None:
        return self._sp_deltas.get((func_ea, ea))

    def declared_stack_variable(self, func_ea: int, offset: int) -> tuple[int, int] | None:
        for low, high in self._stack_variables.get(func_ea, ()):
            if low <= offset < high:
                return low, high
        return None

    def pointer_size(self) -> int:
        return self._pointer_size

    def is_mapped(self, addr: int) -> bool:
        return addr in self._memory

    def stack_pointer_reg(self) -> int | None:
        if self._architecture == "aarch64":
            return self._registers.get("sp")
        return self._registers.get("rsp" if self._pointer_size == 8 else "esp")

    def frame_pointer_reg(self) -> int | None:
        if self._architecture == "aarch64":
            return self._registers.get("fp")
        return self._registers.get("rbp" if self._pointer_size == 8 else "ebp")

    def register_by_name(self, name: str) -> int | None:
        return self._registers.get(name.lower())

    def register_size_by_name(self, name: str) -> int | None:
        if self._architecture == "aarch64":
            return aarch64.register_size(self._registers, name)
        name = name.lower()
        if name not in self._registers or name not in self.DEFAULT_REGISTERS:
            return None
        if self.DEFAULT_REGISTERS[name] in self.SUB_REGISTERS:
            return 1
        if name.startswith(("xmm", "ymm", "zmm")):
            return {"x": 16, "y": 32, "z": 64}[name[0]]
        if name.startswith("e") or name.endswith("d"):
            return 4
        return 8 if name.startswith("r") else 2

    def call_clobbered_registers(self) -> frozenset[int]:
        if self._architecture == "aarch64":
            return aarch64.volatile(self._registers)
        names = ("eax", "ecx", "edx")
        if self._pointer_size == 8:
            names = ("rax", "rcx", "rdx", "r8", "r9", "r10", "r11")
            if self.default_convention() == "sysv_x64":
                names += ("rsi", "rdi")
        return self._volatile_vectors | frozenset(r for r in (self._registers.get(n) for n in names) if r is not None)

    def register_view(self, reg: int, size_bytes: int = 0) -> RegisterView | None:
        if self._architecture == "aarch64":
            return aarch64.register_view(self._registers, reg, size_bytes)
        parent_bits = self._pointer_size * 8
        if reg in self.SUB_REGISTERS:
            parent, bit_offset = self.SUB_REGISTERS[reg]
            return RegisterView(
                parent=parent,
                bit_offset=bit_offset,
                bit_size=8,
                parent_bit_size=parent_bits,
                write_defines_parent=False,
            )
        if reg in self._vectors:
            parent, width = self._vectors[reg]
            lane = size_bytes or width
            return RegisterView(parent, 0, lane * 8, 512, write_defines_parent=lane == 64)
        if reg not in self._registers.values():
            return None
        bit_size = size_bytes * 8 if size_bytes else parent_bits
        whole = bit_size >= parent_bits
        zero_extends = bit_size == 32 and parent_bits == 64
        return RegisterView(
            parent=reg,
            bit_offset=0,
            bit_size=bit_size,
            parent_bit_size=parent_bits,
            write_defines_parent=whole or zero_extends,
        )

    def return_value_reg(self) -> int | None:
        if self._architecture == "aarch64":
            return self._registers.get("x0")
        return self._registers.get("rax" if self._pointer_size == 8 else "eax")
