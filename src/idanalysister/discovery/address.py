"""Read a small, auditable subset of pointer definitions on one fixed route.

Only full-width code pointers and loads from explicitly read-only storage
are eligible. Unknown array subscripts can enumerate a declared array, but
the missing index remains a separate observation.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, NoReturn

from idanalysister.core.aarch64_model import index_value
from idanalysister.core.architecture import architecture_name
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.insn_model import Instruction, Operand, OperandKind
from idanalysister.core.path_conditions import ChoiceKey, Choices
from idanalysister.core.values import unknown
from idanalysister.discovery.models import DiscoveryGap, TargetEvidence
from idanalysister.locators._common import immediate_bits, moved_literal, wrap_to_width
from idanalysister.locators.scalar_locators import condition_code

if TYPE_CHECKING:
    from idanalysister.core.path_replay import Route
    from idanalysister.discovery.session import DiscoverySession


class Missing(Exception):
    def __init__(self, gap: DiscoveryGap):
        self.gap = gap


class Fork(Exception):
    def __init__(self, key: ChoiceKey):
        self.key = key


@dataclass(frozen=True)
class Address:
    """A scalar, or the base of an array with a currently unknown index."""

    value: int
    slot: int | None = None
    count: int = 0
    before: int = 0
    # In relocatable objects a decoded code symbol can sit at address zero.
    # Only direct control operands and exact PC-relative addresses carry it.
    explicit_address: bool = False


class AddressReader:
    def __init__(
        self,
        session: DiscoverySession,
        call: Instruction,
        route: Route | None = None,
        choices: Choices | None = None,
    ):
        self.session = session
        self.call = call
        self.port = session.ex.port
        self.word = self.port.pointer_size()
        self.arm = architecture_name(self.port) == "aarch64"
        self.blocks = route.starts if route else ()
        self.code = [(pos, instr) for pos, body in enumerate(route.code) for instr in body] if route else []
        self.choices = choices or {}
        self.origins = [call.ea]
        self.thunks: list[int] = []
        self.memo: dict[tuple[int, int, int], Address] = {}

    def fail(
        self,
        reason: UnknownReason,
        detail: str,
        slot: int | None = None,
        name: str | None = None,
    ) -> NoReturn:
        raise Missing(
            DiscoveryGap(
                unknown(reason, detail), tuple(self.origins), slot, name, self.blocks, tuple(self.thunks)
            )
        )

    def _valid(self, ea: int, size: int = 1) -> bool:
        return type(ea) is int and 0 <= ea and ea + size < 1 << (8 * self.word)

    def _scalar(self, item: Address) -> int:
        if item.count:
            self.fail(
                UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "multiple pointers within one address", item.slot
            )
        return item.value

    def _blocked_write(self, slot: int, before: int) -> bool:
        """A visible contradictory write takes precedence over segment metadata."""
        sp = self.port.stack_pointer_reg()
        fp = self.port.frame_pointer_reg()
        stack = {sp} if sp is not None else set()
        for position in range(before):
            self.session.charge()
            _, insn = self.code[position]
            if insn.may_write_other_memory or insn.enters_kernel or len(insn.operand_written) != len(insn.operands):
                return True
            if not self.arm and sp not in stack and (insn.is_call or insn.mnem.startswith(("push", "enter"))):
                # An explicitly reassigned SP can place the implicit store
                # (including the x86 CALL return address) over the pointer.
                return True
            for op in insn.operands:
                if not (op.is_memory and insn.is_written(op.number)):
                    continue
                if not op.dtype_size or insn.is_repeated:
                    return True
                if (
                    op.kind is OperandKind.MEM_DIRECT
                    and not op.has_index
                    and self._valid(op.addr, op.dtype_size)
                    and not op.segment_name
                    and op.segment_reg is None
                ):
                    if op.addr < slot + self.word and slot < op.addr + op.dtype_size:
                        return True
                    continue
                if op.reg in stack and (
                    op.reg is not None and not op.has_index and not op.segment_name and op.segment_reg is None
                ):
                    continue
                # A broad, indexed or unknown store may alias the slot.
                return True
            # A frame register can be reused as an ordinary pointer. Accept
            # stack stores only while its link to the stack remains visible.
            prior = stack.copy()
            for reg in insn.implicit_reg_writes:
                if reg == sp and (
                    insn.mnem in ("push", "pop")
                    or insn.is_call
                    or getattr(insn, "writeback", None) is not None
                ):
                    continue
                stack.discard(reg)
            for op in insn.operands:
                if op.kind is not OperandKind.REG or op.reg not in (sp, fp) or not insn.is_written(op.number):
                    continue
                stack.discard(op.reg)
                if op.number != 0 or op.dtype_size != self.word or op.reg is None:
                    continue
                src = insn.operand(1)
                if src is None:
                    continue
                if (
                    insn.mnem == "mov"
                    and src.kind is OperandKind.REG
                    and src.dtype_size == self.word
                    and src.reg in prior
                ):
                    stack.add(op.reg)
                if insn.mnem in ("add", "sub") and insn.operands[-1].kind is OperandKind.IMMEDIATE:
                    base = src if self.arm else op
                    if base.reg in prior and insn.is_read(base.number):
                        stack.add(op.reg)
        return False

    def read_slot(self, slot: int, before: int) -> Address:
        self.session.charge()
        if not self._valid(slot, self.word):
            self.fail(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "pointer slot outside address space")
        name = getattr(self.port, "import_name", lambda _: None)(slot)
        if type(name) is str and name:
            self.fail(UnknownReason.INDIRECT_CONTROL_FLOW, "symbolic import slot", slot, name[:512])
        readonly = getattr(self.port, "is_read_only", None)
        if readonly is None or readonly(slot, self.word) is not True:
            self.fail(UnknownReason.UNVERIFIED_EVIDENCE, "writable or unverified pointer slot", slot)
        if self._blocked_write(slot, before):
            self.fail(UnknownReason.MUTATED_MEMORY_CONTENT, "possible write to pointer slot", slot)
        value = self.port.read_int(slot, self.word)
        if not self._valid(value) or value == 0:
            self.fail(UnknownReason.MEMORY_READ_FAILED, "missing or null pointer", slot)
        return Address(value, slot)

    def _effective(self, op: Operand, before: int, depth: int, *, array: bool) -> Address:
        if op.address_size:
            self.fail(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "reduced pointer address width")
        if op.segment_name or op.segment_reg is not None:
            self.fail(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "segment-relative pointer")
        if op.kind is OperandKind.MEM_DIRECT and op.reg is None:
            base = op.addr
        elif op.kind in (OperandKind.MEM_DISPL, OperandKind.MEM_PHRASE) and op.reg is not None:
            base = self._scalar(self._register(op.reg, before, self.word, depth))
            if type(op.disp) is not int:
                self.fail(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "invalid displacement")
            base += op.disp
        else:
            self.fail(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "invalid memory operand")
        if not self._valid(base):
            self.fail(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "address expression out of range")
        if not op.has_index:
            return Address(base)
        if type(op.scale) is not int or op.scale not in (1, 2, 4, 8):
            self.fail(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "invalid pointer scale")
        count = getattr(self.port, "pointer_table_count", lambda _: None)(base) if array else None
        if type(count) is not int or count <= 0:
            count = None
        try:
            index = self._scalar(self._register(op.index_reg, before, self.word, depth))
        except Missing as exc:
            if (
                exc.gap.failure.reason is UnknownReason.NO_DEFINITION_FOUND
                and count is not None
                and op.scale == self.word
                and self._valid(base, count * self.word)
            ):
                return Address(base, base, count, before)
            raise
        if getattr(op, "extension", None) is not None:
            index = index_value(op, index)
            if index is None:
                self.fail(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "unsupported index extension")
        if count is not None and (op.scale != self.word or index < 0 or index >= count):
            self.fail(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "index outside declared pointer table", base)
        result = base + index * op.scale
        if not self._valid(result):
            self.fail(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "indexed address out of range")
        return Address(result)

    def _memory(self, op: Operand, before: int, depth: int) -> Address:
        if op.dtype_size != self.word:
            self.fail(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "incomplete pointer load")
        address = self._effective(op, before, depth, array=True)
        return address if address.count else self.read_slot(address.value, before)

    def _source(self, src: Operand, width: int, at: int, depth: int) -> Address:
        if (
            src.kind is OperandKind.IMMEDIATE
            and type(src.imm_value) is int
            and src.dtype_size in (1, 2, 4, 8)
        ):
            _, instr = self.code[at]
            if instr.mnem == "mov":
                if not self.arm and src.dtype_size != width and (src.dtype_size, width) != (4, 8):
                    self.fail(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "invalid literal width")
                return Address(wrap_to_width(moved_literal(instr), width))
            if self.arm:
                return Address(wrap_to_width(src.imm_value, width))
            if src.dtype_size <= width:
                return Address(immediate_bits(src, width))
        if src.kind is OperandKind.REG and src.reg is not None and src.dtype_size == width:
            return self._register(src.reg, at, width, depth)
        if src.is_memory and width == self.word:
            return self._memory(src, at, depth)
        self.fail(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "incomplete pointer source")

    def _definition(self, at: int, width: int, depth: int) -> Address:
        pos, instr = self.code[at]
        dst, src = instr.operand(0), instr.operand(1)
        mnem = instr.mnem
        if (
            dst is None
            or src is None
            or not instr.is_written(0)
            or instr.is_repeated
            or instr.is_control_transfer
        ):
            self.fail(UnknownReason.UNSUPPORTED_INSTRUCTION, "unsupported register definition")
        if mnem == "mov" and len(instr.operands) == 2 and instr.is_pure_definition_of(0):
            return self._source(src, width, at, depth)
        if not self.arm and mnem.startswith("cmov") and condition_code(mnem) is not None:
            if len(instr.operands) != 2 or (src.kind is not OperandKind.REG and not src.is_memory):
                self.fail(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "invalid conditional move")
            key = (pos, instr.ea, "conditional_move")
            if key not in self.choices:
                raise Fork(key)
            if self.choices[key]:
                return self._source(src, width, at, depth)
            return self._register(dst.reg, at, width, depth)
        if not self.arm and mnem == "lea" and len(instr.operands) == 2 and instr.is_pure_definition_of(0):
            value = self._effective(src, at, depth, array=False)
            return Address(value.value & ((1 << (width * 8)) - 1))
        if self.arm and mnem in ("adr", "adrp", "adrl") and len(instr.operands) == 2 and width == 8:
            value = src.imm_value if src.kind is OperandKind.IMMEDIATE else src.addr
            if src.kind in (OperandKind.IMMEDIATE, OperandKind.NEAR, OperandKind.MEM_DIRECT) and self._valid(
                value
            ):
                return Address(value, explicit_address=mnem in ("adr", "adrl"))
        if not self.arm and mnem in ("xor", "sub") and src.kind is OperandKind.REG and dst.reg == src.reg:
            return Address(0)
        if mnem in ("add", "sub") and len(instr.operands) == (3 if self.arm else 2):
            base = src if self.arm else dst
            delta = instr.operands[-1]
            if (
                base.kind is OperandKind.REG
                and base.dtype_size == width
                and delta.kind is OperandKind.IMMEDIATE
                and instr.is_read(base.number)
            ):
                previous = self._register(base.reg, at, width, depth)
                amount = self._source(delta, width, at, depth).value
                adjusted = self._scalar(previous) + (amount if mnem == "add" else -amount)
                return Address(adjusted & ((1 << (8 * width)) - 1), previous.slot)
        self.fail(UnknownReason.UNSUPPORTED_INSTRUCTION, f"unsupported destination at {instr.ea:#x}")

    def _register(self, reg: int, before: int, width: int, depth: int = 0) -> Address:
        self.session.charge()
        if depth >= 32:
            self.fail(UnknownReason.BUDGET_EXCEEDED, "pointer definition depth limit")
        if type(reg) is not int or reg < 0 or width not in (4, 8) or width > self.word:
            self.fail(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "invalid pointer register")
        key = reg, before, width
        if key in self.memo:
            return self.memo[key]
        view = self.port.register_view(reg, width)
        if (
            view is None
            or view.bit_offset
            or view.bit_size != 8 * width
            or view.parent_bit_size != 8 * self.word
        ):
            self.fail(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "invalid address register view")
        for at in range(before - 1, -1, -1):
            self.session.charge()
            _, instr = self.code[at]
            if instr.is_call or view.parent in instr.implicit_reg_writes:
                self.origins.append(instr.ea)
                self.fail(UnknownReason.INDIRECT_CONTROL_FLOW, "call or implicit register clobber")
            if len(instr.operand_written) != len(instr.operands):
                self.fail(UnknownReason.UNVERIFIED_EVIDENCE, "missing register write metadata")
            for op in instr.operands:
                if op.kind is not OperandKind.REG or not instr.is_written(op.number):
                    continue
                written = self.port.register_view(op.reg, op.dtype_size)
                if (op.reg if written is None else written.parent) != view.parent:
                    continue
                self.origins.append(instr.ea)
                if (
                    op.number != 0
                    or written is None
                    or written.bit_offset
                    or op.dtype_size not in (4, 8)
                    or op.dtype_size > self.word
                    or written.bit_size != op.dtype_size * 8
                    or (op.dtype_size < width and not written.write_defines_parent)
                ):
                    self.fail(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "partial or ambiguous target write")
                value = self._definition(at, op.dtype_size, depth + 1)
                if width < op.dtype_size:
                    value = Address(self._scalar(value) & ((1 << (width * 8)) - 1), value.slot)
                self.memo[key] = value
                return value
        self.fail(UnknownReason.NO_DEFINITION_FOUND, "unbound target or index register")

    def pointer(self) -> Address:
        native = getattr(self.call, "native_mnem", "")
        if self.arm and native and native not in ("b", "br", "bl", "blr", "call", "jmp"):
            self.fail(UnknownReason.UNSUPPORTED_INSTRUCTION, "unsupported AArch64 control transfer")
        op = self.call.operand(0)
        if op is None:
            self.fail(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "missing call target")
        if op.kind is OperandKind.NEAR and self._valid(op.addr):
            return Address(op.addr, explicit_address=True)
        if op.kind is OperandKind.REG and op.dtype_size == self.word:
            return self._register(op.reg, len(self.code), self.word)
        if op.is_memory:
            return self._memory(op, len(self.code), 0)
        self.fail(UnknownReason.UNSUPPORTED_OPERAND_SHAPE, "unsupported call target")

    def target(self, address: Address, *, indexed: bool = False) -> tuple[int, TargetEvidence]:
        """Resolve marked direct thunks or verified read-only pointer thunks."""
        self.thunks.clear()
        raw = self.call.operand(0)
        indirect = raw.kind is not OperandKind.NEAR
        ea, slot = address.value, address.slot
        explicit = address.explicit_address
        kind = "table" if indexed else "pointer" if slot is not None else "register" if indirect else "direct"
        while True:
            self.session.charge()
            if not self._valid(ea) or (ea == 0 and not explicit):
                self.fail(UnknownReason.NO_DEFINITION_FOUND, "invalid or null target", slot)
            owner = self.port.get_func_start(ea)
            if owner is not None and owner != ea:
                self.fail(UnknownReason.INDIRECT_CONTROL_FLOW, "transfer into a function body", slot)
            if not self.call.is_call and self.port.get_func_start(self.call.ea) == ea:
                self.fail(UnknownReason.INDIRECT_CONTROL_FLOW, "local control flow", slot)
            if ea in self.thunks:
                self.fail(UnknownReason.LOOP_NON_CONVERGENT, "thunk cycle", slot)
            chain = getattr(self.port, "thunk_target", lambda _: None)(ea)
            if chain is None:
                if (ea == 0 or indirect or self.thunks) and (
                    owner != ea
                    or not self.port.is_instruction_head(ea)
                    or self.session.ex.cache.get(ea) is None
                ):
                    self.fail(UnknownReason.NO_DEFINITION_FOUND, "unverified function entry", slot)
                break
            if len(self.thunks) >= 8:
                self.fail(UnknownReason.BUDGET_EXCEEDED, "thunk chain limit", slot)
            self.thunks.append(ea)
            direct, pointer = chain
            head = self.session.ex.cache.get(ea)
            if head is None or owner != ea or head.ea != ea or not self.port.is_instruction_head(ea):
                self.fail(UnknownReason.UNVERIFIED_EVIDENCE, "undecoded thunk", slot)
            # A thunk can adjust arguments. Only a transparent jump
            # justifies reusing the incoming register and stack positions.
            op = head.operand(0)
            if head.mnem != "jmp" or op is None or head.implicit_reg_writes:
                self.fail(UnknownReason.UNSUPPORTED_INSTRUCTION, "nontransparent thunk", slot)
            if (
                op.kind is OperandKind.MEM_DIRECT
                and not op.has_index
                and not op.segment_name
                and op.segment_reg is None
                and op.dtype_size == self.word
                and op.reg is None
            ):
                if pointer is not None and pointer != op.addr:
                    self.fail(UnknownReason.UNVERIFIED_EVIDENCE, "thunk slot mismatch", slot)
                pointer = op.addr
            elif op.kind is not OperandKind.NEAR or op.addr != direct or pointer is not None:
                self.fail(UnknownReason.UNVERIFIED_EVIDENCE, "unverified thunk target", slot)
            if pointer is not None:
                next_target = self.read_slot(pointer, len(self.code))
                ea, slot, explicit = next_target.value, pointer, False
            elif direct is not None:
                ea, explicit = direct, True
            else:
                self.fail(UnknownReason.INDIRECT_CONTROL_FLOW, "unresolved thunk", slot)
        return ea, TargetEvidence(
            "thunk" if self.thunks else kind,
            tuple(dict.fromkeys(self.origins)),
            slot,
            tuple(self.thunks),
            self.blocks,
            verified=owner == ea and not indexed,
        )
