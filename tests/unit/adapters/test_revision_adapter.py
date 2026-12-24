"""Check the extra IDA inferences in 2.0.1 against their near misses."""

import sys
from dataclasses import replace
from types import SimpleNamespace as NS

import pytest

from idanalysister import Concrete
from idanalysister.adapters import ida_sdk
from idanalysister.adapters.hexrays_backend import HexraysBackend
from idanalysister.adapters.ida_port_impl import IdaPortImpl, _safe
from idanalysister.adapters.x86_implicit import allocates_stack
from idanalysister.core.cfg_model import CfgModel
from idanalysister.core.ida_types import BasicBlockInfo, RegisterView
from idanalysister.core.insn_model import Operand, OperandKind
from idanalysister.core.x86_model import X86Instruction
from idanalysister.errors import WrongThreadError

from ..conftest import EAX, ECX, EDX, imm, insn, mem_direct, mem_phrase, reg

BAD = 2**64 - 1


@pytest.mark.parametrize("name", ["allocate", "allocation", "_allocate_pool", "chkstk_wrapper", "alloca_probeX"])
def test_prefix_does_not_make_an_ordinary_function_a_stack_probe(name):
    assert not allocates_stack(name)


@pytest.mark.parametrize("name", ["__alloca", "_alloca_probe", "__alloca_probe_8", "__alloca_probe_16", "___chkstk"])
def test_known_stack_probes(name):
    assert allocates_stack(name)


@pytest.mark.parametrize("widths, expected", [([1], True), ([1, 1], True), ([1, 2], False),
                                               ([0, 1], False), ([0], False), ([], False)])
def test_only_32_bit_code_requires_every_code_segment(monkeypatch, widths, expected):
    monkeypatch.setitem(sys.modules, "ida_segment", NS(SEG_CODE=2, SEG_NORM=3))
    monkeypatch.setitem(sys.modules, "idautils", NS(Segments=lambda: range(len(widths))))
    monkeypatch.setattr(ida_sdk, "segment_info", lambda i: NS(type=2, bitness=widths[i]))
    assert ida_sdk.only_32_bit_code() is expected


def test_an_incomplete_segment_inventory_cannot_establish_32_bit_code(monkeypatch):
    monkeypatch.setitem(sys.modules, "ida_segment", NS(SEG_CODE=2, SEG_NORM=3))
    monkeypatch.setitem(sys.modules, "idautils", NS(Segments=lambda: (0, 1)))
    monkeypatch.setattr(ida_sdk, "segment_info", lambda i: None if i else NS(type=2, bitness=1))
    assert not ida_sdk.only_32_bit_code()


def test_outside_source_at_a_block_start_keeps_the_gap_in_the_graph(monkeypatch):
    monkeypatch.setitem(sys.modules, "ida_idaapi", NS(BADADDR=BAD))
    port = IdaPortImpl()
    monkeypatch.setattr(port, "_is_unresolved_jump", lambda b: True)
    # An address-taken block may have another entry via an unresolved
    # branch. The code reference to the address is itself at block start.
    monkeypatch.setattr(port, "_outside_entry", lambda *a: 0x10)
    blocks = (BasicBlockInfo(0x10, 0x20, (0x20,), ()), BasicBlockInfo(0x20, 0x30, (), (0x10,)))
    cfg = CfgModel(0x10, port._with_outside_entries(blocks, 0x10))
    assert cfg.predecessors(cfg.blocks[1]) == (blocks[0],)
    assert len(cfg.blocks[1].pred_starts) == 2


def test_an_external_tail_placeholder_has_only_this_functions_edges(monkeypatch):
    monkeypatch.setitem(sys.modules, "ida_idaapi", NS(BADADDR=BAD))
    port = IdaPortImpl()
    monkeypatch.setattr(port, "prev_head", lambda *_: None)
    monkeypatch.setattr(port, "_outside_entry", lambda *_: 0x48)
    # An empty exit node for a target shared by two callers. The second
    # caller cannot supply an incoming path through the first function.
    blocks = (BasicBlockInfo(8, 49, (0x98,), ()), BasicBlockInfo(0x98, 0x98, (), (8,)))
    assert port._with_outside_entries(blocks, 8) == blocks


def test_call_to_the_next_instruction_is_not_an_unmodelled_entry(monkeypatch):
    port = IdaPortImpl()
    monkeypatch.setitem(sys.modules, "ida_idaapi", NS(BADADDR=BAD))
    monkeypatch.setitem(sys.modules, "ida_xref", NS(get_first_fcref_to=lambda ea: 0x11,
                                                   get_next_fcref_to=lambda ea, prev: BAD))
    call = X86Instruction(ea=0x11, mnem="call", itype=1, size=5, local_call_target=0x16)
    monkeypatch.setattr(port, "get_func_start", lambda ea: 0x10)
    monkeypatch.setattr(port, "decode_at", lambda ea: call)
    block = BasicBlockInfo(0x16, 0x20, (), (0x10,))
    assert port._outside_entry(block, 0x10, False) is None


def test_register_reads_in_push_and_after_partial_writes(monkeypatch):
    port = IdaPortImpl()
    monkeypatch.setattr(port, "pointer_size", lambda: 4)
    monkeypatch.setattr(port, "register_by_name", {"eax": EAX, "ecx": ECX, "edx": EDX}.get)
    monkeypatch.setattr(port, "register_view", lambda n, w: RegisterView(n, 0, 8*w, 32, w == 4))
    monkeypatch.setattr(port, "get_func_start", lambda ea: 0x10)
    code = {0x10: insn(0x10, "push", 2, [mem_phrase(0, ECX)], written=(False,))}
    monkeypatch.setattr(port, "decode_at", code.get)
    assert port._takes_register_arguments(0x10)
    code[0x10] = insn(0x10, "mov", 2, [reg(0, EDX, 2), imm(1, 1, 2)])
    code[0x12] = insn(0x12, "mov", 2, [reg(0, EAX), reg(1, EDX)])
    assert port._takes_register_arguments(0x10)
    code[0x10] = insn(0x10, "mov", 2, [reg(0, EDX), imm(1, 1)])
    assert not port._takes_register_arguments(0x10)


def test_ambiguous_decorated_names_never_choose_an_unrelated_arity(monkeypatch):
    names = {0x10: "_Work@4", 0x20: "_Work@8", 0x30: "__imp__Work@4"}
    monkeypatch.setitem(sys.modules, "ida_idaapi", NS(BADADDR=BAD))
    monkeypatch.setitem(sys.modules, "idautils", NS(Names=names.items))
    monkeypatch.setitem(sys.modules, "ida_name", NS(get_name_ea=lambda _, name: next(
        (ea for ea, other in names.items() if name == other), BAD)))
    port = IdaPortImpl()
    assert port.address_of_name("Work") is None
    assert port.address_of_name("_Work@8") == 0x20
    del names[0x20]
    assert port.address_of_name("Work") == 0x30
    names[0x40] = "Work"
    assert port.address_of_name("Work") == 0x40


def test_hexrays_places_require_unique_whole_locations(monkeypatch):
    monkeypatch.setitem(sys.modules, "ida_hexrays", NS(minsn_visitor_t=object, m_call=1, m_icall=2, mop_f=3))

    def arg(number, reg=None, offset=0):
        location = NS(is_reg1=lambda: reg is not None, reg1=lambda: reg, regoff=lambda: offset,
                      is_stkoff=lambda: reg is None, stkoff=lambda: offset)
        return NS(argloc=location, value=number, size=4)

    def visit(visitor):
        args = [arg(1, EAX, 1), arg(2, ECX), arg(3, ECX), arg(4, ECX),
                arg(5), arg(6), arg(7, EDX), arg(8, offset=4),
                arg(9, offset=14), arg(10, offset=12), arg(11, offset=17)]
        visitor.curins = NS(ea=1, opcode=1, d=NS(t=3, f=NS(args=args)))
        visitor.visit_minsn()

    backend = HexraysBackend()
    monkeypatch.setattr(backend, "_mop_to_value", lambda operand: Concrete(operand.value))
    result = backend._read_call_args(NS(for_all_insns=visit), 1, 2)
    assert result == {0: Concrete(1), 1: Concrete(2)}
    assert result.places == {("register", EDX): (4, Concrete(7)), ("stack", 4): (4, Concrete(8))}


def test_nested_sdk_wrappers_do_not_swallow_a_wrong_thread_error():
    error = WrongThreadError("thread affinity")

    @_safe(default=None)
    def lookup():
        raise error

    with pytest.raises(WrongThreadError) as raised:
        lookup()
    assert raised.value is error


@pytest.mark.parametrize("sdk", (None, NS(), NS(is_main_thread=lambda: True)))
def test_optional_thread_check_accepts_legacy_sdk(monkeypatch, sdk):
    monkeypatch.setitem(sys.modules, "ida_pro", sdk)
    assert IdaPortImpl().ensure_main_thread() is None


def test_optional_thread_check_reports_wrong_thread(monkeypatch):
    monkeypatch.setitem(sys.modules, "ida_pro", NS(is_main_thread=lambda: False))
    with pytest.raises(WrongThreadError, match="execute_sync"):
        IdaPortImpl().ensure_main_thread()


def test_a_thunk_label_does_not_prove_parameter_transparency(monkeypatch):
    port = IdaPortImpl()
    monkeypatch.setattr(port, "get_func_end", lambda ea: 0x17)
    monkeypatch.setattr(port, "thunk_target", lambda ea: (0x100, None))
    code = {
        0x10: insn(0x10, "add", 2, [reg(0, ECX), imm(1, 4)]),
        0x12: insn(0x12, "jmp", 5, [Operand(OperandKind.NEAR, 0, addr=0x100)]),
    }
    monkeypatch.setattr(port, "decode_at", code.get)
    assert not port._stands_for(0x10, 0x100)
    code[0x10] = insn(0x10, "nop", 2, [])
    assert port._stands_for(0x10, 0x100)
    code[0x12] = insn(0x12, "jmp", 5, [Operand(OperandKind.NEAR, 0, addr=0x200)])
    assert not port._stands_for(0x10, 0x100)


def test_only_transfers_through_the_declared_import_count_as_calls(monkeypatch):
    port = IdaPortImpl()
    slot = mem_direct(0, 0x900)
    code = {
        0x10: insn(0x10, "call", 6, [slot]),
        0x20: insn(0x20, "jmp", 6, [slot]),
        0x30: insn(0x30, "mov", 6, [reg(0, ECX), replace(slot, number=1)]),
        0x40: insn(0x40, "call", 7, [replace(slot, index_reg=ECX)]),
        0x50: insn(0x50, "call", 7, [replace(slot, segment_name="fs")]),
        0x60: insn(0x60, "call", 6, [replace(slot, addr=0x901)]),
    }
    monkeypatch.setitem(sys.modules, "ida_xref", NS(fl_CN=1, fl_CF=2, fl_JN=3, fl_JF=4, dr_R=5))
    monkeypatch.setitem(sys.modules, "idautils", NS(XrefsTo=lambda *_: [NS(frm=ea, type=5) for ea in code]))
    monkeypatch.setattr(port, "decode_at", code.get)
    monkeypatch.setattr(port, "get_func_end", lambda ea: ea + 6)
    monkeypatch.setattr(port, "thunk_target", lambda ea: (0x100, 0x900))
    monkeypatch.setattr(port, "import_name", lambda ea: "Work" if ea == 0x900 else None)
    assert port.code_refs_to(0x900) == (0x10, 0x20)
    assert port.code_refs_to(0x901) == ()
    assert port._stands_for(0x20, 0x900)
    # The current import binding can differ from the one in the file.
    assert not port._stands_for(0x20, 0x100)
    assert not port._stands_for(0x30, 0x900)


def test_stubs_via_pointer_slots_require_a_verified_binding(monkeypatch):
    port = IdaPortImpl()
    # A declared pointer table may contain many references to the same target.
    slots = tuple(range(0x1000, 0x1100, 4))
    refs = {0x100: slots}
    refs.update({slot: (slot + 0x1000,) for slot in slots})
    monkeypatch.setitem(sys.modules, "idautils", NS(XrefsTo=lambda ea, _: [NS(frm=v) for v in refs[ea]]))
    monkeypatch.setattr(port, "get_func_start", lambda ea: None if ea in slots else ea)
    monkeypatch.setattr(port, "get_func_end", lambda ea: ea + 6)
    monkeypatch.setattr(port, "decode_at", lambda ea: insn(ea, "jmp", 6, [mem_direct(0, ea - 0x1000)]))
    monkeypatch.setattr(port, "thunk_target", lambda ea: (0x100, ea - 0x1000))
    monkeypatch.setattr(port, "import_name", lambda slot: None)
    monkeypatch.setattr(port, "pointer_size", lambda: 4)
    monkeypatch.setattr(port, "is_read_only", lambda ea, size: ea != slots[0])
    monkeypatch.setattr(port, "read_int", lambda ea, size: 0x200 if ea == slots[1] else 0x100)
    assert port.stubs_of(0x100) == tuple(slot + 0x1000 for slot in slots[2:])
