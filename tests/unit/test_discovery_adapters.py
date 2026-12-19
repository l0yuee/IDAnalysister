"""Public metadata adapters, transparent jump thunks and AAPCS64 calls."""

import sys
from types import SimpleNamespace

import pytest

from idanalysister import Concrete, FASTCALL, FunctionSpec, ParamExtractor, UnknownReason
from idanalysister.adapters.fake_port import FakeIdaPort
from idanalysister.adapters.ida_port import IdaPort
from idanalysister.adapters.ida_port_impl import IdaPortImpl
from idanalysister.conventions.templates import AAPCS64

from .conftest import ECX, imm, insn, mem_direct, mem_displ, reg
from .test_discovery import addresses, assign, indirect, leaves
from .test_return_transport import function, transfer


def test_only_final_signature_applies_through_transparent_thunks(port):
    function(port, assign(0x100, ECX, 4), transfer(0x101, 0x200))
    function(port, transfer(0x200, 0x300, tail=True))
    function(port, indirect(0x300, mem_direct(0, 0x800), tail=True))
    port.set_thunk(0x200, 0x300)
    port.set_thunk(0x300, slot_ea=0x800)
    port.set_pointer_table(0x800, [0x400])
    leaves(port, 0x400)
    signatures = {0x200: FunctionSpec(FASTCALL, 2), 0x400: FunctionSpec(FASTCALL, 1)}
    with ParamExtractor(port) as ex:
        site = ex.discover_call(0x101, signatures=signatures, analyze=True)
        assert site.is_unique and addresses(site) == (0x400,)
        selected = site.target(0x400)
        proof = selected.evidence[0]
        assert proof.kind == "thunk" and proof.thunk_eas == (0x200, 0x300)
        assert proof.slot_ea == 0x800 and proof.verified
        assert len(selected.result.arguments) == 1 and selected.result.argument(0).raw_value == Concrete(4)
        port.set_import(0x800, "fixture_symbol")
        updated = ex.discover_call(0x101)
        assert not updated.targets and not updated.complete and len(updated.unresolved) == 1
        gap = updated.unresolved[0]
        assert (gap.import_name, gap.slot_ea, gap.thunk_eas) == ("fixture_symbol", 0x800, (0x200, 0x300))


def test_declared_direct_thunk_cannot_bypass_a_writable_operand(port):
    leaves(port, 0x300)
    function(port, transfer(0x100, 0x200))
    function(port, indirect(0x200, mem_direct(0, 0x800), tail=True))
    port.set_pointer_table(0x800, [0x300], read_only=False)
    port.set_thunk(0x200, 0x300)
    site = ParamExtractor(port).discover_call(0x100)
    assert not site.targets and site.unresolved[0].slot_ea == 0x800
    assert site.failure.reason is UnknownReason.UNVERIFIED_EVIDENCE


@pytest.mark.parametrize("bad", ["side_effect", "mismatch", "slot", "no_code", "narrow"])
def test_nontransparent_thunks_cannot_supply_a_target_signature(port, bad):
    leaves(port, 0x300, 0x400)
    function(port, transfer(0x100, 0x200))
    if bad == "side_effect":
        function(port, assign(0x200, ECX, 9), transfer(0x201, 0x300, tail=True))
    if bad == "mismatch":
        function(port, transfer(0x200, 0x400, tail=True))
    if bad in ("slot", "narrow"):
        size = 2 if bad == "narrow" else 4
        function(port, indirect(0x200, mem_direct(0, 0x800, size), tail=True))
        port.set_pointer_table(0x800, [0x300, 0x400])
    port.set_thunk(0x200, 0x300, slot_ea=0x804 if bad == "slot" else None)
    site = ParamExtractor(port).discover_call(
        0x100, analyze=True, signatures={0x300: FunctionSpec(FASTCALL, 1)}
    )
    assert not site.targets and site.failure is not None and site.unresolved[0].thunk_eas == (0x200,)


def test_thunk_cycles_and_depth_limit(port):
    function(port, transfer(0x100, 0x200))
    for ea in range(0x200, 0x209):
        function(port, transfer(ea, ea + 1, tail=True))
        port.set_thunk(ea, ea + 1)
    leaves(port, 0x209)
    ex = ParamExtractor(port)
    site = ex.discover_call(0x100)
    assert site.truncated and not site.targets and len(site.unresolved[0].thunk_eas) == 8
    function(port, transfer(0x201, 0x200, tail=True))
    port.set_thunk(0x201, 0x200)
    site = ex.discover_call(0x100)
    assert site.failure.reason is UnknownReason.LOOP_NON_CONVERGENT
    assert site.unresolved[0].thunk_eas == (0x200, 0x201)


@pytest.mark.parametrize("tail", [True, False])
@pytest.mark.parametrize("address", ["adr", "adrl", "adrp"])
def test_arm64_register_transfer_and_target_arguments(address, tail):
    port = FakeIdaPort(architecture="aarch64")
    x0, x8 = (port.register_by_name(n) for n in ("x0", "x8"))
    function(port, insn(0x2200, "ret", 4, []))
    function(
        port,
        insn(0x100, address, 4, [reg(0, x8, 8), imm(1, 0x2000, 8)]),
        insn(0x104, "add", 4, [reg(0, x8, 8), reg(1, x8, 8), imm(2, 0x200, 8)]),
        insn(0x108, "mov", 4, [reg(0, x0, 8), imm(1, 7, 8)]),
        insn(0x10C, "br" if tail else "blr", 4, [reg(0, x8, 8)]),
    )
    report = ParamExtractor(port).discover_calls(
        0x100, analyze=True, signatures={0x2200: FunctionSpec(AAPCS64, 1)}
    )
    assert report.complete and len(report.call_sites) == 1
    item = report.call_sites[0]
    assert item.is_tail is tail and item.indirect and item.is_unique
    assert item.target(0x2200).evidence[0].origin_eas == (0x10C, 0x104, 0x100)
    assert item.target(0x2200).result.argument(0).raw_value == Concrete(7)


def test_arm64_readonly_load_and_authenticated_branch_stops():
    arm = FakeIdaPort(architecture="aarch64")
    x8, x9 = (arm.register_by_name(n) for n in ("x8", "x9"))
    function(arm, insn(0x2000, "ret", 4, []))
    arm.set_pointer_table(0x3000, [0, 0x2000])
    function(
        arm,
        insn(0x100, "mov", 4, [reg(0, x9, 8), imm(1, 0x3000, 8)]),
        insn(0x104, "ldr", 4, [reg(0, x8, 8), mem_displ(1, x9, 8, 8)]),
        insn(0x108, "blr", 4, [reg(0, x8, 8)]),
    )
    ex = ParamExtractor(arm)
    assert ex.discover_call(0x108).target(0x2000).evidence[0].slot_ea == 0x3008
    arm.add_instruction(insn(0x108, "blraa", 4, [reg(0, x8, 8), reg(1, x9, 8)]))
    assert ex.discover_call(0x108).failure.reason is UnknownReason.UNSUPPORTED_INSTRUCTION


def test_port_optional_metadata_has_conservative_defaults(port):
    assert not IdaPort.is_read_only(port, 0, 1)
    assert IdaPort.pointer_table_count(port, 0) is None
    assert IdaPort.thunk_target(port, 0) is None
    assert IdaPort.import_name(port, 0) is None


@pytest.mark.parametrize(
    "start,size,on", [(True, 1, True), (-1, 1, False), (0, 0, False), (0, 1, 1), (2**32, 4, True)]
)
def test_bad_synthetic_permissions_rejected(port, start, size, on):
    with pytest.raises(ValueError):
        port.set_read_only(start, size, on)


@pytest.mark.parametrize("contents", [[], (True,), (-1,), (2**32,), "not an array"])
def test_bad_synthetic_table_rejected(port, contents):
    with pytest.raises(ValueError):
        port.set_pointer_table(0, contents)


def test_adapter_requires_entire_range_readonly_and_loaded(monkeypatch):
    segment = SimpleNamespace(start_ea=0x800, end_ea=0x810, perm=4)
    monkeypatch.setitem(
        sys.modules, "ida_segment", SimpleNamespace(getseg=lambda _: segment, SEGPERM_READ=4, SEGPERM_WRITE=2)
    )
    monkeypatch.setitem(sys.modules, "ida_bytes", SimpleNamespace(is_loaded=lambda ea: ea != 0x804))
    port = IdaPortImpl()
    assert port.is_read_only(0x800, 4)
    for start, size in ((0x7FF, 4), (0x800, 8), (0x80D, 4), (0x800, 0), (False, 4)):
        assert not port.is_read_only(start, size)
    for perm in (0, 1, 2, 6, 7):
        segment.perm = perm
        assert not port.is_read_only(0x800, 4)


def test_adapter_requires_declared_pointer_elements(monkeypatch):
    db = SimpleNamespace(
        get_full_flags=lambda _: 1,
        get_item_head=lambda _: 0x800,
        is_data=lambda _: True,
        is_off0=lambda _: True,
        get_data_elsize=lambda *_: 8,
        get_item_size=lambda _: 32,
    )
    monkeypatch.setitem(sys.modules, "ida_bytes", db)
    port = IdaPortImpl()
    monkeypatch.setattr(port, "pointer_size", lambda: 8)
    assert port.pointer_table_count(0x800) == 4
    assert port.pointer_table_count(0x808) is None
    db.get_item_size = lambda _: 30
    assert port.pointer_table_count(0x800) is None
    db.get_item_size = lambda _: 32
    db.is_off0 = lambda _: False
    assert port.pointer_table_count(0x800) is None


def test_adapter_import_cache_revision_and_ordinal(monkeypatch):
    enumerations = []

    def names(index, add):
        enumerations.append(index)
        add(0x800, "lookup", 1)
        add(0x804, None, 2)

    monkeypatch.setitem(
        sys.modules,
        "ida_nalt",
        SimpleNamespace(
            get_import_module_qty=lambda: 1,
            enum_import_names=names,
        ),
    )
    port = IdaPortImpl()
    assert port.import_name(0x800) == "lookup" and port.import_name(0x804) == "ordinal 2"
    assert port.import_name(0x808) is None and enumerations == [0]
    port.clear_cached_metadata()
    assert port.import_name(0x800) == "lookup" and enumerations == [0, 0]


def test_adapter_thunk_rejects_missing_flag_and_normalizes_invalid_ea(monkeypatch):
    func = SimpleNamespace(start_ea=0x200, flags=2)
    funcs = SimpleNamespace(
        get_func=lambda _: func, FUNC_THUNK=2, calc_thunk_func_target=lambda _: (0xFFFFFFFF, 0x800)
    )
    monkeypatch.setitem(sys.modules, "ida_funcs", funcs)
    monkeypatch.setitem(sys.modules, "ida_idaapi", SimpleNamespace(BADADDR=0xFFFFFFFF))
    port = IdaPortImpl()
    assert port.thunk_target(0x200) == (None, 0x800)
    assert port.thunk_target(0x201) is None
    funcs.calc_thunk_func_target = lambda _: 0x300
    assert port.thunk_target(0x200) == (0x300, None)
    func.flags = 0
    assert port.thunk_target(0x200) is None


@pytest.mark.parametrize("method", ["adr", "adrl", "copy", "direct", "adrp", "mov", "table", "sub"])
@pytest.mark.parametrize("entry", [True, False])
def test_relocatable_zero_entry_requires_exact_address_and_function(method, entry):
    from .test_return_aarch64 import branch

    port = FakeIdaPort(architecture="aarch64")
    x0, x1, x8, x9 = (port.register_by_name(n) for n in ("x0", "x1", "x8", "x9"))
    if entry:
        function(
            port, insn(0, "add", 4, [reg(0, x0, 8), reg(1, x0, 8), reg(2, x1, 8)]), insn(4, "ret", 4, [])
        )
    port.set_pointer_table(0x3000, [0])
    code = []
    if method == "copy":
        code += [
            insn(0x100, "adr", 4, [reg(0, x8, 8), imm(1, 0, 8)]),
            insn(0x104, "mov", 4, [reg(0, x9, 8), reg(1, x8, 8)]),
        ]
    elif method == "table":
        code.append(insn(0x100, "ldr", 4, [reg(0, x9, 8), mem_direct(1, 0x3000, 8)]))
    elif method == "sub":
        code += [
            insn(0x100, "adr", 4, [reg(0, x9, 8), imm(1, 4, 8)]),
            insn(0x104, "sub", 4, [reg(0, x9, 8), reg(1, x9, 8), imm(2, 4, 8)]),
        ]
    elif method != "direct":
        code.append(insn(0x100, method, 4, [reg(0, x9, 8), imm(1, 0, 8)]))
    code += [
        insn(0x108, "mov", 4, [reg(0, x0, 8), imm(1, 25, 8)]),
        insn(0x10C, "mov", 4, [reg(0, x1, 8), imm(1, 42, 8)]),
        branch(0x110, 0) if method == "direct" else insn(0x110, "blr", 4, [reg(0, x9, 8)]),
    ]
    function(port, *code)
    with ParamExtractor(port) as ex:
        scan = ex.discover_calls(code[0].ea, signatures={0: FunctionSpec(AAPCS64, 2, 8)}, analyze=True)
        (site,) = scan.call_sites
        if entry and method in ("adr", "adrl", "copy", "direct"):
            assert site.is_unique and site.target(0).evidence[0].verified
            assert [a.raw_value for a in site.target(0).result.arguments] == [Concrete(25), Concrete(42)]
        else:
            assert not site.is_unique and site.targets == () and site.unresolved


@pytest.mark.parametrize("architecture", ["x86_64", "aarch64"])
def test_full_width_pointer_literal_respects_source_architecture(architecture):
    short = 0x80000200
    extended = 0xFFFFFFFF80000200
    arm = architecture == "aarch64"
    port = FakeIdaPort(architecture=architecture, pointer_size=8)
    target = port.register_by_name("x8" if arm else "rax")
    for ea in (short, extended):
        function(port, insn(ea, "ret", 4, []))
    function(
        port,
        insn(0x100, "mov", 4, [reg(0, target, 8), imm(1, short, 4)]),
        insn(0x104, "blr" if arm else "call", 4, [reg(0, target, 8)], written=(False,)),
    )
    result = ParamExtractor(port).discover_call(0x104)
    assert result.is_unique and addresses(result) == (short if arm else extended,)
