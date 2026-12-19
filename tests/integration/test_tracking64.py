"""Callee-entry offsets, derived values and surviving copies on x86-64."""

import pytest

from idanalysister import MS_X64, SYSV_X64, Concrete, ParamExtractor, Symbolic, Unknown

from .conftest import open_fixture, tracking_query

pytestmark = pytest.mark.requires_ida


@pytest.fixture(scope="module")
def extractor():
    with open_fixture("tracking64"):
        yield ParamExtractor()


@pytest.mark.parametrize(
    "name, abi, index, count, offset, register, value",
    [
        ("ms_stack", MS_X64, 4, 6, 0x28, "r10", Concrete(51)),
        ("ms_stack", MS_X64, 5, 6, 0x30, "r11", Symbolic("arg5")),
        ("sysv_stack", SYSV_X64, 6, 8, 8, "r10", Symbolic("arg6")),
        ("sysv_stack", SYSV_X64, 7, 8, 16, "r11", Concrete(39)),
    ],
)
def test_stack_arguments_with_and_without_shadow_space(extractor, name, abi, index, count, offset, register, value):
    result, _ = tracking_query(extractor, name, index, abi, count)
    assert (result.entry.stack_offset, result.entry.size) == (offset, 8)
    assert result.value == value
    copies = {(loc.reg, loc.stack_offset) for loc in result.live_locations}
    expected = {(extractor.port.register_by_name(register), None)}
    if isinstance(value, Symbolic):
        expected.add((None, offset))
    assert copies == expected
    assert all(loc.size == 8 and loc.value == Symbolic(f"arg{index}") for loc in result.live_locations)


def test_register_copy_and_derived_values_survive_spill_and_reload(extractor):
    result, code = tracking_query(extractor, "derive_and_spill", 0, SYSV_X64, 1)
    reg = extractor.port.register_by_name
    assert result.value == Concrete(0)
    assert [loc.reg for loc in result.live_locations] == [reg("rbx")]
    assert {(loc.reg, loc.stack_offset): loc.value.expr for loc in result.derived_values} == {
        (reg("rax"), None): "(arg0 + 0x10)",
        (reg("rsi"), None): "(arg0 + 0x8)",
        (reg("rdx"), None): "(arg0 - 0x4)",
        (None, -16): "(arg0 + 0x8)",
        (reg("r8"), None): "(arg0 + 0x8)",
    }
    assert result.last_use == code[-1]
    assert {d.mnemonic for d in result.definitions} == {"mov", "lea", "add", "sub"}


def test_call_clobbers_volatile_copies_but_not_rbx(extractor):
    result, code = tracking_query(extractor, "saved_copy", 0, SYSV_X64, 1)
    assert isinstance(result.value, Unknown)
    assert [loc.reg for loc in result.live_locations] == [extractor.port.register_by_name("rbx")]
    assert result.last_use == code[2]


def test_32_bit_move_does_not_preserve_whole_64_bit_argument(extractor):
    result, _ = tracking_query(extractor, "truncate_copy", 0, SYSV_X64, 1)
    reg = extractor.port.register_by_name
    assert result.value == Concrete(0)
    assert [loc.reg for loc in result.live_locations] == [reg("rdx")]
    (derived,) = result.derived_values
    assert derived.reg == reg("rax") and derived.value != Symbolic("arg0")


@pytest.mark.parametrize("index, role, reg", [(0, "index", "rdi"), (1, "base", "rsi")])
def test_scaled_index_and_base_are_address_uses_only(extractor, index, role, reg):
    result, code = tracking_query(extractor, "indexed_read", index, SYSV_X64, 2)
    (access,) = result.uses
    assert (access.ea, access.role, access.operand_index) == (code[1], role, 1)
    assert access.location.reg == extractor.port.register_by_name(reg)
    assert not result.definitions and not result.derived_values
