from idanalysister.core.bitslice import int_of, opaque, sign_extend_value, slice_value
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.values import Concrete, MemoryRef, Symbolic, Unknown, ValueKind, unknown

POINTER = Concrete(0x404000, ValueKind.POINTER)


def test_slice_that_changes_nothing_returns_the_value_itself():
    assert slice_value(POINTER, 0, 32) is POINTER


def test_slice_of_a_constant():
    assert slice_value(Concrete(0x1234), 8, 8) == Concrete(0x12)
    assert slice_value(Concrete(-1), 0, 32) == Concrete(0xFFFFFFFF)


def test_slice_of_a_memory_read_moves_its_address():
    loaded = MemoryRef(addr=0x1000, value=Concrete(0x11223344))
    assert slice_value(loaded, 16, 8) == MemoryRef(addr=0x1002, value=Concrete(0x22))


def test_slice_of_a_symbol_names_the_bits_once():
    low = slice_value(Symbolic("arg0"), 0, 8)
    assert low == Symbolic("(arg0 & 0xff)")
    assert slice_value(low, 0, 8) == low
    assert slice_value(Symbolic("arg0"), 8, 8) == Symbolic("((arg0 >> 8) & 0xff)")
    assert slice_value(Symbolic("arg0"), 0, 32) == Symbolic("arg0")


def test_mask_inside_an_operand_is_not_a_mask_of_the_whole():
    extended = sign_extend_value(Symbolic("(arg0 & 0xffff)"), 16, 32)
    assert extended == Symbolic("sext16(arg0 & 0xffff)")
    assert slice_value(extended, 0, 16) != extended


def test_sign_extension():
    assert sign_extend_value(Concrete(0x80), 8, 32) == Concrete(0xFFFFFF80)
    assert sign_extend_value(Concrete(0x7F), 8, 32) == Concrete(0x7F)
    assert sign_extend_value(Symbolic("(arg0 & 0xff)"), 8, 32) == Symbolic("sext8(arg0 & 0xff)")


def test_unknown_passes_through_with_its_reason():
    reason = unknown(UnknownReason.BUDGET_EXCEEDED)
    assert slice_value(reason, 8, 8) is reason
    assert sign_extend_value(reason, 8, 32) is reason
    assert opaque(reason) is reason
    assert opaque(MemoryRef(addr=1, value=reason)) is reason


def test_opaque_never_returns_a_known_value():
    assert isinstance(opaque(Symbolic("ret(0x1000)")), Unknown)


def test_int_of_looks_through_one_memory_read():
    assert int_of(MemoryRef(addr=1, value=Concrete(7))) == 7
    assert int_of(Symbolic("arg0")) is None
    assert int_of(Concrete("text", ValueKind.STRING)) is None
