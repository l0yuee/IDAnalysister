"""Track x86 arguments from callee-entry ESP, using real frame and operand metadata."""

import pytest

from idanalysister import CDECL, STDCALL, Concrete, ParamExtractor, Symbolic, Unknown, UnknownReason

from .conftest import function_ea, open_fixture, tracking_query

pytestmark = pytest.mark.requires_ida


@pytest.fixture(scope="module")
def extractor():
    with open_fixture("tracking32"):
        yield ParamExtractor()


def test_cdecl_frame_spill_reload_and_entry_overwrite(extractor):
    result, code = tracking_query(extractor, "cdecl_copy", 1, CDECL, 2)
    ecx = extractor.port.register_by_name("ecx")
    assert (result.entry.stack_offset, result.entry.size) == (8, 4)
    assert result.value == Concrete(23)
    assert {(loc.reg, loc.stack_offset, loc.size) for loc in result.live_locations} == {
        (ecx, None, 4),
        (None, -8, 4),
    }
    assert all(loc.value == Symbolic("arg1") for loc in result.live_locations)
    assert not result.derived_values
    # The intervening xor is a zero idiom. Replacing the incoming slot
    # with a constant neither reads nor propagates the argument.
    expected = {code[3], code[4], code[6]}
    assert {a.ea for a in result.definitions} == expected
    assert {a.ea for a in result.uses} == expected
    assert all(a.mnemonic == "mov" and a.role == "write" for a in result.definitions)
    assert all(a.role == "read" for a in result.uses)
    assert result.last_use == code[6]


def test_target_instruction_is_excluded_from_state_and_history(extractor):
    _, code = tracking_query(extractor, "cdecl_copy", 1, CDECL, 2)
    before_zero = extractor.track_argument(code[0], 1, code[5], convention=CDECL, num_args=2)
    eax = extractor.port.register_by_name("eax")
    assert before_zero.value == Symbolic("arg1")
    assert {(loc.reg, loc.stack_offset) for loc in before_zero.live_locations} == {
        (None, 8),
        (None, -8),
        (eax, None),
    }
    assert {a.ea for a in before_zero.definitions} == {code[3], code[4]}
    assert before_zero.last_use == code[4]


def test_stdcall_offsets_survive_esp_adjustment_without_frame_pointer(extractor):
    first, _ = tracking_query(extractor, "stdcall_sp", 0, STDCALL, 2)
    second, _ = tracking_query(extractor, "stdcall_sp", 1, STDCALL, 2)
    assert first.entry.stack_offset == 4 and second.entry.stack_offset == 8
    assert first.value == Symbolic("arg0")
    assert any(loc.reg == extractor.port.register_by_name("edx") for loc in first.live_locations)
    assert second.value == Concrete(55)
    assert not second.live_locations


def test_partial_stack_write_does_not_erase_earlier_register_copy(extractor):
    result, _ = tracking_query(extractor, "partial_store", 0, CDECL, 1)
    assert isinstance(result.value, Unknown)
    (remaining,) = result.live_locations
    assert remaining.reg == extractor.port.register_by_name("eax")


def test_call_can_change_an_entry_slot_whose_address_was_passed(extractor):
    result, _ = tracking_query(extractor, "exposed_slot", 0, CDECL, 1)
    assert isinstance(result.value, Unknown)
    assert result.value.reason is UnknownReason.MUTATED_MEMORY_CONTENT
    assert not result.live_locations
    # LEA passed the slot's address. The argument value itself was never read while known.
    assert not result.uses


def test_merge_keeps_only_common_copies_and_all_possible_last_uses(extractor):
    result, code = tracking_query(extractor, "merged_copies", 0, CDECL, 1)
    assert result.value == Symbolic("arg0")
    assert {loc.reg for loc in result.live_locations if loc.reg is not None} == {
        extractor.port.register_by_name("ecx")
    }
    assert {a.ea for a in result.uses} == {code[2], code[3], code[5]}
    assert result.last_use is None
    assert set(result.last_uses) == {code[3], code[5]}


def test_single_possible_read_need_not_happen_on_all_paths(extractor):
    result, code = tracking_query(extractor, "optional_use", 0, CDECL, 1)
    assert result.last_uses == (code[2],)
    assert result.last_use is None
    assert [loc.stack_offset for loc in result.live_locations] == [4]


def test_push_reads_the_entry_slot_before_adjusting_esp(extractor):
    result, code = tracking_query(extractor, "push_copy", 0, CDECL, 1)
    assert result.value == Concrete(0)
    assert {(loc.reg, loc.stack_offset) for loc in result.live_locations} == {
        (None, -4),
        (extractor.port.register_by_name("eax"), None),
    }
    (push_read,) = (a for a in result.uses if a.ea == code[0])
    (push_write,) = (a for a in result.definitions if a.ea == code[0])
    assert push_read.location.stack_offset == 4
    assert push_write.location.stack_offset == -4


def test_address_use_is_distinct_from_copying_the_read_contents(extractor):
    result, code = tracking_query(extractor, "read_derived", 0, CDECL, 1)
    (derived,) = result.derived_values
    assert derived.reg == extractor.port.register_by_name("ecx")
    assert derived.value == Symbolic("(arg0 + 0x18)")
    assert result.last_use == code[2]
    assert any(a.ea == code[2] and a.role == "base" and a.location.reg == derived.reg for a in result.uses)
    assert not any(a.ea == code[2] for a in result.definitions)


def test_inferred_prototype_preserves_declared_stack_width(extractor):
    import idc

    assert idc.SetType(
        function_ea("inferred_width"), "void __cdecl inferred_width(int first, unsigned short second);"
    )
    result, code = tracking_query(extractor, "inferred_width", 1)
    assert (result.entry.stack_offset, result.entry.size) == (8, 2)
    assert result.value == Symbolic("arg1")
    assert result.last_use == code[0]
    (read,) = result.uses
    assert (read.location.stack_offset, read.location.size) == (8, 2)
