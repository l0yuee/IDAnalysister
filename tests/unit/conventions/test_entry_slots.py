"""Check argument layouts independently of the caller and forward engines."""

from dataclasses import FrozenInstanceError

import pytest

from idanalysister import CDECL, FASTCALL, MS_X64, STDCALL, SYSV_X64, THISCALL
from idanalysister.conventions import ArgSlot, CallingConvention, EntrySlot, SlotKind
from idanalysister.conventions.base import validate_entry_slots
from idanalysister.conventions.custom_builder import ConventionBuilder
from idanalysister.conventions.inference import PrototypeConvention
from idanalysister.core.ida_types import ArgLocation, FunctionPrototype
from idanalysister.errors import ConventionError

from ..conftest import ECX, EDX, R8, R9, RCX, RDI, RDX, RSI


@pytest.mark.parametrize(
    "convention,registers",
    [(CDECL, ()), (STDCALL, ()), (FASTCALL, (ECX, EDX)), (THISCALL, (ECX,))],
)
def test_x86_entry_offsets_include_one_return_word(port, convention, registers):
    count = len(registers)
    layout = convention.entry_slots(count + 2, port)
    assert layout[:count] == [EntrySlot(i, r, None, 4) for i, r in enumerate(registers)]
    assert layout[count:] == [EntrySlot(count, None, 4, 4), EntrySlot(count + 1, None, 8, 4)]
    assert convention.slots(count + 2, port)[count].stack_push_position == 0


@pytest.mark.parametrize(
    "convention,registers,offset",
    [(MS_X64, (RCX, RDX, R8, R9), 0x28), (SYSV_X64, (RDI, RSI, RDX, RCX, R8, R9), 8)],
)
def test_x64_entry_offsets_account_for_shadow_space_once(port64, convention, registers, offset):
    count = len(registers)
    entries = convention.entry_slots(count + 2, port64)
    assert entries[:count] == [EntrySlot(i, r, None, 8) for i, r in enumerate(registers)]
    assert entries[count:] == [EntrySlot(count, None, offset, 8), EntrySlot(count + 1, None, offset + 8, 8)]
    assert convention.slots(count + 1, port64)[count].stack_offset == offset - 8
    with pytest.raises(FrozenInstanceError):
        entries[-1].stack_offset = 0


def test_wrong_architecture_cannot_seed_a_template(port, port64):
    assert MS_X64.entry_slots(5, port) == [None] * 5
    assert CDECL.entry_slots(1, port64) == [None]
    assert FASTCALL.entry_slots(3, port64) == [None] * 3


def test_legacy_extension_register_is_supported_without_guessing_stack(port):
    class Legacy(CallingConvention):
        def slots(self, num_args, port):
            return [
                ArgSlot(0, SlotKind.REGISTER, reg=port.register_by_name("ah")),
                ArgSlot(1, SlotKind.STACK_OFFSET, stack_offset=0),
                ArgSlot(2, SlotKind.STACK_PUSH, stack_push_position=0, size=2, entry_stack_offset=20),
            ]

    layout = Legacy().entry_slots(3, port)
    assert layout == [EntrySlot(0, port.register_by_name("ah"), None, 1), None, EntrySlot(2, None, 20, 2)]
    with pytest.raises(ConventionError):
        Legacy().entry_slots(2, port)


def test_slots_only_extension_without_abc_inheritance_uses_default_layout(port):
    class SlotsOnly:
        def slots(self, num_args, port):
            return [ArgSlot(0, SlotKind.REGISTER, reg=ECX), ArgSlot(1, SlotKind.STACK_OFFSET, stack_offset=0)]

    assert CallingConvention.entry_slots(SlotsOnly(), 2, port) == [EntrySlot(0, ECX, None, 4), None]


def test_custom_layout_keeps_the_two_sides_independent(port64):
    convention = (
        ConventionBuilder("odd")
        .reg(0, "rcx", size=2)
        .stack_offset(1, 16, size=4, entry_stack_offset=0x48)
        .stack_push(2, 0, size=1, entry_stack_offset=0x20)
        .stack_offset(3, 0x40)
        .stack_push(4, 1)
        .build()
    )
    assert convention.entry_slots(5, port64) == [
        EntrySlot(0, RCX, None, 2),
        EntrySlot(1, None, 0x48, 4),
        EntrySlot(2, None, 0x20, 1),
        None,
        None,
    ]
    slots = convention.slots(5, port64)
    assert slots[1].stack_offset == 16 and slots[2].stack_push_position == 0
    assert [s.size for s in slots] == [2, 4, 1, None, None]


def test_custom_redeclaration_discards_previous_entry_metadata(port):
    builder = ConventionBuilder().stack_offset(0, 0, entry_stack_offset=4, size=2)
    first = builder.build()
    second = builder.reg(0, "ecx").build()
    third = builder.stack_push(0, 0).build()
    assert first.entry_slots(1, port) == [EntrySlot(0, None, 4, 2)]
    assert second.entry_slots(1, port) == [EntrySlot(0, ECX, None, 4)]
    assert third.entry_slots(1, port) == [None]


def test_entry_layout_rejects_stack_overlap_including_nested_ranges(port):
    # Both narrow slots overlap the first one, but not each other.
    convention = (
        ConventionBuilder()
        .stack_offset(0, 0, entry_stack_offset=8, size=8)
        .stack_offset(1, 8, entry_stack_offset=8, size=2)
        .stack_offset(2, 12, entry_stack_offset=14, size=2)
        .stack_offset(3, 16, entry_stack_offset=16)
        .build()
    )
    assert convention.entry_slots(4, port) == [None, None, None, EntrySlot(3, None, 16, 4)]


def test_overlapping_registers_and_distinct_high_low_bytes(port):
    layout = ConventionBuilder().reg(0, "ax").reg(1, "ah").reg(2, "dx").build().entry_slots(3, port)
    assert layout == [None, None, EntrySlot(2, EDX, None, 2)]
    layout = ConventionBuilder().reg(0, "al").reg(1, "ah").build().entry_slots(2, port)
    assert [slot.reg for slot in layout] == [port.register_by_name("al"), port.register_by_name("ah")]


@pytest.mark.parametrize("offset", [0, 3, 2**32 - 1, 2**32])
def test_invalid_or_wrapping_entry_address_is_unresolved(port, offset):
    assert ConventionBuilder().stack_push(0, 0, entry_stack_offset=offset).build().entry_slots(1, port) == [None]


@pytest.mark.parametrize("count", [-1, 1.5, True, None])
def test_invalid_counts_are_configuration_errors(port, count):
    with pytest.raises(ConventionError, match="num_args"):
        CDECL.entry_slots(count, port)


def test_invalid_custom_widths_depend_on_actual_view_and_architecture(port, port64):
    with pytest.raises(ConventionError, match="register"):
        ConventionBuilder().reg(0, "ah", size=2).build().slots(1, port)
    wide = ConventionBuilder().stack_push(0, 0, size=8, entry_stack_offset=8).build()
    with pytest.raises(ConventionError, match="push"):
        wide.slots(1, port)
    assert wide.entry_slots(1, port64) == [EntrySlot(0, None, 8, 8)]


def prototype(cc, *locations, **kwargs):
    return PrototypeConvention(FunctionPrototype(cc, locations, **kwargs))


def test_variadic_continuation_respects_declared_width_and_alignment(port):
    layout = prototype(
        "cdecl",
        ArgLocation(0, False, stack_offset=0, size=8),
        ArgLocation(1, False, stack_offset=8, size=1),
        is_variadic=True,
    )
    assert layout.entry_slots(4, port) == [
        EntrySlot(0, None, 4, 8),
        EntrySlot(1, None, 12, 1),
        EntrySlot(2, None, 16, 4),
        EntrySlot(3, None, 20, 4),
    ]


def test_explicit_and_platform_x64_abis_are_not_double_adjusted(port64):
    proto = prototype("ms_x64", ArgLocation(0, False, stack_offset=0x20, size=4))
    assert proto.entry_slots(1, port64) == [EntrySlot(0, None, 0x28, 4)]
    port64.set_default_convention("sysv_x64")
    proto = prototype("fastcall", ArgLocation(0, True, reg=RDI, size=8))
    assert proto.entry_slots(7, port64) == SYSV_X64.entry_slots(7, port64)
    port64.set_default_convention("ms_x64")
    invalid = prototype("fastcall", ArgLocation(0, False, stack_offset=0))
    assert invalid.entry_slots(1, port64) == [None]  # inside home space


def test_missing_split_and_unknown_prototype_layouts_keep_indices(port, port64):
    partial = prototype(
        "cdecl",
        ArgLocation(0, False, stack_offset=0, size=2),
        ArgLocation(2, False, stack_offset=12, size=4),
        arg_count=3,
    )
    assert partial.entry_slots(4, port) == [EntrySlot(0, None, 4, 2), None, EntrySlot(2, None, 16, 4), None]
    port64.set_default_convention("ms_x64")
    custom = prototype("custom", ArgLocation(0, True, reg=RCX), ArgLocation(1, False, stack_offset=0x20))
    assert custom.entry_slots(3, port64) == [EntrySlot(0, RCX, None, 8), None, None]


def test_repeated_or_conflicting_prototype_locations_cannot_seed(port):
    repeated = prototype("cdecl", ArgLocation(0, True, reg=ECX), ArgLocation(0, True, reg=EDX))
    assert repeated.entry_slots(1, port) == [None]
    overlapping = prototype(
        "cdecl", ArgLocation(0, False, stack_offset=0, size=8), ArgLocation(1, False, stack_offset=4)
    )
    assert overlapping.entry_slots(1, port) == [None]  # conflicted even when requesting only arg0


@pytest.mark.parametrize("invalid", [True, 0, -1, 3, 16])
def test_invalid_prototype_width_never_seeds_a_value(port, invalid):
    layout = prototype("cdecl", ArgLocation(0, False, stack_offset=0, size=invalid))
    assert layout.entry_slots(1, port) == [None]


@pytest.mark.parametrize(
    "entries",
    [
        "a",
        None,
        [],
        [3],
        [EntrySlot(1, ECX, None, 4)],
        [EntrySlot(False, ECX, None, 4)],
        [EntrySlot(0, False, None, 4)],
        [EntrySlot(0, -1, None, 4)],
        [EntrySlot(0, 1 << 64, None, 4)],
        [EntrySlot(0, ECX, 4, 4)],
        [EntrySlot(0, None, None, 4)],
        [EntrySlot(0, None, True, 4)],
        [EntrySlot(0, None, 0, 4)],
        [EntrySlot(0, ECX, None, 8)],
        [EntrySlot(0, ECX, None, True)],
        [EntrySlot(0, None, 8, 0)],
        [EntrySlot(0, None, 8, 1000000)],
    ],
)
def test_third_party_entry_metadata_must_be_valid(entries, port):
    with pytest.raises(ConventionError):
        validate_entry_slots(entries, 1, port)


def test_validating_a_layout_does_not_mutate_the_extension(port):
    entries = [EntrySlot(0, ECX, None, 4), None, EntrySlot(2, ECX, None, 4)]
    assert validate_entry_slots(entries, 3, port) == [None] * 3
    assert entries[0].reg == ECX and entries[2].reg == ECX
    assert validate_entry_slots(tuple(entries), 3, port) == [None] * 3


def test_invalid_view_invalidates_only_its_entry(port):
    entries = [EntrySlot(0, port.register_by_name("ah"), None, 2), EntrySlot(1, None, 4, 4)]
    assert validate_entry_slots(entries, 2, port) == [None, entries[1]]


@pytest.mark.parametrize(
    "builder",
    [
        lambda b: b.reg(-1, "eax"),
        lambda b: b.reg(True, "eax"),
        lambda b: b.reg(0, "  "),
        lambda b: b.stack_push(0, True),
        lambda b: b.stack_push(0, -1),
        lambda b: b.stack_offset(0, False),
        lambda b: b.stack_offset(0, 0, size=True),
        lambda b: b.stack_push(0, 0, entry_stack_offset=False),
    ],
)
def test_invalid_builder_inputs_are_rejected(builder):
    with pytest.raises(ConventionError):
        builder(ConventionBuilder())
