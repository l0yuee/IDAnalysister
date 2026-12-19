from types import SimpleNamespace

import pytest

from idanalysister.conventions.base import SlotKind
from idanalysister.conventions.custom_builder import ConventionBuilder
from idanalysister.errors import ConventionError

from ..conftest import ECX, EDX


def test_custom_convention_combines_reg_and_stack(port):
    convention = (
        ConventionBuilder("my_convention")
        .reg(0, "ecx")
        .reg(1, "edx")
        .stack_offset(2, 0x28)
        .stack_push(3, 0)
        .build()
    )
    slots = convention.slots(4, port)
    assert slots[0].kind is SlotKind.REGISTER and slots[0].reg == ECX
    assert slots[1].kind is SlotKind.REGISTER and slots[1].reg == EDX
    assert slots[2].kind is SlotKind.STACK_OFFSET and slots[2].stack_offset == 0x28
    assert slots[3].kind is SlotKind.STACK_PUSH and slots[3].stack_push_position == 0


def test_custom_convention_missing_slot_raises_configuration_error(port):
    convention = ConventionBuilder("incomplete").reg(0, "ecx").build()
    with pytest.raises(ConventionError):
        convention.slots(2, port)


def test_custom_register_name_without_adapter_width_information(port):
    minimal = SimpleNamespace(register_by_name=port.register_by_name)
    (slot,) = ConventionBuilder().reg(0, "ecx").build().slots(1, minimal)
    assert slot.reg == ECX and slot.size is None


def test_declaring_an_index_again_replaces_its_location(port):
    convention = ConventionBuilder("c").reg(0, "ecx").stack_offset(0, 8).stack_push(1, 0).reg(1, "edx").build()
    first, second = convention.slots(2, port)
    assert first.kind is SlotKind.STACK_OFFSET and first.stack_offset == 8
    assert second.kind is SlotKind.REGISTER
