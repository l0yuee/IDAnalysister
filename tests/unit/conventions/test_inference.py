from idanalysister.conventions.base import SlotKind
from idanalysister.conventions.inference import PrototypeConvention, infer
from idanalysister.core.ida_types import ArgLocation, FunctionPrototype

from ..conftest import ECX, EDX, R8, R9, RCX, RDI, RDX, RSI

FUNC = 0x401000


def make_prototype(convention="fastcall"):
    return FunctionPrototype(
        calling_convention=convention,
        arg_locations=(
            ArgLocation(index=0, is_register=True, reg=ECX, reg_name="ecx"),
            ArgLocation(index=1, is_register=False, stack_offset=0x8),
        ),
    )


def test_prototype_convention_maps_register_and_stack_slots(port):
    convention = PrototypeConvention(make_prototype())
    assert convention.arg_count == 2
    slots = convention.slots(2, port)
    assert slots[0].kind is SlotKind.REGISTER and slots[0].reg == ECX
    assert slots[1].kind is SlotKind.STACK_OFFSET and slots[1].stack_offset == 0x8


# -- more arguments than the prototype has ----------------------------------------------------
def prototype(name, *locations):
    return PrototypeConvention(
        FunctionPrototype(
            calling_convention=name,
            arg_locations=tuple(
                ArgLocation(index=i, is_register=True, reg=where[0])
                if isinstance(where, tuple)
                else ArgLocation(index=i, is_register=False, stack_offset=where)
                for i, where in enumerate(locations)
            ),
        )
    )


def further(convention, num_args, port):
    """Where the arguments past the prototype's own are looked for: a
    register number or `[sp+offset]`."""
    slots = convention.slots(num_args, port)[convention.arg_count :]
    return [f"+{s.stack_offset:#x}" if s.kind is SlotKind.STACK_OFFSET else s.reg for s in slots]


def test_extra_arguments_continue_on_the_stack(port):
    assert further(prototype("cdecl", 0), 3, port) == ["+0x4", "+0x8"]


def test_extra_arguments_use_up_the_free_registers_first(port):
    assert further(prototype("fastcall", (ECX,)), 4, port) == [EDX, "+0x0", "+0x4"]
    assert further(prototype("fastcall", (port.register_by_name("cl"),)), 2, port) == [EDX]


def test_extra_arguments_on_x64_follow_the_platforms_convention(port64):
    port64.set_default_convention("ms_x64")
    assert further(prototype("fastcall", (RCX,)), 6, port64) == [RDX, R8, R9, "+0x20", "+0x28"]
    port64.set_default_convention("sysv_x64")
    assert further(prototype("fastcall", (RDI,)), 3, port64) == [RSI, RDX]


def test_argument_in_a_floating_point_register_uses_up_its_position_on_windows_only(port64):
    # f(double, int): the `double` is in xmm0, which is not an integer register.
    xmm0 = 200
    port64.set_default_convention("ms_x64")
    assert further(prototype("fastcall", (xmm0,)), 2, port64) == [RDX]
    port64.set_default_convention("sysv_x64")
    assert further(prototype("fastcall", (xmm0,)), 2, port64) == [RDI]


def test_extra_argument_after_an_unusual_location_is_unresolved_not_guessed(port):
    assert further(prototype("fastcall", (EDX,)), 2, port) == [None]
    assert further(PrototypeConvention(make_prototype("custom")), 3, port) == [None]


def test_inconsistent_or_incomplete_locations_do_not_predict_extra_arguments(port, port64):
    assert further(prototype("cdecl", (ECX,)), 2, port) == [None]
    assert further(prototype("cdecl", None), 2, port) == [None]
    assert further(prototype("cdecl", 0, 0), 3, port) == [None]
    port64.set_default_convention("ms_x64")
    assert further(prototype("fastcall", 0), 2, port64) == [None]


def test_unidentified_register_does_not_become_a_stack_argument(port, monkeypatch):
    monkeypatch.setattr(port, "register_by_name", {"ecx": ECX}.get)
    assert further(prototype("fastcall", (ECX,)), 3, port) == [None, "+0x0"]


def test_split_argument_is_unresolved_not_guessed(port):
    split = FunctionPrototype(calling_convention="cdecl", arg_locations=(), arg_count=1)
    assert PrototypeConvention(split).slots(1, port)[0].reg is None


def test_infer_returns_none_without_prototype(port):
    assert infer(FUNC, port) is None


def test_infer_builds_convention_from_port_prototype(port):
    port.set_prototype(FUNC, make_prototype())
    convention = infer(FUNC, port)
    assert convention is not None
    assert convention.arg_count == 2


def test_prototype_without_arguments_is_still_a_prototype(port):
    port.set_prototype(FUNC, FunctionPrototype(calling_convention="cdecl", arg_locations=()))
    convention = infer(FUNC, port)
    assert convention is not None and convention.arg_count == 0


def test_argument_without_a_single_location_still_counts(port):
    # e.g. a struct scattered over several registers between two ordinary
    # arguments: dropping it must not make the last argument disappear.
    prototype = FunctionPrototype(
        calling_convention="unknown",
        arg_locations=(
            ArgLocation(index=0, is_register=True, reg=ECX),
            ArgLocation(index=2, is_register=True, reg=EDX),
        ),
        arg_count=3,
    )
    convention = PrototypeConvention(prototype)
    assert convention.arg_count == 3
    assert [slot.reg for slot in convention.slots(3, port)] == [ECX, None, EDX]


def test_size_of_a_wide_stack_argument_is_passed_on(port):
    prototype = FunctionPrototype(
        calling_convention="cdecl",
        arg_locations=(ArgLocation(index=0, is_register=False, stack_offset=0, size=8),),
    )
    assert PrototypeConvention(prototype).slots(1, port)[0].size == 8
