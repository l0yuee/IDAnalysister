"""Call-site extraction on x86-64 known-answer callers
(`fixtures/callsites64.asm`)."""

import pytest

from idanalysister import MS_X64, SYSV_X64, ParamExtractor
from idanalysister.conventions.custom_builder import ConventionBuilder
from idanalysister.core.values import Concrete, Unknown

from .conftest import function_ea, open_fixture, sites_in

pytestmark = pytest.mark.requires_ida


@pytest.fixture(scope="module")
def callers():
    with open_fixture("callsites64"):
        yield


def args_of(caller, convention, num_args, target="target"):
    report = ParamExtractor().extract_calls(function_ea(target), convention=convention, num_args=num_args)
    (site,) = sites_in(report, caller)
    return [a.raw_value for a in site.arguments]


def numbers(values):
    assert all(isinstance(v, Concrete) for v in values), values
    return [v.value for v in values]


@pytest.mark.parametrize(
    "caller, expected", [("truncating_move", 0x55667788), ("sign_extending_move", 0xFFFFFFFFFFFFFFFF)]
)
def test_moves_between_widths(callers, caller, expected):
    assert numbers(args_of(caller, MS_X64, 1)) == [expected]


def test_custom_register_names_keep_their_width_and_offset(callers):
    # rax still contains 0x1122334455667788 at the call.
    convention = ConventionBuilder().reg(0, "eax").reg(1, "ax").reg(2, "ah").reg(3, "al").build()
    assert numbers(args_of("truncating_move", convention, 4)) == [0x55667788, 0x7788, 0x77, 0x88]


@pytest.mark.parametrize("caller", ["index_load", "tls_load"])
def test_operands_without_a_static_address_are_unknown(callers, caller):
    assert isinstance(args_of(caller, MS_X64, 1)[0], Unknown)


def test_dword_written_to_a_qword_argument_slot_still_resolves(callers):
    # `mov dword [rsp+20h], 55h` is how an `int` fifth argument is passed;
    # the upper half of the slot is undefined by the ABI, not missing.
    assert numbers(args_of("ms_stack_args", MS_X64, 6)[4:]) == [0x55, 0x66]


def test_tail_call_stack_arguments(callers):
    assert numbers(args_of("ms_tail_args", MS_X64, 6)[4:]) == [0x55, 0x66]


def test_system_v_arguments_passed_by_push(callers):
    assert numbers(args_of("sysv_pushed_args", SYSV_X64, 8)[6:]) == [7, 8]


def test_default_convention_follows_the_binary_not_cdecl(callers):
    # Falling back to cdecl here used to report rbx, saved by the prologue.
    assert numbers(args_of("call_no_type", None, 1, target="no_type")) == [5]


def test_argument_registers_do_not_survive_a_call(callers):
    first, second = args_of("sysv_after_call", SYSV_X64, 2)
    assert numbers([first]) == [9]
    assert isinstance(second, Unknown)
