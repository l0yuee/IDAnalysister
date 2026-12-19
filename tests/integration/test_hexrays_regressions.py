"""The opt-in Hex-Rays fallback, exercised end to end. Skipped without a
licensed x86 decompiler."""

import pytest

from idanalysister import CDECL, ParamExtractor
from idanalysister.adapters import hexrays_backend
from idanalysister.core.values import Concrete, Unknown, ValueKind

from .conftest import function_ea, open_fixture, sites_in, symbol_ea

pytestmark = [pytest.mark.requires_ida, pytest.mark.requires_hexrays]

TARGET_TYPE = "int __cdecl target(int a, int b);"


@pytest.fixture(scope="module")
def callers():
    with open_fixture("callsites32"):
        import idc

        if not hexrays_backend.available():
            pytest.skip("no licensed Hex-Rays decompiler for x86")
        assert idc.SetType(function_ea("target"), TARGET_TYPE)
        yield


def first_arg(caller, **kwargs):
    report = ParamExtractor(**kwargs).extract_calls(function_ea("target"), convention=CDECL, num_args=2)
    (site,) = sites_in(report, caller)
    return site.argument(0)


def test_fallback_fills_in_a_value_the_raw_engine_cannot_fold(callers, caplog):
    assert isinstance(first_arg("hx_const").raw_value, Unknown)
    arg = first_arg("hx_const", use_hexrays_fallback=True)
    assert isinstance(arg.raw_value, Concrete) and arg.raw_value.value == 21
    assert arg.source == "hexrays_fallback"
    assert not caplog.records, "the fallback must not be failing and being swallowed"


def test_computed_address_is_folded(callers):
    arg = first_arg("hx_addr", use_hexrays_fallback=True)
    assert arg.source == "hexrays_fallback" and arg.raw_value.value == symbol_ea("buf") + 4


def test_address_of_a_global_is_a_pointer_not_its_contents(callers):
    # The raw engine resolves `push offset buf` itself, so ask the backend.
    (site,) = sites_in(ParamExtractor().extract_calls(function_ea("target"), CDECL, 2), "hx_offset")
    args = hexrays_backend.HexraysBackend().resolve_call_args(site.call_ea, 2)
    assert args[0] == Concrete(symbol_ea("buf"), ValueKind.POINTER)
    assert args[1].value == 0xFFFFFFFF


def test_contents_of_a_writable_global_are_not_reported_as_its_address(callers):
    # `gval` is 5 on one path and 0x1337 on the other.
    arg = first_arg("hx_global", use_hexrays_fallback=True)
    assert not arg.raw_value.is_known


def test_values_the_raw_engine_resolved_are_left_alone(callers):
    arg = first_arg("push_two", use_hexrays_fallback=True)
    assert arg.source == "raw" and arg.raw_value.value == 0x11


def test_decompiler_annotations_allow_batch_completion_and_patches_refresh_results(callers):
    import ida_bytes
    import idautils

    target, caller = function_ea("target"), function_ea("hx_const")
    # The fixture computes 3 * 7. Change just the first byte of the
    # immediate of mov eax,3 in the disposable test database.
    operand = next(ea + 1 for ea in idautils.FuncItems(caller) if ida_bytes.get_byte(ea) == 0xB8)
    assert ida_bytes.get_byte(operand) == 3
    with ParamExtractor(use_hexrays_fallback=True) as ex:
        before = ex.extract_batch([target], CDECL, 2)
        assert before.complete and before.filter(caller_ea=caller).unique_values(0) == (Concrete(21),)
        try:
            assert ida_bytes.patch_byte(operand, 5)
            after = ex.extract_batch([target], CDECL, 2)
            assert after.complete and after.filter(caller_ea=caller).unique_values(0) == (Concrete(35),)
        finally:
            ida_bytes.revert_byte(operand)
