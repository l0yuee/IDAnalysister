"""What instructions and calls do besides the obvious, as decoded by a real
IDA (`fixtures/effects32.asm`).

Every `Unknown` here was once a number the program does not pass."""

import logging

import pytest

from idanalysister import CDECL, ParamExtractor, Symbolic, Unknown
from idanalysister.core.bitslice import int_of

from .conftest import function_bounds, function_ea, open_fixture, sites_in, symbol_ea

pytestmark = pytest.mark.requires_ida


@pytest.fixture(scope="module")
def effects32():
    with open_fixture("effects32"):
        yield


@pytest.fixture(autouse=True)
def nothing_goes_wrong_silently(caplog):
    """IDA functions that fail are only logged; the result may still look fine."""
    with caplog.at_level(logging.WARNING):
        yield
    assert not [record.getMessage() for record in caplog.records]


def passed_by(caller, target="sink", **options):
    [site] = sites_in(ParamExtractor().extract_calls(target, **options), caller)
    return [argument.raw_value for argument in site.arguments]


@pytest.mark.parametrize(
    "caller",
    [
        "loop_clears_global",
        "loop_clears_global_indexed",
        "one_of_two_globals",
        "lowered_pointer",
        "through_stored_pointer",
        "port_input",
        "bit_string",
        "kernel_read",
        "float_field",
    ],
)
def test_value_that_may_have_been_overwritten(effects32, caller):
    assert isinstance(passed_by(caller, convention=CDECL, num_args=1)[0], Unknown)


def test_local_written_by_a_finally_block(effects32):
    import ida_funcs

    # (IDA has no exception tables here to tell that it is no function.)
    handler = symbol_ea("finally_block.finally")
    end = function_bounds(handler).end_ea
    assert ida_funcs.del_func(handler) and ida_funcs.set_func_end(function_ea("finally_block"), end)
    assert isinstance(passed_by("finally_block", convention=CDECL, num_args=1)[0], Unknown)


@pytest.mark.parametrize("auto", [True, False])
def test_cached_queries_still_require_main_thread(effects32, auto):
    import ida_pro
    from concurrent.futures import ThreadPoolExecutor

    from idanalysister.errors import WrongThreadError

    if not hasattr(ida_pro, "is_main_thread"):
        pytest.skip("SDK thread guard unavailable")
    with ParamExtractor(auto_invalidate=auto) as ex:
        target = function_ea("sink")
        before = ex.extract_calls(target, CDECL, 1)
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(ex.extract_calls, target, CDECL, 1)
            with pytest.raises(WrongThreadError, match="execute_sync"):
                future.result(timeout=5)
        assert ex.extract_calls(target, CDECL, 1) == before


@pytest.mark.parametrize("caller, expected", [("probed_by_callee", 7), ("copied_base", 2), ("address_16_bit", 0x33)])
def test_value_that_is_never_the_outdated_one(effects32, caller, expected):
    value = passed_by(caller, convention=CDECL, num_args=1)[0]
    assert isinstance(value, Unknown) or int_of(value) == expected


def test_code_reached_from_two_functions(effects32):
    sites = ParamExtractor().extract_calls("sink", CDECL, 1).call_sites
    shared = symbol_ea("shared_tail")
    [site] = [site for site in sites if shared <= site.call_ea < shared + 8]
    assert isinstance(site.arguments[0].raw_value, Unknown)


def test_register_set_by_a_pc_thunk(effects32):
    assert int_of(passed_by("after_pc_thunk", convention=CDECL, num_args=1)[0]) == symbol_ea("after_pc_thunk.here")


def test_hidden_pointer_to_a_returned_struct_is_not_taken_for_an_argument(effects32):
    import idc

    assert idc.parse_decls("struct big { int v[6]; };", 0) == 0
    assert idc.SetType(function_ea("returns_struct"), "struct big __cdecl returns_struct(int a, int b);")
    assert [int_of(value) for value in passed_by("call_returns_struct", "returns_struct")] == [0x101, 0x102]


def test_more_arguments_of_a_variadic_function(effects32):
    import idc

    assert idc.SetType(function_ea("print"), "int print(int a, ...);")
    assert [int_of(value) for value in passed_by("call_print", "print")] == [0x101]
    assert [int_of(value) for value in passed_by("call_print", "print", num_args=3)] == [0x101, 0x102, 0x103]


def test_convention_of_a_prototype_without_arguments_is_kept(effects32):
    import idc

    assert idc.SetType(function_ea("in_registers"), "int __fastcall in_registers();")
    assert [int_of(value) for value in passed_by("call_in_registers", "in_registers", num_args=3)] == [1, 2, 3]


def test_calls_through_a_thunk_are_calls_of_the_function_behind_it(effects32):
    assert int_of(passed_by("call_thunk", "behind", convention=CDECL, num_args=1)[0]) == 0x77


def test_function_behind_a_thunk_can_be_named_for_a_single_call(effects32):
    extractor = ParamExtractor()
    [site] = sites_in(extractor.extract_calls("behind", CDECL, 1), "call_thunk")
    assert extractor.extract_call(site.call_ea, "behind", "cdecl", 1) == site
    with pytest.raises(ValueError, match="conflicts"):
        extractor.extract_call(site.call_ea, "sink", CDECL, 1)


def test_argument_on_the_stack_is_followed_inside_the_function(effects32):
    extractor = ParamExtractor()
    kept, lost = symbol_ea("stack_argument_kept"), symbol_ea("stack_argument_lost")
    assert extractor.resolve_argument_at("stack_argument", 0, kept, CDECL, 1) == Symbolic("arg0")
    assert int_of(extractor.resolve_argument_at("stack_argument", 0, lost, CDECL, 1)) == 5
    assert len(extractor.track_argument("stack_argument", 0, kept, CDECL, 1).live_locations) == 2
    assert len(extractor.track_argument("stack_argument", 0, lost, CDECL, 1).live_locations) == 1


def test_changes_to_the_database_are_noticed(effects32):
    import idc

    extractor = ParamExtractor()
    target = function_ea("fill")
    assert idc.SetType(target, "int __cdecl fill(int *a);")
    assert len(extractor.extract_calls("fill").call_sites[0].arguments) == 1
    assert idc.SetType(target, "int __cdecl fill(int *a, int b);")
    assert len(extractor.extract_calls("fill").call_sites[0].arguments) == 2


def test_misspelled_name_gets_a_suggestion(effects32):
    with pytest.raises(ValueError, match="call_print"):
        ParamExtractor().extract_calls("call_prnit")


def test_functions_by_name(effects32):
    import ida_name

    extractor = ParamExtractor()
    sink = symbol_ea("sink")
    expected = extractor.extract_calls(sink, "cdecl", 1)
    assert expected.call_count and extractor.extract_calls("sink", "cdecl", 1) == expected
    with pytest.raises(ValueError, match="nothing is named 'sinc'.*did you mean .*sink"):
        extractor.extract_calls("sinc", "cdecl", 1)
    # As 32-bit compilers write the name of a `__stdcall` function.
    assert ida_name.set_name(sink, "_Consume@4")
    try:
        assert extractor.extract_calls("Consume", "cdecl", 1).call_sites == expected.call_sites
    finally:
        assert ida_name.set_name(sink, "sink")
