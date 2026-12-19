"""Intra-function resolution (3.3) against `fixtures/forward32.asm`.

The argument arrives in ecx. `keep_*` functions still hold it in ecx at the
last call to `sink`; `lose_*` functions do not, and every one of them used
to be reported as `Symbolic('arg0')` — "still exactly the original
argument"."""

import pytest

from idanalysister import ParamExtractor
from idanalysister.conventions.custom_builder import ConventionBuilder
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.values import Concrete, Symbolic, Unknown

from .conftest import function_ea, open_fixture

pytestmark = pytest.mark.requires_ida

IN_ECX = ConventionBuilder("arg0_in_ecx").reg(0, "ecx").build()


@pytest.fixture(scope="module")
def functions():
    with open_fixture("forward32"):
        yield


def resolve(name, target_ea=None, **limits):
    import ida_funcs
    import idautils

    func_ea = function_ea(name)
    if target_ea is None:
        pfn = ida_funcs.get_func(func_ea)
        target_ea = max(ea for ea in idautils.CodeRefsTo(function_ea("sink"), 0) if pfn.start_ea <= ea < pfn.end_ea)
    return ParamExtractor(**limits).resolve_argument_at(func_ea, 0, target_ea, convention=IN_ECX, num_args=1)


@pytest.mark.parametrize(
    "name",
    [
        "keep_spill",
        "keep_spill_via_esp",
        "keep_push_reload",
        "keep_other_local_passed",
        "keep_many_paths",
        "keep_long_function",
        "keep_spill_across_alloca",
    ],
)
def test_surviving_argument_is_still_recognized(functions, name):
    assert resolve(name) == Symbolic("arg0")


@pytest.mark.parametrize(
    "name",
    [
        "lose_many_paths",
        "lose_cmov_mem",
        "lose_bsf_mem",
        "lose_narrow_reload",
        "lose_narrow_reg",
        "lose_xchg_mem",
        "lose_rep_stos",
        "lose_cpuid",
        "lose_loop_counter",
        "lose_partial_overwrite",
        "lose_push_overwrite",
        "lose_esp_alias",
        "lose_local_passed",
        "lose_copied_address",
        "lose_alloca",
    ],
)
def test_changed_argument_is_not_reported_as_unchanged(functions, name):
    assert resolve(name) != Symbolic("arg0")


def test_back_edge_to_the_function_entry_is_a_path(functions):
    assert resolve("lose_entry_loop", target_ea=function_ea("lose_entry_loop")) != Symbolic("arg0")


@pytest.mark.parametrize("name, expected", [("const_narrow_reload", 0x34), ("const_sign_extend", 0xFFFFFF80)])
def test_constants_are_sliced_and_extended(functions, name, expected):
    value = resolve(name)
    assert isinstance(value, Concrete) and value.value == expected


def test_overwritten_by_push_is_seen_exactly(functions):
    value = resolve("lose_push_overwrite")
    assert isinstance(value, Concrete) and value.value == 0


def test_step_limit_can_be_changed(functions):
    value = resolve("keep_long_function", max_steps=10)
    assert isinstance(value, Unknown) and value.reason is UnknownReason.BUDGET_EXCEEDED
