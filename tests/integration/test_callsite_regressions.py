"""Call-site extraction (3.1) against known-answer 32-bit callers.

Every function in `fixtures/callsites32.asm` has an argument whose correct
value is known by construction. Each case here once came back as a
*confident wrong value* (or, for the inferred-prototype cases, as `Unknown`
where the answer was plainly there), which `tests/unit` could not see
because it builds instructions by hand instead of decoding them.
"""

import json

import pytest

from idanalysister import CDECL, ParamExtractor
from idanalysister.conventions.custom_builder import ConventionBuilder
from idanalysister.core.diagnostics import UnknownReason
from idanalysister.core.values import Concrete, MemoryRef, Symbolic, Unknown

from .conftest import function_ea, open_fixture, sites_in, symbol_ea

pytestmark = pytest.mark.requires_ida

TARGET_TYPE = "int __cdecl target(int a, int b);"


@pytest.fixture(scope="module")
def callers():
    with open_fixture("callsites32"):
        import idc

        assert idc.SetType(function_ea("target"), TARGET_TYPE)
        yield


def args_of(caller, convention=CDECL, num_args=1, target="target", extractor=None, site=0):
    extractor = extractor or ParamExtractor()
    report = extractor.extract_calls(function_ea(target), convention=convention, num_args=num_args)
    return [a.raw_value for a in sites_in(report, caller)[site].arguments]


def arg_of(caller, **kwargs):
    return args_of(caller, **kwargs)[0]


def number(value):
    """The integer a resolved value stands for; fails on anything else."""
    if isinstance(value, MemoryRef):
        value = value.value
    assert isinstance(value, Concrete), f"expected a number, got {value!r}"
    return value.value


def test_trace_on_real_calls_preserves_conclusions_and_branch_origins(callers):
    extractor = ParamExtractor()
    target = function_ea("target")
    plain = extractor.extract_calls(target, CDECL, 1)
    traced = extractor.extract_calls(target, CDECL, 1, trace=True)
    assert [(s.call_ea, s.argument(0).raw_value) for s in plain.call_sites] == [
        (s.call_ea, s.argument(0).raw_value) for s in traced.call_sites
    ]
    site = sites_in(traced, "push_diverge")[0]
    arg = site.argument(0)
    assert arg.raw_value.reason is UnknownReason.DIVERGENT_PATHS
    assert arg.is_complete and not arg.is_unique
    assert {number(c.value) for c in arg.candidates} == {1, 2}
    for c in arg.candidates:
        assert any(extractor.port.decode_at(ea).is_push for ea in c.origins)
    assert extractor.extract_call(site.call_ea, convention=CDECL, num_args=1, trace=True) == site
    agrees = sites_in(traced, "push_agree")[0].argument(0)
    assert agrees.is_unique and number(agrees.candidates[0].value) == 9
    loaded = sites_in(traced, "add_loaded")[0].argument(0)
    assert "static_memory_snapshot" in loaded.assumptions
    assert any(step.kind == "memory_read" and step.width == 4 for step in loaded.evidence)
    assert json.loads(traced.to_json()) == traced.to_dict()


# -- inferred prototypes ------------------------------------------------------
@pytest.mark.parametrize("caller", ["push_two", "mov_two", "push_nested"])
def test_inferred_prototype_resolves_stack_arguments(callers, caller):
    # No convention, no num_args: locations come from IDA as stack offsets,
    # which only resolve if `push` counts as a write to the stack.
    values = args_of(caller, convention=None, num_args=None)
    assert [number(v) for v in values] == [0x11, 0x22]


def test_inferred_and_template_conventions_agree_on_pushes(callers):
    assert args_of("push_two", convention=None, num_args=None) == args_of("push_two", num_args=2)


# -- operands that name no single address --------------------------------------
@pytest.mark.parametrize("caller", ["index_load", "index_lea", "index_store"])
def test_indexed_global_is_not_flattened_to_element_zero(callers, caller):
    assert isinstance(arg_of(caller), Unknown)


def test_indexed_global_operand_keeps_its_index(callers):
    from idanalysister.adapters.ida_port_impl import IdaPortImpl

    import idautils

    port = IdaPortImpl()
    operands = [
        op
        for ea in idautils.FuncItems(function_ea("index_load"))
        for op in port.decode_at(ea).operands
        if op.addr == symbol_ea("table")
    ]
    assert operands and operands[0].index_reg == port.register_by_name("ecx") and operands[0].scale == 4


def test_segment_override_is_not_read_as_a_flat_address(callers):
    value = arg_of("tls_load")
    assert isinstance(value, Unknown) and "fs" in value.detail


# -- arithmetic ----------------------------------------------------------------
def test_add_applies_to_a_value_loaded_from_memory(callers):
    assert number(arg_of("add_loaded")) == symbol_ea("table") + 8


def test_add_to_a_return_value_is_not_dropped(callers):
    assert isinstance(arg_of("add_returned"), Unknown)


# -- push sequences ------------------------------------------------------------
def test_pushes_on_different_branches_are_divergent(callers):
    value = arg_of("push_diverge")
    assert isinstance(value, Unknown) and value.reason is UnknownReason.DIVERGENT_PATHS


def test_equal_pushes_on_different_branches_agree(callers):
    assert number(arg_of("push_agree")) == 9


def test_push_before_an_unrelated_branch_still_resolves(callers):
    assert number(arg_of("push_before_branch")) == 5


def test_popped_value_is_not_an_argument(callers):
    first, second = args_of("push_pop", num_args=2)
    assert number(first) == 2
    assert isinstance(second, Unknown)


# -- memory reached through a register -----------------------------------------
@pytest.mark.parametrize(
    "caller, expected",
    [
        ("base_reassigned", 0xB4),
        ("frame_reg_reassigned", 0xB4),
        ("base_reloaded", 5),
        ("direct_then_indirect", 9),
        ("indirect_then_direct", 9),
    ],
)
def test_memory_is_matched_by_address_not_by_register_name(callers, caller, expected):
    assert number(arg_of(caller)) == expected


# -- widths --------------------------------------------------------------------
@pytest.mark.parametrize("caller", ["write_low_byte", "write_mid_byte"])
def test_partly_overwritten_slot_is_unknown(callers, caller):
    assert isinstance(arg_of(caller), Unknown)


@pytest.mark.parametrize(
    "caller, expected",
    [
        ("read_mid_byte", 0x33),
        ("read_high_reg", 0x12),
        ("read_low_reg", 0x34),
        ("high_then_low_reg", 3),
        ("sign_extend_load", 0xFFFFFFFF),
        ("sign_extend_reg", 0xFFFFFF80),
    ],
)
def test_narrow_reads_are_sliced_and_extended(callers, caller, expected):
    assert number(arg_of(caller)) == expected


def test_narrowed_return_value_says_so(callers):
    value = arg_of("bool_return")
    assert isinstance(value, Symbolic)
    assert "ret(" in value.expr and "0xff" in value.expr


# -- implicit register writes ----------------------------------------------------
@pytest.mark.parametrize(
    "caller", ["implicit_mul", "implicit_cpuid", "implicit_stos", "implicit_cmpxchg", "rep_fill_global"]
)
def test_implicit_writes_end_the_older_value(callers, caller):
    assert isinstance(arg_of(caller), Unknown)


@pytest.mark.parametrize("caller, expected", [("implicit_mul8", 7), ("implicit_imul2", 7), ("implicit_stos_count", 4)])
def test_registers_an_instruction_leaves_alone_still_resolve(callers, caller, expected):
    # An 8-bit `mul` and a two-operand `imul` do not touch edx, and only a
    # `rep` prefix makes a string instruction consume ecx.
    assert number(arg_of(caller)) == expected


# -- control flow ----------------------------------------------------------------
def test_function_entry_counts_as_a_path_into_a_loop(callers):
    value = arg_of("entry_loop")
    assert isinstance(value, Unknown) and value.reason is UnknownReason.NO_DEFINITION_FOUND


def test_consecutive_branches_do_not_exhaust_the_budget(callers):
    assert number(arg_of("many_ifs")) == 5


def test_loop_counter_is_reported_as_such_without_recursing(callers, caplog):
    for extractor in (ParamExtractor(), ParamExtractor(max_steps=5000, max_blocks=5000)):
        value = arg_of("loop_counter", extractor=extractor)
        assert isinstance(value, Unknown) and value.reason is UnknownReason.LOOP_NON_CONVERGENT
    assert not caplog.records, "resolving a loop counter must not hit the recursion limit"


# -- tail calls --------------------------------------------------------------------
@pytest.mark.parametrize("caller, expected", [("tail_esp", [0x41, 0x42]), ("tail_ebp", [0x51, 0x52])])
def test_tail_call_arguments_sit_above_the_return_address(callers, caller, expected):
    by_offset = ConventionBuilder("by_offset").stack_offset(0, 0).stack_offset(1, 4).build()
    for convention in (by_offset, CDECL, None):
        values = args_of(caller, convention=convention, num_args=2)
        assert [number(v) for v in values] == expected


# -- locals whose address is passed ---------------------------------------------------
@pytest.mark.parametrize("caller", ["local_passed", "local_passed_as_esp", "local_passed_in_ebp"])
def test_local_passed_by_address_is_not_assumed_unchanged(callers, caller):
    value = arg_of(caller)
    assert isinstance(value, Unknown) and value.reason is UnknownReason.MUTATED_MEMORY_CONTENT


@pytest.mark.parametrize("caller", ["local_not_passed", "local_passed_later"])
def test_other_locals_survive_a_call(callers, caller):
    assert number(arg_of(caller)) == 0x77


def test_field_of_a_passed_struct_is_not_assumed_unchanged(callers):
    import ida_frame
    import ida_funcs
    import ida_typeinf

    assert isinstance(arg_of("local_field_passed"), Unknown)

    # Once the database says that what was passed is a single `int`, the
    # value next to it is known to be out of the callee's reach.
    pfn = ida_funcs.get_func(function_ea("local_field_passed"))
    an_int = ida_typeinf.tinfo_t()
    ida_typeinf.parse_decl(an_int, None, "int x;", ida_typeinf.PT_SIL)
    assert ida_frame.define_stkvar(pfn, "passed", -0x10, an_int)
    assert number(arg_of("local_field_passed")) == 0x77


# -- where registers point into the stack ------------------------------------------------
@pytest.mark.parametrize(
    "caller, expected",
    [
        ("realigned_store", 7),
        ("far_pointer", 7),
        ("two_halves", 0x22221111),
        ("local_above_alloca", 5),
        ("copied_address", 7),
        ("push_overwritten", 7),
        ("jumps_out", 9),
    ],
)
def test_latest_write_is_found_under_any_name(callers, caller, expected):
    assert number(arg_of(caller)) == expected


@pytest.mark.parametrize(
    "caller",
    [
        "probed_stack",
        "store_after_popa",
        "dynamic_alloca",
        "write_salc",
        "write_lar",
        "write_fnstenv",
        "write_movdiri",
    ],
)
def test_write_that_cannot_be_followed_is_not_skipped(callers, caller):
    assert isinstance(arg_of(caller), Unknown)


def test_pop_into_the_stack_lands_where_the_processor_puts_it(callers):
    first, second = args_of("pop_to_stack", num_args=2)
    assert number(first) == 1
    assert number(second) == 7, "the value was popped from the previous stack top, replacing 2"


def test_address_of_an_array_element_is_not_that_of_the_variable_at_its_displacement(callers):
    import ida_frame
    import ida_funcs
    import ida_typeinf

    pfn = ida_funcs.get_func(function_ea("element_passed"))
    an_int = ida_typeinf.tinfo_t()
    ida_typeinf.parse_decl(an_int, None, "int x;", ida_typeinf.PT_SIL)
    assert ida_frame.define_stkvar(pfn, "first", -0x10, an_int)
    assert isinstance(arg_of("element_passed"), Unknown)


# -- arguments beyond the pushes and beyond the prototype ------------------------------------
def test_push_convention_finds_arguments_stored_with_mov(callers):
    assert [number(v) for v in args_of("mov_two", num_args=2)] == [0x11, 0x22]


def test_argument_pushed_before_an_inner_call(callers):
    first, second = args_of("pushed_before_inner_call", num_args=2)
    assert isinstance(first, Symbolic) and first.expr.startswith("ret(")
    assert number(second) == 1


def test_more_arguments_than_the_prototype_has(callers):
    values = args_of("three_pushed", convention=None, num_args=3)
    assert [number(v) for v in values] == [1, 2, 3]


def test_variadic_arguments_continue_after_the_fixed_parameters(callers):
    import idc

    target = function_ea("target")
    try:
        assert idc.SetType(target, "int __cdecl target(int a, ...);")
        assert ParamExtractor().port.get_prototype(target).is_variadic
        values = args_of("three_pushed", convention=None, num_args=3)
        assert [number(v) for v in values] == [1, 2, 3]
    finally:
        idc.SetType(target, TARGET_TYPE)


# -- discovery and prototypes -----------------------------------------------------------
def test_jump_to_own_entry_is_a_loop_not_a_call_site(callers):
    report = ParamExtractor().extract_calls(function_ea("self_loop"), convention=CDECL, num_args=0)
    assert not sites_in(report, "self_loop")
    assert len(sites_in(report, "call_self_loop")) == 1


def test_prototype_without_arguments_is_accepted(callers):
    import idc

    assert idc.SetType(function_ea("no_args"), "int __cdecl no_args(void);")
    report = ParamExtractor().extract_calls(function_ea("no_args"))
    assert [len(s.arguments) for s in sites_in(report, "call_no_args")] == [0]


def test_scattered_argument_does_not_shift_the_count(callers):
    import idc

    target = function_ea("target")
    idc.parse_decls("struct S12 { int a; int b; int c; };", 0)
    try:
        assert idc.SetType(
            target, "int __usercall target@<eax>(int x@<edi>, struct S12 s@<0:eax,4:edx,8:ecx>, int y@<esi>);"
        )
        report = ParamExtractor().extract_calls(target)
        assert [a.index for a in report.call_sites[0].arguments] == [0, 1, 2]
        assert isinstance(report.call_sites[0].argument(1).raw_value, Unknown)
    finally:
        idc.SetType(target, TARGET_TYPE)


def test_register_pair_is_not_reported_as_its_low_half(callers):
    import idc

    target = function_ea("target")
    try:
        assert idc.SetType(target, "int __usercall target@<eax>(__int64 a@<edx:eax>, int b@<ecx>);")
        convention_slots = ParamExtractor().port.get_prototype(target)
        assert convention_slots.arg_count == 2
        assert [loc.index for loc in convention_slots.arg_locations] == [0, 1]
        low, high = convention_slots.arg_locations[0].parts
        assert (low.offset, high.offset) == (0, 4)
        assert low.size == high.size == 4
    finally:
        idc.SetType(target, TARGET_TYPE)


def test_two_slot_stack_argument_is_not_reported_as_its_low_half(callers):
    import idc

    target = function_ea("wide_target")
    assert idc.SetType(target, "int __cdecl wide_target(__int64 a, int b);")
    wide, narrow = args_of("call_wide", target="wide_target", convention=None, num_args=None)
    assert number(wide) == 0x180000000
    assert number(narrow) == 3


def test_unreadable_memory_is_not_known(callers):
    value = arg_of("unmapped_load")
    assert isinstance(value, MemoryRef) and value.addr == symbol_ea("bssv")
    assert not value.is_known
