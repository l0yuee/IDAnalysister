"""Direct x86 argument and return relationships in a real, disposable IDB."""

import pytest

from idanalysister import CDECL, FASTCALL, Concrete, ParamExtractor, Unknown, UnknownReason

from .conftest import function_ea, open_fixture, transfer_sites

pytestmark = pytest.mark.requires_ida


@pytest.fixture(scope="module")
def extractor():
    with open_fixture("interproc32"), ParamExtractor() as ex:
        yield ex


@pytest.fixture(scope="module")
def signatures(extractor):
    from idanalysister import FunctionSpec

    groups = {
        0: ("left_caller", "right_caller", "tail_caller", "return_chain", "unrelated_call", "recursive_caller"),
        1: ("plus_three", "take_result", "recursive_copy", "choose_result"),
        2: ("reorder", "second_of_two", "tail32"),
        3: ("first_of_three",),
    }
    specs = {function_ea(name): FunctionSpec(CDECL, n) for n, names in groups.items() for name in names}
    specs[function_ea("store_arg")] = FunctionSpec(FASTCALL, 2)
    return specs


def test_stack_forwarding_summary_with_frame_and_constant(extractor, signatures):
    (site,) = transfer_sites("reorder", "first_of_three")
    summary = extractor.summarize_function(function_ea("reorder"), signatures=signatures)
    assert summary.failure is None and summary.layout_failure is None
    assert [entry.stack_offset for entry in summary.entries] == [4, 8]
    assert summary.is_wrapper and summary.wrapper_target == function_ea("first_of_three")
    forward = summary.call(site)
    assert not forward.is_tail and forward.target_ea == summary.wrapper_target
    assert [a.arg_index for a in forward.arguments] == [1, None, 0]
    assert forward.argument(1).value == Concrete(53)
    assert summary.return_value.return_call_ea == site


def test_reordered_values_keep_callers_separate(extractor, signatures):
    (site,) = transfer_sites("reorder", "first_of_three")
    (left,) = transfer_sites("left_caller", "reorder")
    (right,) = transfer_sites("right_caller", "reorder")
    result = extractor.trace_origin(site, 0, signatures=signatures)
    assert result.complete and not result.truncated and not result.is_unique
    assert isinstance(result.value, Unknown) and result.value.reason is UnknownReason.DIVERGENT_PATHS
    assert set(result.candidates) == {Concrete(22), Concrete(44)}
    assert {p.steps[-1].call_ea: p.value for p in result.paths} == {left: Concrete(22), right: Concrete(44)}
    for caller, expected in ((right, 33), (left, 11), (right, 33)):
        selected = extractor.trace_origin(site, 2, caller_chain=(caller,), signatures=signatures)
        assert selected.complete and selected.is_unique and selected.value == Concrete(expected)
        (path,) = selected.paths
        assert [step.call_ea for step in path.steps] == [site, caller]
        assert [step.arg_index for step in path.steps] == [2, 0]


def test_local_constant_needs_no_outer_call(extractor, signatures):
    (site,) = transfer_sites("reorder", "first_of_three")
    result = extractor.trace_origin(site, 1, max_depth=0, signatures=signatures)
    assert result.value == Concrete(53) and result.complete and result.is_unique
    (path,) = result.paths
    assert [step.call_ea for step in path.steps] == [site]


@pytest.mark.parametrize("source, expected", [("left_caller", 22), ("right_caller", 44)])
def test_return_bound_to_the_selected_wrapper_invocation(extractor, signatures, source, expected):
    (site,) = transfer_sites(source, "reorder")
    (inner,) = transfer_sites("reorder", "first_of_three")
    result = extractor.trace_return(site, signatures=signatures)
    assert result.complete and result.is_unique and result.value == Concrete(expected)
    (path,) = result.paths
    assert {step.call_ea for step in path.steps} == {site, inner}


def test_tail_transfer_skips_return_address_exactly_once(extractor, signatures):
    (jump,) = transfer_sites("tail32", "second_of_two")
    (call,) = transfer_sites("tail_caller", "tail32")
    summary = extractor.summarize_function(function_ea("tail32"), signatures=signatures)
    assert summary.is_wrapper and summary.wrapper_target == function_ea("second_of_two")
    assert summary.call(jump).is_tail
    assert [item.arg_index for item in summary.call(jump).arguments] == [0, 1]
    result = extractor.trace_origin(jump, 1, signatures=signatures)
    assert result.is_unique and result.value == Concrete(81)
    assert result.paths[0].steps[0].tail_call
    assert extractor.trace_return(call, signatures=signatures).value == Concrete(81)


def test_derived_return_feeds_a_later_call_without_other_contexts(extractor, signatures):
    (consumer,) = transfer_sites("return_chain", "take_result")
    (producer,) = transfer_sites("return_chain", "plus_three")
    (other,) = transfer_sites("unrelated_call", "plus_three")
    result = extractor.trace_origin(consumer, 0, signatures=signatures)
    assert result.is_unique and result.value == Concrete(22)
    (path,) = result.paths
    assert {step.call_ea for step in path.steps} == {consumer, producer}
    assert extractor.trace_return(other, signatures=signatures).value == Concrete(103)


def test_recursive_origin_expansion_is_incomplete(extractor, signatures):
    (site,) = transfer_sites("recursive_copy", "recursive_copy")
    result = extractor.trace_origin(site, 0, signatures=signatures)
    assert not result.complete and not result.is_unique and isinstance(result.value, Unknown)
    assert any(
        isinstance(p.value, Unknown) and p.value.reason is UnknownReason.LOOP_NON_CONVERGENT
        for p in result.paths
    )


def test_write_through_fastcall_pointer_marks_the_correct_input(extractor, signatures):
    summary = extractor.summarize_function(function_ea("store_arg"), signatures=signatures)
    assert summary.failure is None and not summary.is_wrapper
    assert summary.return_value.arg_index == 0
    assert set(summary.modified_arguments) == {0}


def test_real_native_summary_and_origin_choosers(extractor, signatures):
    from types import SimpleNamespace

    import ida_idp

    from idanalysister.ui import models, plugin

    (inner,) = transfer_sites("reorder", "first_of_three")
    (outer,) = transfer_sites("left_caller", "reorder")
    summary = extractor.summarize_function(function_ea("reorder"), signatures=signatures)
    origin = extractor.trace_origin(inner, 0, signatures=signatures)
    returned = extractor.trace_return(outer, signatures=signatures)
    owner = SimpleNamespace(tables={}, extractor=extractor, session=object())
    for title, rows, label in (
        (plugin._SUMMARY, models.function_summary(summary, ida_idp.get_reg_name), "Wrapper target"),
        (plugin._ORIGIN, models.origins(origin), "Path 2"),
        (plugin._RETURN, models.origins(returned), "Return"),
    ):
        chooser = plugin._Table(owner, title, [["Address", 16], ["Event", 22], ["Details", 84]], list(rows))
        assert chooser.json_command >= 0
        cells = [chooser.OnGetLine(i) for i in range(chooser.OnGetSize())]
        assert any(row[1] == label for row in cells)
        assert all(len(row) == 3 for row in cells)
        if title == plugin._RETURN:
            assert cells[0] == [hex(outer), "Return", "0x16"]


def test_distinct_return_sites_do_not_choose_a_constant(extractor, signatures):
    result = extractor.summarize_function(function_ea("choose_result"), signatures=signatures)
    assert len(result.return_sites) == 2
    assert isinstance(result.return_value.value, Unknown)
    assert not result.is_wrapper


def test_declared_ida_prototypes_work_without_overrides(extractor):
    import ida_typeinf

    for name, params in (("typed_identity", "int n"), ("typed_caller", "void")):
        assert ida_typeinf.apply_cdecl(None, function_ea(name), f"int __cdecl {name}({params});")
    (site,) = transfer_sites("typed_caller", "typed_identity")
    summary = extractor.summarize_function(function_ea("typed_identity"))
    assert summary.entries[0].stack_offset == 4 and summary.return_value.arg_index == 0
    assert extractor.trace_origin(site, 0).value == Concrete(47)
    assert extractor.trace_return(site).value == Concrete(47)


@pytest.mark.parametrize("name, result_type", [("typed_void", "void"), ("typed_pair", "long long")])
def test_declared_non_scalar_or_multiple_register_return_ignores_eax(extractor, name, result_type):
    import ida_typeinf

    ea = function_ea(name)
    assert ida_typeinf.apply_cdecl(None, ea, f"{result_type} __cdecl {name}(void);")
    proto = extractor.port.get_prototype(ea)
    assert proto.return_size == 0 and proto.returns_void == (result_type == "void")
    summary = extractor.summarize_function(ea)
    assert summary.failure is None and summary.layout_failure is None
    assert isinstance(summary.return_value.value, Unknown)


def test_declared_char_return_reads_only_al(extractor):
    import ida_typeinf

    ea = function_ea("typed_char")
    assert ida_typeinf.apply_cdecl(None, ea, "char __cdecl typed_char(void);")
    summary = extractor.summarize_function(ea)
    assert summary.failure is None and summary.layout_failure is None
    assert summary.return_value.size == 1 and summary.return_value.value == Concrete(0x41)


def test_edited_caller_is_visible_on_the_next_query(extractor, signatures):
    import ida_bytes

    (site,) = transfer_sites("reorder", "first_of_three")
    (left,) = transfer_sites("left_caller", "reorder")
    # The last instruction before the call is push imm8.
    assert ida_bytes.get_byte(left - 2) == 0x6A and ida_bytes.get_byte(left - 1) == 11
    before = extractor.trace_origin(site, 2, signatures=signatures)
    assert set(before.candidates) == {Concrete(11), Concrete(33)}
    try:
        assert ida_bytes.patch_byte(left - 1, 63)
        after = extractor.trace_origin(site, 2, signatures=signatures)
        assert set(after.candidates) == {Concrete(63), Concrete(33)}
    finally:
        ida_bytes.revert_byte(left - 1)
