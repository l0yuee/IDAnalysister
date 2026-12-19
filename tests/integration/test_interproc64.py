"""x64 caller contexts, finite queries and stack boundaries against idalib."""

import pytest

from idanalysister import MS_X64, SYSV_X64, Concrete, ParamExtractor, Unknown, UnknownReason

from .conftest import function_ea, open_fixture, transfer_sites

pytestmark = pytest.mark.requires_ida


@pytest.fixture(scope="module")
def extractor():
    with open_fixture("interproc64"), ParamExtractor() as ex:
        yield ex


@pytest.fixture(scope="module")
def signatures(extractor):
    from idanalysister import FunctionSpec

    groups = {
        0: ("same_caller", "swap_caller", "sysv_caller", "narrow_caller"),
        1: ("identity64", "inner64", "outer64", "narrow64"),
        2: ("swap64", "indirect64"),
        3: ("second_of_three",),
        7: ("sysv_seventh", "sysv_bridge"),
    }
    specs = {function_ea(name): FunctionSpec(SYSV_X64, n) for n, names in groups.items() for name in names}
    specs[function_ea("ms_caller")] = FunctionSpec(MS_X64, 0)
    for name in ("ms_fifth", "ms_bridge"):
        specs[function_ea(name)] = FunctionSpec(MS_X64, 5)
    return specs


def test_two_call_sites_in_one_caller_have_independent_bindings(extractor, signatures):
    (site,) = transfer_sites("inner64", "identity64")
    (mid,) = transfer_sites("outer64", "inner64")
    first, second = transfer_sites("same_caller", "outer64")
    result = extractor.trace_origin(site, 0, max_depth=2, signatures=signatures)
    assert result.complete and not result.is_unique
    assert {p.steps[-1].call_ea: p.value for p in result.paths} == {first: Concrete(61), second: Concrete(73)}
    for outer, expected in ((second, 73), (first, 61)):
        branch = extractor.trace_origin(site, 0, caller_chain=(mid, outer), signatures=signatures)
        assert branch.value == Concrete(expected) and branch.is_unique
        (path,) = branch.paths
        assert [s.call_ea for s in path.steps] == [site, mid, outer]
        assert [s.depth for s in path.steps] == [0, 1, 2]
        returned = extractor.trace_return(outer, max_depth=3, signatures=signatures)
        assert returned.value == Concrete(expected) and returned.complete


@pytest.mark.parametrize("budget", [{"max_depth": 1}, {"max_paths": 1}, {"max_functions": 1}])
def test_incomplete_caller_enumeration_never_proves_a_value(extractor, signatures, budget):
    (site,) = transfer_sites("inner64", "identity64")
    result = extractor.trace_origin(site, 0, signatures=signatures, **budget)
    assert not result.complete and result.truncated and not result.is_unique
    assert isinstance(result.value, Unknown) and result.value.reason is UnknownReason.BUDGET_EXCEEDED


def test_return_depth_accounts_for_each_wrapper(extractor, signatures):
    site, _ = transfer_sites("same_caller", "outer64")
    result = extractor.trace_return(site, max_depth=2, signatures=signatures)
    assert not result.complete and result.truncated and not result.is_unique
    assert isinstance(result.value, Unknown) and result.value.reason is UnknownReason.BUDGET_EXCEEDED


def test_register_reorder_and_large_constant(extractor, signatures):
    (site,) = transfer_sites("swap64", "second_of_three")
    (source,) = transfer_sites("swap_caller", "swap64")
    summary = extractor.summarize_function(function_ea("swap64"), signatures=signatures)
    assert summary.is_wrapper and summary.wrapper_target == function_ea("second_of_three")
    assert summary.call(site).forwarding == ((1, 0), (0, 1))
    assert summary.call(site).argument(2).value == Concrete(7)
    assert summary.return_value.return_call_ea == site
    assert extractor.trace_origin(site, 0, signatures=signatures).value == Concrete(29)
    result = extractor.trace_return(source, signatures=signatures)
    assert result.complete and result.value == Concrete(0x1122334455667788)


@pytest.mark.parametrize(
    "prefix, target, index, offset, incoming, outgoing",
    [
        ("sysv", "sysv_seventh", 6, 8, 17, 11),
        ("ms", "ms_fifth", 4, 0x28, 25, 21),
    ],
)
def test_stack_and_register_exchange_including_home_space(
    extractor, signatures, prefix, target, index, offset, incoming, outgoing
):
    bridge = f"{prefix}_bridge"
    (site,) = transfer_sites(bridge, target)
    (source,) = transfer_sites(f"{prefix}_caller", bridge)
    summary = extractor.summarize_function(function_ea(bridge), signatures=signatures)
    assert summary.entries[index].stack_offset == offset
    relation = summary.call(site)
    assert relation.argument(0).arg_index == index and relation.argument(index).arg_index == 0
    assert all(relation.argument(i).arg_index == i for i in range(1, index))
    assert extractor.trace_origin(site, 0, signatures=signatures).value == Concrete(incoming)
    assert extractor.trace_origin(site, index, signatures=signatures).value == Concrete(outgoing)
    assert extractor.trace_return(source, signatures=signatures).value == Concrete(outgoing)


def test_low_32_bit_return_is_not_an_identity(extractor, signatures):
    (site,) = transfer_sites("narrow_caller", "narrow64")
    relation = extractor.summarize_function(function_ea("narrow64"), signatures=signatures).return_value
    assert relation.arg_index == 0 and relation.transforms and not relation.is_forwarded
    assert relation.apply(Concrete(0xFFFFFFFF12345678)) == Concrete(0x12345678)
    result = extractor.trace_return(site, signatures=signatures)
    assert result.is_unique and result.value == Concrete(0x87654321)


def test_indirect_target_is_not_guessed_from_a_register(extractor, signatures):
    summary = extractor.summarize_function(function_ea("indirect64"), signatures=signatures)
    assert not summary.is_wrapper and summary.unknown_effects
    (call,) = summary.calls
    assert call.target_ea is None
    result = extractor.trace_return(call.call_ea, signatures=signatures)
    assert not result.complete and not result.is_unique
    assert isinstance(result.value, Unknown) and result.value.reason is UnknownReason.INDIRECT_CONTROL_FLOW
