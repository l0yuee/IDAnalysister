"""AAPCS64 register views, stack positions, paths and arithmetic under real idalib."""
import pytest

from idanalysister import (
    AAPCS64, MS_X64, Concrete, ConventionError, FunctionSpec, MemoryRequest, ParamExtractor, ReturnPolicy,
    ValueKind, check_compatibility,
)

from .conftest import function_ea, open_fixture, transfer_sites

pytestmark = pytest.mark.requires_ida


@pytest.fixture(scope="module")
def arm():
    with open_fixture("arguments_a64"), ParamExtractor() as extractor:
        yield extractor


def test_live_abi_and_argument_locations(arm):
    assert arm.port.architecture() == "aarch64"
    runtime = check_compatibility()
    assert runtime.compatible and runtime.bits == 64
    site, = transfer_sites("pass_ten", "ten_values")
    for convention in (AAPCS64, None):
        result = arm.extract_call(site, convention=convention, num_args=10, trace=True)
        assert tuple(a.raw_value for a in result.arguments) == tuple(map(Concrete, (
            17, 23, 0x12345678, 40, 42, 44, 46, 48, 50, 52
        )))
    with pytest.raises(ConventionError):
        arm.extract_call(site, convention=MS_X64, num_args=1)


def test_arm_tail_branch_path_correlations(arm):
    site, = transfer_sites("pass_choice", "sum_two")
    paths = arm.extract_paths(site, convention=AAPCS64, num_args=2)
    assert {g.values for g in paths.combinations} == {
        (Concrete(7), Concrete(14)), (Concrete(4), Concrete(8))
    }, paths.to_dict()
    assert paths.complete and not paths.is_unique


def test_arm_returns_and_stack_entry_layout(arm):
    target = function_ea("sum_two")
    site, = transfer_sites("pass_return", "sum_two")
    trace = ReturnPolicy({target: FunctionSpec(AAPCS64, 2, 8)}).explain(arm, site)
    assert trace.value == Concrete(16), trace.to_dict()
    assert trace.steps[-1].arguments == (Concrete(9), Concrete(7))
    summary = arm.summarize_function(function_ea("ten_values"), AAPCS64, 10, return_size=8)
    assert summary.entries[9].stack_offset == 8
    assert summary.return_value.arg_index == 9, summary.to_dict()


def test_wide_immediate_and_shifted_arithmetic(arm):
    site, = transfer_sites("pass_advanced", "ten_values")
    args = arm.extract_call(site, convention=AAPCS64, num_args=4, trace=True).arguments
    assert [a.raw_value for a in args] == list(map(Concrete, [0x420009, 0, 5, 8192]))


def test_arm_conditional_branch_cannot_be_treated_as_a_call(arm):
    site, = transfer_sites("conditional", "sum_two")
    with pytest.raises(ValueError):
        arm.extract_call(site, convention=AAPCS64, num_args=2)
    result = arm.extract_calls(function_ea("sum_two"), AAPCS64, 2)
    assert site not in {call.call_ea for call in result.call_sites}


def test_arm_pair_store_then_byte_update(arm):
    site, = transfer_sites("store_pair", "sum_two")
    report = arm.trace_memory(site, MemoryRequest.argument(0, length_from_arg=1),
                              convention=AAPCS64, num_args=2)
    assert report.raw_value == Concrete(bytes.fromhex("34aa000078560000"), ValueKind.BYTES), report.to_dict()
    assert len(report.paths[0].history(offset=1, size=1)) >= 2


def test_arm_indirect_target_and_unresolved_register(arm):
    target = function_ea("sum_two")
    report = arm.discover_calls(function_ea("via_address"), signatures={target: FunctionSpec(AAPCS64, 2, 8)},
                                analyze=True)
    site, = report.call_sites
    assert site.is_unique and site.indirect and site.target(target), report.to_dict()
    assert [a.raw_value for a in site.target(target).result.arguments] == [Concrete(25), Concrete(42)]
    unknown = arm.discover_calls(function_ea("pass_pointer"))
    assert unknown.unresolved_count == 1 and unknown.target_count == 0, unknown.to_dict()


def test_arm_mixed_width_writes_and_sign_extended_loads(arm):
    site, = transfer_sites("store_mixed", "sum_two")
    memory = arm.trace_memory(site, MemoryRequest.argument(0, length_from_arg=1),
                              convention=AAPCS64, num_args=2)
    # Byte and halfword patches retain all neighboring bytes and signed loads
    # occupy eight and four bytes respectively in the copy.
    expected = bytes.fromhex("81ff0180ffffffff 81ffffffffffffff 0180ffff")
    assert memory.raw_value == Concrete(expected, ValueKind.BYTES), memory.to_dict()
