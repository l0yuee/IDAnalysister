"""A target reports arguments only on histories where that target was chosen."""

import pytest

from idanalysister import (
    AnalysisMode,
    Concrete,
    ConventionBuilder,
    FASTCALL,
    FunctionSpec,
    ParamExtractor,
    Unknown,
    UnknownReason,
)
from idanalysister.core.insn_model import Operand, OperandKind

from .conftest import EAX, EBX, ECX, EDX, ESI, blocks, imm, insn, mem_direct, reg
from .test_discovery import addresses, assign, indirect, leaves
from .test_return_transport import function, transfer


def diamond(port, *, same=False, suppress_second=False):
    leaves(port, 0x200, 0x300)
    code = [
        insn(0x100, "test", 1, [reg(0, ESI), reg(1, ESI)], written=(False, False), read=(True, True)),
        insn(0x101, "jz", 1, [Operand(OperandKind.NEAR, 0, addr=0x110)], written=(False,)),
        assign(0x102, EAX, 0x200),
        assign(0x103, ECX, 4),
        assign(0x104, EDX, 5),
        transfer(0x105, 0x120, tail=True),
        assign(0x110, EAX, 0 if suppress_second else 0x200 if same else 0x300),
        assign(0x111, ECX, 7),
        assign(0x112, EDX, 8),
        transfer(0x113, 0x120, tail=True),
        indirect(0x120),
    ]
    port.add_instructions(code)
    port.set_function(
        0x100,
        0x121,
        blocks(
            (0x100, 0x102, 0x102, 0x110),
            (0x102, 0x106, 0x120),
            (0x110, 0x114, 0x120),
            (0x120, 0x121),
        ),
    )
    return {
        0x200: FunctionSpec(FASTCALL, 2),
        0x300: FunctionSpec(ConventionBuilder().reg(0, "edx").build(), 1),
    }


def test_disjoint_abis_and_route_values_are_per_target(port):
    signatures = diamond(port)
    ex = ParamExtractor(port)
    result = ex.discover_call(0x120, signatures=signatures, analyze=True)
    assert result.complete and not result.is_unique and addresses(result) == (0x200, 0x300)
    left, right = result.targets
    assert left.result.func_ea == 0x200 and right.result.func_ea == 0x300
    assert [arg.raw_value for arg in left.result.arguments] == [Concrete(4), Concrete(5)]
    assert [arg.raw_value for arg in right.result.arguments] == [Concrete(8)]
    assert left.result.argument(0).candidates[0].origins == (0x103,)
    assert right.result.argument(0).candidates[0].origins == (0x112,)
    assert left.evidence[0].arguments == (Concrete(4), Concrete(5))
    assert right.evidence[0].arguments == (Concrete(8),)
    assert left.evidence[0].blocks == (0x100, 0x102, 0x120)
    assert right.evidence[0].blocks == (0x100, 0x110, 0x120)
    assert right.evidence[0].decisions == ((0x101, True),)
    assert not right.evidence[0].verified
    nested = result.to_dict()["targets"][1]["result"]
    assert nested == {k: v for k, v in right.result.to_dict().items() if k != "schema_version"}
    scan = ex.discover_calls(0x100, signatures=signatures, analyze=True)
    assert scan.call_sites == (result,)


def test_missing_signature_is_local_to_a_candidate(port):
    signatures = diamond(port)
    del signatures[0x300]
    result = ParamExtractor(port).discover_call(0x120, signatures=signatures, analyze=True)
    assert result.complete
    left, right = result.targets
    assert left.result.argument(0).raw_value == Concrete(4)
    assert right.result is None and right.failure.reason is UnknownReason.UNSUPPORTED_OPERAND_SHAPE
    assert right.evidence[0].arguments == ()


def test_merged_target_keeps_separate_argument_alternatives(port):
    signatures = diamond(port, same=True)
    site = ParamExtractor(port).discover_call(0x120, signatures=signatures, analyze=True)
    assert site.is_unique
    target = site.target(0x200)
    assert {p.arguments for p in target.evidence} == {(Concrete(4), Concrete(5)), (Concrete(7), Concrete(8))}
    first = target.result.argument(0)
    assert first.raw_value.reason is UnknownReason.DIVERGENT_PATHS
    assert first.is_complete and not first.is_unique
    assert {a.value for a in first.candidates} == {Concrete(4), Concrete(7)}


def test_missing_target_preserves_the_other_history_with_incomplete_trace(port):
    signatures = diamond(port, suppress_second=True)
    site = ParamExtractor(port).discover_call(0x120, signatures=signatures, analyze=True)
    assert not site.is_unique and not site.complete and addresses(site) == (0x200,)
    arg = site.target(0x200).result.argument(0)
    assert arg.raw_value == Concrete(4) and not arg.is_unique
    assert "incomplete_target_set" in arg.assumptions
    assert site.unresolved[0].blocks == (0x100, 0x110, 0x120)


def test_strict_mode_preserves_target_and_withholds_unverified_values(port):
    signatures = diamond(port)
    site = ParamExtractor(port, analysis_mode=AnalysisMode.STRICT).discover_call(
        0x120, signatures=signatures, analyze=True
    )
    assert site.complete
    for target in site.targets:
        assert all(v.reason is UnknownReason.UNVERIFIED_EVIDENCE for v in target.evidence[0].arguments)
        assert all(not arg.is_known and not arg.candidates for arg in target.result.arguments)


def test_contradictory_known_branch_pruned_before_slot_read(port):
    signatures = diamond(port)
    port.add_instruction(insn(0x100, "xor", 1, [reg(0, ESI), reg(1, ESI)], read=(True, True)))
    site = ParamExtractor(port).discover_call(0x120, signatures=signatures, analyze=True)
    assert site.is_unique and addresses(site) == (0x300,)
    assert site.target(0x300).evidence[0].verified


def test_conditional_move_target_and_argument_follow_same_flags(port):
    leaves(port, 0x200, 0x300)
    function(
        port,
        assign(0x100, EAX, 0x200),
        assign(0x101, EBX, 0x300),
        assign(0x102, ECX, 4),
        assign(0x103, EDX, 8),
        insn(0x104, "cmp", 1, [reg(0, ESI), imm(1, 0)], written=(False, False), read=(True, True)),
        insn(0x105, "cmove", 1, [reg(0, EAX), reg(1, EBX)]),
        insn(0x106, "cmove", 1, [reg(0, ECX), reg(1, EDX)]),
        indirect(0x107),
    )
    signatures = {ea: FunctionSpec(FASTCALL, 1) for ea in (0x200, 0x300)}
    ex = ParamExtractor(port)
    site = ex.discover_call(0x107, analyze=True, signatures=signatures)
    assert site.complete and addresses(site) == (0x200, 0x300)
    for i, target in enumerate(site.targets):
        expected = Concrete(4 if i == 0 else 8)
        assert target.result.argument(0).raw_value == expected and len(target.evidence) == 1
        assert target.evidence[0].decisions == ((0x105, bool(i)), (0x106, bool(i)))
    partial = ex.discover_call(0x107, max_paths=1)
    assert partial.truncated and not partial.is_unique and addresses(partial) == (0x200,)


@pytest.mark.parametrize("kwargs", [{"max_paths": 1}, {"max_targets": 1}, {"max_steps": 5}, {"max_steps": 0}])
def test_partial_results_never_claim_uniqueness(port, kwargs):
    diamond(port)
    result = ParamExtractor(port).discover_call(0x120, **kwargs)
    assert result.truncated and not result.complete and not result.is_unique


def test_per_target_arguments_are_separately_budgeted(port):
    leaves(port, 0x200)
    function(port, assign(0x100, EAX, 0x200), assign(0x101, ECX, 4), indirect(0x102))
    signatures = {0x200: FunctionSpec(FASTCALL, 2)}
    result = ParamExtractor(port).discover_call(0x102, analyze=True, signatures=signatures, max_steps=15)
    assert result.is_unique
    target = result.target(0x200)
    assert target.result is None and target.failure.reason is UnknownReason.BUDGET_EXCEEDED


def test_call_limit_and_scan_limit_use_distinct_diagnostics(port):
    leaves(port, 0x200)
    function(port, transfer(0x100, 0x200), transfer(0x101, 0x200))
    ex = ParamExtractor(port)
    scan = ex.discover_calls(0x100, max_sites=1)
    assert scan.truncated and not scan.complete and len(scan.call_sites) == 1
    assert scan.call_sites[0].is_unique
    assert ex.discover_calls(0x100, max_steps=0).truncated


def test_loop_and_linear_fallback_are_not_complete(port):
    leaves(port, 0x200)
    port.add_instructions([assign(0x100, EAX, 0x200), indirect(0x101)])
    port.set_function(0x100, 0x102, blocks((0x100, 0x102, 0x100)))
    ex = ParamExtractor(port)
    site = ex.discover_call(0x101)
    assert site.truncated and addresses(site) == (0x200,) and not site.is_unique
    port.set_function(0x100, 0x102, ())
    result = ex.discover_call(0x101)
    assert not result.is_unique and not result.truncated and not result.target(0x200).evidence[0].verified
    assert ex.discover_calls(0x100).scan_failure.reason is UnknownReason.INDIRECT_CONTROL_FLOW


def test_missing_or_inconsistent_cfg_is_explicit(port):
    leaves(port, 0x200)
    port.add_instructions([assign(0x100, EAX, 0x200), indirect(0x101)])
    port.set_function(0x100, 0x102, blocks((0x100, 0x101, 0x101)))
    ex = ParamExtractor(port)
    assert not ex.discover_calls(0x100).complete
    assert ex.discover_call(0x101).failure.reason is UnknownReason.INDIRECT_CONTROL_FLOW
    port.set_function(0x100, 0x102, blocks((0x100, 0x101), (0x101, 0x102)))
    assert not ex.discover_call(0x101).targets


def test_no_caller_indirect_target_reports_missing_route(port):
    port.add_instruction(indirect(0x100))
    site = ParamExtractor(port).discover_call(0x100)
    assert site.caller_ea is None and site.failure.reason is UnknownReason.INDIRECT_CONTROL_FLOW


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_paths": True},
        {"max_paths": 0},
        {"max_targets": -1},
        {"max_steps": -1},
        {"max_targets": 257},
        {"analyze": 1},
        {"signatures": {0x200: FASTCALL}},
        {"signatures": {True: FunctionSpec()}},
    ],
)
def test_invalid_options_are_rejected(port, kwargs):
    with pytest.raises((TypeError, ValueError)):
        ParamExtractor(port).discover_call(0x100, **kwargs)


def test_invalid_scan_and_single_addresses(port):
    ex = ParamExtractor(port)
    function(port, assign(0x100, EAX, 0x200), indirect(0x101))
    for ea in (True, -1, 0x100, 0x102):
        with pytest.raises(ValueError):
            ex.discover_call(ea)
    for ea, kwargs in ((0x101, {}), (0x100, {"include_direct": 1}), (0x100, {"max_sites": 0})):
        with pytest.raises(ValueError):
            ex.discover_calls(ea, **kwargs)


def test_adapter_error_diagnostic_obscures_extension_details(port, monkeypatch):
    function(port, indirect(0x100, mem_direct(0, 0x800)))

    def faulty(*args):
        raise RuntimeError("untrusted adapter error detail")

    monkeypatch.setattr(port, "is_read_only", faulty)
    result = ParamExtractor(port).discover_call(0x100)
    assert result.failure.reason is UnknownReason.ADAPTER_ERROR
    assert "untrusted" not in result.to_json()


def test_no_guessing_for_undeclared_argument_path(port):
    leaves(port, 0x200)
    function(port, assign(0x100, EAX, 0x200), indirect(0x101))
    site = ParamExtractor(port).discover_call(
        0x101, analyze=True, signatures={0x200: FunctionSpec(FASTCALL, 1)}
    )
    arg = site.target(0x200).result.argument(0)
    assert isinstance(arg.raw_value, Unknown) and not arg.candidates and not arg.is_complete


def test_missing_predecessor_in_one_branch_prevents_false_uniqueness(port):
    from dataclasses import replace

    diamond(port)
    graph = port.get_flowchart_blocks(0x100)
    last = replace(graph[-1], pred_starts=(0x102,))
    port.set_function(0x100, 0x121, graph[:-1] + (last,))
    ex = ParamExtractor(port)
    result = ex.discover_call(0x120)
    assert addresses(result) == (0x200,) and not result.is_unique
    assert result.failure.reason is UnknownReason.INDIRECT_CONTROL_FLOW
    assert not ex.discover_calls(0x100).call_sites[0].is_unique
