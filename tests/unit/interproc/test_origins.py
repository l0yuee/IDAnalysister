"""Context-sensitive origin substitution, with synthetic calls and known local relations."""

from dataclasses import replace

import pytest

from idanalysister import Concrete, ParamExtractor, Symbolic, Unknown, UnknownReason
from idanalysister.core.insn_model import Operand, OperandKind
from idanalysister.core.values import MemoryRef, ValueKind
from idanalysister.interproc.models import CallRelation, FunctionSummary, Transform, ValueRelation
from idanalysister.interproc.origins import OriginPath, OriginResult, trace

from ..conftest import ECX, blocks, imm, insn, reg

SINK, INNER, OUTER, ROOT = 0x100, 0x200, 0x300, 0x400


def direct(ea, target, *, tail=False):
    return insn(ea, "jmp" if tail else "call", 5, [Operand(OperandKind.NEAR, 0, addr=target)], written=(False,))


def argument(index, *, ops=(), size=4):
    return ValueRelation(Symbolic(f"arg{index}"), size, arg_index=index, transforms=ops, source_size=4)


def constant(value):
    return ValueRelation(Concrete(value), 4)


def returned(ea, *, ops=()):
    return ValueRelation(Symbolic(f"ret({ea:#x})"), 4, return_call_ea=ea, transforms=ops)


class Graph:
    """Only mock summary construction. Exercise real xref, head, and transfer checks."""

    def __init__(self, port):
        self.port = port
        self.extractor = ParamExtractor(port)
        self.functions = {}
        self.callers = self.extractor.cache.code_refs_to
        self.visits = []

    def summary(self, func):
        self.visits.append(func)
        return self.functions[func]

    def put(self, func, *calls, result=None):
        self.port.set_function(func, func + 0x100, blocks((func, func + 0x100)))
        for call in calls:
            self.port.add_instruction(direct(call.call_ea, call.target_ea, tail=call.is_tail))
        self.functions[func] = FunctionSummary(func, (), calls, result or constant(0))

    def query(self, ea, arg=0, *, depth=3, paths=64, chain=None):
        self.extractor._sync_database()
        return trace(self, ea, arg, max_depth=depth, max_paths=paths, caller_chain=chain)


@pytest.fixture
def graph(port):
    g = Graph(port)
    g.put(SINK)
    g.put(INNER, CallRelation(INNER, SINK, (argument(1), constant(15), argument(0))))
    g.put(OUTER, CallRelation(OUTER, INNER, (constant(1), argument(0)), is_tail=True))
    g.put(ROOT, CallRelation(ROOT, OUTER, (constant(7),)), CallRelation(ROOT + 8, OUTER, (constant(9),)))
    with g.extractor:
        yield g


def test_same_wrapper_in_two_call_contexts_and_partial_chain(graph):
    for start, expected in ((ROOT + 8, 9), (ROOT, 7), (ROOT + 8, 9)):
        result = graph.query(INNER, chain=(OUTER, start))
        assert result.value == Concrete(expected) and result.is_unique
        (path,) = result.paths
        assert [s.call_ea for s in path.steps] == [INNER, OUTER, start]
        assert [s.arg_index for s in path.steps] == [0, 1, 0]
        assert [s.depth for s in path.steps] == [0, 1, 2]
        assert [s.tail_call for s in path.steps] == [False, True, False]
    unbound = graph.query(INNER)
    assert unbound == graph.query(INNER, chain=(OUTER,))
    assert unbound.complete and not unbound.truncated and not unbound.is_unique
    assert unbound.candidates == (Concrete(7), Concrete(9))
    assert unbound.value.reason is UnknownReason.DIVERGENT_PATHS


def test_equal_values_keep_separate_paths(graph):
    graph.put(ROOT, CallRelation(ROOT, OUTER, (constant(7),)), CallRelation(ROOT + 8, OUTER, (constant(7),)))
    result = graph.query(INNER)
    assert result.is_unique and result.candidates == (Concrete(7),)
    assert [p.steps[-1].call_ea for p in result.paths] == [ROOT, ROOT + 8]


def test_candidate_kind_matches_join_without_hashing_opaque_values():
    pointer = Concrete(0, ValueKind.POINTER)
    binary = Concrete(bytearray([1, 2]), ValueKind.BYTES)
    opaque = Concrete(["opaque"])
    address = MemoryRef(0x1000, pointer)
    expr = Symbolic("arg0")
    values = (Concrete(0), pointer, Concrete(False), binary, binary, opaque, address, expr)
    result = OriginResult(1, 0, pointer, tuple(OriginPath(v, ()) for v in values), True, False)
    assert result.candidates == (pointer, Concrete(False), binary, opaque, address, expr)
    assert result.candidates[1].value is False


@pytest.mark.parametrize("index,depth,expected", [(0, 1, None), (2, 1, 1), (1, 0, 15), (2, 0, None)])
def test_depth_counts_only_traversed_edges(graph, index, depth, expected):
    result = graph.query(INNER, index, depth=depth)
    assert all(s.depth <= depth for p in result.paths for s in p.steps)
    if expected is None:
        assert result.truncated and not result.complete
        assert result.value.reason is UnknownReason.BUDGET_EXCEEDED
    else:
        assert not result.truncated and result.value == Concrete(expected)


def test_paths_limit_does_not_turn_first_answer_into_a_unique_value(graph):
    result = graph.query(INNER, paths=1)
    assert result.truncated and not result.complete and not result.is_unique
    assert result.value.reason is UnknownReason.BUDGET_EXCEEDED
    assert result.candidates == (Concrete(7),)
    assert graph.query(INNER, paths=2).complete


def test_missing_caller_preserves_unresolved_relation_in_steps(graph):
    graph.callers = lambda _: ()
    result = graph.query(INNER)
    assert not result.complete and result.value.reason is UnknownReason.NO_DEFINITION_FOUND
    assert result.paths[0].steps[-1].value == Symbolic("arg1")


@pytest.mark.parametrize("chain", [(ROOT,), (OUTER, INNER), (OUTER + 1,)])
def test_invalid_explicit_chain_is_checked_even_for_a_local_constant(graph, chain):
    result = graph.query(INNER, 1, chain=chain)
    assert not result.complete and not result.candidates
    assert isinstance(result.value, Unknown)
    assert not graph.visits


def test_recursion_is_local_to_a_path_and_cannot_be_merged_away(graph):
    graph.put(0x500, CallRelation(0x500, 0x500, (argument(0),)), CallRelation(0x508, SINK, (argument(0),)))
    graph.put(0x600, CallRelation(0x600, 0x500, (constant(41),)))
    result = graph.query(0x508)
    assert not result.complete and not result.truncated
    assert result.value.reason is UnknownReason.LOOP_NON_CONVERGENT
    assert result.candidates == (Concrete(41),)
    assert graph.query(0x508, chain=(0x600,)).value == Concrete(41)
    assert graph.query(0x508, chain=(0x500,)).value.reason is UnknownReason.LOOP_NON_CONVERGENT


def test_nested_calls_bind_inputs_to_their_exact_site_across_repeated_invocations(graph):
    # inc(x) = x+1, wrap(x) = inc(x). The query is sink(wrap(wrap(3))).
    # Both invocations of wrap use the *same* instruction in its body.
    graph.put(INNER, result=argument(0, ops=(Transform("add", 4, 1),)))
    graph.put(OUTER, CallRelation(OUTER, INNER, (argument(0),)), result=returned(OUTER))
    graph.put(
        ROOT,
        CallRelation(ROOT, OUTER, (constant(3),)),
        CallRelation(ROOT + 8, OUTER, (returned(ROOT),)),
        CallRelation(ROOT + 16, SINK, (returned(ROOT + 8),)),
        CallRelation(ROOT + 24, INNER, (constant(100),)),
    )
    graph.callers = lambda _: pytest.fail("a bound invocation must not fan out")
    result = graph.query(ROOT + 16, depth=4)
    assert result.is_unique and result.value == Concrete(5)
    (path,) = result.paths
    assert [s.call_ea for s in path.steps] == [
        ROOT + 16,
        ROOT + 8,
        OUTER,
        OUTER,
        ROOT + 8,
        ROOT,
        OUTER,
        OUTER,
        ROOT,
    ]
    assert [s.depth for s in path.steps] == [0, 1, 2, 2, 2, 3, 4, 4, 4]
    assert graph.query(ROOT + 16, depth=3).truncated
    assert graph.query(ROOT + 24, None, depth=1).value == Concrete(101)
    assert graph.query(ROOT + 24, None, depth=0).truncated


def test_return_binding_can_eventually_reach_an_unbound_outer_parameter(graph):
    graph.put(INNER, result=argument(0))
    graph.put(OUTER, CallRelation(OUTER, INNER, (argument(0),)))
    result = graph.query(OUTER, None, chain=(ROOT + 8,))
    assert result.is_unique and result.value == Concrete(9)
    assert [s.arg_index for s in result.paths[0].steps] == [None, 0, 0]
    assert graph.query(OUTER, None).candidates == (Concrete(7), Concrete(9))


def test_later_call_can_consume_an_earlier_invocation_of_same_function(graph):
    graph.put(SINK, result=argument(0))
    graph.put(INNER, CallRelation(INNER, SINK, (argument(0),)), result=returned(INNER))
    graph.put(
        OUTER, CallRelation(OUTER, INNER, (constant(3),)), CallRelation(OUTER + 8, INNER, (returned(OUTER),))
    )
    result = graph.query(INNER, depth=3)
    assert result.is_unique and result.value == Concrete(3)
    assert [p.steps[1].call_ea for p in result.paths] == [OUTER, OUTER + 8]


def test_return_cycle_stops_before_mutual_recursion_repeats(graph):
    graph.put(OUTER, CallRelation(OUTER, INNER, ()), result=returned(OUTER))
    graph.put(INNER, CallRelation(INNER, OUTER, ()), result=returned(INNER))
    result = graph.query(ROOT, None, depth=16)
    assert result.value.reason is UnknownReason.LOOP_NON_CONVERGENT and not result.complete
    assert graph.visits == [OUTER, INNER]


def test_return_depending_on_its_own_call_argument_detects_a_value_cycle(graph):
    graph.put(INNER, result=argument(0))
    graph.put(OUTER, CallRelation(OUTER, INNER, (returned(OUTER),)))
    result = graph.query(OUTER, None, depth=16)
    assert result.value.reason is UnknownReason.LOOP_NON_CONVERGENT
    assert not result.complete and not result.truncated and graph.visits == [INNER, OUTER]


def test_missing_high_bytes_cannot_be_assumed_zero_across_a_binding(graph):
    graph.put(INNER, result=ValueRelation(Concrete(37), 1))
    graph.put(OUTER, CallRelation(OUTER, INNER, ()), CallRelation(OUTER + 8, SINK, (returned(OUTER),)))
    assert graph.query(OUTER + 8).value.reason is UnknownReason.UNSUPPORTED_OPERAND_SHAPE
    assert graph.query(OUTER, None).value == Concrete(37)


def test_transform_order_preserves_slicing_sign_extension_and_modular_wrap(graph):
    graph.put(INNER, result=argument(0, ops=(Transform("slice", 1, 8), Transform("sext", 4))))
    graph.put(
        OUTER,
        CallRelation(OUTER, INNER, (constant(0xFF00),)),
        CallRelation(OUTER + 8, SINK, (returned(OUTER, ops=(Transform("add", 4, 2),)),)),
    )
    assert graph.query(OUTER, None).value == Concrete(0xFFFFFFFF)
    assert graph.query(OUTER + 8).value == Concrete(1)


def test_opaque_symbolic_cannot_impersonate_return_provenance(graph):
    graph.put(OUTER, CallRelation(OUTER, SINK, (ValueRelation(Symbolic("ret(0x400)"), 4),)))
    result = graph.query(OUTER)
    assert result.value.reason is UnknownReason.UNSUPPORTED_OPERAND_SHAPE
    assert not result.complete and not result.candidates and graph.visits == [OUTER]


def test_unsupported_transformation_stops_substitution(graph):
    graph.put(INNER, result=argument(0, ops=(Transform("unknown", 4),)))
    result = graph.query(OUTER, None)
    assert result.value.reason is UnknownReason.UNSUPPORTED_OPERAND_SHAPE and not result.complete


def test_wrong_owner_of_return_source_cannot_cross_into_unrelated_function(graph):
    graph.put(OUTER, CallRelation(OUTER, SINK, (returned(ROOT),)))
    assert graph.query(OUTER).value.reason is UnknownReason.INDIRECT_CONTROL_FLOW


@pytest.mark.parametrize("invalid", ["indirect", "missing", "far", "mid", "branch", "intra", "body", "address"])
def test_transfer_validation_precedes_summary_lookup(graph, monkeypatch, invalid):
    if invalid == "mid":
        monkeypatch.setattr(graph.port, "is_instruction_head", lambda _: False)
    elif invalid == "missing":
        pass
    elif invalid == "indirect":
        graph.port.add_instruction(insn(INNER, "call", 5, [reg(0, ECX)], written=(False,)))
    elif invalid == "far":
        graph.port.add_instruction(
            insn(INNER, "call", 5, [Operand(OperandKind.FAR, 0, addr=SINK)], written=(False,))
        )
    else:
        target = {"branch": SINK, "intra": INNER, "body": SINK + 1, "address": -1}[invalid]
        graph.port.add_instruction(replace(direct(INNER, target), mnem="jz" if invalid == "branch" else "jmp"))
    result = graph.query(INNER + 1 if invalid == "missing" else INNER)
    assert not result.complete and not result.candidates and not graph.visits


def test_unknown_xref_disables_uniqueness_but_stale_refs_are_ignored(graph):
    graph.port.add_instruction(insn(0x280, "call", 5, [reg(0, ECX)], written=(False,)))
    graph.port.add_instruction(insn(0x288, "jz", 5, [], written=()))
    graph.port.add_instruction(direct(0x290, SINK + 1))  # stale target in another function body
    graph.callers = lambda _: (OUTER, OUTER, ROOT, 0x288, 0x290)
    result = graph.query(INNER, 2, paths=1)
    assert result.is_unique and result.value == Concrete(1)
    graph.callers = lambda _: (OUTER, 0x280, 0x280)
    result = graph.query(INNER, 2)
    assert not result.is_unique and not result.complete and len(result.paths) == 2
    assert result.value.reason is UnknownReason.INDIRECT_CONTROL_FLOW
    assert result.candidates == (Concrete(1),)


def test_repeated_stale_xrefs_are_bounded_without_a_finished_path(graph):
    graph.callers = lambda _: (ROOT,) * 4096
    result = graph.query(INNER, paths=1)
    assert result.value.reason is UnknownReason.BUDGET_EXCEEDED
    assert result.truncated and not result.complete


def test_path_limit_also_counts_failures_after_valid_results(graph):
    graph.callers = lambda _: (OUTER, -1)
    result = graph.query(INNER, 2, paths=1)
    assert result.truncated and not result.complete and result.candidates == (Concrete(1),)
    assert result.value.reason is UnknownReason.BUDGET_EXCEEDED


def test_adapter_fault_on_one_reference_cannot_erase_another_context(graph, monkeypatch):
    head = graph.port.is_instruction_head

    def check(ea):
        if ea == ROOT:
            raise RuntimeError("private adapter detail")
        return head(ea)

    monkeypatch.setattr(graph.port, "is_instruction_head", check)
    result = graph.query(INNER)
    assert result.value.reason is UnknownReason.ADAPTER_ERROR and not result.complete
    assert result.candidates == (Concrete(9),) and "private" not in result.value.detail


def test_caller_enumeration_failure_is_not_a_missing_definition(graph):
    def fault(_):
        raise RuntimeError("private adapter detail")

    graph.callers = fault
    result = graph.query(INNER)
    assert result.value.reason is UnknownReason.ADAPTER_ERROR and not result.complete
    assert "private" not in result.value.detail
    assert graph.query(INNER, chain=(OUTER, ROOT)).value == Concrete(7)


@pytest.mark.parametrize("ea", [True, -1, (1 << 64) - 1, None])
def test_reject_bad_xrefs_without_losing_valid_candidates(graph, ea):
    graph.callers = lambda _: (ea, OUTER)
    result = graph.query(INNER, 2)
    assert result.value.reason is UnknownReason.ADAPTER_ERROR
    assert not result.complete and result.candidates == (Concrete(1),)


def test_unowned_instruction_cannot_create_a_caller_context(graph):
    graph.port.add_instruction(direct(0x800, INNER))
    result = graph.query(INNER, 2)
    assert result.value.reason is UnknownReason.NO_DEFINITION_FOUND
    assert not result.complete and result.candidates == (Concrete(1),)


def test_missing_call_from_summary_cannot_produce_a_guessed_argument(graph):
    graph.functions[INNER] = replace(graph.functions[INNER], calls=())
    assert graph.query(INNER).value.reason is UnknownReason.NO_DEFINITION_FOUND


def test_unknown_memory_payload_propagates_its_diagnostic(graph):
    failure = Unknown(UnknownReason.BUDGET_EXCEEDED)
    graph.put(OUTER, CallRelation(OUTER, SINK, (ValueRelation(MemoryRef(0x1000, failure), 4),)))
    result = graph.query(OUTER)
    assert result.value == failure and result.truncated and not result.complete
    assert result.paths[0].steps[0].value == MemoryRef(0x1000, failure)


@pytest.mark.parametrize("where", ["call", "summary", "value"])
def test_failure_in_one_context_does_not_replace_other_candidates(graph, where):
    failure = Unknown(UnknownReason.MUTATED_MEMORY_CONTENT)
    call = CallRelation(
        0x500, OUTER, (ValueRelation(failure, 4),), failure=failure if where == "call" else None
    )
    graph.put(0x500, call)
    if where == "summary":
        graph.functions[0x500] = replace(graph.functions[0x500], failure=failure)
    result = graph.query(INNER)
    assert result.value == failure and not result.complete
    assert result.candidates == (Concrete(7), Concrete(9))


def test_public_facade_with_fake_assembly_contexts(port):
    from idanalysister import FASTCALL, FunctionSpec

    def function(ea, *items):
        end = items[-1].next_ea
        port.set_function(ea, end, blocks((ea, end)))
        port.add_instructions(items)

    function(SINK, insn(SINK, "mov", 2, [reg(0, 0), reg(1, ECX)]), insn(SINK + 2, "ret", 1, []))
    function(INNER, direct(INNER, SINK), insn(INNER + 5, "ret", 1, []))
    for caller, value in ((OUTER, 7), (ROOT, 9)):
        function(
            caller,
            insn(caller, "mov", 5, [reg(0, ECX), imm(1, value)]),
            direct(caller + 5, INNER),
            insn(caller + 10, "ret", 1, []),
        )
    signatures = {ea: FunctionSpec(FASTCALL, int(ea in (INNER, SINK))) for ea in (SINK, INNER, OUTER, ROOT)}
    with ParamExtractor(port) as ex:
        result = ex.trace_origin(INNER, 0, signatures=signatures)
        assert result.candidates == (Concrete(7), Concrete(9))
        assert result.complete and not result.is_unique
        assert ex.trace_origin(INNER, 0, signatures=signatures, caller_chain=(ROOT + 5,)).value == Concrete(9)
        assert ex.trace_return(OUTER + 5, signatures=signatures).value == Concrete(7)
        port.add_instruction(insn(ROOT, "mov", 5, [reg(0, ECX), imm(1, 77)]))
        assert ex.trace_origin(INNER, 0, signatures=signatures).candidates == (Concrete(7), Concrete(77))
