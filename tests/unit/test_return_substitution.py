"""Return formulas in ordinary extraction with explicit or declared contracts."""

import json
from dataclasses import replace

import pytest

from idanalysister import (
    CDECL,
    FASTCALL,
    MS_X64,
    ComparisonStatus,
    Concrete,
    ConventionBuilder,
    EvidenceLevel,
    FunctionSpec,
    ParamExtractor,
    ReturnPolicy,
    Symbolic,
    Unknown,
    UnknownReason,
)
from idanalysister.core.ida_types import ArgLocation, FunctionPrototype
from idanalysister.interproc.expressions import ExpressionSession
from idanalysister.locators.base import Locator, LocatorOutcome

from .conftest import EAX, EBP, EBX, ECX, EDX, ESP, blocks, imm, insn, mem_direct, mem_displ, mem_index, reg
from .test_return_transport import function, materialize, transfer

SINK = 0x300
LEAF = 0x200
WRAPPER = 0x400
SPEC = FunctionSpec(FASTCALL, 2, 4)


def mov(at, dst, src, width=4):
    return insn(at, "mov", 1, [reg(0, dst, width), reg(1, src, width)])


def push(at, source):
    return insn(at, "push", 1, [source], written=(False,), implicit_reg_writes=(ESP,))


def ret(at):
    return insn(at, "retn", 1, [])


def caller(port, a=5, b=8, *, start=0x10, target=LEAF):
    function(
        port,
        materialize(start, ECX, a),
        materialize(start + 1, EDX, b),
        transfer(start + 2, target),
        mov(start + 3, ECX, EAX),
        transfer(start + 4, SINK),
        ret(start + 5),
    )


def arithmetic(at, name="add", src=None):
    return insn(at, name, 1, [reg(0, EAX), src or reg(1, EDX)], read=(True, True))


def leaf(port, *, operation="add"):
    function(port, mov(LEAF, EAX, ECX), arithmetic(LEAF + 1, operation), ret(LEAF + 2))


def extract(ex, *, ea=0x14, convention=FASTCALL, trace=True, **options):
    return ex.extract_call(ea, convention=convention, num_args=1, trace=trace, **options).argument(0)


def policy(**limits):
    return ReturnPolicy({LEAF: SPEC, WRAPPER: SPEC}, **limits)


@pytest.mark.parametrize("enabled", [False, True])
def test_batch_stops_before_mixing_two_return_policies(port, enabled):
    caller(port)
    caller(port, a=2, b=3, start=0x20)
    leaf(port)
    port.set_function(SINK, SINK + 1)
    with ParamExtractor(port, return_policy=policy() if enabled else None) as ex:
        job = ex.start_batch([SINK], FASTCALL, 1, trace=True)
        assert job.step() and job.step() and job.progress.completed_sites == 1
        ex.return_policy = None if enabled else policy()
        result = job.run()
        assert result.cancelled and result.call_count == 1 and len(result.failures) == 1
        assert result.reports[0].scope.returns is enabled
        assert result.call_sites[0].argument(0).raw_value == (Concrete(13) if enabled else Symbolic("ret(0x12)"))
        # A new job can adopt the changed settings.
        fresh = ex.extract_batch([SINK], FASTCALL, 1, trace=True)
        assert fresh.complete and fresh.call_count == 2 and fresh.reports[0].scope.returns is not enabled


@pytest.mark.parametrize("mode", ["balanced", "strict", "exploratory"])
def test_preserve_default_and_original_and_publish_a_matching_candidate(port, mode):
    caller(port)
    leaf(port)
    with ParamExtractor(port, analysis_mode=mode) as old:
        arg = extract(old)
        assert arg.raw_value == Symbolic("ret(0x12)") and arg.return_trace is None
        assert "return_trace" not in arg.to_dict()
    with ParamExtractor(port, return_policy=policy(), analysis_mode=mode) as ex:
        arg = extract(ex)
        assert arg.raw_value == arg.processed_value == Concrete(13)
        assert arg.candidates[0].value == arg.raw_value and arg.is_unique
        assert {0x12, LEAF + 2} <= set(arg.candidates[0].origins)
        assert arg.evidence_level is EvidenceLevel.PROVEN
        result = arg.return_trace
        assert result.complete and not result.truncated and not result.failure
        assert result.original == Symbolic("ret(0x12)")
        assert result.value == Concrete(13)
        (step,) = result.steps
        assert step.call_ea == 0x12 and step.func_ea == LEAF and step.depth == 1
        assert step.expression == "(arg0 + arg1)" and step.arguments == (Concrete(5), Concrete(8))
        assert any(e.kind == "return_summary" and e.ea == 0x12 for e in arg.evidence)
        assert json.loads(arg.to_json())["return_trace"] == result.to_dict()
        assert arg.to_dict()["return_trace"]["steps"][0]["func_ea"] == hex(LEAF)


@pytest.mark.parametrize(
    "a,b,op,want",
    [
        (0xFFFFFFFF, 2, "add", 1),
        (1, 2, "sub", 0xFFFFFFFF),
        (5, 8, "imul", 40),
        (0xFFFFFFFF, 4, "imul", 0xFFFFFFFC),
        (5, 8, "xor", 13),
        (5, 8, "or", 13),
        (5, 8, "and", 0),
    ],
)
def test_return_arithmetic_unsigned_wrapping(port, a, b, op, want):
    caller(port, a, b)
    leaf(port, operation=op)
    with ParamExtractor(port, return_policy=policy()) as ex:
        arg = extract(ex, trace=False)
        assert arg.trace is None and arg.return_trace.complete
        assert arg.raw_value == Concrete(want)


@pytest.mark.parametrize("what", ["spill", "scaled", "memory"])
def test_home_stores_and_lea_in_microsoft_abi(port64, what):
    caller(port64)
    if what == "scaled":
        # The low 32 bits of a 64-bit effective address form the result.
        function(port64, insn(LEAF, "lea", 1, [reg(0, EAX), mem_index(1, ECX, EDX, 2, -3)]), ret(LEAF + 1))
    else:
        source = mem_displ(1, ESP, 16) if what == "memory" else reg(1, EDX)
        function(
            port64,
            insn(LEAF, "mov", 1, [mem_displ(0, ESP, 16), reg(1, EDX)]),
            insn(LEAF + 1, "mov", 1, [mem_displ(0, ESP, 8), reg(1, ECX)]),
            insn(LEAF + 2, "mov", 1, [reg(0, EAX), mem_displ(1, ESP, 8)]),
            arithmetic(LEAF + 3, src=source),
            ret(LEAF + 4),
        )
    with ParamExtractor(port64, return_policy=ReturnPolicy({LEAF: FunctionSpec(MS_X64, 2, 4)})) as ex:
        arg = extract(ex, convention=MS_X64)
        assert arg.raw_value == Concrete(18 if what == "scaled" else 13)


def test_cdecl_spills_and_pushing_the_return(port):
    function(
        port,
        push(0x10, imm(0, 8)),
        push(0x11, imm(0, 5)),
        transfer(0x12, LEAF),
        push(0x13, reg(0, EAX)),
        transfer(0x14, SINK),
        ret(0x15),
    )
    function(
        port,
        push(LEAF, reg(0, EBP)),
        mov(LEAF + 1, EBP, ESP),
        insn(LEAF + 2, "mov", 1, [reg(0, EAX), mem_displ(1, EBP, 8)]),
        arithmetic(LEAF + 3, src=mem_displ(1, EBP, 12)),
        ret(LEAF + 4),
    )
    configured = ReturnPolicy({LEAF: FunctionSpec(CDECL, 2, 4)})
    with ParamExtractor(port, return_policy=configured) as ex:
        arg = extract(ex, convention=CDECL)
        assert arg.raw_value == Concrete(13)
        assert arg.evidence_level is EvidenceLevel.ASSUMPTION_BASED
        assert "push_sequence_without_stack_delta" in arg.assumptions
    with ParamExtractor(port, return_policy=configured, analysis_mode="strict") as ex:
        arg = extract(ex, convention=CDECL)
        assert arg.raw_value.reason is UnknownReason.UNVERIFIED_EVIDENCE
        assert arg.return_trace.value == Concrete(13)


def test_caller_contexts_are_isolated_in_batch_and_after_mutation(port):
    caller(port)
    caller(port, 19, 23, start=0x30)
    leaf(port)
    with ParamExtractor(port, return_policy=policy()) as ex:
        batch = ex.extract_batch([SINK], FASTCALL, 1, trace=True)
        assert [s.argument(0).raw_value for s in batch.call_sites] == [Concrete(13), Concrete(42)]
        assert extract(ex, ea=0x34).return_trace.steps[0].arguments == (Concrete(19), Concrete(23))
        assert extract(ex).raw_value == Concrete(13)
        port.add_instruction(arithmetic(LEAF + 1, "sub"))
        assert extract(ex).raw_value == Concrete(0xFFFFFFFD)
        assert batch.call_sites[0].argument(0).raw_value == Concrete(13)


def test_disjoint_invocations_of_one_helper_within_the_same_wrapper(port):
    caller(port, target=WRAPPER)
    function(
        port,
        transfer(WRAPPER, LEAF),
        mov(WRAPPER + 1, EBX, EAX),
        materialize(WRAPPER + 2, ECX, 10),
        materialize(WRAPPER + 3, EDX, 11),
        transfer(WRAPPER + 4, LEAF),
        arithmetic(WRAPPER + 5, src=reg(1, EBX)),
        ret(WRAPPER + 6),
    )
    leaf(port)
    with ParamExtractor(port, return_policy=policy()) as ex:
        arg = extract(ex)
        assert arg.raw_value == Concrete(34)
        assert {s.call_ea: s.value.value for s in arg.return_trace.steps} == {
            WRAPPER: 13,
            WRAPPER + 4: 21,
            0x12: 34,
        }


@pytest.mark.parametrize("tail", [True, False])
def test_multi_level_substitution_keeps_bound_inputs(port, tail):
    caller(port, target=WRAPPER)
    end = [] if tail else [arithmetic(WRAPPER + 2, src=imm(1, 1)), ret(WRAPPER + 3)]
    function(
        port,
        insn(WRAPPER, "add", 1, [reg(0, ECX), imm(1, 2)], read=(True, True)),
        transfer(WRAPPER + 1, LEAF, tail=tail),
        *end,
    )
    leaf(port)
    with ParamExtractor(port, return_policy=policy()) as ex:
        arg = extract(ex)
        assert arg.raw_value == Concrete(15 if tail else 16)
        inside, outside = arg.return_trace.steps
        assert inside.depth == 2 and outside.depth == 1
        assert inside.is_tail is tail and inside.arguments == (Concrete(7), Concrete(8))
        assert outside.arguments == (Concrete(5), Concrete(8))


def test_two_binary_nodes_with_transform_and_shared_subexpression(port):
    caller(port)
    function(
        port,
        mov(LEAF, EAX, ECX),
        arithmetic(LEAF + 1),
        arithmetic(LEAF + 2, src=imm(1, 4)),
        arithmetic(LEAF + 3, src=reg(1, EAX)),
        ret(LEAF + 4),
    )
    with ParamExtractor(port, return_policy=policy()) as ex:
        arg = extract(ex)
        assert arg.raw_value == Concrete(34)
        assert arg.return_trace.steps[0].expression.count("(arg0 + arg1)") == 2


@pytest.mark.parametrize(
    "shape", ["write", "unknown", "indirect", "recursion", "cycle", "no_body", "no_return"]
)
def test_opaque_side_effect_or_incomplete_return_never_overwrites_a_symbol(port, shape):
    caller(port)
    if shape == "write":
        function(
            port,
            insn(LEAF, "mov", 1, [mem_direct(0, 0x800), reg(1, EDX)]),
            materialize(LEAF + 1, EAX, 13),
            ret(LEAF + 2),
        )
    if shape == "unknown":
        function(port, insn(LEAF, "unsupported", 1, []), materialize(LEAF + 1, EAX, 13), ret(LEAF + 2))
    if shape == "indirect":
        function(
            port,
            insn(LEAF, "call", 1, [reg(0, ECX)], written=(False,)),
            materialize(LEAF + 1, EAX, 13),
            ret(LEAF + 2),
        )
    if shape == "recursion":
        function(port, transfer(LEAF, LEAF), ret(LEAF + 1))
    if shape == "cycle":
        function(port, transfer(LEAF, WRAPPER), ret(LEAF + 1))
        function(port, transfer(WRAPPER, LEAF), ret(WRAPPER + 1))
    if shape == "no_return":
        function(port, materialize(LEAF, EAX, 13))
    with ParamExtractor(port, return_policy=policy()) as ex:
        arg = extract(ex)
        assert arg.raw_value == arg.processed_value == Symbolic("ret(0x12)")
        assert arg.return_trace.failure and not arg.return_trace.complete
        assert arg.return_trace.original == arg.raw_value
        assert any(e.kind == "return_stop" for e in arg.evidence)
        assert arg.evidence_level is EvidenceLevel.SYMBOLIC
        if shape in ("recursion", "cycle"):
            assert arg.return_trace.failure.reason is UnknownReason.LOOP_NON_CONVERGENT


@pytest.mark.parametrize(
    "limits",
    [
        {"max_functions": 1},
        {"max_depth": 0},
        {"max_steps": 0},
        {"max_steps": 3},
        {"max_steps": 7},
        {"max_depth": 1},
        {"max_paths": 1},
    ],
)
def test_every_budget_fails_closed_and_keeps_the_symbol(port, limits):
    caller(port, target=WRAPPER)
    function(port, transfer(WRAPPER, LEAF), ret(WRAPPER + 1))
    leaf(port)
    with ParamExtractor(port, return_policy=policy(**limits)) as ex:
        arg = extract(ex)
        assert arg.raw_value == Symbolic("ret(0x12)") and arg.return_trace.truncated
        assert arg.return_trace.failure.reason is UnknownReason.BUDGET_EXCEEDED


@pytest.mark.parametrize("limit", ["max_depth", "max_paths", "max_functions", "max_steps"])
@pytest.mark.parametrize("value", [True, -1, 1.5, 100_000])
def test_limit_validation(limit, value):
    with pytest.raises(ValueError):
        ReturnPolicy(**{limit: value})


def test_policy_takes_a_snapshot_and_rejects_non_signatures(port):
    specs = {LEAF: SPEC}
    configured = ReturnPolicy(specs)
    specs.clear()
    assert configured.signatures[LEAF] is SPEC
    with pytest.raises(TypeError):
        configured.signatures[LEAF] = SPEC
    with pytest.raises(TypeError):
        ReturnPolicy({LEAF: 123})
    with pytest.raises(TypeError):
        ParamExtractor(port, return_policy=True)
    with pytest.raises(ValueError):
        ReturnPolicy({True: SPEC})


def test_signature_change_guess_and_missing_width(port):
    caller(port)
    leaf(port)
    proto = FunctionPrototype(
        "fastcall",
        (ArgLocation(0, True, reg=ECX, size=4), ArgLocation(1, True, reg=EDX, size=4)),
        return_size=4,
    )
    with ParamExtractor(port, return_policy=ReturnPolicy()) as ex:
        assert not extract(ex).return_trace.complete
        port.set_prototype(LEAF, proto)
        assert extract(ex).raw_value == Concrete(13)
        for invalid in (
            replace(proto, guessed=True),
            replace(proto, is_variadic=True),
            replace(proto, return_size=None),
        ):
            port.set_prototype(LEAF, invalid)
            assert not extract(ex).return_trace.complete
        port.set_prototype(
            LEAF,
            replace(
                proto,
                arg_locations=tuple(
                    reversed(
                        [
                            ArgLocation(1, True, reg=ECX, size=4),
                            ArgLocation(0, True, reg=EDX, size=4),
                        ]
                    )
                ),
            ),
        )
        assert extract(ex).return_trace.steps[0].arguments == (Concrete(8), Concrete(5))


@pytest.mark.parametrize("expected", [13, 100])
def test_engine_comparison_observes_the_refined_value(port, expected):
    caller(port)
    leaf(port)

    class Backend:
        def resolve_call_args(self, ea, count):
            return {0: Concrete(expected)}

    with ParamExtractor(port, return_policy=policy()) as ex:
        ex._hexrays = Backend()
        ex._hexrays_checked = True
        arg = extract(ex, engine_mode="compare")
        assert arg.comparison.raw == arg.return_trace.value == Concrete(13)
        assert arg.comparison.hexrays == Concrete(expected)
        if expected == 13:
            assert arg.comparison.status is ComparisonStatus.AGREEMENT
        else:
            assert arg.comparison.status is ComparisonStatus.CONFLICT
            assert arg.raw_value.reason is UnknownReason.ENGINE_CONFLICT


def test_untrusted_text_does_not_forge_a_return(port):
    class Pretend(Locator):
        name = "fake_return"

        def matches(self, instr):
            return instr.is_call

        def extract(self, instr, dest_operand, ctx):
            return LocatorOutcome.resolved(Symbolic("ret(0x12)"))

    caller(port)
    leaf(port)
    with ParamExtractor(port, return_policy=policy()) as ex:
        ex.registry.register(Pretend(), priority=100)
        arg = extract(ex)
        assert arg.raw_value == Symbolic("ret(0x12)")
        assert arg.return_trace.failure.reason is UnknownReason.UNVERIFIED_EVIDENCE


def test_unproven_caller_or_narrow_source_remains_symbolic(port):
    caller(port)
    leaf(port)
    with ParamExtractor(port, analysis_mode="strict", return_policy=policy(), max_evidence=2) as ex:
        arg = extract(ex)
        assert isinstance(arg.raw_value, Unknown) and arg.return_trace.failure
        assert arg.return_trace.original == Symbolic("ret(0x12)")
    with ParamExtractor(port, return_policy=ReturnPolicy({LEAF: replace(SPEC, return_size=1)})) as ex:
        assert isinstance(extract(ex).raw_value, Symbolic)
        assert not extract(ex).return_trace.complete


def test_database_or_extension_failure_cannot_erase_the_original_value(port, monkeypatch):
    caller(port)
    leaf(port)

    def fail(*_):
        raise RuntimeError("unavailable")

    monkeypatch.setattr(ExpressionSession, "summary", fail)
    with ParamExtractor(port, return_policy=policy()) as ex:
        arg = extract(ex)
        assert arg.raw_value == Symbolic("ret(0x12)")
        assert arg.return_trace.failure.reason is UnknownReason.ADAPTER_ERROR


def test_truncation_of_a_shared_expression_is_bounded(port):
    caller(port)
    additions = [arithmetic(LEAF + i, src=reg(1, EAX)) for i in range(1, 24)]
    function(port, mov(LEAF, EAX, ECX), *additions, ret(LEAF + 24))
    arg = extract(ParamExtractor(port, return_policy=policy()))
    assert arg.return_trace.truncated and isinstance(arg.raw_value, Symbolic)


def test_consuming_byte_slot_applies_the_requested_truncation(port):
    caller(port, 0x10005, 8)
    leaf(port)
    custom = ConventionBuilder().reg(0, "ecx", size=1).build()
    with ParamExtractor(port, return_policy=policy()) as ex:
        a = extract(ex, convention=custom)
        assert a.raw_value == Concrete(13)
        assert a.return_trace.value == Concrete(13)


def test_explain_a_direct_call_before_it_is_consumed(port):
    function(port, materialize(0x10, ECX, 5), materialize(0x11, EDX, 8), transfer(0x12, LEAF), ret(0x13))
    leaf(port)
    with ParamExtractor(port) as ex:
        result = policy().explain(ex, 0x12)
        assert result.value == Concrete(13) and len(result.steps) == 1
        assert policy().explain(ex, 0x10).failure.reason is UnknownReason.NO_DEFINITION_FOUND
        assert policy().explain(ex, 0x99).failure.reason is UnknownReason.NO_DEFINITION_FOUND
        assert policy(max_steps=1).explain(ex, 0x12).truncated
        for invalid in (True, -1, 1 << 64):
            with pytest.raises(ValueError):
                policy().explain(ex, invalid)
    with pytest.raises(TypeError):
        policy().explain(port, 0x12)


def test_invalid_export_objects_cannot_replace_a_step(port):
    caller(port)
    leaf(port)
    with ParamExtractor(port) as ex:
        result = policy().explain(ex, 0x12)
    with pytest.raises(TypeError):
        replace(result, steps=(object(),)).to_dict()
    with pytest.raises(TypeError):
        replace(result, original=Concrete(13)).to_dict()


def test_changed_database_cannot_reuse_a_completed_relation(port, monkeypatch):
    caller(port)
    leaf(port)
    before = port.get_prototype

    def mutate(ea):
        port.add_instruction(materialize(0x10, ECX, 999))
        return before(ea)

    monkeypatch.setattr(port, "get_prototype", mutate)
    with ParamExtractor(port) as ex:
        trace = policy().explain(ex, 0x12)
        assert trace.failure.reason is UnknownReason.ANALYSIS_CHANGED
        assert trace.steps == ()


def test_unobserved_call_effects_must_still_be_checked(port):
    caller(port, target=WRAPPER)
    function(port, transfer(WRAPPER, LEAF), materialize(WRAPPER + 1, EAX, 42), ret(WRAPPER + 2))
    function(
        port,
        insn(LEAF, "mov", 1, [mem_direct(0, 0x800), reg(1, ECX)]),
        materialize(LEAF + 1, EAX, 13),
        ret(LEAF + 2),
    )
    with ParamExtractor(port) as ex:
        result = policy().explain(ex, 0x12)
        assert result.failure.reason is UnknownReason.MUTATED_MEMORY_CONTENT


@pytest.mark.parametrize("choice", ["same", "different", "omit", "limit"])
def test_explain_checks_all_return_sites_and_bounded_multiplicity(port, choice):
    caller(port)
    branch = replace(transfer(LEAF, 0x220), mnem="je")
    port.add_instructions(
        [
            branch,
            materialize(0x210, EAX, 13),
            ret(0x211),
            materialize(0x220, EAX, 14 if choice == "different" else 13),
            ret(0x221),
        ]
    )
    edges = (0x220,) if choice == "omit" else (0x210, 0x220)
    port.set_function(LEAF, 0x222, blocks((LEAF, LEAF + 1, *edges), (0x210, 0x212), (0x220, 0x222)))
    with ParamExtractor(port) as ex:
        result = policy(max_paths=1 if choice == "limit" else 2).explain(ex, 0x12)
        if choice == "same":
            assert result.value == Concrete(13) and result.steps[0].return_sites == (0x211, 0x221)
        elif choice == "different":
            assert result.failure.reason is UnknownReason.DIVERGENT_PATHS
        elif choice == "omit":
            assert result.failure.reason is UnknownReason.INDIRECT_CONTROL_FLOW
        else:
            assert result.truncated


def test_unbound_input_and_unsupported_expression_cannot_self_substitute(port):
    function(port, transfer(0x10, LEAF), ret(0x11))
    leaf(port)
    configured = ReturnPolicy({0x10: SPEC, LEAF: SPEC})
    with ParamExtractor(port) as ex:
        assert configured.explain(ex, 0x10).failure.reason is UnknownReason.NO_DEFINITION_FOUND
        assert configured.explain(ex, 0x10).steps[0].expression == "unresolved argument"


def test_zero_argument_specialized_body_needs_no_caller_guess(port):
    function(port, transfer(0x10, LEAF), ret(0x11))
    function(port, materialize(LEAF, EAX, 13), ret(LEAF + 1))
    with ParamExtractor(port) as ex:
        configured = ReturnPolicy({LEAF: FunctionSpec(CDECL, 0, 4)})
        result = configured.explain(ex, 0x10)
        assert result.complete and result.value == Concrete(13)
        assert result.steps[0].arguments == ()
        assert not ReturnPolicy({LEAF: FunctionSpec(CDECL, 0, 0)}).explain(ex, 0x10).complete


def test_noncanonical_custom_abi_name_does_not_bless_a_visible_write(port64):
    caller(port64)
    fake = ConventionBuilder("ms_x64").reg(0, "ecx").reg(1, "edx").build()
    function(
        port64,
        insn(LEAF, "mov", 1, [mem_displ(0, ESP, 8), reg(1, ECX)]),
        materialize(LEAF + 1, EAX, 13),
        ret(LEAF + 2),
    )
    with ParamExtractor(port64) as ex:
        trace = ReturnPolicy({LEAF: FunctionSpec(fake, 2, 4)}).explain(ex, 0x12)
        assert trace.failure.reason is UnknownReason.MUTATED_MEMORY_CONTENT


@pytest.mark.parametrize("frame", ["sp", "fp", "reassigned", "narrow", "unrelated", "escaped"])
def test_typed_ms_x64_home_slots_require_a_verified_frame(port64, frame):
    from idanalysister.conventions.inference import PrototypeConvention

    # The explicit ABI supplies the home area while preserving exact
    # 32-bit register widths. A custom layout's name cannot do that.
    args = tuple(
        ArgLocation(i, True, port64.register_by_name(name), size=4) for i, name in enumerate(("rcx", "rdx"))
    )
    abi = PrototypeConvention(FunctionPrototype("ms_x64", args, return_size=4))
    caller(port64)
    prefix = [insn(LEAF, "nop", 1, [])]
    base, adjustment = ESP, 0
    if frame != "sp":
        base, adjustment = EBP, 8
        prefix = [push(LEAF, reg(0, EBP, 8)), mov(LEAF + 1, EBP, ESP, 4 if frame == "narrow" else 8)]
        if frame == "reassigned":
            prefix.append(materialize(LEAF + 2, EBP, 0x800, 8))
        if frame == "unrelated":
            prefix.append(mov(LEAF + 2, EBP, EBX, 8))
    if frame == "escaped":
        adjustment += 32
    first, second = adjustment + 8, adjustment + 16
    suffix = [insn(LEAF + 8, "pop", 1, [reg(0, EBP, 8)], implicit_reg_writes=(ESP,))] if frame != "sp" else []
    function(
        port64,
        *prefix,
        insn(LEAF + 3, "mov", 1, [mem_displ(0, base, second), reg(1, EDX)]),
        insn(LEAF + 4, "mov", 1, [mem_displ(0, base, first), reg(1, ECX)]),
        insn(LEAF + 5, "mov", 1, [reg(0, EAX), mem_displ(1, base, second)]),
        insn(LEAF + 6, "mov", 1, [reg(0, ECX), mem_displ(1, base, first)]),
        arithmetic(LEAF + 7, src=reg(1, ECX)),
        *suffix,
        ret(LEAF + 9),
    )
    with ParamExtractor(port64, return_policy=ReturnPolicy({LEAF: FunctionSpec(abi, 2, 4)})) as ex:
        observed = extract(ex, convention=abi)
        if frame in ("sp", "fp"):
            assert observed.raw_value == Concrete(13) and observed.return_trace.complete
        else:
            assert observed.raw_value == Symbolic("ret(0x12)")
            assert observed.return_trace.failure.reason is UnknownReason.MUTATED_MEMORY_CONTENT


@pytest.mark.parametrize("shape", ["pivot_push", "pivot_call", "raised", "segment", "pop", "ordinary"])
def test_only_proven_private_stack_writes_are_pure(port, shape):
    caller(port)
    if shape == "segment":
        store = replace(mem_displ(0, ESP, -8), segment_reg=12)
        code = [insn(LEAF, "mov", 1, [store, reg(1, EDX)])]
    elif shape == "pop":
        code = [
            push(LEAF, reg(0, ECX)),
            insn(LEAF + 1, "pop", 1, [mem_displ(0, ESP, 0)], implicit_reg_writes=(ESP,)),
        ]
    elif shape == "ordinary":
        code = [
            push(LEAF, reg(0, EDX)),
            insn(LEAF + 1, "pop", 1, [reg(0, EDX)], implicit_reg_writes=(ESP,)),
        ]
    else:
        code = [mov(LEAF, EBX, ESP)]
        if shape == "raised":
            code.append(insn(LEAF + 1, "add", 1, [reg(0, ESP), imm(1, 12)], read=(True, True)))
        else:
            code.append(materialize(LEAF + 1, ESP, 0x804))
        if shape == "pivot_call":
            function(port, mov(WRAPPER, EAX, ECX), ret(WRAPPER + 1))
            code.append(transfer(LEAF + 2, WRAPPER))
        else:
            code.append(push(LEAF + 2, reg(0, ECX)))
        code.append(mov(LEAF + 3, ESP, EBX))
    end = LEAF + len(code)
    function(port, *code, materialize(end, EAX, 9), ret(end + 1))
    with ParamExtractor(port, return_policy=policy()) as ex:
        result = extract(ex)
        if shape == "ordinary":
            assert result.raw_value == Concrete(9) and result.return_trace.complete
        else:
            assert result.raw_value == Symbolic("ret(0x12)")
            assert result.return_trace.failure.reason is UnknownReason.MUTATED_MEMORY_CONTENT


@pytest.mark.parametrize("label", ["ms_x64", "fastcall", "cdecl"])
def test_display_name_alone_cannot_guarantee_register_or_stack_preservation(port64, label):
    cc = ConventionBuilder(label).reg(0, "rcx").build()
    with ParamExtractor(port64) as ex:
        session = ExpressionSession(ex, {LEAF: FunctionSpec(cc, 1, 4)}, ReturnPolicy())
        layout = session.layout(LEAF)
        assert not layout.failure and layout.convention_name is None and not layout.has_home_space
