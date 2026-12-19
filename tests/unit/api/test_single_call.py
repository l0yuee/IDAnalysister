"""One explicitly selected transfer shares the batch resolver and its limits."""

import pytest

from idanalysister import (
    CDECL,
    FASTCALL,
    ArgTypeSpec,
    Concrete,
    ParamExtractor,
    UnknownReason,
)
from idanalysister.adapters import hexrays_backend
from idanalysister.conventions.base import CallingConvention
from idanalysister.conventions.custom_builder import ConventionBuilder
from idanalysister.core.ida_types import ArgLocation, FunctionPrototype
from idanalysister.core.insn_model import Operand, OperandKind
from idanalysister.errors import ConventionError
from idanalysister.postproc.base import PostProcessorChain

from ..conftest import EAX, ECX, EDX, ESP, blocks, imm, insn, mem_direct, mem_displ, reg

CALLER, SITE, TARGET = 0x1000, 0x1010, 0x2000


def setup_transfer(port, mnem="call", op=None):
    op = op or Operand(OperandKind.NEAR, 0, addr=TARGET)
    port.add_instructions(
        [
            insn(CALLER, "mov", 5, [reg(0, ECX), imm(1, 17)]),
            insn(CALLER + 5, "mov", 5, [reg(0, EDX), imm(1, 34)]),
            insn(SITE, mnem, 5, [op], written=(False,)),
        ]
    )
    port.set_function(CALLER, SITE + 5, blocks((CALLER, SITE + 5)))
    port.set_function(TARGET, TARGET + 0x20)
    return ParamExtractor(port=port)


@pytest.mark.parametrize("kind", [OperandKind.NEAR, OperandKind.FAR])
def test_direct_call_skips_reference_discovery(port, monkeypatch, kind):
    ex = setup_transfer(port, op=Operand(kind, 0, addr=TARGET))
    types = {1: ArgTypeSpec.integer(1, hex_format=True, label="mode")}
    (expected,) = ex.extract_calls(TARGET, FASTCALL, 2, types).call_sites
    monkeypatch.setattr(port, "code_refs_to", lambda _: pytest.fail("unexpected xref scan"))
    ex.cache.invalidate()
    site = ex.extract_call(SITE, convention=FASTCALL, num_args=2, arg_types=types)
    assert site == expected == ex.extract_call(SITE, TARGET, FASTCALL, 2, types)
    assert site.func_ea == TARGET and site.call_ea == SITE
    assert site.argument(1).processed_value.value == "0x22"
    assert site.argument(1).label == "mode"
    assert site.argument(1).trace is None
    assert site.argument(1).is_complete is None


def test_inferred_zero_parameter_call_and_explicit_zero(port):
    ex = setup_transfer(port)
    port.set_prototype(TARGET, FunctionPrototype("cdecl", ()))
    assert ex.extract_call(SITE).arguments == ()
    assert ex.extract_call(SITE, convention=CDECL, num_args=0, trace=True).arguments == ()


def test_failure_of_a_display_property_cannot_change_the_answer(port):
    class LegacyConvention(CallingConvention):
        @property
        def name(self):
            raise RuntimeError("display metadata unavailable")

        def slots(self, num_args, port):
            return FASTCALL.slots(num_args, port)

    ex = setup_transfer(port)
    plain = ex.extract_call(SITE, TARGET, LegacyConvention(), 1).argument(0)
    traced = ex.extract_call(SITE, TARGET, LegacyConvention(), 1, trace=True).argument(0)
    assert traced.raw_value == plain.raw_value == Concrete(17)
    assert traced.evidence[0].detail == "explicit: LegacyConvention"


@pytest.mark.parametrize("op", [reg(0, EAX), mem_direct(0, 0x3000), mem_displ(0, EAX, 4)])
def test_indirect_transfer_requires_an_explicit_target(port, op):
    ex = setup_transfer(port, op=op)
    with pytest.raises(ValueError, match="func_ea"):
        ex.extract_call(SITE, convention=FASTCALL, num_args=1)
    arg = ex.extract_call(SITE, TARGET, FASTCALL, 1, trace=True).argument(0)
    assert arg.raw_value == Concrete(17)
    assert "explicit_indirect_target" in arg.assumptions
    assert any(e.kind == "indirect_target" and e.address == TARGET for e in arg.evidence)


def test_indirect_batch_uses_the_xref_not_the_pointer_slot(port, monkeypatch):
    pointer_slot = 0x3000
    ex = setup_transfer(port, op=mem_direct(0, pointer_slot))
    monkeypatch.setattr(port, "code_refs_to", lambda ea: (SITE,) if ea == TARGET else ())
    assert ex.extract_calls(pointer_slot, FASTCALL, 1).call_count == 0
    (site,) = ex.extract_calls(TARGET, FASTCALL, 1, trace=True).call_sites
    explicit = ex.extract_call(SITE, TARGET, FASTCALL, 1, trace=True)
    assert site.func_ea == explicit.func_ea == TARGET
    assert site.argument(0).raw_value == explicit.argument(0).raw_value == Concrete(17)
    assert "indirect_xref_target" in site.argument(0).assumptions
    assert "explicit_indirect_target" not in site.argument(0).assumptions
    assert any(e.kind == "indirect_target" and e.address == TARGET for e in site.argument(0).evidence)


def test_inconsistent_target_and_missing_layout_are_configuration_errors(port):
    ex = setup_transfer(port)
    with pytest.raises(ValueError, match="conflicts"):
        ex.extract_call(SITE, TARGET + 1, FASTCALL, 1)
    with pytest.raises(ConventionError):
        ex.extract_call(SITE)
    with pytest.raises(ConventionError):
        ex.extract_call(SITE, convention=FASTCALL, num_args=-1)


@pytest.mark.parametrize("bad", [-1, True, 1.5, "0x1000", 2**64 - 1])
def test_addresses_are_checked_before_decoding(port, bad):
    ex = setup_transfer(port)
    with pytest.raises(ValueError, match="call_ea"):
        ex.extract_call(bad, TARGET, FASTCALL, 1)
    with pytest.raises(ValueError, match="func_ea"):
        ex.extract_call(SITE, bad, FASTCALL, 1)
    with pytest.raises(ValueError, match="func_ea"):
        ex.extract_calls(bad, FASTCALL, 1)


@pytest.mark.parametrize("mnem", ["mov", "jnz", "ret"])
def test_non_transfers_and_conditional_branches_are_not_calls(port, mnem):
    ex = setup_transfer(port, mnem=mnem)
    with pytest.raises(ValueError, match="not a call"):
        ex.extract_call(SITE, TARGET, FASTCALL, 1)


def test_batch_filters_conditional_xrefs_but_keeps_decode_failures(port, monkeypatch):
    ex = setup_transfer(port)
    condition = SITE + 5
    missing = SITE + 10
    port.add_instruction(insn(condition, "jne", 2, [Operand(OperandKind.NEAR, 0, addr=TARGET)]))
    monkeypatch.setattr(port, "code_refs_to", lambda _: (condition, missing, SITE))
    good, undecoded = ex.extract_calls(TARGET, CDECL, 1, trace=True).call_sites
    assert good.call_ea == SITE
    assert undecoded.call_ea == missing
    assert undecoded.argument(0).raw_value.reason is UnknownReason.ADAPTER_ERROR
    assert any(e.kind == "error" for e in undecoded.argument(0).evidence)


def test_unmapped_and_interior_instruction_addresses_are_rejected(port, monkeypatch):
    ex = setup_transfer(port)
    with pytest.raises(ValueError, match="instruction head"):
        ex.extract_call(SITE + 1, TARGET, FASTCALL, 1)
    monkeypatch.setattr(port, "is_instruction_head", lambda _: False)
    with pytest.raises(ValueError, match="instruction head"):
        ex.extract_call(SITE, TARGET, FASTCALL, 1)


@pytest.mark.parametrize("dest", [CALLER, CALLER + 5, SITE, TARGET + 1])
def test_jumps_inside_the_caller_or_into_function_interiors_are_not_tail_calls(port, dest):
    ex = setup_transfer(port, "jmp", Operand(OperandKind.NEAR, 0, addr=dest))
    with pytest.raises(ValueError, match="tail jump"):
        ex.extract_call(SITE, convention=FASTCALL, num_args=1)


def test_an_explicit_indirect_jump_cannot_turn_a_loop_into_a_tail_call(port):
    ex = setup_transfer(port, "jmp", reg(0, EAX))
    with pytest.raises(ValueError, match="tail jump"):
        ex.extract_call(SITE, CALLER, FASTCALL, 1)
    with pytest.raises(ValueError, match="tail jump"):
        ex.extract_call(SITE, CALLER + 5, FASTCALL, 1)
    arg = ex.extract_call(SITE, TARGET, FASTCALL, 1, trace=True).argument(0)
    assert arg.raw_value == Concrete(17)
    assert "explicit_indirect_target" in arg.assumptions


def test_recursive_call_is_not_a_loop(port):
    ex = setup_transfer(port, op=Operand(OperandKind.NEAR, 0, addr=CALLER))
    assert ex.extract_call(SITE, convention=FASTCALL, num_args=1).argument(0).raw_value == Concrete(17)


def test_tail_jump_adjusts_stack_and_records_the_layout(port):
    ex = setup_transfer(port, "jmp")
    port.add_instruction(insn(CALLER, "mov", 5, [mem_displ(0, ESP, 4), imm(1, 9)]))
    for ea in (CALLER, CALLER + 5, SITE):
        port.set_sp_delta(CALLER, ea, 0)
    result = ex.extract_call(SITE, num_args=1, trace=True)
    assert result == ex.extract_calls(TARGET, num_args=1, trace=True).call_sites[0]
    arg = result.argument(0)
    assert arg.raw_value == Concrete(9)
    assert "platform_convention" in arg.assumptions
    assert any(e.kind == "tail_call" and e.width == 4 for e in arg.evidence)


@pytest.mark.parametrize("key", ["max_evidence", "max_candidates"])
@pytest.mark.parametrize("limit", [-1, 0, False, 1.5])
def test_trace_limits_require_positive_integers(port, key, limit):
    with pytest.raises(ValueError, match=key):
        ParamExtractor(port=port, **{key: limit})


def test_no_accidental_tracing_from_truthy_strings(port):
    ex = setup_transfer(port)
    with pytest.raises(ValueError, match="trace"):
        ex.extract_calls(TARGET, FASTCALL, 1, trace="false")
    with pytest.raises(ValueError, match="trace"):
        ex.extract_call(SITE, TARGET, FASTCALL, 1, trace=1)


def test_slot_and_prototype_evidence_is_argument_local(port):
    ex = setup_transfer(port)
    loc = ArgLocation(0, is_register=False, stack_offset=0, size=2)
    port.set_prototype(TARGET, FunctionPrototype("cdecl", (loc,)))
    a, b = ex.extract_call(SITE, num_args=2, trace=True).arguments
    assert a.evidence[0].detail == "prototype: inferred:cdecl"
    assert any(e.kind == "slot" and e.width == 2 for e in a.evidence)
    assert not a.assumptions
    assert "prototype_extension" in b.assumptions


@pytest.mark.parametrize("guessed", [True, False])
def test_guessed_prototype_is_distinct_from_an_explicit_type(port, guessed):
    ex = setup_transfer(port)
    loc = ArgLocation(0, is_register=True, reg=ECX, size=4)
    port.set_prototype(TARGET, FunctionPrototype("fastcall", (loc,), guessed=guessed))
    arg = ex.extract_call(SITE, trace=True).argument(0)
    assert arg.raw_value == Concrete(17)
    assert ("guessed_prototype" in arg.assumptions) is guessed
    explicit = ex.extract_call(SITE, convention=FASTCALL, num_args=1, trace=True).argument(0)
    assert "guessed_prototype" not in explicit.assumptions


def test_postprocessing_error_preserves_raw_evidence_and_candidates(port):
    ex = setup_transfer(port)
    spec = {0: ArgTypeSpec.c_string(0)}
    a, b = ex.extract_call(SITE, TARGET, FASTCALL, 2, spec, trace=True).arguments
    assert a.evidence[0].detail == "explicit: fastcall"
    assert a.processed_value.reason is UnknownReason.MEMORY_READ_FAILED
    assert a.raw_value == a.candidates[0].value == Concrete(17)
    assert a.evidence[-1].kind == "postprocess"
    assert "MEMORY_READ_FAILED" in a.evidence[-1].detail
    assert b.raw_value == b.candidates[0].value == Concrete(34)
    assert not any(e.kind == "postprocess" for e in b.evidence)
    assert not ex.extract_call(SITE, TARGET, FASTCALL, 1).argument(0).evidence


@pytest.mark.parametrize("trace", [False, True])
@pytest.mark.parametrize("mode", ["works", "raises", "invalid"])
def test_legacy_postprocessor_chain_runs_once_and_isolated_per_argument(port, trace, mode):
    ex = setup_transfer(port)
    attempts = []

    class LegacyChain(PostProcessorChain):
        def run(self, value, port):
            attempts.append(value)
            if mode == "raises":
                raise RuntimeError("private error detail")
            if mode == "invalid":
                return object()
            return Concrete(value.value + 1)

    types = {0: ArgTypeSpec(0, LegacyChain())}
    a, b = ex.extract_call(SITE, TARGET, FASTCALL, 2, types, trace=trace).arguments
    assert attempts == [Concrete(17)]
    assert a.raw_value == Concrete(17)
    assert b.processed_value == Concrete(34)
    if mode == "works":
        assert a.processed_value == Concrete(18)
    else:
        assert a.processed_value.reason is UnknownReason.INTERNAL_ERROR
        assert "private error" not in a.to_json()
    if trace:
        assert a.evidence[-1].kind == "postprocess"
        assert "LegacyChain" in a.evidence[-1].detail
        assert a.is_unique and a.candidates[0].value == a.raw_value


def test_hexrays_fallback_keeps_raw_failure_and_runs_once(port, monkeypatch):
    setup_transfer(port)
    monkeypatch.setattr(hexrays_backend, "available", lambda: True)
    ex = ParamExtractor(port=port, use_hexrays_fallback=True)
    attempts = []

    def fallback(ea, count):
        attempts.append((ea, count))
        return {0: Concrete(23)}

    monkeypatch.setattr(ex._hexrays, "resolve_call_args", fallback)
    a, b = ex.extract_call(SITE, TARGET, CDECL, 2, trace=True).arguments
    assert attempts == [(SITE, 2)]
    assert a.source == "hexrays_fallback"
    assert a.raw_value == Concrete(23)
    assert a.candidates == () and not a.is_complete
    assert a.evidence[-1].kind == "hexrays_fallback"
    assert "NO_DEFINITION_FOUND" in a.evidence[-1].detail
    assert b.source == "raw" and not b.is_known
    assert "no result" in b.evidence[-1].detail


@pytest.mark.parametrize(
    "mode, expected",
    [
        ("unavailable", "unavailable"),
        ("raises", "backend failure"),
        ("bad_type", "invalid backend result"),
        ("bad_item", "invalid backend result"),
    ],
)
def test_hexrays_errors_cannot_replace_successful_raw_answers(port, monkeypatch, mode, expected):
    setup_transfer(port)
    monkeypatch.setattr(hexrays_backend, "available", lambda: mode != "unavailable")
    ex = ParamExtractor(port=port, use_hexrays_fallback=True)

    def broken(*_):
        if mode == "raises":
            raise RuntimeError("broken backend")
        return 17 if mode == "bad_type" else {2: object()}

    if ex._hexrays is not None:
        monkeypatch.setattr(ex._hexrays, "resolve_call_args", broken)
    a, b, c = ex.extract_call(SITE, TARGET, FASTCALL, 3, trace=True).arguments
    assert (a.raw_value, b.raw_value) == (Concrete(17), Concrete(34))
    assert c.raw_value.reason is UnknownReason.NO_DEFINITION_FOUND
    assert c.source == "raw"
    assert expected in c.evidence[-1].detail


@pytest.mark.parametrize("trace", [False, True])
def test_slot_failure_does_not_discard_other_arguments(port, monkeypatch, trace):
    ex = setup_transfer(port)
    resolve_slot = ex._resolve_slot

    def broken(ea, slot, tail):
        if slot.index == 0:
            raise RuntimeError("argument failure")
        return resolve_slot(ea, slot, tail)

    monkeypatch.setattr(ex, "_resolve_slot", broken)
    a, b = ex.extract_call(SITE, TARGET, FASTCALL, 2, trace=trace).arguments
    assert a.raw_value.reason is UnknownReason.INTERNAL_ERROR
    assert b.raw_value == Concrete(34)
    if trace:
        assert not a.is_complete and a.evidence[-1].kind == "error"
        assert b.is_unique and b.candidates[0].value == Concrete(34)


def test_failed_slot_layout_still_has_a_trace(port, monkeypatch):
    ex = setup_transfer(port)
    custom = ConventionBuilder().reg(0, "ecx").build()

    def failure(*args):
        raise RuntimeError("broken extension")

    monkeypatch.setattr(custom, "slots", failure)
    arg = ex.extract_call(SITE, TARGET, custom, 1, trace=True).argument(0)
    assert arg.raw_value.reason is UnknownReason.INTERNAL_ERROR
    assert not arg.is_complete
    assert arg.evidence[-1].kind == "error"
