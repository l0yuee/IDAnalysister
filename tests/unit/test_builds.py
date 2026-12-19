"""Cross-build association is conservative under relocation, ambiguity and inlining."""

from dataclasses import replace
import json

import pytest

from idanalysister import (
    FASTCALL, ArgumentResult, ArgumentTrace, BatchFailure, BatchReport, CallSiteResult, Candidate, Concrete,
    EngineComparison, EvidenceStep, ExtractionReport, MemoryRef, ParamExtractor, Symbolic, ValueKind,
)
from idanalysister.api.builds import BuildIdentity, SiteFingerprint, compare_builds
from idanalysister.api.returns import ReturnStep, ReturnTrace
from idanalysister.api.review import QueryScope
from idanalysister.api.workbench import ReviewSession
from idanalysister.core.insn_model import Operand, OperandKind

from .conftest import ECX, blocks, imm, insn, reg

OLD = BuildIdentity("application", "one", 0x1000, 0x3000)
MOVED = BuildIdentity("application", "one", 0x5000, 0x3000)
NEW = BuildIdentity("application", "two", 0x5000, 0x3000)
SCOPE = QueryScope("known_references", "fastcall", 1, "balanced", "raw", True)
A, B, C = (0x3000, 0x1010), (0x3000, 0x1020), (0x3000, 0x1030)
X, Y, Z = (0x7000, 0x5010), (0x7000, 0x5020), (0x7000, 0x5030)


def _site(key, number=25, *, caller=None):
    target, call = key
    if caller is None:
        caller = call & ~0xff
    raw = Concrete(number)
    trace = ArgumentTrace(
        evidence=(EvidenceStep("definition", call - 4, "mov operand 0"),),
        candidates=(Candidate(raw, (call - 4,)),), is_complete=True,
    )
    return CallSiteResult(call, target, (ArgumentResult(0, raw, raw, trace=trace),), caller_ea=caller)


def _report(*keys, scope=SCOPE):
    return ExtractionReport(keys[0][0], tuple(map(_site, keys)), scope=scope)


def _compare(a, b, new=MOVED, **options):
    return compare_builds(a, b, before_build=OLD, after_build=new, **options)


def _fingerprint(name):
    return SiteFingerprint("receiver", name, ("mov(REG/r,IMM/r)", "call(NEAR/r)"), "shape")


def test_relocation_does_not_create_phantom_additions_or_removals(tmp_path):
    comparison = _compare(_report(A, B), _report(X, Y))
    assert comparison.mapping == {A: X, B: Y}
    assert not comparison.changed and not comparison.added and not comparison.removed
    assert not comparison.unmatched_after and not comparison.candidates
    assert comparison.score({A: X, B: Y}) == dict(correct=2, wrong=0, unmatched=0, expected_absent=0)
    assert not comparison.undo()
    comparison.reject(A, X)
    assert comparison.mapping == {B: Y} and comparison.unmatched_before == (A,)
    assert comparison.unmatched_after == (X,) and not comparison.removed
    assert comparison.undo() and comparison.matches[0].status == "relocated"
    path = tmp_path / "review.json"
    comparison.export_json(path)
    saved = json.loads(path.read_text(encoding="utf-8"))
    assert saved == comparison.to_dict() == json.loads(comparison.to_json(indent=None))
    assert saved["matches"][0]["after"] == ["0x7000", "0x5010"]
    assert saved["before_build"]["image_base"] == "0x1000"


def _rich(key, base):
    pointer = Concrete(base + 256, ValueKind.POINTER)
    value = MemoryRef(base + 512, pointer)
    call = key[1]
    trace = ArgumentTrace(
        evidence=(EvidenceStep("memory_read", call - 4, "IDB", 4, base + 512),),
        candidates=(Candidate(value, (call - 4,)),), is_complete=True,
    )
    step = ReturnStep(call - 8, base + 888, (value,), "arg0", pointer, 0, False, (base + 890,))
    origin = ReturnTrace(Symbolic(f"ret({call - 8:#x})"), pointer, (step,))
    arg = ArgumentResult(0, value, pointer, trace=trace, comparison=EngineComparison(value, pointer),
                         return_trace=origin)
    return ExtractionReport(key[0], (CallSiteResult(call, key[0], (arg,), base),), scope=SCOPE)


def test_relocation_aligns_typed_pointer_and_origin_fields_only():
    old, new = _rich(A, 0x1000), _rich(X, 0x5000)
    assert not _compare(old, new).changed
    # Bare integers within an image are still numbers. A literal change
    # equal to the base difference must remain visible.
    old = ExtractionReport(A[0], (_site(A, 0x1020),), scope=SCOPE)
    new = ExtractionReport(X[0], (_site(X, 0x5020),), scope=replace(SCOPE, engine_mode="compare"))
    comparison = _compare(old, new)
    assert comparison.configuration_changed == ((A[0], X[0]),)
    delta, = comparison.changed
    assert delta.before is old.call_sites[0] and delta.after is new.call_sites[0]
    assert not delta.caller_changed and "raw" in delta.arguments[0].fields
    assert "processed" in delta.arguments[0].fields


@pytest.mark.parametrize(("report", "reason"), [
    (replace(_report(X), cancelled=True), "cancelled"),
    (_report(X, scope=SCOPE.selected("filter")), "filtered"),
    (_report(X, scope=None), "unknown_scope"),
    (_report(X, scope=replace(SCOPE, source="single")), "single"),
    (BatchReport((), (BatchFailure(X[0], "unavailable"),), False, (X[0],)), "failed"),
    (BatchReport((), (), True, (X[0],)), "cancelled"),
    (BatchReport(()), "outside_request"),
])
def test_incomplete_scope_prevents_claiming_removal(report, reason):
    comparison = _compare(_report(A, B), report)
    assert not comparison.removed
    assert {gap.reason for gap in comparison.uncovered} == {reason}
    with pytest.raises(ValueError):
        comparison.mark_removed(B, after_target=X[0])


def test_observed_absence_requires_complete_target_scope():
    comparison = _compare(_report(A, B), _report(X, Z))
    assert comparison.added == (_site(Z),) and comparison.removed == (_site(B),)
    assert not comparison.uncovered
    reverse = _compare(_report(A, scope=None), _report(X, Z))
    assert not reverse.added
    assert reverse.uncovered[0].missing_from == "before"


def test_no_automatic_transfer_for_changed_binary_at_identical_addresses():
    two = replace(OLD, build_id="two")
    comparison = _compare(_report(A), _report(A), two)
    assert comparison.unmatched_before == comparison.unmatched_after == (A,)
    assert not comparison.mapping and not comparison.removed and not comparison.added
    comparison.confirm(A, A)
    assert comparison.mapping == {A: A}
    assert comparison.undo() and not comparison.mapping


def test_reorder_inlining_and_deletion_have_explicit_review():
    before, after = _report(A, B, C), _report(Y, X, Z)
    old = {A: _fingerprint("left"), B: _fingerprint("right"), C: SiteFingerprint("inlined")}
    new = {Y: _fingerprint("left"), X: _fingerprint("right"), Z: SiteFingerprint("fresh")}
    comparison = _compare(before, after, NEW, before_fingerprints=old, after_fingerprints=new)
    assert not comparison.mapping
    assert comparison.candidates[0].before == A and comparison.candidates[0].after == Y
    assert comparison.ambiguous_before == (A, B)
    expected = {A: Y, B: X, C: None}
    assert comparison.score(expected) == dict(correct=0, wrong=0, unmatched=2, expected_absent=1)
    comparison.confirm(A, X)
    assert comparison.score(expected)["wrong"] == 1
    with pytest.raises(ValueError):
        comparison.confirm(A, Y)
    with pytest.raises(ValueError):
        comparison.confirm(B, X)
    with pytest.raises(ValueError):
        comparison.reject(B, X)
    assert comparison.undo()
    comparison.reject(A, X)
    assert (A, X) in comparison.rejected
    comparison.confirm(A, Y)
    comparison.confirm(B, X)
    assert comparison.mapping == {A: Y, B: X}
    assert comparison.unmatched_before == (C,) and comparison.unmatched_after == (Z,)
    assert not comparison.added and not comparison.removed
    assert comparison.score(expected)["correct"] == 2
    # A human has separately checked the target and the old caller body.
    comparison.mark_removed(C, after_target=X[0])
    comparison.mark_added(Z, before_target=A[0])
    assert comparison.removed == (_site(C),) and comparison.added == (_site(Z),)
    decisions = comparison.to_dict()
    assert decisions["manual_additions"][0]["before_target"] == hex(A[0])
    assert decisions["manual_removals"][0]["after_target"] == hex(X[0])
    assert not comparison.unmatched_before and not comparison.unmatched_after
    assert comparison.undo() and not comparison.added
    assert comparison.undo() and not comparison.removed
    assert comparison.undo() and comparison.mapping == {A: Y}


def test_candidate_cap_cannot_turn_an_ambiguity_into_a_confirmation():
    fingerprint = _fingerprint("repeat")
    comparison = _compare(_report(A, B), _report(X, Y, Z), NEW, max_candidates=1,
                          before_fingerprints={A: fingerprint, B: fingerprint},
                          after_fingerprints={k: fingerprint for k in (X, Y, Z)})
    assert comparison.truncated_before == comparison.ambiguous_before == (A, B)
    assert len(comparison.candidates) == 2 and not comparison.mapping
    comparison.reject(A, X)
    assert comparison.ambiguous_before == (A, B)
    comparison.confirm(A, X)
    assert (A, X) not in comparison.rejected
    assert comparison.undo() and comparison.rejected == ((A, X),)
    assert comparison.undo() and not comparison.rejected


def test_only_accepted_pairs_can_transfer_notes_and_always_require_review():
    old, new = _report(A, B), _report(X, Y)
    session, next_session = ReviewSession("old"), ReviewSession("next")
    session.record(old)
    session.annotate(*A, 0, decision="confirmed", comment="reviewed packet size")
    session.annotate(*B, 0, comment="pending")
    next_session.record(new)
    comparison = _compare(old, new, NEW)
    assert next_session.transfer_notes(session, comparison.mapping) == 0
    comparison.confirm(A, Y)
    assert next_session.transfer_notes(session, comparison.mapping) == 1
    assert next_session.note(*Y, 0).comment == "reviewed packet size"
    assert next_session.status(*Y, 0) == "needs_review"
    assert next_session.note(*X, 0) is None


def _analysis(port, start, target, value):
    port.set_function(start, start + 10, blocks((start, start + 10)))
    port.add_instructions([
        insn(start, "mov", 5, [reg(0, ECX), imm(1, value)]),
        insn(start + 5, "call", 5, [Operand(OperandKind.NEAR, 0, addr=target)], written=(False,)),
    ])
    ex = ParamExtractor(port)
    report = ex.extract_calls(target, convention=FASTCALL, num_args=1, trace=True)
    return ex, report


def test_live_fingerprints_omit_literals_and_detect_argument_change(port):
    first, old = _analysis(port, 0x1000, 0x3000, 11)
    earlier = first.fingerprint_calls(old, names={0x3000: "receiver", 0x1000: "caller"})
    second, new = _analysis(port, 0x5300, 0x7000, 88)
    current = second.fingerprint_calls(new, names={0x7000: "receiver", 0x5300: "caller"})
    left, right = (0x3000, 0x1005), (0x7000, 0x5305)
    assert earlier[left] == current[right]
    assert SiteFingerprint.from_dict(earlier[left].to_dict()) == current[right]
    assert all("0x" not in text for text in earlier[left].context)
    comparison = _compare(old, new, NEW, before_fingerprints=earlier, after_fingerprints=current)
    candidate, = comparison.candidates
    assert set(candidate.reasons) == {"target", "caller", "structure", "context"}
    assert not comparison.changed and not comparison.mapping
    comparison.confirm(candidate.before, candidate.after)
    assert "raw" in comparison.changed[0].arguments[0].fields
    port.add_instruction(insn(0x5305, "nop", 1, []))
    with pytest.raises(ValueError, match="database"):
        second.fingerprint_calls(new)


@pytest.mark.parametrize("invalid", [
    lambda: BuildIdentity("", "x", 0), lambda: BuildIdentity("app", "\0", 0),
    lambda: BuildIdentity("app", "one", True), lambda: BuildIdentity("app", "one", 2**64 - 1),
    lambda: BuildIdentity("app", "one", 0x100, 2**64), lambda: SiteFingerprint(context=["mov"]),
    lambda: SiteFingerprint(context=("",)), lambda: SiteFingerprint.from_dict({}),
    lambda: _compare(_report(A), _report(X), replace(MOVED, module="another")),
    lambda: _compare(_report(A, A), _report(X)),
    lambda: _compare(_report(A), _report(X), before_fingerprints={B: _fingerprint("invalid")}),
    lambda: _compare(_report(A), _report(X), max_candidates=0),
    lambda: _compare(_report(A), _report(X), NEW).confirm((True, 1), X),
    lambda: _compare(_report(A), _report(X), NEW).reject(A, X),
    lambda: _compare(_report(A), _report(X)).mark_added(X, before_target=A[0]),
    lambda: _compare(_report(A), _report(X)).mark_removed(A, after_target=X[0]),
])
def test_reject_invalid_or_ambiguous_input(invalid):
    with pytest.raises((ValueError, TypeError)):
        invalid()


def test_bounds_prevent_matching_external_addresses():
    comparison = _compare(_report(A), _report(X), replace(MOVED, image_size=0x1000))
    assert not comparison.mapping
    comparison = _compare(_report(A), _report(X, Y), replace(MOVED, image_size=None))
    assert comparison.mapping == {A: X} and comparison.added == (_site(Y),)
    comparison = _compare(_report((0x9000, A[1])), _report((0xd000, X[1])))
    assert not comparison.mapping and not comparison.removed and not comparison.added


def test_relocated_absence_cannot_borrow_coverage_from_unrelated_target():
    extra = (0x7400, 0x5050)
    left = BatchReport((_report(A, B),))
    right = BatchReport((_report(X, scope=None), _report(extra)))
    comparison = _compare(left, right)
    assert comparison.uncovered
    with pytest.raises(ValueError):
        comparison.mark_removed(B, after_target=extra[0])
    with pytest.raises(ValueError):
        comparison.mark_added(extra, before_target=A[0])


def test_nested_pointer_relocation_preserves_null_and_ordinary_int():
    from idanalysister.typespec import AggregateValue

    def report(key, base):
        site = _site(key)
        values = tuple(Concrete(v, ValueKind.POINTER) for v in (0, base + 0x55, 0x20000))
        obj = Concrete(AggregateValue("array", tuple(enumerate(values))), ValueKind.AGGREGATE)
        arg = replace(site.arguments[0], processed_value=MemoryRef(base + 0x44, obj))
        return ExtractionReport(key[0], (replace(site, arguments=(arg,)),), scope=SCOPE)

    assert not _compare(report(A, OLD.image_base), report(X, MOVED.image_base)).changed


def test_fingerprints_refuse_revision_change_during_capture(port, monkeypatch):
    ex, earlier = _analysis(port, 0x1000, 0x3000, 11)
    get_blocks = port.get_flowchart_blocks

    def changing(owner):
        port.set_memory(0x9100, b"X")
        return get_blocks(owner)

    monkeypatch.setattr(port, "get_flowchart_blocks", changing)
    with pytest.raises(RuntimeError, match="changed"):
        ex.fingerprint_calls(earlier)


@pytest.mark.parametrize(("expression", "changed"), [
    ("ret({})", False), ("sext32(ret({}) & 0xffffffff)", False),
    ("((ret({}) >> 8) & 0xff)", False), ("user ret({})", True),
    ("ret({}) is a note", True), ("(ret(0x1088) & {})", True),
])
def test_known_return_syntax_only_rebases_return_address(expression, changed):
    def report(key):
        site = _site(key)
        value = Symbolic(expression.format(hex(key[1] - 4)))
        arg = replace(site.arguments[0], raw_value=value, processed_value=value)
        return ExtractionReport(key[0], (replace(site, arguments=(arg,)),), scope=SCOPE)

    assert bool(_compare(report(A), report(X)).changed) == changed


def test_register_displacements_survive_relocation():
    def report(key):
        site = _site(key)
        event = EvidenceStep("memory", key[1], f"reg1+{key[1]:#x}", width=4)
        arg = replace(site.arguments[0], trace=ArgumentTrace((event,), is_complete=True))
        return ExtractionReport(key[0], (replace(site, arguments=(arg,)),), scope=SCOPE)

    difference, = _compare(report(A), report(X)).changed
    assert difference.arguments[0].fields == ("evidence",)


def test_nested_return_expression_rebases_recorded_calls_without_touching_literals():
    from idanalysister import ReturnPolicy
    from idanalysister.adapters.fake_port import FakeIdaPort

    from .conftest import EAX, EDX
    from .test_return_substitution import SPEC, arithmetic, mov, ret
    from .test_return_transport import function, materialize, transfer

    def snapshot(image, addend):
        port = FakeIdaPort(pointer_size=4)
        root = image.image_base
        wrapper, leaf, target = root + 0x100, root + 0x200, root + 0x300
        function(port, materialize(root, ECX, 5), materialize(root + 1, EDX, 8), transfer(root + 2, wrapper),
                 mov(root + 3, ECX, EAX), transfer(root + 4, target), ret(root + 5))
        function(port, transfer(wrapper, leaf), arithmetic(wrapper + 1, src=imm(1, addend)), ret(wrapper + 2))
        function(port, mov(leaf, EAX, ECX), arithmetic(leaf + 1), ret(leaf + 2))
        with ParamExtractor(port, return_policy=ReturnPolicy({wrapper: SPEC, leaf: SPEC})) as ex:
            return ex.extract_calls(target, FASTCALL, 1, trace=True)

    before = snapshot(OLD, 0x1100)
    assert not _compare(before, snapshot(MOVED, 0x1100)).changed
    delta, = _compare(before, snapshot(MOVED, 0x5100)).changed
    assert {"raw", "processed", "evidence", "returns"} <= set(delta.arguments[0].fields)


@pytest.mark.parametrize("text", ["note ret({})", "(ret({})", "ret({}) + 0x0", "(ret({}) ret({}))"])
def test_unrecognized_return_labels_are_kept_verbatim(text):
    def snapshot(key, base):
        report = _rich(key, base)
        site = report.call_sites[0]
        arg = site.arguments[0]
        step = arg.return_trace.steps[0]
        fixed = replace(step, expression=text.format(hex(step.call_ea), hex(step.call_ea)))
        arg = replace(arg, return_trace=replace(arg.return_trace, steps=(fixed,)))
        return replace(report, call_sites=(replace(site, arguments=(arg,)),))

    delta, = _compare(snapshot(A, OLD.image_base), snapshot(X, MOVED.image_base)).changed
    assert delta.arguments[0].fields == ("returns",)
