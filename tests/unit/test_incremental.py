"""Incremental execution always enumerates the current database's references."""

import copy
import json

import pytest

from idanalysister import (
    CDECL, FASTCALL, ArgTypeSpec, BatchTarget, Concrete, DataType, ParamExtractor, ReturnPolicy, UnknownReason,
)
from idanalysister.adapters.fake_port import FakeIdaPort
from idanalysister.adapters.ida_port import IdaPort
from idanalysister.api.checkpoints import _digest
from idanalysister.api.incremental import IncrementalJob
from idanalysister.api.reading import load_document, read_report
from idanalysister.core.ida_types import ArgLocation, FunctionPrototype
from idanalysister.core.insn_model import Operand, OperandKind
from idanalysister.core.values import unknown
from idanalysister.postproc.base import PostProcessor

from .conftest import ECX, EDX, blocks, imm, insn, mem_direct, reg

FIRST, SECOND, THIRD, TARGET, OTHER, DATA = 0x1000, 0x1100, 0x1200, 0x3000, 0x4000, 0x5000
IDS = {"database_id": "sample-v1", "profile_id": "inputs-v1"}


def _call(site, target):
    return insn(site, "call", 5, [Operand(OperandKind.NEAR, 0, addr=target)], written=(False,))


def _caller(port, start, number, target=TARGET):
    port.set_function(start, start + 10, blocks((start, start + 10)))
    port.add_instructions([insn(start, "mov", 5, [reg(0, ECX), imm(1, number)]), _call(start + 5, target)])


def _prepare(port, **options):
    _caller(port, FIRST, 11)
    _caller(port, SECOND, 22)
    _caller(port, THIRD, 33, OTHER)
    return ParamExtractor(port, **options)


def _job(ex, **options):
    settings = {"targets": [TARGET, OTHER], "convention": FASTCALL, "num_args": 1, "trace": True,
                **IDS, **options}
    return ex.start_incremental(**settings)


def test_cancel_resume_between_steps_and_again_from_disk(port, tmp_path):
    ex = _prepare(port)
    job = _job(ex)
    assert isinstance(job, IncrementalJob)
    assert job.step_many(2) and job.progress.completed_sites == 1
    saved = job.checkpoint()
    partial = read_report(saved["report"])
    assert partial.cancelled and partial.call_count == 1
    assert partial.reports[0].cancelled
    assert "sample-v1" not in json.dumps(saved) and "inputs-v1" not in json.dumps(saved)
    job.cancel()
    assert job.result() == partial
    assert job.checkpoint() == saved
    resumed = _job(ex, checkpoint=saved)
    assert resumed.reuse_status == "same_revision"
    assert resumed.step_many(3) and resumed.reused_sites == 1
    path = tmp_path / "batch.json"
    resumed.save_checkpoint(path)
    assert load_document(path) == resumed.checkpoint()
    third = _job(ex, checkpoint=path)
    assert not third.step_many()
    assert third.reused_sites == 2 and third.analyzed_sites == 1
    fresh = ex.extract_batch([TARGET, OTHER], convention=FASTCALL, num_args=1, trace=True)
    assert third.result().to_dict() == fresh.to_dict()
    complete = _job(ex, checkpoint=third.checkpoint())
    assert complete.run().to_json() == fresh.to_json()
    assert complete.reused_sites == 3 and complete.analyzed_sites == 0


@pytest.mark.parametrize("pause", range(6))
def test_checkpoint_at_every_boundary_does_not_advance_or_duplicate(port, pause):
    ex = _prepare(port)
    job = _job(ex)
    for _ in range(pause):
        job.step()
    progress = job.progress
    checkpoint = job.checkpoint()
    assert job.progress == progress
    resumed = _job(ex, checkpoint=checkpoint)
    assert resumed.run().to_dict() == job.run().to_dict()
    assert resumed.reused_sites == progress.completed_sites


def test_selective_invalidations_and_fresh_references(port):
    ex = _prepare(port)
    job = _job(ex)
    job.run()
    saved = job.checkpoint()
    port.add_instruction(insn(FIRST, "mov", 5, [reg(0, ECX), imm(1, 77)]))
    uncategorized = _job(ex, checkpoint=saved)
    uncategorized.run()
    assert uncategorized.reuse_status == "revision_changed" and uncategorized.reused_sites == 0
    selective = _job(ex, checkpoint=saved, changed_addresses=[FIRST + 1])
    result = selective.run()
    assert selective.reuse_status == "selective" and selective.reused_sites == 2
    assert result.call_sites[0].arguments[0].raw_value == Concrete(77)
    saved = selective.checkpoint()
    port.add_instruction(_call(FIRST + 5, OTHER))
    _caller(port, 0x1300, 44)
    redirected = _job(ex, checkpoint=saved, changed_addresses=(FIRST + 5, 0x1300))
    assert redirected.run().to_dict() == _job(ex).run().to_dict()
    assert redirected.result().call_count == 4 and redirected.reused_sites == 2


def test_changed_global_byte_hits_the_read_extent(port):
    ex = _prepare(port)
    port.set_memory(DATA, b"ABCD")
    port.add_instruction(insn(FIRST, "mov", 5, [reg(0, ECX), mem_direct(1, DATA)]))
    first = _job(ex)
    first.run()
    port.set_memory(DATA + 2, b"!")
    next_job = _job(ex)
    # A stale live batch cannot be relabelled as a current snapshot.
    with pytest.raises(RuntimeError):
        first.checkpoint()
    next_job.run()
    current = next_job.checkpoint()
    port.set_memory(DATA + 1, b"?")
    resumed = _job(ex, checkpoint=current, changed_addresses=[DATA + 1])
    result = resumed.run()
    assert resumed.reused_sites == 2 and result.to_dict() == _job(ex).run().to_dict()
    assert result.call_sites[0].arguments[0].raw_value.value.value == int.from_bytes(b"A?!D", "little")


def test_explicit_dependency_required_for_untraced_selective_reuse(port):
    ex = _prepare(port)
    deps = {(TARGET, FIRST + 5): [DATA], (TARGET, SECOND + 5): [DATA + 4]}
    job = _job(ex, trace=False, dependencies=deps)
    job.run()
    saved = job.checkpoint()
    port.set_memory(DATA, b"Z")
    resumed = _job(ex, trace=False, checkpoint=saved, dependencies=deps, changed_addresses=[DATA])
    resumed.run()
    assert resumed.reused_sites == 1
    revised_deps = {(TARGET, SECOND + 5): [DATA + 5]}
    no_reuse = _job(ex, trace=False, checkpoint=saved, dependencies=revised_deps, changed_addresses=[DATA])
    no_reuse.run()
    assert no_reuse.reused_sites == 0


def test_typed_argument_and_nested_named_layout_invalidation(port):
    ex = _prepare(port)
    port.set_memory(DATA, b"ABCD")
    port.set_memory(22, b"EF")
    port.set_memory(33, b"GH")
    port.set_named_type("word", DataType.integer(2))
    port.add_instruction(insn(FIRST, "mov", 5, [reg(0, ECX), imm(1, DATA)]))
    spec = {0: ArgTypeSpec.typed(0, DataType.pointer(DataType.named("word")))}
    job = _job(ex, arg_types=spec)
    assert job.run().call_sites[0].arguments[0].processed_value == Concrete(0x4241)
    saved = job.checkpoint()
    repeated = _job(ex, arg_types=spec, checkpoint=saved)
    assert repeated.run().to_dict() == job.result().to_dict()
    assert repeated.reused_sites == 3
    port.set_named_type("word", DataType.integer(1))
    revised = _job(ex, arg_types=spec, checkpoint=saved, changed_addresses=[DATA + 10])
    assert revised.run().call_sites[0].arguments[0].processed_value == Concrete(0x41)
    assert revised.reused_sites == 0


@pytest.mark.parametrize("options", [
    {"database_id": "different"}, {"profile_id": "new"}, {"trace": False}, {"engine_mode": "compare"},
    {"num_args": 2}, {"convention": CDECL}, {"arg_types": {0: ArgTypeSpec.integer(0, hex_format=True)}},
])
def test_configuration_changes_cannot_reuse_stale_results(port, options):
    ex = _prepare(port)
    job = _job(ex)
    job.run()
    next_job = _job(ex, checkpoint=job.checkpoint(), **options)
    assert next_job.run().to_dict() == _job(ex, **options).run().to_dict()
    assert next_job.reused_sites == 0


@pytest.mark.parametrize("options", [
    {"max_steps": 1}, {"analysis_mode": "strict"}, {"max_evidence": 2}, {"max_candidates": 1},
    {"max_blocks": 3}, {"auto_invalidate": False},
])
def test_extractor_changes_disable_reuse(port, options):
    first = _job(_prepare(port))
    first.run()
    next_job = _job(ParamExtractor(port, **options), checkpoint=first.checkpoint())
    next_job.run()
    assert next_job.reused_sites == 0


def test_changed_prototype_checked_even_when_not_listed_as_edit(port):
    ex = _prepare(port)
    port.set_prototype(TARGET, FunctionPrototype("fastcall", (ArgLocation(0, True, ECX),)))
    port.set_prototype(OTHER, FunctionPrototype("fastcall", (ArgLocation(0, True, ECX),)))
    first = _job(ex, convention=None)
    first.run()
    saved = first.checkpoint()
    port.set_prototype(TARGET, FunctionPrototype("fastcall", (ArgLocation(0, True, EDX),)))
    updated = _job(ex, convention=None, checkpoint=saved, changed_addresses=[DATA])
    report = updated.run()
    assert updated.reused_sites == 1
    assert not report.call_sites[0].arguments[0].raw_value.is_known


def test_target_failure_is_retried_and_successful_prefix_reused(port):
    ex = _prepare(port)
    bad = _job(ex, targets=[BatchTarget(TARGET, FASTCALL, 1), BatchTarget(OTHER)])
    assert bad.run().failures[0].func_ea == OTHER
    valid = _job(ex, checkpoint=bad.checkpoint())
    assert valid.run().complete and valid.reused_sites == 2


def test_job_rejects_mid_query_revision_or_settings_changes(port):
    ex = _prepare(port)
    first = _job(ex)
    first.step_many(2)
    port.set_memory(DATA, b"AB")
    report = first.run()
    assert report.cancelled and report.call_count == 1 and report.failures
    with pytest.raises(RuntimeError):
        first.checkpoint()
    new = _job(ex)
    new.step()
    ex.max_candidates += 1
    result = new.run()
    assert result.cancelled and result.failures[0].message.startswith("Analysis settings changed")


@pytest.mark.parametrize("incremental", (True, False))
def test_declared_processor_changes_cancel_instead_of_mixing_results(port, incremental):
    ex = _prepare(port)
    spec = ArgTypeSpec.c_string(0, max_len=16)
    first = (_job(ex, arg_types={0: spec}) if incremental else
             ex.start_batch([TARGET], FASTCALL, 1, arg_types={0: spec}, trace=True))
    assert first.step() and first.step()
    spec.postprocessors.steps[0].max_len = 8
    if incremental:
        with pytest.raises(RuntimeError, match="stale"):
            first.checkpoint()
    result = first.run()
    assert result.cancelled and result.call_count == 1
    assert result.failures[0].message.startswith("Analysis settings changed")


def test_legacy_port_without_revision_tracking_never_reuses():
    class Legacy(FakeIdaPort):
        database_revision = IdaPort.database_revision

    ex = _prepare(Legacy(pointer_size=4))
    job = _job(ex)
    expected = job.run()
    resumed = _job(ex, checkpoint=job.checkpoint())
    assert resumed.reuse_status == "unverifiable"
    assert resumed.run().to_dict() == expected.to_dict() and resumed.reused_sites == 0


@pytest.mark.parametrize("engine", ["compare", "raw"])
def test_nonlocal_evidence_cannot_use_changed_address_list(port, engine):
    ex = _prepare(port, return_policy=ReturnPolicy() if engine == "raw" else None)
    first = _job(ex, engine_mode=engine)
    first.run()
    saved = first.checkpoint()
    port.set_memory(DATA, b"q")
    next_job = _job(ex, engine_mode=engine, checkpoint=saved, changed_addresses=[DATA])
    assert next_job.reuse_status == "external_dependencies"
    next_job.run()
    assert next_job.reused_sites == 0


def test_transient_failure_retried_even_when_counter_did_not_change(port, monkeypatch):
    ex = _prepare(port)
    with monkeypatch.context() as patch:
        patch.setattr(ex, "_resolve_slot", lambda *a: unknown(UnknownReason.ADAPTER_ERROR))
        job = _job(ex)
        assert not job.run().call_sites[0].arguments[0].is_known
        saved = job.checkpoint()
    again = _job(ex, checkpoint=saved)
    assert again.run().call_sites[0].arguments[0].raw_value == Concrete(11)
    assert again.reused_sites == 0


def test_transient_failure_in_return_step_is_retried_without_losing_primary_result(port, monkeypatch):
    from dataclasses import replace

    from idanalysister import Symbolic
    from idanalysister.api.returns import ReturnStep, ReturnTrace

    ex = _prepare(port)
    intercept = ex._extract_one_call_safe

    def partial(*args):
        site = intercept(*args)
        arg = site.arguments[0]
        temporary = unknown(UnknownReason.ADAPTER_ERROR)
        step = ReturnStep(site.call_ea - 1, TARGET, (temporary,), "arg0", temporary, 1)
        evidence = ReturnTrace(Symbolic("ret(0x1004)"), temporary, (step,))
        return replace(site, arguments=(replace(arg, return_trace=evidence),))

    with monkeypatch.context() as patch:
        patch.setattr(ex, "_extract_one_call_safe", partial)
        first = _job(ex)
        first.run()
        saved = first.checkpoint()
    resumed = _job(ex, checkpoint=saved)
    assert resumed.run() == _job(ex).run()
    assert resumed.reused_sites == 0


@pytest.mark.parametrize("case", ["truncated", "unbounded", "named"])
def test_selective_reuse_rejects_unverified_dependencies(port, case):
    ex = _prepare(port, max_evidence=1 if case == "truncated" else 100)
    port.set_memory(DATA, b"abcd\0")
    port.set_named_type("elem", DataType.integer(2))
    port.add_instruction(insn(FIRST, "mov", 5, [reg(0, ECX), imm(1, DATA)]))
    options = {"targets": [TARGET]}
    if case == "unbounded":
        options["arg_types"] = {0: ArgTypeSpec.c_string(0)}
    if case == "named":
        options.update(trace=False, dependencies={(TARGET, FIRST + 5): (), (TARGET, SECOND + 5): ()},
                       arg_types={0: ArgTypeSpec.typed(0, DataType.pointer(DataType.named("elem")))})
    job = _job(ex, **options)
    job.run()
    saved = job.checkpoint()
    port.set_memory(DATA + 15, b"z")
    resumed = _job(ex, checkpoint=saved, changed_addresses=[DATA + 15], **options)
    assert resumed.run().to_dict() == _job(ex, **options).run().to_dict()
    assert resumed.reused_sites == 0


def test_opaque_processor_is_never_run_from_or_skipped_by_checkpoint(port):
    class Count(PostProcessor):
        def __init__(self):
            self.calls = 0
            self.secret = "PRIVATE_PROCESSOR_STATE"

        def process(self, value, port):
            self.calls += 1
            return value

    counter = Count()
    specs = {0: ArgTypeSpec.custom(0, counter)}
    ex = _prepare(port)
    first = _job(ex, arg_types=specs)
    first.run()
    saved = first.checkpoint()
    assert counter.secret not in json.dumps(saved)
    resumed = _job(ex, arg_types=specs, checkpoint=saved)
    resumed.run()
    assert resumed.reused_sites == 0 and counter.calls == 6


def test_tampering_and_untrusted_json_are_rejected(port, tmp_path):
    ex = _prepare(port)
    job = _job(ex)
    job.run()
    original = job.checkpoint()
    for field, broken in (("type", "Other"), ("schema_version", 99), ("checksum", "0" * 64)):
        with pytest.raises(ValueError):
            _job(ex, checkpoint={**original, field: broken})
    bad = copy.deepcopy(original)
    bad["report"]["reports"][0]["call_sites"][0]["arguments"][0]["raw_value"]["value"] = 99
    with pytest.raises(ValueError, match="content changed"):
        _job(ex, checkpoint=bad)
    for field, broken in [
        ("revision", [True, 0, 0]), ("calls", []), ("calls", [True] * 3),
        ("plans", {}), ("plans", []), ("report", {}), ("settings", "invalid"),
    ]:
        data = {**original, field: broken}
        data["checksum"] = _digest({k: v for k, v in data.items() if k != "checksum"})
        with pytest.raises(ValueError):
            _job(ex, checkpoint=data)
    path = tmp_path / "bad.json"
    path.write_text('{"x":1,"x":2}', encoding="utf-8")
    with pytest.raises(ValueError):
        _job(ex, checkpoint=path)


@pytest.mark.parametrize("options", [
    {"database_id": " "}, {"profile_id": ""}, {"dependencies": [DATA]}, {"dependencies": {FIRST: []}},
    {"dependencies": {(FIRST, True): [1]}}, {"dependencies": {(FIRST, SECOND): [-1]}},
    {"changed_addresses": [False]}, {"changed_addresses": [-1]},
])
def test_invalid_identity_and_dependencies(port, options):
    with pytest.raises(ValueError):
        _job(_prepare(port), **options)


def test_large_sparse_batch_replays_prefix_without_skipping_current_xrefs():
    port = FakeIdaPort(pointer_size=4)
    start = 0x50000
    count = 10000
    port.set_function(start, start + count * 5, blocks((start, start + count * 5)))
    port.add_instructions([_call(start + 5 * i, TARGET) for i in range(count)])
    ex = ParamExtractor(port)
    first = _job(ex, targets=[TARGET], num_args=0, trace=False)
    assert first.step_many(1001) and first.progress.completed_sites == 1000
    saved = first.checkpoint()
    first.cancel()
    resumed = _job(ex, targets=[TARGET], num_args=0, trace=False, checkpoint=saved)
    while resumed.step_many(257):
        assert resumed.progress.completed_sites < count
    expected = ex.extract_batch([TARGET], FASTCALL, 0)
    assert resumed.result().to_dict() == expected.to_dict()
    assert resumed.reused_sites == 1000 and resumed.analyzed_sites == 9000
