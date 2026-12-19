"""Batch execution, snapshots, progress and isolation at the public facade."""

import json

import pytest

from idanalysister import (
    CDECL,
    FASTCALL,
    ArgTypeSpec,
    BatchFailure,
    BatchProgress,
    BatchReport,
    BatchTarget,
    Concrete,
    ParamExtractor,
    UnknownReason,
)
from idanalysister.conventions.custom_builder import ConventionBuilder
from idanalysister.core.insn_model import Operand, OperandKind
from idanalysister.core.values import ValueKind
from idanalysister.errors import ConventionError

from ..conftest import ECX, blocks, imm, insn, reg

TARGET, OTHER = 0x2000, 0x3000


def call(ea, target=TARGET):
    return insn(ea, "call", 5, [Operand(OperandKind.NEAR, 0, addr=target)], written=(False,))


@pytest.fixture
def ex(port):
    for start, target, n in ((0x1020, TARGET, 33), (0x1000, TARGET, 11), (0x1010, OTHER, 22)):
        port.set_function(start, start + 10, blocks((start, start + 10)))
        port.add_instructions([insn(start, "mov", 5, [reg(0, ECX), imm(1, n)]), call(start + 5, target)])
    with ParamExtractor(port) as extractor:
        yield extractor


def test_mixed_requests_keep_target_order_and_distinct_plans(ex, tmp_path):
    specs = {0: ArgTypeSpec.integer(0, hex_format=True, label="模式")}
    custom = BatchTarget(OTHER, FASTCALL, 1, specs)
    job = ex.start_batch(iter([custom, TARGET, TARGET, custom, 0]), CDECL, 0, trace=True)
    specs.clear()
    result = job.run()
    assert result.requested_targets == (OTHER, TARGET, 0) and result.complete
    assert [r.func_ea for r in result.reports] == [OTHER, TARGET, 0]
    assert [s.caller_ea for s in result.call_sites] == [0x1010, 0x1000, 0x1020]
    assert result.reports[1] == ex.extract_calls(TARGET, CDECL, 0, trace=True)
    assert result.reports[2].complete and not result.reports[2].call_sites
    assert result.filter(type_name="integer").unique_values(0) == (Concrete("0x16", ValueKind.STRING),)
    assert result.filter(type_name="integer").call_count == 1
    assert result.statistics().empty == 2
    data = result.to_dict()
    assert data["type"] == "BatchReport" and data["complete"]
    assert data["requested_targets"] == ["0x3000", "0x2000", "0x0"]
    site = data["reports"][0]["call_sites"][0]
    assert site["caller_ea"] == "0x1010"
    arg = site["arguments"][0]
    assert arg["type_name"] == "integer" and arg["trace"]["evidence"] and arg["label"] == "模式"
    result.export_json(tmp_path / "report.json")
    assert json.loads((tmp_path / "report.json").read_bytes()) == data


def test_target_setup_failure_does_not_mask_successes(ex):
    result = ex.extract_batch([BatchTarget(TARGET, FASTCALL), OTHER], FASTCALL, 1)
    assert [r.func_ea for r in result.reports] == [OTHER]
    assert result.unique_values(0) == (Concrete(22),)
    assert not result.cancelled and not result.complete
    assert result.failures[0].func_ea == TARGET
    assert result.to_dict()["failures"][0]["func_ea"] == "0x2000"
    assert result.filter(status="empty").failures == result.failures
    with pytest.raises(ConventionError):
        ex.extract_calls(TARGET, FASTCALL)


def test_no_exception_payload_in_export_and_next_target_still_runs(ex, monkeypatch):
    refs = ex.port.code_refs_to

    def read(ea):
        if ea == TARGET:
            raise RuntimeError("private extension state")
        return refs(ea)

    monkeypatch.setattr(ex.port, "code_refs_to", read)
    report = ex.extract_batch([TARGET, OTHER], FASTCALL, 1)
    assert len(report.failures) == 1 and report.call_count == 1
    assert "private" not in report.to_json()


def test_early_stop_between_calls_preserves_partial_target(ex):
    observed = []
    report = ex.extract_batch(
        [TARGET, OTHER],
        FASTCALL,
        1,
        on_progress=observed.append,
        cancel=lambda: observed and observed[-1].completed_sites == 1,
    )
    assert observed == [BatchProgress(2, 0, 0, TARGET, 2, 0), BatchProgress(2, 0, 1, TARGET, 2, 1)]
    assert report.cancelled and not report.complete and not report.failures
    assert report.requested_targets == (TARGET, OTHER)
    (first,) = report.reports
    assert first.cancelled and first.call_count == 1
    assert first.to_dict()["cancelled"] and not first.to_dict()["complete"]
    assert report.filter_known().reports == report.reports


def test_pre_cancel_and_empty_batches_do_not_touch_idb(ex, monkeypatch):
    monkeypatch.setattr(ex.port, "code_refs_to", lambda _: pytest.fail("unexpected IDB query"))
    assert ex.extract_batch([]) == BatchReport(())
    report = ex.extract_batch([TARGET], cancel=lambda: True)
    assert report.cancelled and not report.reports and not report.complete
    single = ex.extract_calls(TARGET, FASTCALL, 1, cancel=lambda: True)
    assert single.cancelled and single.call_count == 0
    assert single.filter_unknown().cancelled


def test_job_step_cancel_and_result_contract(ex):
    job = ex.start_batch([TARGET, OTHER], FASTCALL, 1)
    with pytest.raises(RuntimeError, match="running"):
        job.result()
    assert job.step() and job.step() and job.step()
    assert job.progress == BatchProgress(2, 1, 2, OTHER, 0, 0)
    job.cancel()
    job.cancel()
    assert job.done and not job.step()
    assert job.run() == job.result()
    assert job.result().reports[0].complete
    assert job.result().cancelled and job.result().call_count == 2


def test_completed_job_is_not_relabeled_cancelled(ex):
    job = ex.start_batch([TARGET], FASTCALL, 1)
    progress = []
    result = job.run(on_progress=progress.append)
    job.cancel()
    assert result == job.result() and result.complete
    assert progress[-1] == BatchProgress(1, 1, 2, None, 0, 0)


def test_progress_callback_exception_is_not_an_analysis_error(ex):
    job = ex.start_batch([TARGET], FASTCALL, 1)

    def stop(_):
        raise RuntimeError("consumer stopped")

    with pytest.raises(RuntimeError, match="consumer stopped"):
        job.run(on_progress=stop)
    assert job.run().complete


@pytest.mark.parametrize("trigger", ["edit", "cancel", "manual"])
def test_cancel_during_last_conditional_reference(ex, monkeypatch, trigger):
    job = ex.start_batch([TARGET], FASTCALL, 1)
    monkeypatch.setattr(ex.port, "code_refs_to", lambda ea: (0x1234,))
    assert job.step()

    def decode(ea):
        if trigger == "edit":
            ex.port.set_memory(0x1234, b"a")
        elif trigger == "manual":
            ex.cache.invalidate(0x1234)
        else:
            job.cancel()
        return insn(ea, "jz", 2, [], written=())

    monkeypatch.setattr(ex.port, "decode_at", decode)
    assert not job.step()
    result = job.result()
    assert not result.complete and result.cancelled and result.reports[0].cancelled
    assert bool(result.failures) == (trigger != "cancel")


def test_recursive_step_is_rejected_and_inflight_call_not_exposed(ex, monkeypatch):
    job = ex.start_batch([TARGET], FASTCALL, 1)
    assert job.step()
    original = ex._extract_one_call_safe

    def extract(*args):
        with pytest.raises(RuntimeError, match="already running"):
            job.step()
        job.cancel()
        with pytest.raises(RuntimeError, match="still running"):
            job.result()
        return original(*args)

    monkeypatch.setattr(ex, "_extract_one_call_safe", extract)
    assert not job.step()
    assert job.result().call_count == 0 and job.result().cancelled


@pytest.mark.parametrize("invalid", [-1, True, (1 << 64) - 1, "0x2000"])
def test_invalid_address_is_not_a_failed_target(ex, invalid):
    with pytest.raises(ValueError, match="address"):
        ex.start_batch([TARGET, invalid], FASTCALL, 1)


@pytest.mark.parametrize("duplicate", [BatchTarget(TARGET, CDECL, 1), BatchTarget(TARGET, FASTCALL, True)])
def test_conflicting_requests_are_rejected(ex, duplicate):
    with pytest.raises(ValueError, match="conflicting"):
        ex.extract_batch([TARGET, duplicate], FASTCALL, 1)


def test_strict_boolean_trace(ex):
    with pytest.raises(ValueError, match="boolean"):
        ex.start_batch([], trace="false")


def test_stale_direct_refs_and_duplicate_refs_do_not_inflate_totals(ex, monkeypatch):
    monkeypatch.setattr(ex.port, "code_refs_to", lambda ea: (0x1015, 0x1025, 0x1025))
    report = ex.extract_batch([TARGET], FASTCALL, 1)
    assert report.call_count == 1 and report.call_sites[0].call_ea == 0x1025


def test_failed_slot_metadata_is_filterable(ex, monkeypatch):
    convention = ConventionBuilder().reg(0, "ecx").build()

    def broken(*args):
        raise RuntimeError

    monkeypatch.setattr(convention, "slots", broken)
    args = {0: ArgTypeSpec.c_string(0, "filename")}
    result = ex.extract_batch([TARGET], convention, 1, args)
    matching = result.filter(type_name="c_string", text="filename", reason=UnknownReason.INTERNAL_ERROR)
    assert matching.call_count == 2 and matching.complete


@pytest.mark.parametrize(
    "bad",
    [
        BatchReport((), (object(),)),
        BatchReport((), (BatchFailure(-1, "bad"),)),
        BatchReport((), cancelled=1),
        BatchReport((), requested_targets=(True,)),
        BatchReport((object(),)),
    ],
)
def test_invalid_batch_snapshots_fail_closed(bad):
    with pytest.raises((ValueError, TypeError)):
        bad.to_dict()
