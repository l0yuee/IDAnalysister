"""A durable prefix, published atomically and checked against a new enumeration."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from idanalysister import FASTCALL
from idanalysister.api.automation import CheckpointPolicy, resume_job, run_incremental
from idanalysister.api.checkpoints import _digest
from idanalysister.api.journal import Journal, Timings
from idanalysister.api.reading import load_document

from .conftest import ECX, imm, insn, reg
from .test_incremental import FIRST, IDS, OTHER, TARGET, _job, _prepare


def _periodic(ex, path, *, strategy="reuse", every=2, size=1, **kw):
    options = {**IDS, "trace": True, "targets": [TARGET, OTHER], "convention": FASTCALL, "num_args": 1, **kw}
    policy = None if path is None else CheckpointPolicy(path, every=every, chunk_size=size, strategy=strategy)
    return resume_job(ex, policy=policy, **options)


@pytest.mark.parametrize("every,size", [(1, 1), (2, 1), (3, 2), (8, 1), (4, 32)])
def test_interval_last_target_and_lazy_read(port, tmp_path, every, size):
    ex = _prepare(port)
    path = tmp_path / "job.json"
    original, baseline = run_incremental(_periodic(ex, None))
    assert baseline.saves == baseline.read_ns == baseline.save_ns == 0
    result, stats = run_incremental(_periodic(ex, path, every=every, size=size))
    assert stats.saves == (3 + every - 1) // every and stats.save_ns > 0
    assert stats.evaluate_ns > 0 and stats.reuse_reasons == {"fresh": 3}
    index = Journal(path, Timings())
    assert index.count == 3
    index.validate()
    assert path.is_file() and "sample-v1" not in path.read_text("utf-8")
    resumed = _periodic(ex, path, every=every, size=size)
    assert resumed.reuse_status == "same_revision" and resumed._timings.loaded_parts == 0
    resumed.step_many(2)
    assert resumed._timings.loaded_parts == 1
    again, replay = run_incremental(resumed)
    assert replay.reuse_reasons == {"reused": 3} and replay.reused_sites == 3
    assert replay.loaded_parts == index.times.loaded_parts
    assert replay.evaluate_ns == 0 and replay.validation_ns > 0 and replay.read_ns > 0
    assert result.to_dict() == original.to_dict() == again.to_dict()


def test_forced_exit_discards_only_unpublished_work(tmp_path):
    root = Path(__file__).resolve().parents[2]
    path = tmp_path / "progress.json"
    command = """
import os, sys
from benchmarks.run import _fixture, TARGET
from idanalysister import ParamExtractor, MS_X64
from idanalysister.api.automation import CheckpointPolicy, resume_job
port, _ = _fixture("batch", 7)
job = resume_job(ParamExtractor(port), [TARGET], MS_X64, 1, trace=True, profile_id="batch",
    database_id="fixture", policy=CheckpointPolicy(sys.argv[1], every=3, chunk_size=2))
job.step_many(6)
os._exit(41)
"""
    outcome = subprocess.run([sys.executable, "-c", command, str(path)], cwd=root, timeout=60,
                             env=dict(os.environ, PYTHONPATH=str(root / "src")))
    assert outcome.returncode == 41
    assert Journal(path, Timings()).count == 3
    from benchmarks.run import TARGET as target, _fixture
    from idanalysister import MS_X64, ParamExtractor

    ex = ParamExtractor(_fixture("batch", 7)[0])
    job = resume_job(ex, [target], MS_X64, 1, trace=True, profile_id="batch", database_id="fixture",
                     policy=CheckpointPolicy(path))
    report, stats = run_incremental(job)
    assert stats.reused_sites == 3 and stats.analyzed_sites == 4
    assert report.to_dict() == ex.extract_batch([target], MS_X64, 1, trace=True).to_dict()


@pytest.mark.parametrize("failure", ["part", "index"])
def test_interrupted_publication_keeps_last_complete_prefix(port, tmp_path, monkeypatch, failure):
    ex = _prepare(port)
    path = tmp_path / "index.json"
    first = _periodic(ex, path, every=1)
    first.step_many(2)
    initial = path.read_bytes()
    original = Path.replace

    def interrupt(temp, target):
        if (target == path) == (failure == "index"):
            raise OSError("simulated interruption")
        return original(temp, target)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "replace", interrupt)
        with pytest.raises(OSError, match="interruption"):
            first.step()
    assert path.read_bytes() == initial
    Journal(path, Timings()).validate()
    report, stats = run_incremental(_periodic(ex, path))
    assert stats.reused_sites == 1 and report.to_dict() == _job(ex).run().to_dict()


def test_cancel_saves_short_tail_and_reason_counts_are_defensive(port, tmp_path):
    ex = _prepare(port)
    path = tmp_path / "index.json"
    first = _periodic(ex, path, every=10)
    partial, stats = run_incremental(first, cancel=lambda: first.progress.completed_sites == 1)
    assert partial.cancelled and stats.saves == 1 and Journal(path, Timings()).count == 1
    resumed = _periodic(ex, path)
    result, stats = run_incremental(resumed)
    assert stats.reuse_reasons == {"reused": 1, "not_saved": 2}
    stats.reuse_reasons.clear()
    assert resumed.reuse_reasons == {"reused": 1, "not_saved": 2}
    assert result.to_dict() == _job(ex).run().to_dict()


def test_failed_target_retried_without_repeating_other_work(port, tmp_path):
    from idanalysister import BatchTarget
    ex = _prepare(port)
    path = tmp_path / "job.json"
    failed, first = run_incremental(_periodic(ex, path, targets=[TARGET, BatchTarget(OTHER)]))
    assert not failed.complete and first.analyzed_sites == 2
    result, stats = run_incremental(_periodic(ex, path))
    assert stats.reused_sites == 2 and result.complete


def test_selective_and_complete_invalidation_do_not_skip_dirty_sites(tmp_path, port):
    ex = _prepare(port)
    path = tmp_path / "test.json"
    run_incremental(_periodic(ex, path))
    port.add_instruction(insn(FIRST, "mov", 5, [reg(0, ECX), imm(1, 18)]))
    result, stats = run_incremental(_periodic(ex, path, changed_addresses=[FIRST]))
    assert result.to_dict() == _job(ex).run().to_dict()
    assert stats.reuse_reasons == {"affected_or_incomplete": 1, "reused": 2}
    _, other = run_incremental(_periodic(ex, path, database_id="different"))
    assert other.reuse_reasons == {"different_database": 3} and not other.loaded_parts


def test_mutation_during_job_never_checkpoints_the_stale_batch(tmp_path, port):
    ex = _prepare(port)
    path = tmp_path / "test.json"
    job = _periodic(ex, path)
    job.step_many(2)
    port.set_memory(9, b"abc")
    result, stats = run_incremental(job)
    assert result.cancelled and result.failures and stats.saves == 0 and not path.exists()


@pytest.mark.parametrize("action", ["delete", "copy", "damage"])
def test_bad_chunk_is_not_reused(tmp_path, port, action):
    ex = _prepare(port)
    path = tmp_path / "test.json"
    before, _ = run_incremental(_periodic(ex, path))
    document = load_document(path)
    files = [tmp_path / "test.json.parts" / (row[4][:32] + ".json") for row in document["parts"]]
    if action == "delete":
        files[0].unlink()
    elif action == "copy":
        files[0].write_bytes(files[1].read_bytes())
    else:
        files[0].write_text("[]")
    with pytest.raises((OSError, ValueError)):
        Journal(path, Timings()).validate()
    after, stats = run_incremental(_periodic(ex, path))
    assert after.to_dict() == before.to_dict()
    assert stats.reuse_reasons == {"invalid_part": 1, "reused": 2}
    Journal(path, Timings()).validate()


@pytest.mark.parametrize("cost,expected", [(1, 0), (1_000_000_000_000, 3)])
def test_auto_strategy_uses_measured_site_costs(port, tmp_path, cost, expected):
    ex = _prepare(port)
    path = tmp_path / "test.json"
    original, _ = run_incremental(_periodic(ex, path))
    document = load_document(path)
    assert all(value > 0 for value in document["site_ns"].values())
    document["site_ns"] = {key: cost for key in document["site_ns"]}
    document.pop("checksum")
    document["checksum"] = _digest(document)
    path.write_text(json.dumps(document))
    replay, stats = run_incremental(_periodic(ex, path, strategy="auto"))
    assert replay.to_dict() == original.to_dict() and stats.reused_sites == expected
    if not expected:
        assert stats.reuse_reasons == {"cheaper_to_recompute": 3}
        assert stats.loaded_parts == 2
    _, stats = run_incremental(_periodic(ex, path, strategy="recompute"))
    assert stats.reuse_reasons == {"recompute_requested": 3} and not stats.loaded_parts


@pytest.mark.parametrize("bounds", [{"every": True}, {"every": 0}, {"chunk_size": -1}, {"chunk_size": 4097},
                                    {"strategy": "assume"}])
def test_check_policy_before_writing(tmp_path, bounds):
    with pytest.raises((ValueError, TypeError)):
        CheckpointPolicy(tmp_path / "p", **bounds)


def test_unknown_manifest_never_overwritten_and_broken_links_rejected(port, tmp_path):
    ex = _prepare(port)
    path = tmp_path / "p.json"
    path.write_text('{"type":"other"}')
    with pytest.raises(ValueError):
        _periodic(ex, path)
    assert path.read_text() == '{"type":"other"}'
    with pytest.raises(TypeError):
        run_incremental(_job(ex))
    with pytest.raises(TypeError):
        resume_job(ex, [], policy="never", **IDS)
    with pytest.raises(ValueError):
        CheckpointPolicy(tmp_path)


def test_small_chunk_reads_do_not_reserve_the_full_document_limit(tmp_path, monkeypatch):
    from idanalysister.api import reading

    sample = tmp_path / "data.json"
    sample.write_bytes(b'{"x":1}')
    original = Path.open
    requested = []

    class Reader:
        def __enter__(self):
            self.stream = original(sample, "rb")
            return self

        def __exit__(self, *exc):
            self.stream.close()

        def fileno(self):
            return self.stream.fileno()

        def read(self, n):
            requested.append(n)
            return self.stream.read(n)

    monkeypatch.setattr(Path, "open", lambda *a: Reader())
    assert load_document(sample) == {"x": 1}
    assert requested == [8]
    monkeypatch.setattr(reading, "MAX_FILE_BYTES", 6)
    with pytest.raises(ValueError):
        load_document(sample)
    assert requested == [8]


def test_changed_length_fails_even_with_valid_content(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from idanalysister.api import reading

    path = tmp_path / "tiny.json"
    path.write_bytes(b"{} ")
    monkeypatch.setattr(reading, "fstat", lambda fd: SimpleNamespace(st_mode=path.stat().st_mode, st_size=2))
    with pytest.raises(ValueError, match="changed"):
        load_document(path)


def test_periodic_replay_preserves_prior_progress_and_skips_identical_writes(port, tmp_path, monkeypatch):
    from idanalysister.api import automation

    ex = _prepare(port)
    path = tmp_path / "test.json"
    original, _ = run_incremental(_periodic(ex, path, every=1))
    index = path.read_bytes()
    monkeypatch.setattr(automation, "write_part", lambda *a: pytest.fail("repeated a verified write"))
    job = _periodic(ex, path, every=1)
    job.step_many(2)
    assert path.read_bytes() == index
    report, stats = run_incremental(job)
    assert report.to_dict() == original.to_dict() and stats.reused_sites == 3


def test_cooperative_cancel_during_replay_keeps_longer_complete_prefix(port, tmp_path):
    ex = _prepare(port)
    path = tmp_path / "p.json"
    origin = _periodic(ex, path, every=2)
    origin.step_many(3)
    original = path.read_bytes()
    early = _periodic(ex, path, every=32)
    report, stats = run_incremental(early, cancel=lambda: early.progress.completed_sites == 1)
    assert report.cancelled and report.call_count == 1 and stats.reused_sites == 1
    assert path.read_bytes() == original
    _, restarted = run_incremental(_periodic(ex, path))
    assert restarted.reused_sites == 2


def test_cost_benchmark_compares_equivalent_work():
    from benchmarks.automation import measure
    for row in measure(8, 1)["medians"].values():
        assert row["fresh_ms"] > 0
        assert row["reuse"]["reused"] == row["recompute"]["analyzed"] // 2 == 4
        assert row["auto"]["reused"] + row["auto"]["analyzed"] == 8
        assert row["reuse"]["cancel_ms"] > 0 and row["reuse"]["save_ms"] > 0
        assert row["reuse"]["validation_ms"] > 0 and row["reuse"]["read_ms"] > 0
        assert row["recompute"]["loaded_parts"] == 0
    with pytest.raises(ValueError):
        measure(1)


@pytest.mark.parametrize(("winerror", "failures", "attempts"), [(145, 1, 2), (145, 5, 4), (5, 1, 1)])
def test_trial_directory_retries_only_transient_windows_deletions(monkeypatch, winerror, failures, attempts):
    from benchmarks import automation

    calls = []
    error = OSError("cleanup failed")
    error.winerror = winerror

    def cleanup(directory):
        calls.append(directory)
        if len(calls) <= failures:
            raise error

    directory = automation._TrialDirectory()
    with directory as path:
        with monkeypatch.context() as patch:
            patch.setattr(automation.TemporaryDirectory, "cleanup", cleanup)
            patch.setattr(automation, "sleep", lambda _: None)
            if failures >= attempts:
                with pytest.raises(OSError) as caught:
                    directory.cleanup()
                assert caught.value is error
            else:
                directory.cleanup()
            assert len(calls) == attempts
    assert not Path(path).exists()
