"""Exercise CLI outputs as private local files and on a simulated database."""

import json
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path

import pytest

from idanalysister import ReviewSession, cli, load_report
from idanalysister.api.reading import load_document
from idanalysister.project import ReviewProject
from idanalysister.tasks import ExecutionUnavailable

from .test_incremental import FIRST, TARGET, _job, _prepare


def _run(*args):
    return cli.main([str(arg) for arg in args])


def _put(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _task(path, **changes):
    data = dict(type="AnalysisTask", schema_version=1, query={"convention": "fastcall", "num_args": 1},
                architecture="x86", targets=["name:Face", hex(TARGET)])
    return _put(path, data | changes)


@pytest.fixture
def executor(port, monkeypatch):
    _prepare(port).close()
    monkeypatch.setattr(port, "address_of_name", lambda name: TARGET if name == "Face" else None)

    @contextmanager
    def execute(task, _path):
        with task.extractor(port) as ex:
            yield ex, "simulated"

    monkeypatch.setattr(cli, "native_executor", execute)
    return port


def test_offline_cli_loads_without_native_libraries(tmp_path, port):
    path = tmp_path / "sample.json"
    _job(_prepare(port)).run().export_json(path)
    source = Path(__file__).resolve().parents[2] / "src"
    script = """
import sys
sys.path.insert(0, sys.argv[1])
from idanalysister.cli import main
assert main(['validate', sys.argv[2]]) == 0
assert not any(name.startswith('ida_') or name == 'idapro' for name in sys.modules)
"""
    result = subprocess.run([sys.executable, "-I", "-c", script, str(source), str(path)], capture_output=True,
                            check=True, timeout=30)
    assert json.loads(result.stdout)["valid"]


def test_validate_and_preview_targets_then_resume(tmp_path, executor, capsys):
    task = _task(tmp_path / "task.json", budgets={"max_blocks": 16})
    assert _run("validate", task) == 0
    settings = json.loads(capsys.readouterr().out)
    assert settings["targets"] == 2 and settings["budgets"]["max_blocks"] == 16
    assert _run("preview", task, "--database", "example.i64") == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["valid"] and [row["status"] for row in plan["choices"]] == ["resolved", "duplicate"]
    checkpoint = tmp_path / "p.json"
    reports = []
    for i in range(2):
        path = tmp_path / f"batch{i}.json"
        assert _run("run", task, "--database", "example.i64", "-o", path, "--checkpoint", checkpoint,
                    "--every", 1, "--chunk-size", 1) == 0
        status = json.loads(capsys.readouterr().out)
        assert status["complete"] and status["calls"] == 2 and not status["failures"]
        assert status["progress"]["reused_sites"] == i * 2
        reports.append(load_report(path).to_dict())
    assert reports[0] == reports[1]
    assert _run("validate", checkpoint) == 0
    assert _run("run", task, "--database", "f", "-o", checkpoint) == 2
    assert _run("validate", checkpoint) == 0


@pytest.mark.parametrize("token,reason", [("Face", "ambiguous"), ("name:no_such_symbol", "missing")])
def test_invalid_target_never_runs_or_echoes_name(tmp_path, executor, capsys, token, reason):
    task = _task(tmp_path / "job.json", targets=[token])
    out = tmp_path / "calls.json"
    assert _run("run", task, "--database", "example", "-o", out) == 2
    result = capsys.readouterr()
    assert not out.exists() and token not in result.out and json.loads(result.out)["choices"] == [reason]


def test_explicit_task_part_failure_is_reported(tmp_path, executor, capsys):
    task = _task(tmp_path / "task.json", query={})
    out = tmp_path / "calls.json"
    assert _run("run", task, "--database", "example", "-o", out) == 4
    status = json.loads(capsys.readouterr().out)
    assert status["failures"][0]["target_index"] == 0 and not status["complete"]
    assert not load_report(out).complete


def test_return_policy_and_explicit_modes(tmp_path, executor, capsys):
    task = _task(tmp_path / "task.json", returns={"signatures": {"0x3000": dict(
        convention="fastcall", num_args=1, return_size=4)}}, analysis_mode="strict", engine_mode="compare")
    assert _run("run", task, "--database", "example", "-o", tmp_path / "report.json") == 0
    status = json.loads(capsys.readouterr().out)
    assert status["settings"]["analysis_mode"] == "strict"
    assert status["settings"]["engine_mode"] == "compare"
    assert status["settings"]["returns"]


@pytest.mark.parametrize("bad", [
    {"targets": []}, {"targets": [True]}, {"targets": [2**64]}, {"schema_version": True},
    {"schema_version": 2}, {"engine_mode": "custom"}, {"trace": "true"}, {"budgets": {"max_steps": True}},
    {"budgets": {"cache_size": -1}}, {"budgets": {"max_arguments": 0}}, {"query": {"extensions": "run"}},
    {"query": {"convention": "sysv_x64"}}, {"returns": {"executable": "bad"}}, {"returns": {"signatures": []}},
    {"targets": [dict(name="invalid")]}, {"plugins": ["private.module"]},
])
def test_invalid_task_fails_offline_without_echoing_content(tmp_path, capsys, bad):
    path = _task(tmp_path / "task.json", **bad)
    assert _run("validate", path) == 2
    result = capsys.readouterr()
    assert not result.out and "private.module" not in result.err and str(path) not in result.err


def test_unavailable_executor_and_bad_paths(tmp_path, monkeypatch):
    task = _task(tmp_path / "task.json")
    out = tmp_path / "out.json"
    assert _run("run", task, "-o", out, "--database", tmp_path / "does-not-exist") == 2
    assert _run("run", task, "-o", out, "--database", task, "--checkpoint", task) == 2
    assert _run("run", task, "-o", out, "--database", task, "--every", 3) == 2

    def unavailable(*args):
        raise ExecutionUnavailable()

    monkeypatch.setattr(cli, "native_executor", unavailable)
    assert _run("run", task, "-o", out, "--database", task) == 3
    assert not out.exists()


def test_session_project_queue_filter_and_sharing(tmp_path, port, capsys):
    book = ReviewSession("private-db", architecture="x86")
    book.record(_job(_prepare(port)).run())
    book.annotate(TARGET, FIRST + 5, 0, decision="confirmed", comment="private-comment", tags=("private-tag",))
    history = tmp_path / "book.json"
    book.save(history)
    project = tmp_path / "project.json"
    assert _run("project", history, "--output", project) == 0
    assert _run("validate", project) == 0
    assert ReviewProject.open(project).session.notes == book.notes
    capsys.readouterr()
    assert _run("overview", project) == 0
    assert json.loads(capsys.readouterr().out)["notes"] == 1
    queue = tmp_path / "queue.json"
    assert _run("queue", project, "--tag", "private-tag", "--status", "confirmed", "-o", queue) == 0
    assert load_document(queue)["positions"] == [[hex(TARGET), hex(FIRST + 5), 0]]
    for n, source in enumerate((history, project)):
        target = tmp_path / f"public{n}.json"
        assert _run("redact", source, "-o", target) == 0
        raw = target.read_text("utf-8")
        assert "private-" not in raw and hex(TARGET) not in raw and hex(FIRST + 5) not in raw
    selected = tmp_path / "selected.json"
    assert _run("filter", project, "--func-ea", "3000", "--kind", "concrete", "--arg-index", 0,
                "-o", selected) == 0
    assert load_report(selected).call_count == 2
    diff = tmp_path / "diff.json"
    assert _run("diff", history, selected, "-o", diff) == 0
    assert not load_document(diff)["removed"] and load_document(diff)["uncovered"]
    assert _run("causes", selected, "-o", tmp_path / "causes.json") == 0
    assert "private-" not in capsys.readouterr().out


def test_specialized_evidence_and_legacy_migration(tmp_path, port):
    ex = _prepare(port)
    doc = ex.extract_paths(FIRST + 5, convention="fastcall", num_args=1).to_dict()
    path = _put(tmp_path / "paths.json", doc)
    assert _run("validate", path) == 0
    assert _run("validate", _put(path, {**doc, "schema_version": 3})) == 2
    assert _run("filter", path, "-o", tmp_path / "invalid.json") == 2
    config = _put(tmp_path / "v1.json", dict(convention="fastcall", num_args=2))
    destination = tmp_path / "config.json"
    assert _run("migrate", "config", config, destination, "--architecture", "x86") == 0
    assert _run("validate", destination) == 0
    report = tmp_path / "calls.json"
    _job(ex).run().export_json(report)
    first = _job(ex)
    first.step_many(2)
    first.save_checkpoint(tmp_path / "v2.json")
    assert _run("validate", tmp_path / "v2.json") == 0
    unchanged = report.read_bytes()
    assert _run("filter", report, "--kind", "unknown", "-o", report) == 2
    assert report.read_bytes() == unchanged
