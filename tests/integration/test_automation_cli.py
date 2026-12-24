"""Open a disposable generated ELF through the actual CLI executor."""

import json

import pytest

from idanalysister import Concrete, load_report
from idanalysister.cli import main

from .conftest import _build_fixture, _idapro_available

pytestmark = pytest.mark.requires_ida


def test_batch_command_on_workflow64(tmp_path):
    if not _idapro_available():
        pytest.skip("idalib unavailable")
    source = _build_fixture("workflow64", tmp_path)
    original = source.read_bytes()
    task = tmp_path / "task.json"
    task.write_text(json.dumps(dict(type="AnalysisTask", schema_version=1, targets=["name:add_width"],
                                    query=dict(convention="sysv_x64", num_args=2), architecture="x86_64")))
    index = tmp_path / "q.json"
    outputs = []
    for label in ("first", "again"):
        path = tmp_path / (label + ".json")
        assert main(["run", str(task), "--database", str(source), "-o", str(path),
                     "--checkpoint", str(index), "--every", "1"]) == 0
        outputs.append(load_report(path))
        assert main(["validate", str(index)]) == 0
    assert outputs[0].to_dict() == outputs[1].to_dict()
    assert any(tuple(a.raw_value for a in site.arguments) == (Concrete(11), Concrete(19))
               for site in outputs[0].call_sites)
    assert source.read_bytes() == original and not list(tmp_path.glob("*.i64"))
