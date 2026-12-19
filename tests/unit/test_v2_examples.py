"""Run the published offline handoff and migration examples in isolated directories."""
from __future__ import annotations

import json
import re
import runpy
from pathlib import Path

import pytest

from idanalysister import ReviewSession, load_report
from idanalysister.migrate import main

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "document"


def test_offline_review_example_uses_one_path_per_buffer_and_an_independent_redaction(tmp_path):
    example = runpy.run_path(str(ROOT / "examples" / "review_offline.py"))
    folder = tmp_path / "review-demo"
    example["run"](folder)
    paths = json.loads((folder / "paths.json").read_bytes())
    assert paths["complete"] and not paths["is_unique"]
    assert {tuple(v["value"] for v in c["values"]) for c in paths["combinations"]} == {(0x3000, 4), (0x4000, 8)}
    session = ReviewSession.open(folder / "history.json", database_id="synthetic-demo")
    assert session.current.report == load_report(folder / "report.json")
    assert session.compare().to_dict() == json.loads((folder / "changes.json").read_bytes())
    assert session.status(example["RECEIVER"], example["CALL"]) == "needs_review"
    assert not session.history[0].report.diff(session.current.report).changed
    for ext in ("json", "csv", "html"):
        preview = (folder / f"redacted.{ext}").read_text(encoding="utf-8-sig")
        assert "needs_review" in preview
        for item in ("synthetic-demo", "0x101a", "0x2000", "0x3000", "0x4000", session.notes[0].comment):
            assert item not in preview
    with pytest.raises(FileExistsError):
        example["run"](folder)


def _examples(document):
    return re.findall(r"^```python\n(.*?)^```", document.read_text("utf-8"), re.MULTILINE | re.DOTALL)


@pytest.mark.parametrize("language", ("", ".zh-CN"))
def test_committed_examples_review_and_migrate(tmp_path, monkeypatch, language):
    monkeypatch.chdir(tmp_path)
    review = DOCS / f"review{language}.md"
    examples = _examples(review)
    assert len(examples) == 2
    namespace = {}
    for block in examples:
        exec(compile(block, str(review), "exec"), namespace)
    assert ReviewSession.open("history.json").current.report == namespace["new"]
    assert "checked manually" not in Path("summary.csv").read_text(encoding="utf-8-sig")
    report = json.loads((ROOT / "tests/contracts/report-v1.json").read_bytes())["report"]
    Path("calls-v1.json").write_text(json.dumps(report), encoding="utf-8")
    Path("settings-v1.json").write_text('{"convention":"cdecl","num_args":2}', encoding="utf-8")
    migration = DOCS / f"migration{language}.md"
    commands = re.findall(r"^python -m idanalysister\.migrate (.*)$", migration.read_text("utf-8"), re.MULTILINE)
    assert len(commands) == 2
    for command in commands:
        assert main(command.split()) == 0
    example, = _examples(migration)
    exec(compile(example, str(migration), "exec"), {})
    assert json.loads(Path("settings-v2.json").read_bytes())["schema_version"] == 2


@pytest.mark.parametrize("guide", [
    "review", "migration", "paths", "returns", "memory", "discovery", "builds", "aarch64",
])
def test_public_v2_example_syntax(guide):
    for suffix in ("", ".zh-CN"):
        path = DOCS / f"{guide}{suffix}.md"
        examples = _examples(path)
        assert examples
        for example in examples:
            compile(example, str(path), "exec")


def test_bilingual_readme_and_handoff_use_the_same_call_shapes():
    entries = [_examples(ROOT / name)[0] for name in ("README.md", "README.zh-CN.md")]
    assert entries[0] == entries[1]
    compile(entries[0], "README.md", "exec")
    sections = []
    for suffix in ("", ".zh-CN"):
        doc = DOCS / f"user_manual{suffix}.md"
        item, = [code for code in _examples(doc) if "sample-r1" in code]
        compile(item, str(doc), "exec")
        sections.append(item)
    assert sections[0] == sections[1]
