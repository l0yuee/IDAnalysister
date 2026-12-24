"""Local v3 archives preserve evidence, without equating similar-looking paths."""
from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path

import pytest

import idanalysister as api
from examples.review_offline import CALL, RECEIVER, fixture
from idanalysister.project import _digest

POSITION = (RECEIVER, CALL, 0)


def sample():
    with api.ParamExtractor(fixture(), extensions=api.ExtensionRegistry(),
                            return_policy=api.ReturnPolicy({RECEIVER: api.FunctionSpec(api.FASTCALL, 2, 4)})) as ex:
        book = api.ReviewSession("private-project", architecture="x86")
        book.record(ex.extract_calls(RECEIVER, api.FASTCALL, 2, trace=True), revision_id="r1")
        p = api.ReviewProject(book)
        request = api.MemoryRequest.argument(0, length_from_arg=1)
        options = dict(convention=api.FASTCALL, num_args=2)
        p.attach(ex.extract_paths(CALL, **options), extractor=ex)
        p.attach(ex.trace_memory(CALL, request, **options), extractor=ex)
        p.attach(ex.discover_calls(0x1000), extractor=ex)
        p.attach(ex.discover_call(CALL, signatures={RECEIVER: api.FunctionSpec(api.FASTCALL, 2)}, analyze=True))
        p.attach(api.inspect_call(ex, CALL, **options, request=request), settings={"max_paths": 64})
        return p


@pytest.fixture()
def project():
    return sample()


def test_roundtrip_detaches_records_and_keeps_only_real_combinations(project, tmp_path):
    path = tmp_path / "case.json"
    project.session.annotate(*POSITION, decision="confirmed", tags=("A",))
    project.session.annotate(*POSITION, decision="rejected", tags=("B",))
    project.save(path)
    loaded = api.ReviewProject.open(path)
    assert loaded.session.readonly and loaded.to_dict() == project.to_dict()
    assert loaded.overview()["attachments"] == 5
    with pytest.raises(ValueError):
        loaded.save(path)
    with pytest.raises(ValueError):
        loaded.attach(project.attachments()[0]["document"])
    restored = api.ReviewProject.open(path, database_id="private-project", revision_id="r1")
    assert not restored.session.readonly
    assert restored.session.undo_note()
    assert restored.session.note(*POSITION).tags == ("A",)
    first = restored.attachments(0)[0]
    assert first["context"]["extractor_architecture"] == "x86"
    assert "mov_reg_imm" in first["context"]["locators"]
    assert first["context"]["budgets"]["max_steps"] > 0 and first["context"]["signatures"]
    assert first["context"]["extensions"]["builtins"] and first["context"]["policy"] == "balanced"
    first["document"].clear()
    assert restored.attachments()[0]["document"]["type"] == "CallPaths"
    joint = restored.attachments()[-1]["document"]
    assert not joint["verified"] and not joint["is_unique"]
    pairs = {(v["values"][0]["value"], v["values"][1]["value"],
              bytes.fromhex(v["memory"]["raw_value"]["value"]["data"])) for v in joint["paths"]}
    assert pairs == {(0x3000, 4, b"blue"), (0x4000, 8, b"sunlight")}


def test_reject_evidence_from_different_architecture():
    with api.ParamExtractor(fixture()) as ex:
        report = ex.extract_calls(RECEIVER, api.FASTCALL, 2)
        evidence = ex.extract_paths(CALL, convention=api.FASTCALL, num_args=2)
        book = api.ReviewSession("demo", architecture="aarch64")
        book.record(report, revision_id="r1")
        project = api.ReviewProject(book)
        for extractor in (ex, None):
            with pytest.raises(ValueError, match="architecture"):
                project.attach(evidence, extractor=extractor)
        assert not project.attachments()


def test_writable_project_does_not_bypass_revision_guard(project):
    data = project.to_dict()
    for db, rev in [("foreign", "r1"), ("private-project", "r2")]:
        restored = api.ReviewProject.from_dict(data, database_id=db, revision_id=rev)
        assert restored.session.readonly
        assert restored.overview() == project.overview()


@pytest.mark.parametrize("i", range(5))
def test_document_validation_and_export(project, tmp_path, i):
    row = project.attachments()[i]
    doc = row["document"]
    path = tmp_path / "evidence.json"
    api.save_evidence(doc, path)
    assert api.load_evidence(path) == doc
    assert api.read_evidence(doc) is not doc
    assert project.attach(doc, settings={"selection": i}) == project.attach(doc, settings={"selection": i})
    for bad in [dict(doc, schema_version=True), dict(doc, type="Something"), dict(doc, truncated=not doc["truncated"])]:
        with pytest.raises(ValueError):
            api.save_evidence(bad, path)
        assert api.load_evidence(path) == doc
    with pytest.raises(ValueError):
        project.attach(doc, call_ea=CALL + 1)


def test_wrong_position_inconsistent_spans_and_counts_are_refused(project):
    paths, mem, scan, target, joint = [r["document"] for r in project.attachments()]
    with pytest.raises(ValueError):
        project.attach(mem, arg_index=1)
    with pytest.raises(ValueError):
        project.attach(paths, func_ea=CALL)
    with pytest.raises(ValueError):
        project.attach(paths, arg_index=4)
    paths["combinations"][0]["values"][0]["value"] = 42
    mem["paths"][0]["spans"][0]["size"] += 1
    scan["target_count"] += 1
    target["targets"][0]["result"]["call_ea"] = "0x10"
    joint["paths"][0]["raw_values"].pop()
    for record in (paths, mem, scan, target, joint):
        with pytest.raises(ValueError):
            api.read_evidence(record)


def test_cancellation_and_empty_paths():
    with api.ParamExtractor(fixture()) as ex:
        paths = ex.extract_paths(CALL, convention=api.FASTCALL, num_args=2, max_paths=1)
        assert api.read_evidence(paths.to_dict())["truncated"]
        result = api.inspect_call(ex, CALL, convention=api.FASTCALL, num_args=2, max_steps=0)
        assert not api.read_evidence(result)["complete"]


def test_joint_and_object_changes_share_attachment_checks(project):
    with api.ParamExtractor(fixture()) as ex:
        request = api.MemoryRequest.argument(0, length_from_arg=1)
        changes = api.compare_memory(ex, 0x1000, CALL, request, convention=api.FASTCALL, num_args=2)
        assert api.read_evidence(changes)["complete"]
        project.attach(changes, arg_index=0)
        assert api.ReviewProject.from_dict(project.to_dict()).attachments()[-1]["call_ea"] == CALL
        changes["paths"][0]["fields"][0]["change"] = "invalidated"
        with pytest.raises(ValueError):
            api.read_evidence(changes)
        trial = api.inspect_call(ex, CALL, convention=api.FASTCALL, num_args=2, request=request)
        with pytest.raises(ValueError):
            project.attach(trial, arg_index=1)
        trial["verified"] = True
        with pytest.raises(ValueError):
            api.read_evidence(trial)


def test_wrong_version_and_duplicate_keys(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text('{"type":"CallPaths","type":"CallPaths"}', encoding="utf8")
    with pytest.raises(ValueError, match="duplicate"):
        api.load_evidence(path)
    with pytest.raises(ValueError):
        api.read_evidence({"schema_version": 42})
    data = {}
    data["data"] = data
    with pytest.raises(ValueError):
        api.read_evidence(data)


def test_checksum_and_binding_validation(project):
    doc = project.to_dict()
    with pytest.raises(ValueError, match="checksum"):
        api.ReviewProject.from_dict(dict(doc, evidence={}))
    damaged = deepcopy(doc)
    key = next(iter(damaged["evidence"]))
    record = damaged["evidence"].pop(key)
    record["call_ea"] = "0x16"
    damaged["evidence"][_digest(record)] = record
    del damaged["checksum"]
    with pytest.raises(ValueError, match="call"):
        api.ReviewProject.from_dict(dict(damaged, checksum=_digest(damaged)))
    unsupported = project.to_dict()
    unsupported["session"]["newer_format"] = True
    del unsupported["checksum"]
    with pytest.raises(ValueError, match="lossy"):
        api.ReviewProject.from_dict(dict(unsupported, checksum=_digest(unsupported)))


def test_equivalent_reordered_packet_does_not_count_twice(project):
    project.session.annotate(*POSITION, decision="confirmed")
    project.session.annotate(RECEIVER, CALL, 1, decision="rejected")
    data = project.opinions("reviewer")
    first = project.merge(data)
    data["items"].reverse()
    assert project.preview_merge(data)["duplicate"]
    assert project.merge(data) == first
    assert len(project.reviews()) == 1


@pytest.mark.parametrize("language", ["zh-CN", "en"])
def test_script_free_drill_down_in_readonly_html(tmp_path, project, language):
    from idanalysister.cli import main

    path = tmp_path / "review.html"
    project.session.annotate(*POSITION, comment="<script>bad()</script>")
    project.archive("<img>", sample())
    archive = api.ReviewProject.from_dict(project.to_dict())
    archive.export_html(path, language=language)
    text = path.read_text("utf-8")
    assert "<script" not in text and "<img>" not in text and "&lt;script&gt;" in text
    assert "JointCall" in text and "0x101a" in text and "73756e6c69676874" in text
    assert ("各字段变化" in text or "字节范围与写入来源" in text) == (language == "zh-CN")
    assert text.count("<details>") == text.count("</details>")
    with pytest.raises(ValueError):
        archive.export_html(path, language="unsupported")
    assert text == path.read_text("utf-8")
    project.save(tmp_path / "case.json")
    second = tmp_path / "cli.html"
    options = ["html", str(tmp_path / "case.json"), "--language", language, "-o", str(second)]
    assert main(options) == 0
    assert second.read_text("utf-8") == text
    assert main(options) == 2
    assert main([*options[:-1], str(tmp_path / "unexpected.json")]) == 2


def test_two_reviewers_retain_disagreement_and_undo(project, tmp_path):
    second = sample()
    second.session.annotate(*POSITION, decision="rejected", comment="look again")
    second.session.annotate(RECEIVER, CALL, 1, comment="not included")
    packet = second.opinions("second", [POSITION])
    assert "not included" not in json.dumps(packet)
    project.session.annotate(*POSITION, decision="confirmed", comment="original")
    assert project.preview_merge(packet)["rows"][0]["conflict"]
    assert not project.reviews()
    identity = project.merge(packet)
    assert project.merge(packet) == identity
    packet["items"].clear()
    assert len(project.reviews()) == project.overview()["conflicts"] == 1
    assert project.session.note(*POSITION).comment == "original"
    project.session.set_build(api.BuildIdentity("module", "v1", 0))
    path = tmp_path / "case.json"
    project.save(path)
    reopened = api.ReviewProject.open(path, database_id=project.session.database_id, revision_id="r1")
    assert reopened.reviews()[0]["unbound"]
    assert reopened.reviews()[0]["rows"][0]["incoming"]["comment"] == "look again"
    reopened.undo_merge(identity)
    assert not reopened.reviews() and reopened.overview()["conflicts"] == 0


def test_stale_opinion_requires_separate_build_review(project):
    project.session.annotate(*POSITION, decision="confirmed")
    packet = project.opinions("reviewer")
    for invalid in (dict(packet, items=[]), dict(packet, items=packet["items"] * 2), dict(packet, database_id="x"),
                    dict(packet, reviewer=" "), dict(packet, items=[{}]), dict(packet, schema_version=True)):
        with pytest.raises(ValueError):
            project.merge(invalid)
    project.session.record(project.session.current.report, revision_id="r2")
    with pytest.raises(ValueError, match="revision"):
        project.merge(packet)
    assert not project.reviews()
    assert not project.attachments(1) and len(project.attachments(0)) == 5
    assert project.overview()["needs_review"] == 1


def test_reference_build_excludes_nested_projects_and_redaction_is_counts_only(project):
    project.session.set_build(api.BuildIdentity("module", "second", 0))
    old = sample()
    old.session.set_build(api.BuildIdentity("module", "first", 0))
    project.extras["private"] = "do not share"
    project.archive("prior", old)
    with pytest.raises(ValueError):
        project.archive("prior", old)
    clone = api.ReviewProject.from_dict(project.to_dict())
    assert clone.reference("prior").session.readonly
    assert clone.references == ("prior",)
    assert clone.overview()["builds"] == 2
    assert clone.redacted()["evidence"]["JointCall"] == 1
    for text in ("private", "module", "prior", "0x", "blue", "do not share", "first", "r1"):
        assert text not in json.dumps(clone.redacted())


def test_preflight_preserves_frozen_v2_data():
    data = json.loads((Path(__file__).parents[1] / "contracts/report-v2.json").read_bytes())
    frozen = deepcopy(data)
    for kind in ("report", "session"):
        project = api.migrate_project(data[kind])
        roundtripped = api.ReviewProject.from_dict(project.to_dict())
        assert roundtripped.session.current.report.to_dict() == frozen["report"]
    assert data == frozen and project.session.readonly
    assert api.migrate_project(project.to_dict()).to_dict() == project.to_dict()
    with pytest.raises(ValueError):
        api.migrate_project(dict(data["session"], unknown="unsupported field"))


def test_unsupported_extras_cannot_replace_existing_project(project, tmp_path):
    path = tmp_path / "project.json"
    project.save(path)
    saved = path.read_bytes()
    project.extras["processor"] = lambda: None
    with pytest.raises(ValueError):
        project.save(path)
    assert path.read_bytes() == saved


def test_full_offline_project_example(tmp_path):
    from examples.project_offline import run

    folder = tmp_path / "demo"
    run(folder)
    before = api.ReviewProject.open(folder / "case.json")
    after = api.ReviewProject.open(folder / "revised.json")
    archived = after.reference("previous")
    assert before.to_dict() == archived.to_dict()
    assert after.overview()["builds"] == 2
    assert json.loads((folder / "counts.json").read_bytes())["counts"]["conflicts"] == 1
    assert not after.session.compare_build(archived.session).matches
    with pytest.raises(FileExistsError):
        run(folder)
