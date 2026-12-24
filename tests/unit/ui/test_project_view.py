"""Exercise the v3 project commands through the same callbacks as the native plugin."""
from __future__ import annotations

import json
from dataclasses import replace

import pytest

from idanalysister import BuildIdentity, ParamExtractor, ReviewSession
from idanalysister.project import ReviewProject
from idanalysister.ui import project_view as views
from tests.unit.ui import test_plugin as harness

app, runtime = harness.app, harness.runtime


def _tool(ui, table, task, *fields):
    ui.Form.pending.extend([{"action": task}, *fields])
    table.command("Analysis and review tools…")


@pytest.mark.parametrize("mode", ["balanced", "strict", "exploratory"])
def test_script_target_parity_and_preview(runtime, app, mode):
    module, ui = runtime
    app.extractor = module.ParamExtractor()
    port = app.extractor.port
    port.address_of_name = lambda name: {"Target": 0x2000, "Face": 0x1100}.get(name)
    settings = dict(abi="cdecl", count="1", analysis=mode, addresses="Target,2000,name:Face")
    ui.Form.pending.append(dict(settings, preview="Preview only"))
    app.dispatch("batch", 0)
    assert not app.task and app.book is None
    assert [r.kind for r in app.tables[views.TARGETS].rows] == ["resolved", "duplicate", "resolved"]
    ui.Form.pending.append(settings)
    app.dispatch("batch", 0)
    assert app.task.tick() < 0
    with ParamExtractor(port, analysis_mode=mode) as ex:
        result = ex.extract_batch([0x2000, 0x1100], "cdecl", 1, trace=True)
        assert app.current.to_dict() == result.to_dict()
    ui.warning.assert_not_called()
    ui.Form.pending.append(dict(settings, addresses="Target,Face"))
    app.dispatch("batch", 0)
    assert app.task is None and "ambiguous" in ui.warning.call_args.args[0]


def test_queue_finish_filter_reopen_and_undo(runtime, app):
    module, ui = runtime
    table = harness._callers(runtime, app, abi="fastcall")
    table.command("Review arguments")
    assert app.tables[module._REVIEW].OnGetSize() == 2
    ui.Form.pending.append(dict(decision="confirmed", comment="private", tags="tag"))
    app.tables[module._REVIEW].command("Review decision…")
    assert app.tables[module._REVIEW].OnGetSize() == 1
    assert app.tables[module._REVIEW].OnGetLine(0)[0] == "0x1105"
    _tool(ui, table, "Filter by decision and tag", dict(status="confirmed", tag="tag"))
    assert app.tables[module._REVIEW].OnGetLine(0)[0] == "0x1005"
    _tool(ui, table, "Decision history")
    assert "private" in app.tables[module._DETAILS].OnGetLine(0)[2]
    _tool(ui, table, "Undo last decision")
    assert not app.book.notes and len(app.book.note_history) == 2
    assert app.tables[module._REVIEW].OnGetSize() == 2
    table.command("Next pending review")
    assert app.tables[module._REVIEW].OnGetSize() == 1
    _tool(ui, table, "Shared diagnostics")
    app.tables[views.CAUSES].OnSelectLine(0)
    assert app.tables[module._REVIEW].OnGetSize() > 0
    ui.warning.assert_not_called()


def test_helper_preview_requires_an_explicit_commit_and_restores_without_editing_idb(runtime, app):
    _, ui = runtime
    table = harness._callers(runtime, app)
    primary = app.current
    trial = dict(helper="2000", abi="cdecl", count="1", width="4")
    _tool(ui, table, "Try helper signature", trial)
    assert app.current is primary and not app.book.presets
    app.tables[views.PRESETS].command("Discard preview")
    assert not app.book.presets
    _tool(ui, table, "Try helper signature", trial)
    app.tables[views.PRESETS].command("Apply previewed preset")
    assert app.book.presets[0].return_size == 4 and app.current is primary
    _tool(ui, table, "Undo last signature preset")
    assert not app.book.presets and app.current is primary
    ui.warning.assert_not_called()


def test_memory_summary_preview_requires_opt_in_and_shows_changes(runtime, app):
    module, ui = runtime
    app.extractor = module.ParamExtractor()
    app.extractor.port.set_memory(10, b"test")
    table = harness._callers(runtime, app)
    effect = {"kind": "write", "argument": 0, "size": 4, "data": b"demo".hex()}
    _tool(ui, table, "Preview memory summary",
          dict(summary="Custom effects", abi="cdecl", count="1", effects=json.dumps([effect])))
    assert not app.book.memory_presets
    app.tables[views.PRESETS].command("Apply previewed preset")
    assert app.book.memory_presets[0x2000].effects[0].data == b"demo"
    ui.Form.pending.append(dict(size="4", timing="After"))
    table.command("Inspect pointer memory…")
    assert not app.tables[module._MEMORY].snapshot.raw_value.is_known
    request = dict(size="4", timing="After", contracts="Use declared effects")
    ui.Form.pending.append(request)
    table.command("Inspect pointer memory…")
    assert app.tables[module._MEMORY].snapshot.raw_value.value == b"demo"
    ui.Form.pending.append(dict(request, before="1000"))
    table.command("Compare pointer memory…")
    report = app.tables[views.CHANGES].snapshot.document
    assert report["paths"][0]["fields"][0]["change"] == "changed"
    assert app.project.attachments()[-1]["document"] == report
    ui.warning.assert_not_called()


def test_project_roundtrip_open_snapshot_and_redacted_counts(runtime, app, tmp_path):
    module, ui = runtime
    module.ida_loader.get_path.return_value = str(tmp_path / "private.i64")
    app.extractor = module.ParamExtractor()
    app.extractor.port.set_memory(10, b"test")
    table = harness._callers(runtime, app)
    table.command("Show argument combinations")
    ui.Form.pending.append(dict(size="4", object="u32"))
    table.command("Inspect pointer memory…")
    ui.Form.pending.append(dict(size="4"))
    table.command("Inspect joint call…")
    app.dispatch("discover", 0x1000)
    _tool(ui, table, "Inspect joint call without memory")
    ui.warning.assert_not_called()
    assert len(app.project.attachments()) == 5
    ui.Form.pending.append(dict(decision="confirmed", comment="private"))
    table.command("Review decision…")
    path = tmp_path / "case.json"
    ui.ask_file.return_value = str(path)
    table.command("Save review project…")
    old = app.project.to_dict()
    assert json.loads(path.read_text("utf-8")) == old
    app.dispatch("open_session", 0)
    assert app.project.to_dict() == old
    chooser = app.tables[views.PROJECT]
    for kind in ("CallPaths", "JointCall", "MemoryReport", "DiscoveryReport"):
        chooser.OnSelectLine(next(i for i, row in enumerate(chooser.rows) if row.kind == kind))
        assert app.tables[module._DETAILS].rows[0].kind == kind
    chooser.OnSelectLine(next(i for i, row in enumerate(chooser.rows) if row.kind == "Call"))
    assert app.tables[module._INSPECT].OnGetSize() == 1
    chooser.command("Preview project counts")
    ui.ask_file.return_value = str(tmp_path / "counts.json")
    app.tables[views.COUNTS].command("Save these counts…")
    text = (tmp_path / "counts.json").read_text("utf-8")
    assert "0x2000" not in text and "private" not in text
    assert json.loads(text)["evidence"]["JointCall"] == 2
    ui.ask_file.return_value = str(path)
    module.ida_loader.get_path.return_value = str(tmp_path / "different.i64")
    app.dispatch("open_session", 0)
    assert app.book.readonly
    chooser = app.tables[views.PROJECT]
    chooser.OnSelectLine(next(i for i, row in enumerate(chooser.rows) if row.kind == "CallPaths"))
    ui.warning.assert_not_called()
    app.tables[module._DETAILS].OnSelectLine(1)
    ui.jumpto.assert_not_called()


def test_opinions_preview_merge_dedup_and_undo(runtime, app, tmp_path):
    _, ui = runtime
    table = harness._callers(runtime, app)
    path = tmp_path / "votes.json"
    ui.ask_file.return_value = str(path)
    ui.Form.pending.append(dict(decision="confirmed", comment="A"))
    table.command("Review decision…")
    _tool(ui, table, "Export decisions in this selection", dict(label="reviewer 1"))
    ui.Form.pending.append(dict(decision="rejected", comment="B"))
    table.command("Review decision…")
    for _ in range(2):
        _tool(ui, table, "Preview independent decisions")
        assert app.tables[views.OPINIONS].rows[1].kind == "Conflict"
        app.tables[views.OPINIONS].command("Keep both opinions")
    assert app.project.overview()["conflicts"] == 1
    assert len(app.project.reviews()) == 1 and app.book.notes[0].comment == "B"
    _tool(ui, table, "Undo last opinion import")
    assert not app.project.reviews()
    ui.warning.assert_not_called()


def _compare(ui, table, app, tmp_path):
    ui.Form.pending.append(dict(module="test", identifier="new", base="1000", symbols="Include"))
    table.command("Capture build context…")
    old = ReviewSession("old-db", architecture="x86")
    old.record(replace(app.current.reports[0],
                       call_sites=tuple(replace(s, call_ea=s.call_ea + 0x8000) for s in app.current.call_sites)))
    old.annotate(0x2000, 0x9005, 0, decision="confirmed", comment="prior note")
    old.set_build(BuildIdentity("test", "old", 0x1000),
                  {(a, b+0x8000): replace(fp, caller="different") for (a, b), fp in app.book.current.fingerprints})
    old_path = tmp_path / "old.json"
    ReviewProject(old).save(old_path)
    ui.ask_file.return_value = str(old_path)
    table.command("Compare saved build…")
    return old_path


def test_defer_and_resume_archive_and_conflict_preview(runtime, app, tmp_path):
    module, ui = runtime
    table = harness._callers(runtime, app)
    ui.Form.pending.append(dict(decision="rejected", comment="new note"))
    table.command("Review decision…")
    old = _compare(ui, table, app, tmp_path)
    chooser = app.tables[module._BUILDS]
    assert "oppose caller" in chooser.rows[1].text
    chooser.command("Compare pair evidence", 1)
    assert any(r.kind == "oppose" for r in app.tables[module._DETAILS].rows)
    chooser.command("Defer this match", 1)
    ui.ask_file.return_value = str(tmp_path / "decisions.json")
    chooser.command("Save matching progress…")
    assert chooser.snapshot.diff.deferred
    chooser.Close()
    ui.ask_file.return_value = str(old)
    table.command("Compare saved build…")
    chooser = app.tables[module._BUILDS]
    ui.ask_file.return_value = str(tmp_path / "decisions.json")
    chooser.command("Resume matching progress…")
    assert len(chooser.snapshot.diff.deferred) == 1
    ui.Form.pending.append(dict(label="archive"))
    chooser.command("Archive build and decisions in project…")
    chooser.Close()
    _tool(ui, table, "Compare an archived build", dict(action="archive"))
    chooser = app.tables[module._BUILDS]
    assert len(chooser.snapshot.diff.deferred) == 1
    chooser.command("Undo last match decision")
    ui.Form.pending.append(dict(old_target="2000", new_target="2000", old_call="9005", new_call="1005"))
    chooser.command("Confirm an independently verified pair…")
    chooser.command("Transfer matched notes and close")
    assert app.tables[module._DETAILS].rows[0].kind == "conflict"
    assert app.book.notes[0].comment == "new note"
    ui.Form.pending.append(dict(old_target="2000", new_target="2000", new_call="1105"))
    chooser.command("Mark verified addition…")
    ui.Form.pending.append(dict(old_target="2000", new_target="2000", old_call="9105"))
    chooser.command("Mark verified removal…")
    assert len(chooser.snapshot.diff.added) == len(chooser.snapshot.diff.removed) == 1
    ui.warning.assert_not_called()


def test_periodic_checkpoint_reopens_from_the_same_ui_profile(runtime, app, tmp_path):
    module, ui = runtime
    path = tmp_path / "periodic.json"
    module.ida_loader.get_path.return_value = str(tmp_path / "local.i64")
    ui.ask_file.return_value = str(path)
    options = dict(addresses="2000", abi="cdecl", count="1", progress="Periodic updates")
    for expected in (0, 2):
        ui.Form.pending.extend([options, dict(every="1", chunk="1")])
        app.dispatch("batch", 0)
        job = app.task.job
        while app.task:
            app.task.tick()
        assert job.reused_sites == expected
        assert app.current.complete and path.is_file()
        assert str(tmp_path).encode() not in path.read_bytes()
    ui.warning.assert_not_called()


def test_project_navigates_beyond_filter_without_corrupting_the_saved_selection(runtime, app):
    module, ui = runtime
    table = harness._callers(runtime, app)
    ui.Form.pending.append(dict(caller_ea="1000"))
    table.command("Filter calls…")
    table.command("Project overview")
    overview = app.tables[views.PROJECT]
    i = next(i for i, row in enumerate(overview.rows) if row.kind == "Call" and row.payload[1] == 0x1105)
    overview.OnSelectLine(i)
    app.tables[module._INSPECT].command("Evidence and alternatives")
    assert app.current.call_count == 1 and module._DETAILS in app.tables
    assert app.book.current.filters["caller_ea"] == "1000"
    assert app.book.current.selection.call_sites[0].call_ea == 0x1005
    ui.warning.assert_not_called()


def test_periodic_cancel_during_database_change_does_not_tear_down_hooks_twice(runtime, app, tmp_path):
    _, ui = runtime
    ui.ask_file.return_value = str(tmp_path / "index.json")
    options = dict(addresses="2000", abi="cdecl", count="1", progress="Periodic updates")
    ui.Form.pending.extend([options, dict(every="10", chunk="1")])
    app.dispatch("batch", 0)
    assert app.task.job.step_many(2)
    app.extractor.port.set_memory(0x8000, b"modified")
    app.hooks.database_closed()
    assert not app.tables and not app.task and not app.extractor
    assert not (tmp_path / "index.json").exists()
    ui.hide_wait_box.assert_called_once()


@pytest.mark.parametrize("options", [
    dict(size="", length=""),
    dict(size="1", length="1"),
    dict(size="", length="0"),
    dict(size="1", object="Named", typename=""),
])
def test_bad_memory_settings_do_not_leave_attachments(runtime, app, options):
    _, ui = runtime
    table = harness._callers(runtime, app)
    ui.Form.pending.append(options)
    table.command("Inspect pointer memory…")
    ui.warning.assert_called_once()
    assert not app.project.attachments()


def test_selection_for_project_changes_and_named_fields(runtime, app):
    from idanalysister import DataType

    module, ui = runtime
    app.extractor = module.ParamExtractor()
    app.extractor.port.set_memory(10, b"test")
    app.extractor.port.set_named_type("Header", DataType.struct({"id": (0, DataType.integer(2))}))
    table = harness._callers(runtime, app)
    ui.Form.pending.append(dict(size="4", before="1000", object="Named", typename="Header"))
    table.command("Compare pointer memory…")
    assert any(row.kind == "id" for row in app.tables[views.CHANGES].rows)
    table.command("Project overview")
    chooser = app.tables[views.PROJECT]
    chooser.OnSelectLine(next(i for i, row in enumerate(chooser.rows) if row.kind == "MemoryChanges"))
    assert any(row.kind == "id" for row in app.tables[module._DETAILS].rows)
    ui.Form.pending.append(dict(abi="cdecl", count="1", types="0:hex"))
    table.command("Analyze this call…")
    table.command("Project overview")
    chooser = app.tables[views.PROJECT]
    chooser.OnSelectLine(next(i for i, row in enumerate(chooser.rows) if row.kind == "Not covered"))
    assert app.tables[module._DETAILS].rows[0].ea is None
    chooser.OnSelectLine(next(i for i, row in enumerate(chooser.rows) if row.kind == "Snapshot 1"))
    assert app.book.cursor == 0 and app.current.call_count == 2
    ui.warning.assert_not_called()


@pytest.mark.parametrize("missing", ["{", "[]", '[{"kind":"out","argument":0}]'])
def test_invalid_custom_contracts_remain_unpublished(runtime, app, missing):
    _, ui = runtime
    table = harness._callers(runtime, app)
    _tool(ui, table, "Preview memory summary", dict(summary="Custom effects", effects=missing))
    ui.warning.assert_called_once()
    assert views.PRESETS not in app.tables and not app.book.memory_presets


def test_invalid_target_and_periodic_cancel_preserve_the_report(runtime, app, tmp_path):
    _, ui = runtime
    harness._callers(runtime, app)
    old = app.current
    ui.Form.pending.append(dict(abi="cdecl", count="1", target="2000,2000"))
    app.dispatch("call", 0x1005)
    assert app.current is old and "exactly one" in ui.warning.call_args.args[0]
    settings = dict(abi="cdecl", count="1", addresses="2000", progress="Periodic updates")
    ui.Form.pending.extend([settings, None, settings, {}, settings, {}])
    ui.ask_file.side_effect = [None, str(tmp_path / "invalid.ext")]
    for _ in range(3):
        app.dispatch("batch", 0)
        assert app.current is old and not app.task
    assert ".json" in ui.warning.call_args.args[0]
    assert ui.warning.call_count == 2


@pytest.mark.parametrize("returns", ["On", "Off"])
def test_new_target_preset_cannot_change_the_current_joint_layout(runtime, app, returns):
    module, ui = runtime
    app.extractor = module.ParamExtractor()
    app.extractor.port.set_default_convention("cdecl")
    table = harness._callers(runtime, app, abi="Auto", returns=returns)
    ui.Form.pending.append(dict(abi="fastcall", count="1"))
    table.command("Save target signature…")
    original = app.extractor.return_policy
    _tool(ui, table, "Inspect joint call without memory")
    assert app.extractor.return_policy is original
    ui.warning.assert_not_called()
    path, = app.tables[views.JOINT].snapshot.document["paths"]
    assert path["values"][0]["value"] == 10
    assert "platform_convention" in path["assumptions"]
    assert not app.project.attachments()[-1]["context"]["settings"]["signatures"]
