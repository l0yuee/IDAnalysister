"""Real IDB edits, batch selection, and native form compilation without a GUI."""

import csv
import json
import runpy
from pathlib import Path

import pytest

from idanalysister import CDECL, ArgTypeSpec, BatchTarget, Concrete, ParamExtractor, load_report, read_report

from .conftest import function_ea, open_fixture

pytestmark = pytest.mark.requires_ida


@pytest.fixture
def database():
    with open_fixture("probe"):
        with ParamExtractor() as ex:
            yield ex, function_ea("target_func"), function_ea("caller_push_seq")


def test_multi_target_snapshot_and_export(database, tmp_path):
    ex, target, caller = database
    result = ex.extract_batch(
        [BatchTarget(target, CDECL, 2, {0: ArgTypeSpec.integer(0)}), BatchTarget(caller, CDECL, 0)],
        trace=True,
    )
    assert result.complete and result.call_count > 2
    assert tuple(r.func_ea for r in result.reports) == (target, caller)
    assert result.reports[1].statistics().empty > 0
    selected = result.filter(caller_ea=caller, type_name="integer", kind="concrete")
    (site,) = selected.call_sites
    assert site.argument(0).raw_value == Concrete(0x1234)
    assert site.argument(0).evidence
    assert selected.group_by_caller() == {caller: (site,)}
    selected.export_json(tmp_path / "out.json")
    selected.export_csv(tmp_path / "out.csv")
    selected.export_html(tmp_path / "out.html")
    assert json.loads((tmp_path / "out.json").read_bytes()) == selected.to_dict()
    loaded = load_report(tmp_path / "out.json")
    assert loaded.to_dict() == selected.to_dict()
    assert not selected.diff_evidence(loaded).changed
    assert read_report(result.to_dict()).to_dict() == result.to_dict()
    with (tmp_path / "out.csv").open(encoding="utf-8-sig", newline="") as csvfile:
        rows = list(csv.DictReader(csvfile))
    assert [r["caller_ea"] for r in rows if r["record"] == "argument"] == [hex(caller)] * 2
    assert hex(site.call_ea) in (tmp_path / "out.html").read_text(encoding="utf-8")


def test_patch_inside_instruction_rebuilds_cached_results(database):
    import ida_bytes

    ex, target, caller = database
    before = ex.extract_calls(target, CDECL, 1).filter(caller_ea=caller)
    (site,) = before.call_sites
    generation = ex.cache.generation
    # push imm32 is five bytes immediately before the call.
    assert ida_bytes.get_byte(site.call_ea - 5) == 0x68
    assert ida_bytes.patch_byte(site.call_ea - 4, 0x56)
    after = ex.extract_calls(target, CDECL, 1).filter(caller_ea=caller)
    assert ex.cache.generation > generation
    assert before.unique_values(0) == (Concrete(0x1234),)
    assert after.unique_values(0) == (Concrete(0x1256),)
    assert before.diff(after).changed == ((site, after.call_sites[0]),)


def test_manual_cref_refreshes_an_empty_xref_cache(database):
    import ida_xref

    ex, target, caller = database
    other = function_ea("caller_neg_disp")
    (site,) = ex.extract_calls(target, CDECL, 1).filter(caller_ea=caller).call_sites
    refs = ex.cache.code_refs_to(other)
    assert site.call_ea not in refs
    assert ida_xref.add_cref(site.call_ea, other, ida_xref.fl_CN | ida_xref.XREF_USER)
    ex.entry_layout(target, CDECL, 1)
    assert site.call_ea in ex.cache.code_refs_to(other)
    assert not ex.extract_calls(other, CDECL, 1).filter(caller_ea=caller).call_sites
    ida_xref.del_cref(site.call_ea, other, False)
    ex.entry_layout(target, CDECL, 1)
    assert ex.cache.code_refs_to(other) == refs


def test_batch_detects_idb_change_between_timer_ticks(database):
    import ida_bytes

    ex, target, caller = database
    job = ex.start_batch([target, caller], CDECL, 1)
    assert job.step() and job.step()
    assert ida_bytes.patch_byte(caller + 1, ida_bytes.get_byte(caller + 1) ^ 1)
    assert not job.step()
    report = job.result()
    assert report.cancelled and not report.complete
    assert report.call_count == 1 and report.reports[0].cancelled
    assert report.failures[0].func_ea == target


def test_caller_rename_invalidates_display_snapshot(database):
    import ida_name

    ex, target, caller = database
    initial = ex._sync_database()
    assert ida_name.set_name(caller, "renamed_fixture_caller")
    assert ex._sync_database() != initial
    assert ex.extract_calls(target, CDECL, 1).filter(caller_ea=caller).call_count == 1


def test_plugin_entry_and_native_form_compilation(database, monkeypatch):
    import ida_idaapi
    import ida_kernwin

    from idanalysister.ui import dialogs

    path = Path(__file__).resolve().parents[2] / "plugins" / "idanalysister_plugin.py"
    instance = runpy.run_path(str(path))["PLUGIN_ENTRY"]()
    assert isinstance(instance, ida_idaapi.plugin_t)
    # Let IDA compile each real form. Stop before the modal UI call.
    opened = []
    monkeypatch.setattr(ida_kernwin.Form, "Execute", lambda form: opened.append(form) or 0)
    for mode in ("call", "function", "batch", "track", "summary", "origin", "return"):
        assert dialogs.settings(mode, {}) is None
    assert dialogs.filters({}) is None
    assert dialogs.signature({}) is None
    assert dialogs.annotation(None) is None
    assert dialogs.memory_range() is None
    assert dialogs.changes() is None
    assert dialogs.build_settings({}) is None
    assert dialogs.periodic() is None
    assert dialogs.reviews() is None
    assert dialogs.tools({"Show notes": "notes"}) is None
    assert dialogs.trial({}) is None
    assert dialogs.memory_summary({}) is None
    assert dialogs.pair({}, "manual") is None
    assert dialogs.label("Reviewer alias") is None
    assert dialogs.memory_range("changes") is None
    assert dialogs.memory_range("joint") is None
    assert len(opened) == 22


def test_real_chooser_rows_commands_and_form_defaults(database, monkeypatch):
    from types import SimpleNamespace

    import ida_kernwin

    from idanalysister.ui import dialogs, models, plugin

    ex, target, caller = database
    # Test the control values as returned by IDA after accepting the form,
    # without displaying dialogs or registering any persistent actions.
    monkeypatch.setattr(ida_kernwin.Form, "Execute", lambda form: 1)
    defaults = {"abi": "cdecl", "count": "2", "types": "0:int", "addresses": hex(target), "engine": "compare"}
    defaults.update(progress="Save", returns="On", analysis="strict", preview="Preview only")
    assert dialogs.settings("batch", defaults) == defaults
    abi = {"abi": "cdecl", "count": "2"}
    origin = {**abi, "depth": "4", "chain": hex(caller)}
    for mode, fields in (("summary", abi), ("return", origin), ("origin", dict(origin, index="1"))):
        assert dialogs.settings(mode, fields) == fields
    _, options = dialogs.filters({"caller_ea": hex(caller)})
    assert options == {"caller_ea": caller, "raw": False}
    _, options2 = dialogs.filters({"func_ea": hex(target), "evidence_level": "PROVEN", "raw": "Raw"})
    assert options2 == {"func_ea": target, "evidence_level": "PROVEN", "raw": True}
    report = ex.extract_calls(target, CDECL, 2, trace=True).filter(**options)
    owner = SimpleNamespace(task=None, extractor=ex, names={}, session=object(), book=None, restore_position=None)
    table = plugin._Results(owner, plugin._RESULTS, models.SiteRows(report))
    table.revision = ex._sync_database()
    assert set(table.commands.values()) == {
        "overview", "review", "inspect", "evidence", "branches", "row_origin", "preview", "filter",
        "conflicts", "unknowns", "clear", "statistics", "again", "export", "single", "export_one",
        "memory", "decision", "notes", "preset", "paths", "compare_previous", "changed", "back", "history",
        "save_session", "share", "capture_build", "compare_build",
        "project", "save_project", "next_pending", "tools", "joint", "changes",
    }
    assert table.OnGetSize() == 2
    cells = table.OnGetLine(0)
    assert len(cells) == 7 and "caller_push_seq" in cells[1] and "0x1234" in cells[5]
    assert table.OnRefresh(0)[-1] == 0
    for title, rows in (
        (plugin._OVERVIEW, models.OverviewRows(report)),
        (plugin._REVIEW, models.ReviewRows(report)),
        (plugin._INSPECT, models.SiteRows(report)),
    ):
        view = plugin._Results(owner, title, rows)
        view.revision = table.revision
        assert view.OnGetSize() >= 1
        assert len(view.OnGetLine(0)) == len(plugin._columns(title))
        assert "caller_push_seq" in view.OnGetLine(0)[1]
        assert "export_one" in view.commands.values()
        owner.session = object()
        assert "caller_push_seq" not in view.OnGetLine(0)[1]
    plugin._check_destination(Path("report.html"))
