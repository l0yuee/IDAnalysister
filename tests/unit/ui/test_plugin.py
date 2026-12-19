"""Exercise the real plugin callbacks without opening or depending on a GUI."""

from __future__ import annotations

import importlib
import json
import runpy
import sys
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import Mock, patch

import pytest

import idanalysister.ui as package
from idanalysister import ParamExtractor
from idanalysister.adapters.fake_port import FakeIdaPort
from idanalysister.core.ida_types import BasicBlockInfo
from idanalysister.core.insn_model import Instruction, Operand, OperandKind


class Choose:
    NOTHING_CHANGED = 0
    ALL_CHANGED = 1

    def __init__(self, title, cols):
        self.title, self.cols = title, cols
        self.commands_by_name = {}

    def AddCommand(self, caption):
        self.commands_by_name[caption] = len(self.commands_by_name)
        return self.commands_by_name[caption]

    def command(self, caption, n=0):
        self.OnCommand(n, self.commands_by_name[caption])

    def Show(self):
        return 0

    def Close(self):
        self.OnClose()

    def Refresh(self):
        self.OnRefresh(0)

    def adjust_last_item(self, n):
        return [min(n, self.OnGetSize() - 1)]

    def Activate(self):
        pass


@pytest.fixture
def runtime():
    class Form:
        pending = []
        opened = 0

        def __init__(self, layout, fields):
            self.fields = fields
            for key in fields:
                assert "{" + key + "}" in layout

        def __getitem__(self, key):
            return self.fields[key]

        @staticmethod
        def DropdownListControl(items, selval, swidth):
            return NS(value=selval, choices=items)

        @staticmethod
        def StringInput(value, swidth):
            return NS(value=value, choices=())

        def Compile(self):
            Form.opened += 1

        def Execute(self):
            values = self.pending.pop(0)
            if values is None:
                return 0
            for key, value in values.items():
                control = self.fields[key]
                control.value = control.choices.index(value) if control.choices else value
            return 1

        def Free(self):
            Form.opened -= 1

    class Hooks:
        def hook(self):
            return True

        def unhook(self):
            pass

    ui = NS(
        Choose=Choose,
        Form=Form,
        UI_Hooks=Hooks,
        action_handler_t=object,
        BWN_DISASM=1,
        AST_ENABLE_FOR_WIDGET=2,
        AST_DISABLE_FOR_WIDGET=3,
        get_widget_type=lambda w: w,
        register_action=Mock(return_value=True),
        unregister_action=Mock(),
        action_desc_t=lambda name, title, handler: (name, title, handler),
        attach_action_to_popup=Mock(),
        warning=Mock(),
        info=Mock(),
        msg=Mock(),
        jumpto=Mock(return_value=True),
        ask_file=Mock(),
        show_wait_box=Mock(),
        replace_wait_box=Mock(),
        hide_wait_box=Mock(),
        user_cancelled=Mock(return_value=False),
        register_timer=Mock(return_value=123),
        unregister_timer=Mock(),
        get_screen_ea=lambda: 0x2000,
    )
    modules = {
        "ida_kernwin": ui,
        "ida_idaapi": NS(plugin_t=object, PLUGIN_KEEP=2, PLUGIN_SKIP=0),
        "ida_idp": NS(get_reg_name=lambda reg, size: "ecx"),
        "ida_name": NS(get_ea_name=Mock(return_value="example")),
        "ida_loader": NS(PATH_TYPE_IDB=1, get_path=Mock(return_value="")),
        "ida_nalt": NS(get_input_file_path=Mock(return_value=None)),
    }
    # A combined idalib + unit run may have real modules imported already.
    with patch.dict(sys.modules, modules), patch.dict(vars(package)):
        for name in ("dialogs", "plugin"):
            sys.modules.pop(f"idanalysister.ui.{name}", None)
            vars(package).pop(name, None)
        module = importlib.import_module("idanalysister.ui.plugin")
        port = FakeIdaPort(pointer_size=4)
        for start in (0x1000, 0x1100, 0x2000):
            port.set_function(start, start + 10, (BasicBlockInfo(start, start + 10, (), ()),))
        for start, value in ((0x1000, 10), (0x1100, 11)):
            port.add_instruction(
                Instruction(
                    start,
                    "push",
                    1,
                    5,
                    (Operand(OperandKind.IMMEDIATE, 0, imm_value=value, dtype_size=4),),
                    (False,),
                    (True,),
                )
            )
            port.add_instruction(
                Instruction(
                    start + 5,
                    "call",
                    2,
                    5,
                    (Operand(OperandKind.NEAR, 0, addr=0x2000),),
                    (False,),
                    (True,),
                    is_control_transfer=True,
                )
            )
        module.ParamExtractor = lambda: ParamExtractor(port=port)
        yield module, ui
        assert Form.opened == 0


@pytest.fixture
def app(runtime):
    module, ui = runtime
    entry = Path(__file__).resolve().parents[3] / "plugins" / "idanalysister_plugin.py"
    plugin = runpy.run_path(str(entry))["PLUGIN_ENTRY"]()
    assert plugin.init() == 2
    yield plugin
    plugin.term()
    assert not plugin.tables
    assert not plugin.actions
    assert not plugin.task
    assert not plugin.extractor


def test_popup_only_in_disassembly_and_lifecycle(runtime, app):
    _, ui = runtime
    assert len(app.actions) == 6
    app.hooks.finish_populating_widget_popup(0, "popup")
    ui.attach_action_to_popup.assert_not_called()
    app.hooks.finish_populating_widget_popup(1, "popup")
    assert ui.attach_action_to_popup.call_count == len(app.actions)
    handler = app.actions["idanalysister:call"]
    assert handler.update(NS(widget_type=0)) == ui.AST_DISABLE_FOR_WIDGET
    assert handler.update(NS(widget_type=1)) == ui.AST_ENABLE_FOR_WIDGET
    ui.Form.pending.append(None)
    assert handler.activate(NS(cur_ea=0x1005)) == 1
    assert app.report is None
    app.term()
    assert ui.unregister_action.call_count == 6


def test_registration_collision_does_not_remove_another_plugins_command(runtime):
    module, ui = runtime
    ui.register_action.side_effect = [True, False]
    assert module.AnalysisPlugin().init() == 0
    ui.unregister_action.assert_called_once_with("idanalysister:call")


def test_single_call_then_evidence_navigation_preview_and_abi_rerun(runtime, app):
    module, ui = runtime
    ui.Form.pending.append(dict(abi="cdecl", count="1", types="0:hex"))
    app.actions["idanalysister:call"].activate(NS(cur_ea=0x1005))
    ui.warning.assert_not_called()
    table = app.tables[module._RESULTS]
    row = table.OnGetLine(0)
    assert row[0] == "0x1005" and row[1] == "0x1000 example"
    assert "integer" in row[4] and row[5] == "0xa" and row[6] != row[5]
    table.OnSelectLine(0)
    ui.jumpto.assert_called_once_with(0x1005)
    table.command("Evidence and alternatives")
    evidence = app.tables[module._DETAILS]
    i = next(i for i in range(evidence.OnGetSize()) if evidence.OnGetLine(i)[1] == "definition")
    evidence.OnSelectLine(i)
    ui.jumpto.assert_called_with(0x1000)
    table.command("Branch evidence")
    assert any("No branch events" in row.text for row in evidence.rows)
    table.command("Preview call comment")
    assert evidence.OnGetLine(0)[1] == "Preview only"
    ui.Form.pending.append(dict(abi="fastcall", count="1", types=""))
    table.command("Analyze again…")
    assert module._DETAILS not in app.tables
    assert app.current.call_sites[0].argument(0).type_name is None
    assert app.current.call_sites[0].argument(0).is_known is False
    table.Close()
    app.dispatch("last", 0)
    assert app.tables[module._RESULTS] is not table
    ui.warning.assert_not_called()


def test_stale_navigation_and_late_callback_after_database_close(runtime, app):
    module, ui = runtime
    ui.Form.pending.append(dict(abi="cdecl", count="1"))
    app.dispatch("call", 0x1005)
    table = app.tables[module._RESULTS]
    table.command("Evidence and alternatives")
    evidence = app.tables[module._DETAILS]
    app.extractor.port.set_memory(0x3000, b"new data")
    table.OnSelectLine(0)
    evidence.OnSelectLine(0)
    assert ui.warning.call_count == 2
    app.hooks.database_closed()
    table.OnSelectLine(0)
    table.command("Analyze again…")
    ui.jumpto.assert_not_called()
    assert not app.tables and app.current is None and app.extractor is None


def test_stale_rows_drop_names_and_cannot_reuse_addresses_or_export(runtime, app):
    module, ui = runtime
    ui.Form.pending.append(dict(abi="cdecl", count="1"))
    app.dispatch("call", 0x1005)
    table = app.tables[module._RESULTS]
    assert table.OnGetLine(0)[1:3] == ["0x1000 example", "0x2000 example"]
    module.ida_name.get_ea_name.return_value = "different name"
    assert table.OnGetLine(0)[1] == "0x1000 example"
    app.extractor.port.set_memory(0x3000, b"rebased")
    assert table.OnGetLine(0)[1:3] == ["0x1000", "0x2000"]
    assert module.ida_name.get_ea_name.call_count == 2
    table.command("Analyze again…")
    table.command("Export call results…")
    assert ui.warning.call_count == 2
    assert all("Database changed" in call.args[0] for call in ui.warning.call_args_list)
    ui.ask_file.assert_not_called()
    ui.Form.pending.append(dict(abi="cdecl", count="1"))
    app.dispatch("call", 0x1005)
    assert table.OnGetLine(0)[1] == "0x1000 different name"
    app.hooks.database_closed()
    assert table.OnGetLine(0)[1:3] == ["0x1000", "0x2000"]


@pytest.mark.parametrize("close", [True, False])
def test_export_revalidates_after_path_dialog(runtime, app, tmp_path, close):
    _, ui = runtime
    ui.Form.pending.append(dict(abi="cdecl", count="1"))
    app.dispatch("call", 0x1005)
    path = tmp_path / "old.csv"
    path.write_bytes(b"keep")

    def show_dialog(*_):
        if close:
            app.hooks.database_closed()
        else:
            app.extractor.port.set_memory(0, b"update")
        return str(path)

    ui.ask_file.side_effect = show_dialog
    app.dispatch("export", 0)
    assert path.read_bytes() == b"keep"
    if not close:
        assert "Database changed" in ui.warning.call_args.args[0]


@pytest.mark.parametrize("source", ["database", "input", "input-alias"])
def test_export_never_replaces_active_files(runtime, app, tmp_path, source, monkeypatch):
    module, ui = runtime
    ui.Form.pending.append(dict(abi="cdecl", count="1"))
    app.dispatch("call", 0x1005)
    path = tmp_path / "input.json"
    path.write_bytes(b"protected")
    if source == "database":
        module.ida_loader.get_path.return_value = str(path)
    else:
        module.ida_nalt.get_input_file_path.return_value = str(path)
    output = path
    if source == "input-alias":
        output = tmp_path / "other.csv"
        try:
            output.hardlink_to(path)
        except PermissionError:
            # Restricted Windows app containers disallow creating hard links.
            output.write_bytes(b"protected")
            monkeypatch.setattr(Path, "samefile", lambda a, b: (a, b) == (output.resolve(), path))
    ui.ask_file.return_value = str(output)
    app.dispatch("export", 0)
    assert "Choose a different report file" in ui.warning.call_args.args[0]
    assert output.read_bytes() == path.read_bytes() == b"protected"


@pytest.mark.parametrize("ext", ["json", "csv", "html"])
def test_real_batch_filter_stats_export_matches_and_clear(runtime, app, tmp_path, ext):
    module, ui = runtime
    ui.Form.pending.append(dict(abi="cdecl", count="1", addresses="2000,2100"))
    app.dispatch("batch", 0)
    assert app.task and not app.report
    assert app.task.tick() == -1
    assert app.task is None and app.report.call_count == 2
    ui.hide_wait_box.assert_called_once()
    ui.unregister_timer.assert_not_called()
    table = app.tables[module._RESULTS]
    assert table.OnGetSize() == 2
    ui.Form.pending.append(
        dict(caller_ea="1100", start_ea="1105", end_ea="1106", arg_index="0", kind="concrete")
    )
    table.command("Filter calls…")
    assert table.OnGetSize() == 1 and table.OnGetLine(0)[0] == "0x1105"
    table.command("Statistics")
    assert "1 calls" in ui.info.call_args.args[0]
    path = tmp_path / f"report.{ext}"
    ui.ask_file.return_value = str(path)
    table.command("Export call results…")
    assert path.stat().st_size > 0
    data = path.read_text(encoding="utf-8")
    assert "1105" in data and "1005" not in data
    table.command("Clear filter")
    assert table.OnGetSize() == 2
    ui.warning.assert_not_called()


def test_tick_yields_then_cancel_preserves_finished_call(runtime, app, monkeypatch, tmp_path):
    module, ui = runtime
    ui.Form.pending.append(dict(abi="cdecl", count="1"))
    app.run(0)
    tick = ui.register_timer.call_args.args[1]
    monkeypatch.setattr(module, "monotonic", Mock(side_effect=range(8)))
    assert tick() > 0
    assert tick() > 0
    assert ui.replace_wait_box.call_count == 2
    ui.user_cancelled.return_value = True
    assert tick() == -1
    assert app.current.cancelled and app.current.call_count == 1
    assert "Cancelled" in ui.info.call_args.args[0]
    path = tmp_path / "partial.json"
    ui.ask_file.return_value = str(path)
    app.dispatch("export", 0)
    report = json.loads(path.read_text(encoding="utf-8"))
    assert report["cancelled"] and report["call_count"] == 1
    ui.hide_wait_box.assert_called_once()
    ui.warning.assert_not_called()


def test_database_close_cancels_timer_and_late_callbacks_are_inert(runtime, app):
    _, ui = runtime
    ui.Form.pending.append(dict(abi="cdecl", count="1"))
    app.run(0)
    task = app.task
    app.hooks.database_closed()
    ui.unregister_timer.assert_called_once_with(123)
    ui.hide_wait_box.assert_called_once()
    assert task.job.done and task.tick() == -1
    assert app.current is None and app.task is None


def test_reentrant_close_during_cancel_poll_does_not_publish(runtime, app):
    _, ui = runtime
    ui.Form.pending.append(dict(abi="cdecl", count="1"))
    app.run(0)
    task = app.task

    def close():
        assert task.tick() > 0
        app.hooks.database_closed()
        return False

    ui.user_cancelled.side_effect = close
    assert task.tick() == -1
    assert app.current is None and app.task is None
    ui.hide_wait_box.assert_called_once()
    ui.unregister_timer.assert_not_called()


def test_unexpected_timer_failure_releases_wait_dialog(runtime, app):
    _, ui = runtime
    ui.Form.pending.append(dict(abi="cdecl", count="1"))
    app.run(0)
    task = app.task
    task.job.step = Mock(side_effect=RuntimeError("failed"))
    assert task.tick() == -1
    assert not app.task
    ui.hide_wait_box.assert_called_once()
    assert "failed" in ui.warning.call_args.args[0]


def test_timer_registration_failure_is_recoverable(runtime, app):
    _, ui = runtime
    ui.register_timer.return_value = None
    ui.Form.pending.append(dict(abi="cdecl", count="1"))
    app.run(0)
    assert app.task is None and app.report is None
    ui.hide_wait_box.assert_called_once()
    ui.warning.assert_called_once()


@pytest.mark.parametrize("native_call", ["show_wait_box", "register_timer"])
def test_database_close_during_timer_start_releases_wait_box(runtime, app, native_call):
    _, ui = runtime

    def close(*args):
        app.hooks.database_closed()
        return 123

    getattr(ui, native_call).side_effect = close
    ui.Form.pending.append(dict(abi="cdecl", count="1"))
    app.run(0)
    assert app.task is None and app.extractor is None
    ui.hide_wait_box.assert_called_once()
    if native_call == "show_wait_box":
        ui.register_timer.assert_not_called()
    else:
        ui.unregister_timer.assert_called_once_with(123)


def test_database_changed_after_choosing_targets(runtime, app):
    _, ui = runtime
    ui.Form.pending.append(dict(abi="cdecl", count="1"))
    app.run(0)
    app.extractor.port.set_memory(0x3000, b"changed")
    assert app.task.tick() == -1
    assert app.current is None
    assert "Database changed" in ui.warning.call_args.args[0]
    ui.hide_wait_box.assert_called_once()


def test_bad_extension_and_save_dialog_cancel_do_not_overwrite(runtime, app, tmp_path):
    _, ui = runtime
    ui.Form.pending.append(dict(abi="cdecl", count="1"))
    app.dispatch("call", 0x1005)
    path = tmp_path / "input.sample"
    path.write_bytes(b"example")
    ui.ask_file.side_effect = [str(path), None]
    app.dispatch("export", 0)
    app.dispatch("export", 0)
    ui.warning.assert_called_once()
    assert path.read_bytes() == b"example"


def test_no_match_does_not_change_view(runtime, app):
    module, ui = runtime
    ui.Form.pending.extend([dict(abi="cdecl", count="1"), dict(caller_ea="2000"), None])
    app.dispatch("call", 0x1005)
    report = app.current
    table = app.tables[module._RESULTS]
    table.command("Filter calls…")
    table.command("Filter calls…")
    ui.warning.assert_called_once()
    assert report is app.current and table.OnGetSize() == 1


def test_tracking_to_cursor_and_no_function(runtime, app):
    module, ui = runtime
    app.dispatch("track", 0x4000)
    app.dispatch("track", 0x1001)
    assert ui.warning.call_count == 2
    ui.Form.pending.append(dict(abi="fastcall", count="1"))
    app.dispatch("track", 0x1005)
    rows = app.tables[module._TRACKING]
    assert rows.OnGetLine(0)[0] == "0x1000"
    assert any("ecx" in row.text for row in rows.rows)
    assert ui.warning.call_count == 2


def test_tracking_export_separate_from_call_report(runtime, app, tmp_path):
    module, ui = runtime
    ui.Form.pending.append(dict(abi="fastcall", count="1"))
    app.dispatch("track", 0x1005)
    table = app.tables[module._TRACKING]
    path = tmp_path / "tracking.json"
    ui.ask_file.return_value = str(path)
    table.command("Export tracking JSON…")
    assert json.loads(path.read_text(encoding="utf-8"))["type"] == "ArgumentTrackingResult"
    ui.Form.pending.append(dict(abi="cdecl", count="1"))
    app.dispatch("call", 0x1005)
    calls = tmp_path / "calls.json"
    ui.ask_file.return_value = str(calls)
    app.dispatch("export", 0)
    assert json.loads(calls.read_text(encoding="utf-8"))["type"] == "ExtractionReport"
    assert table is app.tables[module._TRACKING]
    ui.warning.assert_not_called()
    app.extractor.port.set_memory(0, b"rebased")
    table.command("Export tracking JSON…")
    assert "Database changed" in ui.warning.call_args.args[0]
    assert ui.ask_file.call_count == 2


def test_tracking_export_revalidates_path_revision_and_suffix(runtime, app, tmp_path):
    module, ui = runtime
    ui.Form.pending.append(dict(abi="fastcall", count="1"))
    app.dispatch("track", 0x1005)
    table = app.tables[module._TRACKING]
    path = tmp_path / "input.json"
    path.write_bytes(b"preserve")
    module.ida_nalt.get_input_file_path.return_value = str(path)
    ui.ask_file.return_value = str(path)
    table.command("Export tracking JSON…")
    assert "Choose a different report file" in ui.warning.call_args.args[0]
    assert path.read_bytes() == b"preserve"
    ui.ask_file.return_value = str(tmp_path / "wrong.csv")
    table.command("Export tracking JSON…")
    assert "Choose a .json file" in ui.warning.call_args.args[0]

    def change(*args):
        app.extractor.port.set_memory(0x3000, b"changed")
        return str(tmp_path / "tracking.json")

    ui.ask_file.side_effect = change
    table.command("Export tracking JSON…")
    assert "Database changed" in ui.warning.call_args.args[0]
    assert list(tmp_path.iterdir()) == [path]


@pytest.mark.parametrize("data", [dict(abi="cdecl"), dict(count="-1"), dict(count="1", target="zz")])
def test_invalid_input_keeps_existing_report(runtime, app, data):
    _, ui = runtime
    ui.Form.pending.append(dict(abi="cdecl", count="0"))
    app.dispatch("call", 0x1005)
    first = app.current
    assert first.call_count == 1
    ui.Form.pending.append(data)
    app.dispatch("call", 0x1005)
    assert app.current is first
    ui.warning.assert_called_once()
