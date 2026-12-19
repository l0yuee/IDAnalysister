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
from idanalysister import Concrete, DataType, ParamExtractor
from idanalysister.adapters import hexrays_backend
from idanalysister.adapters.fake_port import FakeIdaPort
from idanalysister.core.ida_types import ArgLocation, BasicBlockInfo, FunctionPrototype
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
    # Restore just the UI adapters. Restoring every sys.modules entry can
    # reload lazy locator classes between tests and invalidate their identities.
    with pytest.MonkeyPatch.context() as stubs, patch.dict(vars(package)):
        for name, module in modules.items():
            stubs.setitem(sys.modules, name, module)
        for name in ("dialogs", "plugin"):
            fullname = f"idanalysister.ui.{name}"
            stubs.setitem(sys.modules, fullname, None)
            sys.modules.pop(fullname)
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
    module, ui = runtime
    assert set(app.actions) == {
        f"idanalysister:{key}"
        for key in ("call", "function", "batch", "track", "summary", "origin", "return", "last", "open_session",
                    "discover", "export")
    }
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
    assert ui.unregister_action.call_count == len(module._ACTIONS)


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


def test_compare_form_filter_statistics_and_conflict_evidence(runtime, app, monkeypatch):
    module, ui = runtime
    resolver = Mock(return_value={0: Concrete(10)})
    monkeypatch.setattr(hexrays_backend, "available", lambda: True)
    monkeypatch.setattr(hexrays_backend, "HexraysBackend", lambda: NS(resolve_call_args=resolver))
    app.extractor = module.ParamExtractor()
    app.extractor.port.set_named_type("Item", DataType.struct({"id": (0, DataType.integer(1))}))
    app.extractor.port.set_memory(10, b"\x07\x08")
    ui.Form.pending.append(dict(abi="cdecl", count="1", types="0:named=Item", engine="compare"))
    app.dispatch("function", 0x2000)
    assert app.task.tick() == -1
    ui.warning.assert_not_called()
    table = app.tables[module._RESULTS]
    assert table.OnGetSize() == 2
    agreed = table.OnGetLine(0)
    assert agreed[4:6] == ["arg0 (named) · agreement", "0xa"]
    assert json.loads(agreed[6]) == {"kind": "struct", "items": {"id": 7}}
    table.command("Statistics")
    assert "Comparison · agreement · 1" in ui.info.call_args.args[0]
    assert "Comparison · conflict · 1" in ui.info.call_args.args[0]
    ui.Form.pending.append(dict(comparison="conflict", reason="ENGINE_CONFLICT", type_name="named"))
    table.command("Filter calls…")
    assert table.OnGetSize() == 1
    conflict = table.OnGetLine(0)
    assert conflict[0] == "0x1105" and conflict[4] == "arg0 (named) · conflict"
    assert conflict[5] == conflict[6] and "ENGINE_CONFLICT" in conflict[5]
    table.command("Evidence and alternatives")
    details = app.tables[module._DETAILS]
    evidence = [details.OnGetLine(n) for n in range(details.OnGetSize())]
    assert ["0x1105", "Comparison", "conflict"] in evidence
    assert ["0x1105", "Instructions", "0xb"] in evidence
    assert ["0x1105", "Hex-Rays", "0xa"] in evidence
    table.command("Statistics")
    assert "Comparison · conflict · 1" in ui.info.call_args.args[0]
    assert "agreement" not in ui.info.call_args.args[0]
    ui.Form.pending.append(dict(comparison="agreement", reason="Any"))
    table.command("Filter calls…")
    assert table.OnGetSize() == 1 and table.OnGetLine(0) == agreed
    table.command("Clear filter")
    assert table.OnGetSize() == 2
    assert resolver.call_count == 2
    ui.warning.assert_not_called()


def test_compare_single_call_without_hexrays_and_change_engine_on_rerun(runtime, app, monkeypatch):
    module, ui = runtime
    monkeypatch.setattr(hexrays_backend, "available", lambda: False)
    ui.Form.pending.extend([dict(abi="cdecl", count="1", types="0:u8", engine="compare"), dict(engine="raw")])
    app.dispatch("call", 0x1005)
    table = app.tables[module._RESULTS]
    assert table.OnGetLine(0)[4:] == ["arg0 (integer) · raw_only", "0xa", "0xa"]
    table.command("Evidence and alternatives")
    evidence = app.tables[module._DETAILS]
    assert any(row.kind == "Hex-Rays" and "unavailable" in row.text for row in evidence.rows)
    table.command("Analyze again…")
    assert table.OnGetLine(0)[4:] == ["arg0 (integer)", "0xa", "0xa"]
    assert app.current.call_sites[0].argument(0).comparison is None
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


@pytest.mark.parametrize(
    "data",
    [
        dict(abi="cdecl"),
        dict(count="-1"),
        dict(count="1", target="zz"),
        dict(count="1", types="0:buffer@1"),
        dict(count="1", types="0:named="),
    ],
)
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


@pytest.fixture
def forwarding(runtime, app):
    """Both caller fixtures reach a typed cdecl thunk, then a scalar identity."""
    module, _ = runtime
    app.extractor = module.ParamExtractor()
    port = app.extractor.port
    for ea in (0x2000, 0x3000):
        port.set_function(ea, ea + 5, (BasicBlockInfo(ea, ea + 5, (), ()),))
        port.set_prototype(ea, FunctionPrototype("cdecl", (ArgLocation(0, False, stack_offset=0, size=4),)))
    port.add_instructions(
        [
            Instruction(
                0x2000,
                "jmp",
                3,
                5,
                (Operand(OperandKind.NEAR, 0, addr=0x3000),),
                (False,),
                (True,),
                is_control_transfer=True,
            ),
            Instruction(
                0x3000,
                "mov",
                4,
                4,
                (
                    Operand(OperandKind.REG, 0, reg=port.register_by_name("eax"), dtype_size=4),
                    Operand(OperandKind.MEM_DISPL, 1, reg=port.stack_pointer_reg(), disp=4, dtype_size=4),
                ),
                (True, False),
                (False, True),
            ),
            Instruction(0x3004, "ret", 5, 1, is_control_transfer=True),
        ]
    )
    return app


def test_interprocedural_actions_preserve_calls_and_update_their_own_table(runtime, forwarding):
    module, ui = runtime
    app = forwarding
    ui.Form.pending.extend([dict(abi="cdecl", count="1"), {}, {}, dict(chain="1105", depth="1"), {}])
    app.dispatch("call", 0x1005)
    report = app.current
    app.actions["idanalysister:summary"].activate(NS(cur_ea=0x2002))
    summary = app.tables[module._SUMMARY]
    assert summary.OnGetLine(0)[0] == "0x2000"
    assert any(row.kind == "Forward" for row in summary.rows)
    summary.OnSelectLine(next(i for i, row in enumerate(summary.rows) if row.kind == "Wrapper target"))
    ui.jumpto.assert_called_once_with(0x3000)
    app.actions["idanalysister:origin"].activate(NS(cur_ea=0x2000))
    origins = app.tables[module._ORIGIN]
    assert "DIVERGENT_PATHS" in origins.OnGetLine(0)[2]
    assert "2 paths" in origins.OnGetLine(1)[2]
    app.dispatch("origin", 0x2000)
    assert app.tables[module._ORIGIN] is origins and origins.OnGetLine(0)[2] == "0xb"
    origins.OnSelectLine(origins.OnGetSize() - 1)
    ui.jumpto.assert_called_with(0x1105)
    app.actions["idanalysister:return"].activate(NS(cur_ea=0x1005))
    assert app.tables[module._RETURN].OnGetLine(0) == ["0x1005", "Return", "0xa"]
    assert origins.OnGetLine(0)[2] == "0xb" and app.current is report
    ui.warning.assert_not_called()


@pytest.mark.parametrize(
    "mode, title, ea, kind",
    [
        ("summary", "_SUMMARY", 0x2000, "FunctionSummary"),
        ("origin", "_ORIGIN", 0x2000, "OriginResult"),
        ("return", "_RETURN", 0x1105, "OriginResult"),
    ],
)
def test_interprocedural_json_navigation_and_late_callbacks(
    runtime, forwarding, tmp_path, mode, title, ea, kind
):
    module, ui = runtime
    app = forwarding
    ui.Form.pending.append(dict(abi="cdecl", count="1"))
    app.dispatch(mode, ea)
    table = app.tables[getattr(module, title)]
    output = tmp_path / "snapshot.json"
    ui.ask_file.return_value = str(output)
    command = f"Export {mode} JSON…"
    table.command(command)
    data = json.loads(output.read_text(encoding="utf-8"))
    assert data["type"] == kind and data == table.snapshot.to_dict()
    output.write_bytes(b"protected")
    module.ida_nalt.get_input_file_path.return_value = str(output)
    table.command(command)
    assert "Choose a different report file" in ui.warning.call_args.args[0]
    assert output.read_bytes() == b"protected"
    app.extractor.port.set_memory(0x4000, b"updated")
    table.command(command)
    table.OnSelectLine(0)
    assert "Database changed" in ui.warning.call_args.args[0]
    app.hooks.database_closed()
    table.command(command)
    table.OnSelectLine(0)
    assert ui.ask_file.call_count == 2 and ui.warning.call_count == 3
    ui.jumpto.assert_not_called()


@pytest.mark.parametrize(
    "invalid", [dict(index="1", count="1"), dict(index="x"), dict(depth="17"), dict(chain="1105,")]
)
def test_invalid_or_cancelled_origin_settings_preserve_snapshot(runtime, forwarding, invalid):
    module, ui = runtime
    app = forwarding
    ui.Form.pending.extend([dict(abi="cdecl", count="1", depth="0"), invalid, None])
    app.dispatch("origin", 0x2000)
    table = app.tables[module._ORIGIN]
    result = table.snapshot
    assert "truncated" in table.OnGetLine(1)[2]
    app.dispatch("origin", 0x2000)
    app.dispatch("origin", 0x2000)
    ui.warning.assert_called_once()
    assert table.snapshot is result


def test_interprocedural_cursor_checks_and_ordered_chain(runtime, app):
    module, ui = runtime
    app.dispatch("summary", 0x4000)
    app.dispatch("origin", 0x1000)
    app.dispatch("return", 0x1001)
    assert ui.warning.call_count == 3 and not app.tables
    options = module.dialogs.arguments(dict(abi="Auto", count="", depth="16", chain="2005, 0x1005,2005"))
    assert options == dict(convention=None, num_args=None, max_depth=16, caller_chain=(0x2005, 0x1005, 0x2005))


def test_close_during_chooser_open_cannot_publish_a_stale_snapshot(runtime, forwarding, monkeypatch):
    _, ui = runtime
    app = forwarding
    ui.Form.pending.append({})
    closed = []

    def show(table):
        app.hooks.database_closed()
        return 0

    monkeypatch.setattr(Choose, "Show", show)
    monkeypatch.setattr(Choose, "Close", lambda table: closed.append(table))
    app.dispatch("summary", 0x2000)
    assert not app.tables and app.extractor is None and len(closed) == 1
    ui.warning.assert_not_called()


@pytest.mark.parametrize("close_database", [False, True])
def test_close_during_json_dialog_preserves_the_destination(runtime, forwarding, tmp_path, close_database):
    module, ui = runtime
    app = forwarding
    ui.Form.pending.append({})
    app.dispatch("return", 0x1005)
    table = app.tables[module._RETURN]
    path = tmp_path / "keep.json"
    path.write_bytes(b"keep")

    def choose_path(*args):
        if close_database:
            app.hooks.database_closed()
        else:
            table.Close()
        return str(path)

    ui.ask_file.side_effect = choose_path
    table.command("Export return JSON…")
    assert path.read_bytes() == b"keep" and not app.tables
    ui.warning.assert_not_called()


def test_reentrant_action_cannot_replace_snapshot_during_export(runtime, forwarding, tmp_path):
    module, ui = runtime
    app = forwarding
    ui.Form.pending.extend([{}, {}])
    app.dispatch("return", 0x1005)
    table = app.tables[module._RETURN]
    path = tmp_path / "keep.json"
    path.write_bytes(b"keep")

    def choose_path(*args):
        app.dispatch("return", 0x1105)
        return str(path)

    ui.ask_file.side_effect = choose_path
    table.command("Export return JSON…")
    assert table.snapshot.call_ea == 0x1005
    assert json.loads(path.read_text(encoding="utf-8")) == table.snapshot.to_dict()
    ui.warning.assert_not_called()


def _callers(runtime, app, **overrides):
    module, ui = runtime
    ui.Form.pending.append({"abi": "cdecl", "count": "1", **overrides})
    app.dispatch("function", 0x2000)
    while app.task:
        app.task.tick()
    ui.warning.assert_not_called()
    return app.tables[module._RESULTS]


def test_overview_call_detail_and_navigation_remain_aligned_with_selection(runtime, app):
    module, ui = runtime
    args = _callers(runtime, app, count="5")
    assert args.OnGetSize() == 10
    args.command("Show call overview")
    overview = app.tables[module._OVERVIEW]
    assert overview.OnGetSize() == 2
    assert len(overview.OnGetLine(1)) == len(overview.cols)
    assert overview.OnGetLine(1)[5] == "0xb"
    assert overview.OnGetLine(1)[-1] == "+1"
    overview.OnSelectLine(1)
    ui.jumpto.assert_called_once_with(0x1105)
    overview.command("Inspect this call", 1)
    selected = app.tables[module._INSPECT]
    assert selected.OnGetSize() == 5
    assert all(selected.OnGetLine(n)[0] == "0x1105" for n in range(5))
    assert selected.OnGetLine(4)[4] == "arg4"
    selected.command("Evidence and alternatives", 4)
    details = app.tables[module._DETAILS]
    assert "arg4" in details.OnGetLine(0)[2]
    assert any(event.kind == "Evidence level" for event in details.rows)
    overview.command("Review arguments")
    review = app.tables[module._REVIEW]
    assert review.OnGetSize() >= 8 and review.OnGetLine(0)[0] == "0x1005"
    ui.Form.pending.append({"caller_ea": "1100"})
    overview.command("Filter calls…")
    assert args.OnGetSize() == 5 and overview.OnGetSize() == 1
    assert review.OnGetLine(0)[0] == "0x1105"
    assert module._DETAILS not in app.tables and module._INSPECT not in app.tables
    assert details.OnGetLine(999) == ["", "", ""]
    assert overview.OnGetLine(1) == [""] * len(overview.cols)
    selected.command("Evidence and alternatives")
    assert module._DETAILS not in app.tables
    args.command("Clear filter")
    assert overview.OnGetSize() == 2 and app.current is app.report
    ui.warning.assert_not_called()


def test_review_conflict_and_shortcuts_operate_on_original_report(runtime, app, monkeypatch):
    module, ui = runtime
    resolve = Mock(return_value={0: Concrete(10)})
    monkeypatch.setattr(hexrays_backend, "available", lambda: True)
    monkeypatch.setattr(hexrays_backend, "HexraysBackend", lambda: NS(resolve_call_args=resolve))
    args = _callers(runtime, app, engine="compare")
    args.command("Review arguments")
    review = app.tables[module._REVIEW]
    row = review.OnGetLine(0)
    assert row[0] == "0x1105" and row[4] == "CONFLICT"
    assert "0xb" in row[6] and "0xa" in row[6]
    review.command("Evidence and alternatives")
    assert any(
        event.kind == "Comparison" and event.text == "conflict" for event in app.tables[module._DETAILS].rows
    )
    ui.Form.pending.append({"caller_ea": "1000"})
    args.command("Filter calls…")
    assert args.OnGetLine(0)[0] == "0x1005"
    args.command("Show conflicts only")
    assert args.OnGetSize() == 1 and args.OnGetLine(0)[0] == "0x1105"
    args.command("Show unknowns only")
    assert app.filters == {"kind": "unknown"}
    assert args.OnGetSize() == 1 and args.OnGetLine(0)[0] == "0x1105"
    args.command("Statistics")
    assert "Evidence · " in ui.info.call_args.args[0]
    assert resolve.call_count == 2
    ui.warning.assert_not_called()


def test_filter_by_evidence_and_raw_inputs(runtime, app):
    module, ui = runtime
    app.extractor = module.ParamExtractor()
    app.extractor.port.set_memory(11, b"A\0")
    table = _callers(runtime, app, types="0:utf8")
    issue = app.current.call_sites[0].argument(0)
    ui.Form.pending.append(dict(evidence_level=issue.evidence_level.name, kind="unknown", func_ea="2000"))
    table.command("Filter calls…")
    assert table.OnGetSize() == 1 and table.OnGetLine(0)[0] == "0x1005"
    ui.Form.pending.append(dict(evidence_level="Any", kind="concrete", raw="Raw"))
    table.command("Filter calls…")
    assert table.OnGetSize() == 2
    table.command("Show conflicts only")
    assert "No matching" in ui.warning.call_args.args[0] and table.OnGetSize() == 2


@pytest.mark.parametrize("ext", ["json", "csv", "html"])
def test_export_one_call_preserves_every_argument_and_excludes_other_calls(runtime, app, tmp_path, ext):
    module, ui = runtime
    table = _callers(runtime, app, count="2")
    table.command("Show call overview")
    overview = app.tables[module._OVERVIEW]
    path = tmp_path / f"one.{ext}"
    ui.ask_file.return_value = str(path)
    overview.command("Export this call…", 1)
    data = path.read_text(encoding="utf-8")
    assert "1105" in data and "1005" not in data
    if ext == "json":
        saved = json.loads(data)
        assert saved["type"] == "ExtractionReport"
        assert len(saved["call_sites"][0]["arguments"]) == 2
    assert app.current.call_count == 2
    ui.warning.assert_not_called()


def test_select_one_call_for_reanalysis_cancel_then_change_type(runtime, app):
    module, ui = runtime
    table = _callers(runtime, app, types="0:int")
    before = app.current
    ui.Form.pending.extend([None, dict(types="0:hex")])
    table.command("Analyze this call…", 1)
    assert app.current is before
    table.command("Analyze this call…", 1)
    assert app.request[:2] == ("call", 0x1105)
    assert app.request[2]["target"] == "0x2000"
    assert table.OnGetSize() == 1 and table.OnGetLine(0)[6] == "'0xb'"
    ui.warning.assert_not_called()


def test_origin_from_argument_uses_selected_index_and_leaves_the_report_open(runtime, forwarding):
    module, ui = runtime
    app = forwarding
    table = _callers(runtime, app, count="2")
    report = app.current
    ui.Form.pending.append({})
    table.command("Trace argument origin…", 3)
    origin = app.tables[module._ORIGIN].snapshot
    assert origin.call_ea == 0x1105 and origin.arg_index == 1
    assert app.current is report
    ui.warning.assert_not_called()


def test_no_arguments_and_no_review_candidates(runtime, app):
    module, ui = runtime
    table = _callers(runtime, app, count="0")
    table.command("Review arguments")
    assert "No arguments" in ui.info.call_args.args[0] and module._REVIEW not in app.tables
    table.command("Trace argument origin…")
    assert "no arguments" in ui.warning.call_args.args[0]


def test_filter_race_and_stale_snapshot_do_not_reuse_addresses(runtime, app, monkeypatch):
    module, ui = runtime
    args = _callers(runtime, app)
    args.command("Show call overview")
    overview = app.tables[module._OVERVIEW]
    old = app.current

    def change(*args):
        app.extractor.port.set_memory(0x4000, b"changed")
        return {}, {"caller_ea": 0x1100}

    monkeypatch.setattr(module.dialogs, "filters", change)
    overview.command("Filter calls…")
    assert app.current is old and "Database changed" in ui.warning.call_args.args[0]
    overview.command("Inspect this call")
    assert module._INSPECT not in app.tables
    overview.command("Export this call…")
    ui.ask_file.assert_not_called()
    app.hooks.database_closed()
    # Reopening the same EA in a new session must not reattach the old view.
    ui.Form.pending.append(dict(abi="cdecl", count="1"))
    app.dispatch("call", 0x1005)
    assert overview.OnGetLine(0)[1] == "0x1000"
    overview.OnSelectLine(0)
    ui.jumpto.assert_not_called()


def test_selected_export_aborts_if_window_closes(runtime, app, tmp_path):
    module, ui = runtime
    table = _callers(runtime, app)
    table.command("Inspect this call")
    selected = app.tables[module._INSPECT]
    path = tmp_path / "keep.csv"
    path.write_bytes(b"keep")

    def close(*args):
        selected.Close()
        return str(path)

    ui.ask_file.side_effect = close
    selected.command("Export this call…")
    assert path.read_bytes() == b"keep"
    assert module._INSPECT not in app.tables
    ui.warning.assert_not_called()


def test_reentrant_callback_during_timer_end_does_not_clobber_the_selection(runtime, app):
    _, ui = runtime
    ui.hide_wait_box.side_effect = lambda: app.dispatch("call", 0x1005)
    table = _callers(runtime, app)
    assert table.OnGetSize() == 2
    assert app.request[0] == "function"
    ui.warning.assert_not_called()


@pytest.mark.parametrize(
    "action", ["Filter calls…", "Analyze this call…", "Analyze again…", "Trace argument origin…"]
)
def test_closed_source_during_a_form_cannot_change_the_snapshot(runtime, app, monkeypatch, action):
    module, ui = runtime
    table = _callers(runtime, app)
    report = app.current
    callback = ui.Form.Execute

    def close(form):
        table.Close()
        return callback(form)

    monkeypatch.setattr(ui.Form, "Execute", close)
    ui.Form.pending.append({})
    table.command(action)
    assert app.current is report and app.request[0] == "function"
    assert module._RESULTS not in app.tables and module._ORIGIN not in app.tables
    assert app.task is None
    ui.warning.assert_not_called()


def test_cancelled_batch_export_keeps_the_cancellation_flag(runtime, app, tmp_path, monkeypatch):
    module, ui = runtime
    ui.Form.pending.append(dict(abi="cdecl", count="1"))
    app.run(0)
    monkeypatch.setattr(module, "monotonic", Mock(side_effect=range(8)))
    timer = app.task
    assert timer.tick() > 0 and timer.tick() > 0
    ui.user_cancelled.return_value = True
    assert timer.tick() == -1
    output = tmp_path / "cancelled.json"
    ui.ask_file.return_value = str(output)
    app.tables[module._RESULTS].command("Export this call…")
    saved = json.loads(output.read_text("utf-8"))
    assert saved["cancelled"] and len(saved["call_sites"]) == 1
    ui.warning.assert_not_called()


def test_refresh_failure_disables_stale_chooser_actions(runtime, app, monkeypatch):
    module, ui = runtime
    table = _callers(runtime, app)
    table.command("Show call overview")
    overview = app.tables[module._OVERVIEW]
    monkeypatch.setattr(table, "Refresh", Mock(side_effect=RuntimeError("could not refresh")))
    ui.Form.pending.append(dict(caller_ea="1100"))
    table.command("Filter calls…")
    assert "refresh" in ui.warning.call_args.args[0]
    assert module._RESULTS not in app.tables
    for old in (table, overview):
        old.command("Export this call…")
        old.OnSelectLine(0)
    ui.ask_file.assert_not_called()
    ui.jumpto.assert_not_called()
    app.dispatch("last", 0)
    assert app.tables[module._RESULTS].OnGetSize() == overview.OnGetSize() == 1
    assert overview.OnGetLine(0)[0] == "0x1105"


def test_database_changed_while_wait_box_was_closing_rejects_completed_job(runtime, app):
    module, ui = runtime
    ui.Form.pending.append(dict(abi="cdecl", count="1"))
    app.dispatch("function", 0x2000)
    ui.hide_wait_box.side_effect = lambda: app.extractor.port.set_memory(8, b"x")
    while app.task:
        app.task.tick()
    assert app.current is None and module._RESULTS not in app.tables
    assert "Database changed" in ui.warning.call_args.args[0]


def test_unhook_failure_still_detaches_choosers_observers_and_actions(runtime, app, monkeypatch):
    module, ui = runtime
    table = _callers(runtime, app)
    handler = app.actions["idanalysister:call"]
    monkeypatch.setattr(app.hooks, "unhook", Mock(side_effect=RuntimeError("native failure")))
    with pytest.raises(RuntimeError, match="native failure"):
        app.term()
    assert ui.unregister_action.call_count == len(module._ACTIONS)
    assert not app.tables and app.current is None and app.extractor is None
    table.command("Analyze again…")
    handler.activate(NS(cur_ea=0x1005))
    assert app.extractor is None
    ui.warning.assert_not_called()


def test_disallow_row_navigation_while_batch_in_progress(runtime, app):
    _, ui = runtime
    table = _callers(runtime, app)
    ui.Form.pending.append(dict(abi="cdecl", count="1"))
    app.dispatch("function", 0x2000)
    table.OnSelectLine(0)
    table.command("Review arguments")
    ui.jumpto.assert_not_called()
    assert "cancel" in ui.warning.call_args.args[0]


@pytest.mark.parametrize("missing", [-1, None, 3])
def test_missing_native_selection_cannot_opt_in_to_a_different_engine(runtime, app, monkeypatch, missing):
    module, ui = runtime
    probe = Mock(return_value=False)
    monkeypatch.setattr(hexrays_backend, "available", probe)

    def missing_engine(form):
        form["engine"].value = missing
        return 1

    monkeypatch.setattr(ui.Form, "Execute", missing_engine)
    app.dispatch("call", 0x1005)
    assert "Engine mode" in ui.warning.call_args.args[0]
    assert app.report is None and module._RESULTS not in app.tables
    probe.assert_not_called()


def test_preserve_batch_filter_focus_and_compare_single(runtime, app):
    module, ui = runtime
    table = _callers(runtime, app)
    ui.Form.pending.append(dict(caller_ea="1100", coverage="complete"))
    table.command("Filter calls…")
    assert table.OnGetSize() == 1
    ui.Form.pending.append(dict(types="0:hex"))
    table.command("Analyze this call…")
    table.command("Compare with previous report")
    rows = app.tables[module._DETAILS].rows
    assert any(row.kind.startswith("Arg0") and "processed" in row.kind for row in rows)
    assert any(row.kind == "Not covered" for row in rows)
    ui.Form.pending.append(dict(field="processed"))
    table.command("Show changed calls…")
    assert app.current.call_count == 1
    table.command("Return to parent report")
    assert app.report.call_count == 2 and app.current.call_count == 1
    assert app.filters["caller_ea"] == "1100"
    assert app.book.current.position == (0x2000, 0x1105, 0)
    table.command("Clear filter")
    assert table.OnGetSize() == 2
    ui.warning.assert_not_called()


def test_session_save_load_and_protect_unmatched_database(runtime, app, tmp_path):
    module, ui = runtime
    module.ida_loader.get_path.return_value = str(tmp_path / "first.i64")
    table = _callers(runtime, app)
    ui.Form.pending.append(dict(decision="confirmed", comment="one", tags="tag, second"))
    table.command("Review decision…")
    assert app.book.notes[0].tags == ("tag", "second")
    path = tmp_path / "saved.json"
    ui.ask_file.return_value = str(path)
    table.command("Save review session…")
    app.dispatch("open_session", 0)
    assert app.book.notes[0].comment == "one" and not app.book.readonly
    table.command("Show review notes")
    assert "one" in app.tables[module._DETAILS].rows[0].text
    module.ida_loader.get_path.return_value = str(tmp_path / "second.i64")
    app.dispatch("open_session", 0)
    ui.warning.assert_not_called()
    assert app.book.readonly
    assert table.OnGetLine(0)[1] == "0x1000"
    table.OnSelectLine(0)
    table.command("Analyze again…")
    table.command("Save review session…")
    assert ui.warning.call_count == 3
    ui.jumpto.assert_not_called()
    table.command("Show review notes")
    assert ui.warning.call_count == 3


def test_preview_and_export_exact_projection(runtime, app, tmp_path):
    module, ui = runtime
    table = _callers(runtime, app)
    table.command("Preview redacted export")
    preview = app.tables[module._SHARE]
    ui.ask_file.assert_not_called()
    path = tmp_path / "shared.json"
    ui.ask_file.return_value = str(path)
    preview.command("Save redacted preview…")
    assert json.loads(path.read_text("utf-8")) == preview.snapshot.to_dict()
    assert "0x1005" not in path.read_text("utf-8")
    assert app.current.call_count == 2
    ui.warning.assert_not_called()


def test_joint_paths_and_memory_input_from_result(runtime, app, tmp_path):
    module, ui = runtime
    table = _callers(runtime, app)
    table.command("Show argument combinations")
    ui.warning.assert_not_called()
    paths = app.tables[module._PATHS]
    assert any("0xa" in row.text for row in paths.rows)
    path = tmp_path / "paths.json"
    ui.ask_file.return_value = str(path)
    paths.command("Export paths JSON…")
    assert json.loads(path.read_text("utf-8")) == paths.snapshot.to_dict()
    ui.Form.pending.append(dict(size="4"))
    table.command("Inspect pointer memory…")
    ui.warning.assert_not_called()
    assert app.tables[module._MEMORY].snapshot.target_ea == 0x1005


def test_batch_accepts_individual_signature(runtime, app):
    _, ui = runtime
    table = _callers(runtime, app)
    ui.Form.pending.append(dict(abi="cdecl", count="1", types="0:hex"))
    table.command("Save target signature…")
    ui.Form.pending.append(dict(addresses="2000,1100", abi="cdecl", count="0"))
    app.dispatch("batch", 0)
    while app.task:
        app.task.tick()
    assert app.current.reports[0].call_sites[0].argument(0).processed_value.value == "0xa"
    assert app.current.reports[1].scope.num_args == 0
    ui.warning.assert_not_called()


def test_discover_uses_current_signature_and_keeps_previous(runtime, app):
    module, ui = runtime
    table = _callers(runtime, app)
    previous = app.current
    ui.Form.pending.append(dict(abi="cdecl", count="1", width="4"))
    table.command("Save target signature…")
    app.dispatch("discover", 0x1005)
    rows = app.tables[module._DISCOVERY]
    (site,) = rows.snapshot.call_sites
    assert not site.indirect and site.is_unique
    assert site.targets[0].result.argument(0).raw_value == Concrete(10)
    assert any(r.kind == "Arguments" for r in rows.rows)
    assert app.current is previous and app.book.presets[0].as_spec().return_size == 4
    ui.warning.assert_not_called()


def test_scalar_returns_toggle_and_comparable_single_scope(runtime, app):
    module, ui = runtime
    ui.Form.pending.append(dict(abi="cdecl", count="1", returns="On"))
    app.dispatch("call", 0x1005)
    report = app.current
    assert report.scope.source == "single" and report.scope.returns
    assert any(s.startswith("signatures=") for s in report.scope.settings)
    ui.Form.pending.append(dict(returns="Off"))
    app.tables[module._RESULTS].command("Analyze again…")
    assert not app.current.scope.returns and app.extractor.return_policy is None
    assert app.book.compare().configuration_changed
    ui.warning.assert_not_called()


def test_stop_and_resume_a_private_checkpoint(runtime, app, tmp_path):
    _, ui = runtime
    path = tmp_path / "first.json"
    ui.ask_file.return_value = str(path)
    options = dict(addresses="2000", abi="cdecl", count="1")
    ui.Form.pending.append(dict(options, progress="Save"))
    app.dispatch("batch", 0)
    assert app.task.job.step_many(2)
    ui.user_cancelled.return_value = True
    app.task.tick()
    assert app.current.cancelled and app.current.call_count == 1
    initial = path.read_bytes()
    assert str(tmp_path).encode() not in initial
    ui.user_cancelled.return_value = False
    next_path = tmp_path / "second.json"
    ui.ask_file.side_effect = [str(path), str(next_path)]
    ui.Form.pending.append(dict(options, progress="Resume and save as"))
    app.dispatch("batch", 0)
    job = app.task.job
    while app.task:
        app.task.tick()
    assert job.reused_sites == 1 and app.current.call_count == 2, job.reuse_status
    assert next_path.is_file() and path.read_bytes() == initial
    ui.ask_file.side_effect = [str(next_path)]
    ui.Form.pending.append(dict(options, progress="Resume"))
    app.dispatch("batch", 0)
    job = app.task.job
    while app.task:
        app.task.tick()
    assert job.reused_sites == 2 and app.current.complete
    ui.warning.assert_not_called()


def test_cancelled_or_invalid_progress_choice_does_not_run(runtime, app, tmp_path):
    module, ui = runtime
    _callers(runtime, app)
    old = app.current
    opts = dict(progress="Save", addresses="2000", abi="cdecl", count="1")
    ui.Form.pending.extend([opts, opts, opts])
    ui.ask_file.return_value = None
    app.dispatch("batch", 0)
    assert not app.task and app.current is old
    ui.warning.assert_not_called()
    ui.ask_file.return_value = str(tmp_path / "not.json")
    module.ida_nalt.get_input_file_path.return_value = ui.ask_file.return_value
    app.dispatch("batch", 0)
    assert "input" in ui.warning.call_args.args[0]
    assert not app.task and app.current is old
    ui.ask_file.return_value = str(tmp_path / "wrong.ext")
    app.dispatch("batch", 0)
    assert ".json" in ui.warning.call_args.args[0]
    assert not app.task and app.current is old


def test_build_choices_are_explicit_and_only_new_addresses_can_jump(runtime, app, tmp_path):
    from dataclasses import replace

    from idanalysister import BuildIdentity, ReviewSession

    module, ui = runtime
    table = _callers(runtime, app)
    ui.Form.pending.append(dict(module="shapes", identifier="second", base="1000", symbols="Include"))
    table.command("Capture build context…")
    assert app.book.current.build == BuildIdentity("shapes", "second", 0x1000)
    assert len(app.book.current.fingerprints) == 2
    old = ReviewSession("old-id", architecture="x86")
    old.record(replace(app.current.reports[0],
                       call_sites=tuple(replace(s, call_ea=s.call_ea+0x8000) for s in app.current.call_sites)))
    old.annotate(0x2000, 0x9005, 0, decision="confirmed", comment="prior note")
    old.set_build(BuildIdentity("shapes", "first", 0x1000),
                  {(a, b+0x8000): fp for (a, b), fp in app.book.current.fingerprints})
    old_path = tmp_path / "first.json"
    old.save(old_path)
    ui.ask_file.return_value = str(old_path)
    table.command("Compare saved build…")
    chooser = app.tables[module._BUILDS]
    diff = chooser.snapshot.diff
    assert not diff.matches and len(diff.candidates) == 4
    assert not app.book.notes and "2 ambiguous" in chooser.rows[0].text
    row = next(i for i, row in enumerate(chooser.rows) if row.kind == "Unmatched old")
    chooser.OnSelectLine(row)
    ui.jumpto.assert_not_called()
    chooser.OnSelectLine(1)
    ui.jumpto.assert_called_once_with(0x1005)
    chooser.command("Reject this match", 1)
    assert len(diff.candidates) == 3 and len(diff.rejected) == 1
    chooser.command("Undo last match decision")
    assert len(diff.candidates) == 4 and not diff.rejected
    chooser.command("Confirm this match", 1)
    assert diff.mapping == {(0x2000, 0x9005): (0x2000, 0x1005)}
    assert not app.book.notes
    ui.ask_file.return_value = str(tmp_path / "matches.json")
    chooser.command("Export build comparison JSON…")
    assert json.loads((tmp_path / "matches.json").read_bytes()) == diff.to_dict()
    chooser.command("Transfer matched notes and close")
    assert module._BUILDS not in app.tables
    assert app.book.note(0x2000, 0x1005, 0).comment == "prior note"
    assert app.book.status(0x2000, 0x1005, 0) == "needs_review"
    table.command("Review arguments")
    review = app.tables[module._REVIEW]
    assert review.OnGetLine(0)[4] == "NEEDS_REVIEW"
    assert "raw complete" in review.OnGetLine(0)[6]
    ui.Form.pending.append({"decision": "confirmed"})
    review.command("Review decision…")
    assert all(row[2] != "NEEDS_REVIEW" for row in review.rows.rows)
    assert app.book.status(0x2000, 0x1005, 0) == "confirmed"
    ui.warning.assert_not_called()


def test_build_decisions_reject_stale_data(runtime, app, tmp_path):
    module, ui = runtime
    table = _callers(runtime, app)
    table.command("Compare saved build…")
    assert "Capture" in ui.warning.call_args.args[0]
    ui.Form.pending.append(dict(module="a", identifier="same"))
    table.command("Capture build context…")
    path = tmp_path / "build.json"
    app.book.save(path)
    ui.ask_file.return_value = str(path)
    table.command("Compare saved build…")
    chooser = app.tables[module._BUILDS]
    assert len(chooser.snapshot.diff.matches) == 2
    app.extractor.port.set_function(0x9000, 0x9002, ())
    chooser.command("Reject this match", 1)
    assert "Database changed" in ui.warning.call_args.args[0]
    assert len(chooser.snapshot.diff.matches) == 2


def test_same_database_edit_keeps_parent_locked_and_notes_reviewable(runtime, app, tmp_path):
    module, ui = runtime
    module.ida_loader.get_path.return_value = str(tmp_path / "tracked.i64")
    table = _callers(runtime, app)
    ui.Form.pending.append(dict(decision="confirmed", comment="evidence checked"))
    table.command("Review decision…")
    old_book = app.book
    path = tmp_path / "prior.json"
    ui.ask_file.return_value = str(path)
    table.command("Save review session…")
    assert "tracked.i64" not in path.read_text("utf-8")
    app.extractor.port.set_memory(0x8000, b"new")
    table = _callers(runtime, app)
    assert app.book is old_book and app.book.cursor == 1
    assert app.book.status(0x2000, 0x1005, 0) == "needs_review"
    table.command("Return to parent report")
    assert app.book.readonly
    table.OnSelectLine(0)
    ui.jumpto.assert_not_called()
    assert "Read-only" in ui.warning.call_args.args[0]
    ui.warning.reset_mock()
    ui.Form.pending.append({"entry": "2 · 2 calls · function"})
    table.command("Review history…")
    assert app.book.cursor == 1 and not app.book.readonly
    table.OnSelectLine(0)
    ui.jumpto.assert_called_once_with(0x1005)
    app.dispatch("open_session", 0)
    assert app.book.readonly
    table = _callers(runtime, app)
    assert not app.book.readonly and app.book.cursor == 1
    assert app.book.status(0x2000, 0x1005, 0) == "needs_review"
    assert app.book.notes[0].comment == "evidence checked"
    table.command("Save review session…")
    app.dispatch("open_session", 0)
    assert not app.book.readonly and app.book.cursor == 1
    table.command("Return to parent report")
    assert app.book.readonly and app.book.current.position == (0x2000, 0x1005, 0)
    ui.warning.assert_not_called()
