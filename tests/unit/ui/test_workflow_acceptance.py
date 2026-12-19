"""End-to-end review commands using only the offline IDA callback harness."""

import json

import pytest

from idanalysister import Concrete
from idanalysister.core.insn_model import Instruction
from idanalysister.core.values import ValueKind
from tests.unit.ui import test_plugin as harness

app, runtime = harness.app, harness.runtime
_callers = harness._callers


@pytest.mark.parametrize("rerun", ["function", "call"])
def test_previous_revision_only_calls_are_not_jump_targets(runtime, app, rerun):
    module, ui = runtime
    table = _callers(runtime, app)
    app.extractor.port.add_instruction(Instruction(0x1105, "nop", 1, 5, (), (), ()))
    if rerun == "function":
        table = _callers(runtime, app)
    else:
        ui.Form.pending.append(dict(abi="cdecl", count="1"))
        app.dispatch("call", 0x1005)
    assert not app.book.readonly and app.current.call_count == 1
    table.command("Compare with previous report")
    details = app.tables[module._DETAILS]
    expected = "Removed" if rerun == "function" else "Not covered"
    index = next(i for i, row in enumerate(details.rows) if row.kind == expected)
    assert "0x1105" in " ".join(details.OnGetLine(index))
    details.OnSelectLine(index)
    ui.jumpto.assert_not_called()
    ui.warning.assert_not_called()


@pytest.mark.parametrize("inspect", ["paths", "memory"])
@pytest.mark.parametrize("abi", ["cdecl", "Auto"])
def test_next_batch_preset_cannot_reinterpret_a_displayed_call(runtime, app, inspect, abi):
    module, ui = runtime
    app.extractor = module.ParamExtractor()
    app.extractor.port.set_memory(10, b"test")
    app.extractor.port.set_default_convention("cdecl")
    table = _callers(runtime, app, abi=abi)
    arg = app.current.call_sites[0].argument(0)
    assert arg.raw_value == Concrete(10)
    assert ("platform_convention" in arg.assumptions) == (abi == "Auto")
    ui.Form.pending.append(dict(abi="fastcall", count="1"))
    table.command("Save target signature…")
    assert app.book.presets[0].abi == "fastcall"
    if inspect == "paths":
        table.command("Show argument combinations")
        result = app.tables[module._PATHS].snapshot
        assert [item.values for item in result.combinations] == [(Concrete(10),)]
        assumptions = result.combinations[0].paths[0].assumptions
    else:
        ui.Form.pending.append(dict(size="4"))
        table.command("Inspect pointer memory…")
        result = app.tables[module._MEMORY].snapshot
        assert result.location is not None and result.location.offset == 10
        assert result.raw_value == Concrete(b"test", ValueKind.BYTES)
        assumptions = result.assumptions
    assert ("platform_convention" in assumptions) == (abi == "Auto")
    ui.warning.assert_not_called()


def test_stale_call_decision_can_be_confirmed_from_the_review_queue(runtime, app):
    module, ui = runtime
    table = _callers(runtime, app)
    table.command("Show call overview")
    overview = app.tables[module._OVERVIEW]
    ui.Form.pending.append(dict(decision="confirmed", comment="checked whole call"))
    overview.command("Review decision…")
    initial = overview.OnGetLine(0)[4]
    app.extractor.port.set_memory(0x8000, b"new revision")
    table = _callers(runtime, app)
    assert app.book.status(0x2000, 0x1005) == "needs_review"
    assert overview.OnGetLine(0)[4] != initial
    table.command("Review arguments")
    queue = app.tables[module._REVIEW]
    index = next(i for i in range(queue.OnGetSize()) if queue.OnGetLine(i)[4] == "NEEDS_REVIEW")
    assert queue.OnGetLine(index)[3] == "Call"
    ui.Form.pending.append(dict(decision="confirmed"))
    queue.command("Review decision…", index)
    assert app.book.status(0x2000, 0x1005) == "confirmed"
    assert overview.OnGetLine(0)[4] == initial
    assert app.book.note(0x2000, 0x1005).comment == "checked whole call"
    assert app.book.note(0x2000, 0x1005, 0) is None
    ui.warning.assert_not_called()


def test_filter_survives_a_new_query_from_disassembly(runtime, app):
    _, ui = runtime
    table = _callers(runtime, app)
    ui.Form.pending.append(dict(caller_ea="1100"))
    table.command("Filter calls…")
    assert table.OnGetSize() == 1
    ui.Form.pending.append(dict(abi="cdecl", count="1"))
    app.dispatch("call", 0x1005)
    table.command("Return to parent report")
    assert app.report.call_count == 2 and app.current.call_count == 1
    assert app.current.call_sites[0].call_ea == 0x1105
    assert app.filters["caller_ea"] == "1100"
    ui.warning.assert_not_called()


@pytest.mark.parametrize("outcome", ["no_sites", "pending", "failed"])
def test_empty_batch_retains_access_to_notes_history_and_preview(runtime, app, tmp_path, outcome):
    module, ui = runtime
    module.ida_loader.get_path.return_value = str(tmp_path / "local.i64")
    table = _callers(runtime, app)
    ui.Form.pending.append(dict(decision="confirmed", comment="local-only note"))
    table.command("Review decision…")
    options = dict(addresses="1000", abi="cdecl", count="1")
    ui.Form.pending.append(dict(addresses="2000") if outcome == "failed" else options)
    ui.user_cancelled.return_value = outcome == "pending"
    app.dispatch("batch", 0)
    while app.task:
        app.task.tick()
    ui.user_cancelled.return_value = False
    assert app.current.call_count == 0 and app.current.complete == (outcome == "no_sites")
    assert module._RESULTS not in app.tables
    empty = app.tables[module._EMPTY]
    empty.OnSelectLine(0)
    ui.jumpto.assert_not_called()
    empty.command("Show review notes")
    notes = app.tables[module._DETAILS]
    assert "local-only note" in notes.rows[0].text and "0x1005" in notes.rows[0].text
    notes.OnSelectLine(0)
    ui.jumpto.assert_not_called()
    empty.command("Compare with previous report")
    assert any(row.kind == "Not covered" for row in app.tables[module._DETAILS].rows)
    path = tmp_path / "local.json"
    ui.ask_file.return_value = str(path)
    empty.command("Save review session…")
    assert path.is_file()
    empty.command("Return to parent report")
    assert app.current.call_count == 2 and module._EMPTY not in app.tables
    app.dispatch("open_session", 0)
    assert app.current.call_count == 0 and not app.book.readonly
    assert app.book.note(0x2000, 0x1005, 0).comment == "local-only note"
    ui.Form.pending.append({"entry": "1 · 2 calls · function"})
    app.tables[module._EMPTY].command("Review history…")
    assert app.current.call_count == 2 and module._EMPTY not in app.tables

    module.ida_loader.get_path.return_value = str(tmp_path / "foreign.i64")
    app.dispatch("open_session", 0)
    assert app.book.readonly and app.current.call_count == 0
    empty = app.tables[module._EMPTY]
    empty.command("Preview redacted export")
    redacted = tmp_path / "shared.json"
    ui.ask_file.return_value = str(redacted)
    app.tables[module._SHARE].command("Save redacted preview…")
    text = redacted.read_text("utf-8")
    assert "local-only note" not in text and "0x1005" not in text
    assert json.loads(text)["rows"][0]["coverage"] == outcome
    ui.warning.assert_not_called()
    ui.ask_file.reset_mock()
    empty.command("Save review session…")
    ui.ask_file.assert_not_called()
    assert "Read-only" in ui.warning.call_args.args[0]
