"""Native IDAPython entry point. IDB access stays on IDA's UI thread."""

from __future__ import annotations

import os
from contextlib import ExitStack
from pathlib import Path
from time import monotonic

import ida_idaapi
import ida_idp
import ida_kernwin as ui
import ida_loader
import ida_name
import ida_nalt

from idanalysister import ExtractionReport, ParamExtractor
from idanalysister.ui import dialogs, models

_ACTIONS = {
    "call": "Analyze this call…",
    "function": "Find callers of this function…",
    "batch": "Analyze multiple targets…",
    "track": "Track a parameter to cursor…",
    "summary": "Summarize this function…",
    "origin": "Trace argument origin…",
    "return": "Trace return value…",
    "last": "Show last results",
    "export": "Export call results…",
}
_RESULTS = "IDAnalysister · Arguments"
_DETAILS = "IDAnalysister · Evidence"
_TRACKING = "IDAnalysister · Parameter tracking"
_SUMMARY = "IDAnalysister · Function summary"
_ORIGIN = "IDAnalysister · Argument origin"
_RETURN = "IDAnalysister · Return value"
_JSON_TABLES = {_TRACKING: "tracking", _SUMMARY: "summary", _ORIGIN: "origin", _RETURN: "return"}


def _warning(exc):
    ui.warning(f"IDAnalysister · {models.clean(exc)}")


def _check_destination(destination):
    """Do not replace IDA's files, even when the input has a report extension."""
    target = destination.resolve()
    for name in (ida_loader.get_path(ida_loader.PATH_TYPE_IDB), ida_nalt.get_input_file_path()):
        if not name:
            continue
        source = Path(os.path.abspath(name))
        matches = source in (target, destination.absolute())
        # The input path stored in an IDB can name a remote share. Never
        # probe such metadata on the network just to check local aliases.
        if not matches and not str(source).startswith(("\\\\", "//")) and target.exists():
            try:
                matches = target.samefile(source)
            except FileNotFoundError:
                pass  # Original input is no longer present.
        if matches:
            raise ValueError("Choose a different report file. This path belongs to the database or its input.")


class _Action(ui.action_handler_t):
    def __init__(self, plugin, key):
        super().__init__()
        self.plugin = plugin
        self.key = key

    def update(self, ctx):
        return ui.AST_ENABLE_FOR_WIDGET if ctx.widget_type == ui.BWN_DISASM else ui.AST_DISABLE_FOR_WIDGET

    def activate(self, ctx):
        self.plugin.dispatch(self.key, ctx.cur_ea)
        return 1


class _Hooks(ui.UI_Hooks):
    def __init__(self, plugin):
        super().__init__()
        self.plugin = plugin

    def finish_populating_widget_popup(self, widget, popup_handle, ctx=None):
        if ui.get_widget_type(widget) == ui.BWN_DISASM:
            for name in self.plugin.actions:
                ui.attach_action_to_popup(widget, popup_handle, name, "IDAnalysister/")

    def database_closed(self):
        self.plugin.release()


class _Table(ui.Choose):
    """Non-modal table. Refresh the existing chooser when a query changes."""

    def __init__(self, owner, title, columns, rows):
        super().__init__(title, columns)
        self.owner = owner
        self.rows = rows
        if title in _JSON_TABLES:
            self.json_command = self.AddCommand(f"Export {_JSON_TABLES[title]} JSON…")

    def OnGetSize(self):
        return len(self.rows)

    def OnGetLine(self, n):
        detail = self.rows[n]
        return [models.address(detail.ea), models.clean(detail.kind), models.clean(detail.text, 2048)]

    def address(self, n):
        return self.rows[n].ea

    def OnSelectLine(self, n):
        if self.owner.tables.get(self.title) is self and 0 <= n < len(self.rows):
            try:
                ea = self.address(n)
                if ea is not None and self.revision != self.owner.extractor._sync_database():
                    raise ValueError("Database changed. Run the analysis again before jumping.")
                if ea is not None and not ui.jumpto(ea):
                    ui.msg(f"IDAnalysister · Cannot jump to {ea:#x}\n")
            except Exception as exc:
                _warning(exc)
        return (ui.Choose.NOTHING_CHANGED,)

    def OnRefresh(self, n):
        return [ui.Choose.ALL_CHANGED] + self.adjust_last_item(n)

    def OnCommand(self, n, cmd_id):
        if (
            self.title in _JSON_TABLES
            and self.owner.tables.get(self.title) is self
            and cmd_id == self.json_command
        ):
            self.owner.dispatch("snapshot_json", 0, self)

    def OnClose(self):
        if self.owner.tables.get(self.title) is self:
            del self.owner.tables[self.title]


class _Results(_Table):
    def __init__(self, owner, rows):
        super().__init__(
            owner,
            _RESULTS,
            [
                ["Call", 14],
                ["Caller", 22],
                ["Target", 22],
                ["Call status", 18],
                ["Parameter", 20],
                ["Raw value", 28],
                ["Processed value", 32],
            ],
            rows,
        )
        self.commands = {
            self.AddCommand("Evidence and alternatives"): "evidence",
            self.AddCommand("Branch evidence"): "branches",
            self.AddCommand("Preview call comment"): "preview",
            self.AddCommand("Filter calls…"): "filter",
            self.AddCommand("Clear filter"): "clear",
            self.AddCommand("Statistics"): "statistics",
            self.AddCommand("Analyze again…"): "again",
            self.AddCommand("Export call results…"): "export",
        }

    def _named(self, ea):
        if ea is None:
            return ""
        names = self.owner.names
        if ea not in names:
            name = models.clean(ida_name.get_ea_name(ea) or "", 128)
            names[ea] = f"{models.address(ea)} {name}".rstrip()
        return names[ea]

    def OnGetLine(self, n):
        # Repaints may arrive during a batch, after a rebase or even on
        # close. Never resolve an old address against the new database.
        if self.owner.task is None and self.owner.extractor is not None:
            try:
                if self.revision == self.owner.extractor._sync_database():
                    return self.rows.cells(n, self._named)
            except Exception:
                pass  # No trustworthy names available for this repaint.
        return self.rows.cells(n, models.address)

    def address(self, n):
        return self.rows.at(n)[0].call_ea

    def OnCommand(self, n, cmd_id):
        if self.owner.tables.get(self.title) is self and 0 <= n < len(self.rows) and cmd_id in self.commands:
            self.owner.dispatch(self.commands[cmd_id], self.address(n), self.rows.at(n)[:2])


class _BatchTimer:
    """Cooperatively yield between sites; never invoke IDA from a worker thread."""

    interval = 15

    def __init__(self, owner, job, request, revision):
        self.owner = owner
        self.job = job
        self.request = request
        self.revision = revision
        self.timer = None
        self.waiting = False
        self.stepping = False
        self.started = False

    def start(self):
        self.owner.task = self
        try:
            ui.show_wait_box("IDAnalysister · Looking up references…")
            self.waiting = True
            if self.owner.task is not self:
                self.stop()
                return
            self.timer = ui.register_timer(self.interval, self.tick)
            if self.timer is None:
                raise RuntimeError("Could not start IDA timer.")
            if self.owner.task is not self:
                self.stop()
        except Exception:
            self.stop()
            raise

    def stop(self):
        """Used on close, startup failure and from the callback itself."""
        if self.owner.task is self:
            self.owner.task = None
        try:
            if self.timer is not None and not self.stepping:
                ui.unregister_timer(self.timer)
            self.timer = None
            if not self.job.done:
                self.job.cancel()
        finally:
            if self.waiting:
                self.waiting = False
                ui.hide_wait_box()

    def tick(self):
        # user_cancelled() can pump events, even while this callback runs.
        if self.owner.task is not self:
            return -1
        if self.stepping:
            return self.interval
        self.stepping = True
        try:
            deadline = monotonic() + 0.025
            while not self.job.done:
                cancelled = ui.user_cancelled()
                if self.owner.task is not self:
                    return -1
                if cancelled:
                    self.job.cancel()
                    break
                if not self.started:
                    if self.revision != self.owner.extractor._sync_database():
                        raise ValueError(
                            "Database changed before analysis started. Retry on the updated database."
                        )
                    self.started = True
                if not self.job.step() or self.owner.task is not self:
                    break
                if monotonic() >= deadline:
                    p = self.job.progress
                    ui.replace_wait_box(
                        f"IDAnalysister · {p.completed_targets}/{p.total_targets} targets\n"
                        f"{p.completed_sites} calls · {models.address(p.func_ea)} "
                        f"({p.processed_refs}/{p.total_refs} references)"
                    )
                    return self.interval
            if self.owner.task is self:
                report = self.job.result()
                extractor = self.owner.extractor
                self.stop()
                if extractor is self.owner.extractor:
                    self.owner.present(report, self.request, self.revision)
        except Exception as exc:
            if self.owner.task is self:
                self.stop()
            _warning(exc)
        finally:
            self.stepping = False
        return -1


class AnalysisPlugin(ida_idaapi.plugin_t):
    """One plugin session per open database, with explicit teardown."""

    flags = 0
    comment = "Inspect call arguments, parameter uses, function summaries and return values"
    help = "Right-click in the disassembly or in the IDAnalysister results table."
    wanted_name = "IDAnalysister"
    wanted_hotkey = ""

    def init(self):
        self.actions = {}
        self.tables = {}
        self.task = self.extractor = self.report = self.current = self.request = None
        self.busy = False
        self.hooks = _Hooks(self)
        try:
            for key, caption in _ACTIONS.items():
                name = f"idanalysister:{key}"
                handler = _Action(self, key)
                if not ui.register_action(ui.action_desc_t(name, caption, handler)):
                    raise RuntimeError(f"Action already in use: {name}")
                self.actions[name] = handler
            if not self.hooks.hook():
                raise RuntimeError("Could not install IDA UI hooks.")
        except Exception as exc:
            self.term()
            ui.msg(f"IDAnalysister · {models.clean(exc)}\n")
            return ida_idaapi.PLUGIN_SKIP
        return ida_idaapi.PLUGIN_KEEP

    def run(self, arg):
        self.dispatch("function", ui.get_screen_ea())

    def release(self):
        extractor, self.extractor = self.extractor, None
        tables, self.tables = self.tables, {}
        self.report = self.current = self.request = None
        self.filters = {}
        self.names = {}
        with ExitStack() as cleanup:
            if extractor is not None:
                cleanup.callback(extractor.close)
            for table in tables.values():
                cleanup.callback(table.Close)
            if self.task is not None:
                self.task.stop()

    def term(self):
        self.hooks.unhook()
        for name in self.actions:
            ui.unregister_action(name)
        self.actions.clear()
        self.release()

    def dispatch(self, key, ea, selected=None):
        if self.busy:
            return
        self.busy = True
        try:
            if self.task is not None:
                raise ValueError("Finish or cancel the current analysis first.")
            if key in ("function", "batch", "track", "call", "summary", "origin", "return"):
                self.analyze(key, ea, {"index": "0", "depth": "3"})
            elif key == "snapshot_json":
                self.export(selected.snapshot, selected.revision, table=selected)
            elif self.current is None:
                raise ValueError("Analyze a call or function first.")
            elif key == "again":
                self._require_current(self.revision)
                self.analyze(*self.request)
            elif key == "preview":
                self.details([models.Detail(ea, "Preview only", models.comment(selected[0]))])
            elif key in ("evidence", "branches"):
                if selected[1] is None:
                    raise ValueError("This call has no arguments.")
                self.details(list(models.evidence(*selected, branches_only=key == "branches")))
            elif key == "filter":
                data = dialogs.filters(self.filters)
                if data is not None and self.report is not None:
                    fields, options = data
                    report = self.report.filter(**options)
                    if not report.call_sites:
                        raise ValueError("No matching calls. The previous view is unchanged.")
                    self.filters = fields
                    self.show(report)
            elif key == "clear":
                self.filters = {}
                self.show(self.report)
            elif key == "last":
                self.show(self.current)
            elif key == "statistics":
                ui.info(models.summary(self.current))
            elif key == "export":
                self.export(self.current, self.revision)
        except Exception as exc:
            _warning(exc)
        finally:
            self.busy = False

    def analyze(self, mode, ea, defaults):
        if self.extractor is None:
            self.extractor = ParamExtractor()
        extractor = self.extractor
        revision = extractor._sync_database()
        if mode in ("function", "track", "summary"):
            owner = extractor.port.get_func_start(ea)
            if owner is None:
                raise ValueError("Place the cursor inside a function.")
            if mode == "track" and not extractor.port.is_instruction_head(ea):
                raise ValueError("Place the cursor on an instruction.")
        elif mode in ("origin", "return"):
            insn = extractor._transfer_at(ea) if extractor.port.is_instruction_head(ea) else None
            if insn is None or not (insn.is_call or insn.mnem == "jmp"):
                raise ValueError("Place the cursor on a call or tail jump.")
        data = dialogs.settings(mode, defaults)
        if data is None or self.extractor is not extractor:
            return
        if revision != extractor._sync_database():
            raise ValueError("Database changed while choosing options. Retry on the updated database.")
        options = dialogs.arguments(data)
        request = mode, ea, data
        if mode == "track":
            index = models.number(data["index"])
            result = extractor.track_argument(owner, index, ea, **options)
            width = extractor.port.pointer_size()
            rows = list(models.tracking(result, lambda r: ida_idp.get_reg_name(r, width) or f"reg {r}"))
            self._table(_TRACKING, rows, revision, snapshot=result)
            return
        if mode == "summary":
            result = extractor.summarize_function(owner, **options)
            self._require_current(revision)
            rows = models.function_summary(result, lambda r, size: ida_idp.get_reg_name(r, size) or f"reg {r}")
            self._table(_SUMMARY, list(rows), revision, snapshot=result)
            return
        if mode in ("origin", "return"):
            if mode == "origin":
                index = models.number(data["index"])
                if options["num_args"] is not None and index >= options["num_args"]:
                    raise ValueError("The argument index must be below the argument count.")
                result = extractor.trace_origin(ea, index, **options)
                title = _ORIGIN
            else:
                result = extractor.trace_return(ea, **options)
                title = _RETURN
            self._require_current(revision)
            self._table(title, list(models.origins(result)), revision, snapshot=result)
            return
        options["arg_types"] = models.types(data["types"], options["num_args"])
        options["engine_mode"] = data["engine"]
        if mode == "call":
            target = models.parse_address(data["target"]) if data["target"] else None
            site = extractor.extract_call(ea, target, trace=True, **options)
            self.present(ExtractionReport(site.func_ea, (site,)), request, revision)
        else:
            targets = (owner,) if mode == "function" else models.targets(data["addresses"])
            job = extractor.start_batch(targets, trace=True, **options)
            _BatchTimer(self, job, request, revision).start()

    def present(self, report, request, revision):
        self.report, self.request, self.filters = report, request, {}
        self.names = {}
        self.revision = revision
        if _DETAILS in self.tables:
            self.tables[_DETAILS].Close()
        self.show(report)

    def show(self, report):
        self.current = report
        if report.call_sites:
            self._table(_RESULTS, models.SiteRows(report), self.revision)
        elif _RESULTS in self.tables:
            self.tables[_RESULTS].Close()
        text = models.summary(report)
        ui.msg(f"IDAnalysister · {text}\n")
        if not report.call_sites or not report.complete:
            ui.info(text)

    def details(self, rows):
        self._table(_DETAILS, rows, self.revision)

    def _table(self, title, rows, revision, *, snapshot=None):
        if title in self.tables:
            table = self.tables[title]
            table.rows = rows
            table.revision = revision
            table.snapshot = snapshot
            table.Refresh()
            if self.tables.get(title) is table:
                table.Activate()
        else:
            if title == _RESULTS:
                table = _Results(self, rows)
            else:
                table = _Table(self, title, [["Address", 16], ["Event", 22], ["Details", 84]], rows)
            table.revision = revision
            table.snapshot = snapshot
            extractor = self.extractor
            if table.Show() < 0:
                raise RuntimeError(f"Could not open {title}")
            if self.extractor is not extractor:
                # Show can dispatch database_closed before the table is registered.
                table.Close()
                return
            self.tables[title] = table

    def _require_current(self, revision):
        if self.extractor is None or revision != self.extractor._sync_database():
            raise ValueError("Database changed. Start a new analysis from the disassembly.")

    def export(self, report, revision, *, table=None):
        self._require_current(revision)
        extractor = self.extractor
        exporters = {".json": report.export_json}
        json_only = _JSON_TABLES[table.title] if table is not None else None
        if json_only:
            path = ui.ask_file(True, "*.json", f"Export {json_only} (.json)")
        else:
            exporters.update({".csv": report.export_csv, ".html": report.export_html})
            path = ui.ask_file(True, "*.json;*.csv;*.html", "Export current calls (.json, .csv or .html)")
        if not path or self.extractor is not extractor:
            return
        if table is not None and self.tables.get(table.title) is not table:
            return
        self._require_current(revision)
        export = exporters.get(Path(path).suffix.lower())
        if export is None:
            raise ValueError("Choose a .json file." if json_only else "Choose a .json, .csv or .html file.")
        _check_destination(Path(path))
        export(path)
        what = json_only or f"{report.call_count} calls"
        ui.msg(f"IDAnalysister · Exported {what}.\n")
