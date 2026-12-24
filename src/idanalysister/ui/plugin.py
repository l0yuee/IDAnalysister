"""Native IDAPython entry point. IDB access stays on IDA's UI thread."""

from __future__ import annotations

import os
from dataclasses import replace
from uuid import uuid4
from contextlib import ExitStack
from pathlib import Path
from time import monotonic

import ida_idaapi
import ida_idp
import ida_kernwin as ui
import ida_loader
import ida_name
import ida_nalt

from idanalysister import ExtractionReport, ParamExtractor, QueryScope, ReturnPolicy
from idanalysister.api.batch import BatchJob
from idanalysister.api.targets import preview_targets
from idanalysister.ui import builds, dialogs, models, project_view, workbench

_ACTIONS = {
    "call": "Analyze this call…",
    "function": "Find callers of this function…",
    "batch": "Analyze multiple targets…",
    "discover": "Discover calls from this function",
    "track": "Track a parameter to cursor…",
    "summary": "Summarize this function…",
    "origin": "Trace argument origin…",
    "return": "Trace return value…",
    "last": "Show last results",
    "open_session": "Open review session or project…",
    "export": "Export call results…",
}
_RESULTS = "IDAnalysister · Arguments"
_EMPTY = "IDAnalysister · Empty report"
_OVERVIEW = "IDAnalysister · Call overview"
_REVIEW = "IDAnalysister · Review"
_INSPECT = "IDAnalysister · Selected call"
_CALL_TABLES = (_RESULTS, _OVERVIEW, _REVIEW, _INSPECT)
_DETAILS = "IDAnalysister · Evidence"
_TRACKING = "IDAnalysister · Parameter tracking"
_SUMMARY = "IDAnalysister · Function summary"
_ORIGIN = "IDAnalysister · Argument origin"
_RETURN = "IDAnalysister · Return value"
_PATHS = "IDAnalysister · Argument combinations"
_MEMORY = "IDAnalysister · Memory history"
_SHARE = "IDAnalysister · Redacted preview"
_DISCOVERY = "IDAnalysister · Calls from function"
_BUILDS = "IDAnalysister · Build comparison"
_JSON_TABLES = {_TRACKING: "tracking", _SUMMARY: "summary", _ORIGIN: "origin", _RETURN: "return",
                _PATHS: "paths", _MEMORY: "memory", _DISCOVERY: "discovery", _BUILDS: "build comparison",
                project_view.JOINT: "joint call", project_view.CHANGES: "memory comparison"}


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
        self._session = owner.session
        self.rows = rows
        self.extra_commands = {self.AddCommand(caption): key
                               for caption, key in project_view.ACTIONS.get(title, {}).items()}
        if title in _JSON_TABLES:
            self.json_command = self.AddCommand(f"Export {_JSON_TABLES[title]} JSON…")
        if title == _SHARE:
            self.share_command = self.AddCommand("Save redacted preview…")
        if title == _BUILDS:
            self.decisions = {self.AddCommand(caption): key for caption, key in builds.COMMANDS.items()}
        if title == _EMPTY:
            commands = {"history", "back", "save_session", "share", "compare_previous", "notes",
                        "project", "save_project", "tools"}
            self.history_commands = {self.AddCommand(caption): key for caption, key in workbench.COMMANDS.items()
                                     if key in commands}

    def OnGetSize(self):
        return len(self.rows)

    def OnGetLine(self, n):
        if not 0 <= n < len(self.rows):
            return ["", "", ""]
        detail = self.rows[n]
        return [models.address(detail.ea), models.clean(detail.kind), models.clean(detail.text, 2048)]

    def address(self, n):
        return self.rows[n].ea

    def OnSelectLine(self, n):
        if self.owner.busy or self.owner.task is not None:
            return (ui.Choose.NOTHING_CHANGED,)
        if self.owner.tables.get(self.title) is self and 0 <= n < len(self.rows):
            try:
                if self.title in project_view.NAVIGABLE:
                    self.owner.dispatch("project_action", 0, (self, "open", self.rows[n]))
                    return (ui.Choose.NOTHING_CHANGED,)
                if self.title in _CALL_TABLES and self.snapshot is not self.owner.current:
                    raise ValueError("Results changed. Reopen the current results.")
                ea = self.address(n)
                if ea is not None and self.owner.book and self.owner.book.readonly:
                    raise ValueError("Read-only history. Navigation is disabled for this database.")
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
        if self.owner.tables.get(self.title) is self and 0 <= n < len(self.rows) and cmd_id in self.extra_commands:
            self.owner.dispatch("project_action", 0, (self, self.extra_commands[cmd_id], self.rows[n]))
            return
        if (self.title == _EMPTY and self.owner.tables.get(self.title) is self
                and 0 <= n < len(self.rows) and cmd_id in self.history_commands):
            self.owner.dispatch(self.history_commands[cmd_id], 0, source=self)
            return
        if (self.title == _BUILDS and self.owner.tables.get(self.title) is self
                and 0 <= n < len(self.rows) and cmd_id in self.decisions):
            self.owner.dispatch("build_action", 0, (self, self.decisions[cmd_id], self.rows[n]))
            return
        if self.title == _SHARE and self.owner.tables.get(self.title) is self and cmd_id == self.share_command:
            self.owner.dispatch("save_preview", 0, self)
            return
        if (
            self.title in _JSON_TABLES
            and self.owner.tables.get(self.title) is self
            and cmd_id == self.json_command
        ):
            self.owner.dispatch("snapshot_json", 0, self)

    def OnClose(self):
        if self.owner.tables.get(self.title) is self:
            del self.owner.tables[self.title]


def _columns(title):
    columns = [["Call", 14], ["Caller", 22], ["Target", 22]]
    if title == _REVIEW:
        return columns + [["Parameter", 10], ["Review", 18], ["Processed value", 26], ["Context", 44]]
    columns.append(["Call status", 18])
    if title == _OVERVIEW:
        columns.append(["Review", 22])
        columns.extend([f"Arg{i}", 18] for i in range(models.OverviewRows.visible_args))
        return columns + [["More", 6]]
    return columns + [["Parameter", 20], ["Raw value", 28], ["Processed value", 32]]


class _Results(_Table):
    """All views use the same immutable call objects and command handlers."""

    def __init__(self, owner, title, rows):
        columns = _columns(title)
        super().__init__(owner, title, columns, rows)
        self._num_columns = len(columns)
        commands = {}
        if title != _OVERVIEW:
            commands["Show call overview"] = "overview"
        if title != _REVIEW:
            commands["Review arguments"] = "review"
        if title != _INSPECT:
            commands["Inspect this call"] = "inspect"
        if title != _OVERVIEW:
            commands["Evidence and alternatives"] = "evidence"
            commands["Inspect pointer memory…"] = "memory"
            commands["Compare pointer memory…"] = "changes"
            commands["Inspect joint call…"] = "joint"
            commands["Branch evidence"] = "branches"
            commands["Trace argument origin…"] = "row_origin"
        commands["Preview call comment"] = "preview"
        if title == _REVIEW:
            commands["Review decision…"] = "decision"
            commands["Show review notes"] = "notes"
            commands["Next pending review"] = "next_pending"
            commands["Analysis and review tools…"] = "tools"
        if title in (_RESULTS, _OVERVIEW):
            commands.update(workbench.COMMANDS)
            commands["Filter calls…"] = "filter"
            commands["Show conflicts only"] = "conflicts"
            commands["Show unknowns only"] = "unknowns"
            commands["Clear filter"] = "clear"
            commands["Statistics"] = "statistics"
            commands["Analyze again…"] = "again"
            commands["Export call results…"] = "export"
        commands["Analyze this call…"] = "single"
        commands["Export this call…"] = "export_one"
        self.commands = {self.AddCommand(caption): key for caption, key in commands.items()}

    def OnRefresh(self, n):
        if self.title == _RESULTS and self.owner.restore_position:
            target, call, index = self.owner.restore_position
            self.owner.restore_position = None
            for i in range(len(self.rows)):
                site, arg, _ = self.rows.at(i)
                if (site.func_ea, site.call_ea) == (target, call) and (index is None or (arg and arg.index == index)):
                    n = i
                    break
        return super().OnRefresh(n)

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
        if not 0 <= n < len(self.rows):
            return [""] * self._num_columns
        if (self._session is self.owner.session and self.owner.task is None and self.owner.extractor is not None
                and not (self.owner.book and self.owner.book.readonly)):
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
            self.owner.dispatch(self.commands[cmd_id], self.address(n), self.rows.at(n)[:2], source=self)


class _BatchTimer:
    """Cooperatively yield between sites; never invoke IDA from a worker thread."""

    interval = 15

    def __init__(self, owner, job, request, revision, checkpoint_path=None):
        self.owner = owner
        self.job = job
        self.checkpoint_path = checkpoint_path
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
                # User cancellation in tick() already saves a periodic checkpoint.
                # Teardown can occur during a database close or after an I/O error.
                # Abort the batch without asking the periodic writer to read the IDB.
                if isinstance(self.job, BatchJob):
                    BatchJob.cancel(self.job)
                else:
                    self.job.cancel()
        finally:
            if self.waiting:
                self.waiting = False
                ui.hide_wait_box()

    def tick(self):
        # user_cancelled() can pump events, even while this callback runs.
        if self.owner.task is not self:
            return -1
        if self.stepping or self.owner.busy:
            return self.interval
        self.stepping = True
        self.owner.busy = True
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
                    if report.complete:
                        self.owner._require_current(self.revision)
                    if self.checkpoint_path:
                        try:
                            self.owner._require_current(self.revision)
                            _check_destination(self.checkpoint_path)
                            self.job.save_checkpoint(self.checkpoint_path)
                            ui.msg("IDAnalysister · Saved private checkpoint.\n")
                        except Exception as exc:
                            _warning(f"Checkpoint not saved. {exc}")
                    if extractor is not self.owner.extractor:
                        return -1
                    if hasattr(self.job, "reused_sites"):
                        ui.msg(f"IDAnalysister · Reused {self.job.reused_sites} calls ({self.job.reuse_status}).\n")
                        if reasons := getattr(self.job, "reuse_reasons", None):
                            ui.msg("IDAnalysister · " + " · ".join(f"{k} {v}" for k, v in reasons.items()) + "\n")
                    self.owner.present(report, self.request, self.revision)
        except Exception as exc:
            if self.owner.task is self:
                self.stop()
            _warning(exc)
        finally:
            self.stepping = False
            self.owner.busy = False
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
        self.session = object()
        self.tables = {}
        self.book = self.project = self.restore_position = self.revision = None
        self.unsaved_identity = uuid4().hex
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
        self.session = object()
        extractor, self.extractor = self.extractor, None
        tables, self.tables = self.tables, {}
        self.report = self.current = self.request = None
        self.book = self.project = self.restore_position = self.revision = None
        self.unsaved_identity = uuid4().hex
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
        hooks, self.hooks = self.hooks, None
        actions, self.actions = self.actions, {}
        with ExitStack() as cleanup:
            cleanup.callback(self.release)
            for name in actions:
                cleanup.callback(ui.unregister_action, name)
            if hooks is not None:
                cleanup.callback(hooks.unhook)

    def dispatch(self, key, ea, selected=None, *, source=None):
        if self.busy or not self.actions:
            return
        self.busy = True
        try:
            if self.task is not None:
                raise ValueError("Finish or cancel the current analysis first.")
            if source is not None:
                if source.snapshot is not self.current:
                    raise ValueError("Results changed. Reopen the current results.")
                self._require_current(source.revision)
                if self.book and self.book.readonly and key not in workbench.READ_ONLY:
                    raise ValueError("Read-only history. This operation requires the original database.")
                workbench.remember(self, selected)
            if key == "project_action":
                project_view.action(self, *selected)
            elif key == "open_session" or key in workbench.COMMANDS.values() or key in (
                "save_preview", "memory", "joint", "changes",
            ):
                workbench.handle(self, key, selected, source)
            elif key == "build_action":
                builds.action(self, selected)
            elif key in ("function", "batch", "track", "call", "summary", "origin", "return", "discover"):
                self.analyze(key, ea, {"index": "0", "depth": "3"})
            elif key == "snapshot_json":
                self.export(selected.snapshot, selected.revision, table=selected)
            elif self.current is None:
                raise ValueError("Analyze a call or function first.")
            elif key == "again":
                self._require_current(self.revision)
                if self.request is None:
                    raise ValueError("No query settings in this snapshot.")
                self.analyze(*self.request, source=source)
            elif key in ("single", "row_origin"):
                site, arg = selected
                defaults = self.request[2].copy() if self.request else {}
                if self.request and self.request[0] == "batch" and (
                    preset := workbench.signature_for(self, site.func_ea)
                ):
                    defaults.update(abi=preset.abi, count="" if preset.count is None else str(preset.count),
                                    types=preset.types)
                if key == "single":
                    defaults["target"] = models.address(site.func_ea)
                    self.analyze("call", ea, defaults, source=source)
                else:
                    if arg is None:
                        raise ValueError("This call has no arguments.")
                    defaults.update(index=str(arg.index), depth="3")
                    self.analyze("origin", ea, defaults, source=source)
            elif key == "overview":
                self._view(_OVERVIEW, models.OverviewRows(self.current, self.book))
            elif key == "review":
                rows = models.ReviewRows(self.current, self.book)
                if rows:
                    self._view(_REVIEW, rows)
                else:
                    ui.info("No arguments require review in the current selection.")
            elif key in ("inspect", "export_one"):
                site = selected[0]
                targets = getattr(self.current, "reports", (self.current,))
                original = next(r for r in targets if r.func_ea == site.func_ea)
                scope = replace(original.scope, source="single") if original.scope else QueryScope("single")
                one = ExtractionReport(site.func_ea, (site,), cancelled=self.current.cancelled,
                                       scope=scope)
                if key == "inspect":
                    self._view(_INSPECT, models.SiteRows(one))
                else:
                    self.export(one, self.revision, table=source)
            elif key == "preview":
                self.details([models.Detail(ea, "Preview only", models.comment(selected[0]))])
            elif key in ("evidence", "branches"):
                if selected[1] is None:
                    raise ValueError("This call has no arguments.")
                self.details(list(models.evidence(*selected, branches_only=key == "branches")))
            elif key in ("filter", "conflicts", "unknowns"):
                if key == "filter":
                    data = dialogs.filters(self.filters)
                else:
                    fields = {"comparison": "conflict"} if key == "conflicts" else {"kind": "unknown"}
                    data = fields, fields
                if data is not None and self.report is not None:
                    if source is not None and self.tables.get(source.title) is not source:
                        return
                    self._require_current(self.revision)
                    fields, options = data
                    report = self.report.filter(**options)
                    if not report.call_sites:
                        raise ValueError("No matching calls. The previous view is unchanged.")
                    workbench.select_view(self, report, fields)
                    self.show(report, focus=source.title if source else _RESULTS)
            elif key == "clear":
                workbench.select_view(self, self.report, {})
                self.show(self.report, focus=source.title if source else _RESULTS)
            elif key == "last":
                self.show(self.current)
            elif key == "statistics":
                ui.info(models.summary(self.current))
            elif key == "export":
                self.export(self.current, self.revision, table=source)
        except Exception as exc:
            _warning(exc)
        finally:
            self.busy = False

    def analyze(self, mode, ea, defaults, *, source=None):
        if self.extractor is None:
            self.extractor = ParamExtractor()
        extractor = self.extractor
        revision = extractor._sync_database()
        if mode in ("function", "track", "summary", "discover"):
            owner = extractor.port.get_func_start(ea)
            if owner is None:
                raise ValueError("Place the cursor inside a function.")
            if mode == "track" and not extractor.port.is_instruction_head(ea):
                raise ValueError("Place the cursor on an instruction.")
            if mode == "discover":
                specs = workbench.signatures(self, revision)
                report = extractor.discover_calls(owner, analyze=bool(specs), signatures=specs)
                self._require_current(revision)
                if (self.book and not self.book.readonly and self.revision == revision
                        and any(s.caller_ea == owner for s in self.book.current.sites.values())):
                    project_view.attach(self, report, settings={"analyze": bool(specs),
                                        "signatures": [preset.to_dict() for preset in self.book.presets]})
                self._table(_DISCOVERY, list(models.discovered(report)), revision, snapshot=report)
                return
        elif mode in ("origin", "return"):
            insn = extractor._transfer_at(ea) if extractor.port.is_instruction_head(ea) else None
            if insn is None or not (insn.is_call or insn.mnem == "jmp"):
                raise ValueError("Place the cursor on a call or tail jump.")
        data = dialogs.settings(mode, defaults)
        if data is None or self.extractor is not extractor:
            return
        if source is not None and self.tables.get(source.title) is not source:
            return
        if revision != extractor._sync_database():
            raise ValueError("Database changed while choosing options. Retry on the updated database.")
        if mode == "batch":
            preview = preview_targets(extractor, data["addresses"])
            if data.get("preview") == "Preview only" or not preview.valid:
                rows = [models.Detail(c.address, c.status, f"{c.token} · {', '.join(c.matches)}")
                        for c in preview.choices]
                self._table(project_view.TARGETS, rows, revision)
                if not preview.valid:
                    preview.require()
                return
            targets = preview.require()
            for c in preview.choices:
                if c.status == "duplicate":
                    ui.msg(f"IDAnalysister · Skipping duplicate target {c.address:#x}.\n")
        options = dialogs.arguments(data)
        request = mode, ea, data
        if mode == "track":
            index = models.number(data["index"])
            result = extractor.track_argument(owner, index, ea, **options)
            self._require_current(revision)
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
        options["arg_types"] = models.types(data["types"], options["num_args"]) or None
        options["engine_mode"] = data["engine"]
        extractor.analysis_mode = data.get("analysis", "balanced")
        extractor.return_policy = (ReturnPolicy(workbench.signatures(self, revision))
                                   if data["returns"] == "On" else None)
        if mode == "call":
            target = None
            if data["target"]:
                target = project_view.single_target(extractor, data["target"])
            report = extractor.extract_call_report(ea, target, trace=True, **options)
            self._require_current(revision)
            self.present(report, request, revision)
        else:
            if mode == "function":
                targets = (owner,)
            if (mode == "batch" and self.book and self.book.presets and not self.book.readonly
                    and revision == self.revision):
                engine = options.pop("engine_mode")
                targets = self.book.targets(targets, **options)
                options = dict(engine_mode=engine)
            progress = data.get("progress", "Off")
            destination = None
            if progress == "Off":
                job = extractor.start_batch(targets, trace=True, **options)
            elif progress == "Periodic updates":
                from idanalysister.api.automation import CheckpointPolicy, resume_job

                settings = dialogs.periodic()
                if not settings or self.extractor is not extractor:
                    return
                path = ui.ask_file(True, "*.json", "Create or update a trusted checkpoint index (.json)")
                if not path or self.extractor is not extractor:
                    return
                if source is not None and self.tables.get(source.title) is not source:
                    return
                self._require_current(revision)
                if Path(path).suffix.lower() != ".json":
                    raise ValueError("Choose a .json file.")
                _check_destination(Path(path))
                policy = CheckpointPolicy(path, every=models.number(settings["every"]),
                                          chunk_size=models.number(settings["chunk"]), strategy=settings["strategy"])
                job = resume_job(extractor, targets, trace=True, database_id=workbench.identity(self),
                                 profile_id="ui-v3", policy=policy, **options)
            else:
                checkpoint = None
                if progress.startswith("Resume"):
                    checkpoint = ui.ask_file(False, "*.json", "Resume a trusted local checkpoint (.json)")
                    if not checkpoint or self.extractor is not extractor:
                        return
                    self._require_current(revision)
                if progress != "Resume":
                    path = ui.ask_file(True, "*.json", "Save private progress on completion or cancellation (.json)")
                    if not path or self.extractor is not extractor:
                        return
                    self._require_current(revision)
                    destination = Path(path)
                    if destination.suffix.lower() != ".json":
                        raise ValueError("Choose a .json file.")
                    _check_destination(destination)
                    if checkpoint and Path(checkpoint).resolve() == destination.resolve():
                        raise ValueError("Choose a new path to preserve the previous checkpoint.")
                if source is not None and self.tables.get(source.title) is not source:
                    return
                job = extractor.start_incremental(targets, trace=True, **options, database_id=workbench.identity(self),
                                                  profile_id="ui-v2", checkpoint=checkpoint)
            _BatchTimer(self, job, request, revision, destination).start()

    def present(self, report, request, revision):
        workbench.start_report(self, report, request, revision)
        report = self.book.current.report
        self.report, self.request, self.filters = report, request, {}
        self.names = {}
        self.revision = revision
        self.show(report)

    def _view(self, title, rows, *, activate=True):
        self._table(title, rows, self.revision, snapshot=self.current, activate=activate)

    def show(self, report, *, focus=_RESULTS):
        session = self.session
        if report is not self.current:
            for title in (_INSPECT, _DETAILS, _PATHS, _MEMORY, _SHARE, _BUILDS, _EMPTY, *project_view.TRANSIENT):
                if title in self.tables:
                    self.tables[title].Close()
                if self.session is not session:
                    return
        self.current = report
        # Refresh every open call view from exactly one selection. Preserve
        # the window where the filter was requested. Empty review lists close.
        for title, model in (
            (_RESULTS, models.SiteRows),
            (_OVERVIEW, lambda report: models.OverviewRows(report, self.book)),
            (_REVIEW, lambda report: models.ReviewRows(report, self.book)),
        ):
            if title not in self.tables and title != focus:
                continue
            rows = model(report)
            if rows:
                self._view(title, rows, activate=title == focus)
            elif title in self.tables:
                self.tables[title].Close()
            if self.session is not session:
                return
        text = models.summary(report)
        if not report.call_sites and self.book:
            self._view(_EMPTY, [models.Detail(None, "No calls", text)])
            if self.session is not session:
                return
        ui.msg(f"IDAnalysister · {text}\n")
        if self.session is session and (not report.call_sites or not report.complete):
            ui.info(text)

    def refresh_review(self):
        if project_view.PROJECT in self.tables:
            project_view.show(self)
        if _OVERVIEW in self.tables:
            self._view(_OVERVIEW, models.OverviewRows(self.current, self.book), activate=False)
        if _REVIEW in self.tables:
            rows = models.ReviewRows(self.current, self.book)
            if rows:
                self._view(_REVIEW, rows, activate=False)
            else:
                self.tables[_REVIEW].Close()

    def details(self, rows):
        self._table(_DETAILS, rows, self.revision)

    def _table(self, title, rows, revision, *, snapshot=None, activate=True):
        if title in self.tables:
            table = self.tables[title]
            table.rows = rows
            table.revision = revision
            table.snapshot = snapshot
            try:
                table.Refresh()
            except Exception:
                # A failed repaint could leave old addresses mapped to new
                # commands. Detach the chooser before allowing another action.
                if self.tables.get(title) is table:
                    del self.tables[title]
                    table.Close()
                raise
            if activate and self.tables.get(title) is table:
                table.Activate()
        else:
            if title in _CALL_TABLES:
                table = _Results(self, title, rows)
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
        if self.book and self.book.readonly:
            raise ValueError("Read-only history. Use the redacted preview to share a summary.")
        self._require_current(revision)
        extractor = self.extractor
        exporters = {".json": report.export_json}
        json_only = _JSON_TABLES.get(table.title) if table is not None else None
        if json_only:
            path = ui.ask_file(True, "*.json", f"Export {json_only} (.json)")
        else:
            exporters.update({".csv": report.export_csv, ".html": report.export_html})
            label = "current calls" if report is self.current else "this call"
            path = ui.ask_file(True, "*.json;*.csv;*.html", f"Export {label} (.json, .csv or .html)")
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
