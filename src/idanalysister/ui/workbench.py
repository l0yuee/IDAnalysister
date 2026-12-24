"""Review commands. All IDB navigation and file choices stay on the UI thread."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

from idanalysister import ReviewSession, SignaturePreset, redacted_preview
from idanalysister.api.reading import load_document
from idanalysister.core.architecture import architecture_name
from idanalysister.project import ReviewProject
from idanalysister.ui import builds, models, project_view

COMMANDS = {
    "Project overview": "project",
    "Save review project…": "save_project",
    "Next pending review": "next_pending",
    "Analysis and review tools…": "tools",
    "Review decision…": "decision",
    "Show review notes": "notes",
    "Save target signature…": "preset",
    "Show argument combinations": "paths",
    "Compare with previous report": "compare_previous",
    "Show changed calls…": "changed",
    "Return to parent report": "back",
    "Review history…": "history",
    "Save review session…": "save_session",
    "Capture build context…": "capture_build",
    "Compare saved build…": "compare_build",
    "Preview redacted export": "share",
}
READ_ONLY = {"notes", "history", "back", "changed", "compare_previous", "share", "overview", "review", "inspect",
             "project", "next_pending", "tools",
             "evidence", "branches", "filter", "unknowns", "conflicts", "clear", "statistics", "preview", "last"}


def identity(app):
    """Use only the digest in local files. Never touch the original input path."""
    from idanalysister.ui import plugin as p

    name = p.ida_loader.get_path(p.ida_loader.PATH_TYPE_IDB)
    digest = getattr(p.ida_nalt, "retrieve_input_file_sha256", lambda: None)()
    base = getattr(p.ida_nalt, "get_imagebase", lambda: None)()
    revision = app.extractor.port.database_revision()
    if not name or revision is None:
        # A nameless database cannot be matched safely after the session ends.
        return app.unsaved_identity
    origin = os.path.normcase(os.path.abspath(name))
    payload = (origin, digest.hex() if isinstance(digest, bytes) else "", base,
               architecture_name(app.extractor.port))
    return hashlib.sha256(str(payload).encode("utf-8", "surrogatepass")).hexdigest()


def _revision_id(revision):
    return hashlib.sha256(str(revision).encode("utf-8")).hexdigest()


def start_report(app, report, request, revision):
    active = identity(app)
    if app.book is None or app.book.database_id != active:
        app.book = ReviewSession(active, architecture=architecture_name(app.extractor.port))
        app.project = ReviewProject(app.book)
    app.book.record(report, request=request, revision_id=_revision_id(revision))


def remember(app, selected):
    if app.book and not app.book.readonly and selected:
        site, arg = selected
        position = site.func_ea, site.call_ea, arg.index if arg else None
        # Project drill-down can inspect a call outside the filtered table.
        # Preserve the parent selection when operating in that detail view.
        if app.current is not app.report and not any(s is site for s in app.current.call_sites):
            return
        app.book.select(app.current, filters=app.filters, position=position)


def select_view(app, report, filters):
    """A disassembly action may start another query immediately after a filter."""
    if app.book and not app.book.readonly:
        old = app.book.current.position
        if old and not any((s.func_ea, s.call_ea) == old[:2] for s in report.call_sites):
            old = None
        app.book.select(report, filters=filters, position=old)
    app.filters = filters


def _restore(app):
    from idanalysister.ui import plugin as p

    frame = app.book.current
    app.report, app.request, app.filters = frame.report, frame.request, frame.filters.copy()
    app.names = {}
    app.restore_position = frame.position
    if frame.request and app.extractor:
        app.extractor.analysis_mode = frame.request[2].get("analysis", "balanced")
    app.show(frame.selection)
    if app.book and app.book.readonly:
        p.ui.info("Read-only snapshot. Database identity or revision differs. Navigation and reanalysis are disabled.")


def _read(app):
    from idanalysister.ui import plugin as p

    if app.extractor is None:
        app.extractor = p.ParamExtractor()
    ex = app.extractor
    revision = ex._sync_database()
    path = p.ui.ask_file(False, "*.json", "Open a local review session or project (.json)")
    if not path or app.extractor is not ex:
        return
    app._require_current(revision)
    data = load_document(path)
    access = dict(database_id=identity(app), revision_id=_revision_id(revision))
    project = (ReviewProject.from_dict(data, **access) if data.get("type") == "ReviewProject"
               else ReviewProject(ReviewSession.from_dict(data, **access)))
    app._require_current(revision)
    app.revision, app.book, app.project = revision, project.session, project
    _restore(app)
    if app.book is project.session and data.get("type") == "ReviewProject":
        project_view.show(app)


def _note_rows(book):
    for note in book.notes:
        func, call, index = note.key
        label = f"Arg{index}" if index is not None else "Call"
        state = book.status(*note.key)
        prefix = f"{models.address(call)} · " if state == "uncovered" else ""
        yield models.Detail(call if state != "uncovered" else None, f"{label} · {state}",
                            f"{prefix}{models.address(func)} · {note.comment} · {', '.join(note.tags)}")


def signature_for(app, ea):
    if app.book and not app.book.readonly:
        return next((preset for preset in app.book.presets if preset.func_ea == ea), None)
    return None


def signatures(app, revision):
    if app.book and app.revision == revision and not app.book.readonly:
        return {p.func_ea: p.as_spec() for p in app.book.presets}
    return {}


def _options(app, site):
    from idanalysister.ui import dialogs

    # A preset edited after this analysis is for a future batch. Use the
    # actual target's resolved convention and count, including in mixed batches.
    targets = getattr(app.report, "reports", (app.report,))
    scope = next((r.scope for r in targets if r.func_ea == site.func_ea), None)
    if scope and scope.convention and scope.num_args is not None:
        abi = scope.convention
        if (abi.startswith("inferred:") or "convention_origin=platform" in scope.settings
                or any("platform_convention" in a.assumptions for a in site.arguments)):
            abi = "Auto"
        elif abi not in dialogs.BUILTIN_TEMPLATES:
            raise ValueError("Reanalyze this call with a supported signature before inspecting it.")
        return dialogs.arguments(dict(abi=abi, count=str(scope.num_args)))
    if app.request is None:
        return dict(num_args=len(site.arguments))
    data = app.request[2]
    return dialogs.arguments(dict(abi=data.get("abi", "Auto"), count=data.get("count", "")))


def handle(app, key, selected, source):
    from idanalysister.ui import dialogs
    from idanalysister.ui import plugin as p

    if key == "open_session":
        _read(app)
        return
    book = app.book
    if not book:
        raise ValueError("No review session.")
    revision = app.revision

    def current():
        if app.book is not book or (source and app.tables.get(source.title) is not source):
            return False
        app._require_current(revision)
        return True

    if key in ("project", "save_project", "next_pending", "tools"):
        project_view.command(app, key, selected, current)
    elif key == "capture_build":
        builds.capture(app, current)
    elif key == "compare_build":
        builds.compare(app, current)
    elif key == "back":
        book.back()
        _restore(app)
    elif key == "history":
        data = dialogs.history(book)
        if data and current():
            book.visit(int(data["entry"].split(" ", 1)[0]) - 1)
            _restore(app)
    elif key == "save_session":
        path = p.ui.ask_file(True, "*.json", "Save private review history with raw evidence (.json)")
        if path and current():
            if Path(path).suffix.lower() != ".json":
                raise ValueError("Choose a .json file.")
            p._check_destination(Path(path))
            book.save(path)
            p.ui.msg("IDAnalysister · Saved local review history.\n")
            if app.project and app.project.overview()["attachments"]:
                p.ui.msg("IDAnalysister · Use Save review project to include collected evidence attachments.\n")
    elif key == "share":
        preview = redacted_preview(app.current, session=book)
        rows = [models.Detail(None, "Columns", " · ".join(preview.columns))]
        rows.extend(models.Detail(None, "Shared row", " · ".join("" if v is None else str(v) for v in row))
                    for row in preview.rows)
        app._table(p._SHARE, rows, revision, snapshot=preview)
    elif key == "save_preview":
        table = selected
        path = p.ui.ask_file(True, "*.json;*.csv;*.html", "Save these redacted rows (.json, .csv or .html)")
        if path and current() and app.tables.get(p._SHARE) is table:
            p._check_destination(Path(path))
            table.snapshot.export(path)
    elif key == "compare_previous":
        app.details(list(models.differences(book.compare(), current_targets=book.current.profiles)))
    elif key == "changed":
        data = dialogs.changes()
        if data and current():
            if book.current.parent is None:
                raise ValueError("No previous report.")
            old = book.history[book.current.parent].report
            field = data["field"]
            rows = app.report.filter_changes(old, field=None if field == "Any" else field)
            if not rows.call_count:
                raise ValueError("No matching changes.")
            select_view(app, rows, {})
            app.show(rows)
    elif key == "notes":
        rows = list(_note_rows(book))
        if rows:
            app.details(rows)
        else:
            p.ui.info("No review decisions recorded.")
    elif key == "decision":
        site, arg = selected
        pos = site.func_ea, site.call_ea, arg.index if arg else None
        data = dialogs.annotation(book.note(*pos))
        if data and current():
            tags = tuple(t.strip() for t in data["tags"].split(",") if t.strip())
            book.annotate(*pos, decision=data["decision"], comment=data["comment"], tags=tags)
            app.refresh_review()
            if app.book is book:
                app.details(list(_note_rows(book)))
    elif key == "preset":
        site, _ = selected
        previous = signature_for(app, site.func_ea)
        defaults = app.request[2].copy() if app.request else {}
        if previous:
            defaults.update(abi=previous.abi, count="" if previous.count is None else str(previous.count),
                            types=previous.types, width="Auto" if previous.return_size is None else str(previous.return_size))
        data = dialogs.signature(defaults)
        if data and current():
            count = models.number(data["count"]) if data["count"] else None
            width = None if data["width"] == "Auto" else models.number(data["width"])
            book.set_preset(SignaturePreset(site.func_ea, data["abi"], count, data["types"], width))
            if project_view.PRESETS in app.tables:
                app.tables[project_view.PRESETS].Close()
            p.ui.info("Target signature saved for the next batch.")
    elif key == "paths":
        site, _ = selected
        project_view.apply_policy(app)
        paths = app.extractor.extract_paths(site.call_ea, site.func_ea, **_options(app, site))
        if current():
            project_view.attach(app, paths, site)
            app._table(p._PATHS, list(models.joint_paths(paths)), revision, snapshot=paths)
    elif key in ("memory", "changes", "joint"):
        project_view.inspect(app, key, selected, current)
