"""Interactive matching for two explicitly selected, local build snapshots."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from idanalysister import BuildIdentity, BuildMatch, ReviewSession
from idanalysister.api.reading import load_document
from idanalysister.project import ReviewProject
from idanalysister.ui import models

COMMANDS = {
    "Confirm this match": "confirm",
    "Reject this match": "reject",
    "Defer this match": "defer",
    "Compare pair evidence": "explain",
    "Confirm an independently verified pair…": "manual",
    "Mark verified addition…": "add",
    "Mark verified removal…": "remove",
    "Undo last match decision": "undo",
    "Save matching progress…": "save",
    "Resume matching progress…": "resume",
    "Archive build and decisions in project…": "archive",
    "Preview matched notes": "preview",
    "Transfer matched notes and close": "transfer",
}


@dataclass(frozen=True)
class _Row(models.Detail):
    match: BuildMatch | None = None
    before: tuple[int, int] | None = None
    after: tuple[int, int] | None = None


def _site_text(key):
    return f"{models.address(key[1])} → {models.address(key[0])}"


class ComparisonView:
    """Keep old addresses out of the jump column. Only destinations are live."""

    def __init__(self, book, previous, *, reference=None):
        self.previous = previous
        self.reference = reference or ReviewProject(previous)
        self.book = book
        self.report = book.current.report
        self.diff = book.compare_build(previous)

    def export_json(self, path):
        self.diff.export_json(path)

    def rows(self):
        delta = self.diff
        matches, candidates = delta.matches, delta.candidates
        yield _Row(None, "Build comparison",
                   f"{len(matches)} matched · {len(candidates)} pending · {len(delta.rejected)} rejected · "
                   f"{len(delta.ambiguous_before)} ambiguous · {len(delta.truncated_before)} truncated · "
                   f"{len(delta.deferred)} deferred")
        deferred = set(delta.deferred)
        for match in (*matches, *candidates, *delta.deferred):
            facts = delta.explain(match.before, match.after)
            detail = " · ".join(f"{key} {', '.join(names) or '—'}" for key, names in facts.items())
            yield _Row(match.after[1], "Deferred" if match in deferred else match.status,
                       f"Old {_site_text(match.before)} · New {_site_text(match.after)} · "
                       f"{', '.join(match.reasons)} · {detail}", match, match.before, match.after)
        for before, after in delta.rejected:
            yield _Row(after[1], "Rejected", f"Old {_site_text(before)} · New {_site_text(after)}")
        for before, after in delta.configuration_changed:
            yield _Row(after, "Settings changed", f"{models.address(before)} → {models.address(after)}")
        for before, after in delta.context_changed:
            yield _Row(after[1], "Code context changed", f"{_site_text(before)} → {_site_text(after)}")
        for pair in delta.changed:
            details = [f"Arg{a.index} {', '.join(a.fields)}" for a in pair.arguments]
            if pair.caller_changed:
                details.append("caller")
            yield _Row(pair.after.call_ea, "Evidence changed", " · ".join(details))
        for key in delta.unmatched_before:
            yield _Row(None, "Unmatched old", _site_text(key), before=key)
        for key in delta.unmatched_after:
            yield _Row(key[1], "Unmatched new", _site_text(key), after=key)
        for site in delta.removed:
            yield _Row(None, "Removed", _site_text((site.func_ea, site.call_ea)))
        for site in delta.added:
            yield _Row(site.call_ea, "Added", _site_text((site.func_ea, site.call_ea)))
        for gap in delta.uncovered:
            yield _Row(gap.site.call_ea if gap.missing_from == "before" else None, "Not covered",
                       f"{models.address(gap.site.call_ea)} · {gap.missing_from} · {gap.reason}")

    def evidence(self, pair):
        facts = self.diff.explain(pair.before, pair.after)
        old, new = self.previous.current, self.book.current
        left, right = dict(old.fingerprints).get(pair.before), dict(new.fingerprints).get(pair.after)
        yield models.Detail(None, "Earlier", models.comment(old.sites[pair.before]))
        yield models.Detail(pair.after[1], "Current", models.comment(new.sites[pair.after]))
        for label, fields in facts.items():
            for key in fields:
                a, b = getattr(left, key, None), getattr(right, key, None)
                yield models.Detail(None, label, f"{key} · {a or '—'} → {b or '—'}")
        yield models.Detail(None, "Review", "A unique suggestion can be wrong. Verify control flow independently.")

    def transfers(self):
        return self.book.preview_transfer(self.previous, self.diff.mapping)

    def notes(self, transfers):
        if not transfers:
            yield models.Detail(None, "No decisions", "Only accepted correspondences can transfer notes.")
        for item in transfers:
            note, new = item.source, item.destination
            yield models.Detail(None, item.status, f"{_site_text(note.key)} · {note.key[2]} · "
                                f"{note.decision} · {note.comment} → {_site_text(new)} · {new[2]}")
            if item.existing:
                yield models.Detail(new[1], "Current", f"{item.existing.decision} · {item.existing.comment}")


def capture(app, current):
    from idanalysister.ui import dialogs
    from idanalysister.ui import plugin as p

    book = app.book
    digest = getattr(p.ida_nalt, "retrieve_input_file_sha256", lambda: None)()
    base = getattr(p.ida_nalt, "get_imagebase", lambda: 0)()
    old = book.current.build
    defaults = dict(base=hex(base or 0), identifier=digest.hex() if type(digest) is bytes else "")
    if old:
        defaults.update(module=old.module, identifier=old.build_id, base=hex(old.image_base),
                        size=hex(old.image_size) if old.image_size else "")
    data = dialogs.build_settings(defaults)
    if not data or not current():
        return
    build = BuildIdentity(data["module"], data["identifier"], models.parse_address(data["base"]),
                          models.parse_address(data["size"]) if data["size"] else None)
    symbols = {}
    if data["symbols"] == "Include":
        entries = {ea for s in book.current.report.call_sites for ea in (s.func_ea, s.caller_ea) if ea is not None}
        symbols = {ea: name for ea in entries if (name := p.ida_name.get_ea_name(ea))}
    if not current():
        return
    features = app.extractor.fingerprint_calls(book.current.report, names=symbols)
    if current():
        book.set_build(build, features)
        if p._BUILDS in app.tables:
            app.tables[p._BUILDS].Close()
        app.refresh_review()
        p.ui.info(f"Captured {len(features)} calls for this snapshot. Save the review session to keep them.")


def compare(app, current):
    from idanalysister.ui import plugin as p

    if app.book.current.build is None:
        raise ValueError("Capture build context on this report first.")
    path = p.ui.ask_file(False, "*.json", "Compare with a review session or project containing build context (.json)")
    if path and current():
        data = load_document(path)
        reference = (ReviewProject.from_dict(data) if data.get("type") == "ReviewProject"
                     else ReviewProject(ReviewSession.from_dict(data)))
        view = ComparisonView(app.book, reference.session, reference=reference)
        if current():
            app._table(p._BUILDS, list(view.rows()), app.revision, snapshot=view)


def action(app, selected):
    from idanalysister.ui import dialogs, project_view
    from idanalysister.ui import plugin as p

    table, key, row = selected
    view = table.snapshot

    def current():
        if app.tables.get(p._BUILDS) is not table or view is not table.snapshot:
            return False
        app._require_current(table.revision)
        if app.book is not view.book or app.report is not view.report or view.book.readonly:
            raise ValueError("Build context changed. Compare the active report again.")
        return True

    if not current():
        return
    if key in ("preview", "transfer"):
        rows = view.transfers()
        if key == "preview" or any(t.status != "ready" for t in rows):
            app.details(list(view.notes(rows)))
            return
    if key == "transfer":
        count = view.book.transfer_notes(view.previous, view.diff.mapping)
        table.Close()
        app.refresh_review()
        p.ui.info(f"Transferred {count} notes. Review them and save this session to keep them.")
        return
    if key == "archive":
        label = dialogs.label("Archive build and current decisions")
        if label and current():
            project = project_view._project(app)
            logs = project.extras.setdefault("build_progress", {})
            if type(logs) is not dict:
                raise ValueError("Invalid archive index.")
            progress = view.diff.progress()
            project.archive(label["label"], view.reference)
            logs[label["label"]] = progress
            p.ui.info("Archived. Save the private project to retain these decisions.")
        return
    if key in ("save", "resume"):
        path = p.ui.ask_file(key == "save", "*.json", "Private matching progress (.json)")
        if not path or not current():
            return
        if key == "save":
            if Path(path).suffix.lower() != ".json":
                raise ValueError("Choose a .json file.")
            p._check_destination(Path(path))
            view.diff.save_progress(path)
            return
        if view.diff.progress()["actions"]:
            raise ValueError("Reopen the comparison before resuming a saved log.")
        view.diff.restore_progress(path)
    elif key in ("manual", "add", "remove"):
        defaults = {}
        for prefix, pair in (("old", row.before), ("new", row.after)):
            if pair:
                defaults[prefix+"_target"] = hex(pair[0])
                defaults[prefix+"_call"] = hex(pair[1])
        fields = dialogs.pair(defaults, key)
        if not fields or not current():
            return
        data = {k: models.parse_address(v) for k, v in fields.items()}
        a, b = data["old_target"], data["new_target"]
        if key == "add":
            view.diff.mark_added((b, data["new_call"]), before_target=a)
        elif key == "remove":
            view.diff.mark_removed((a, data["old_call"]), after_target=b)
        else:
            view.diff.confirm((a, data["old_call"]), (b, data["new_call"]))
    elif key == "undo":
        if not view.diff.undo():
            raise ValueError("No decision to undo.")
    elif row.match is None:
        raise ValueError("Select a proposed or accepted match.")
    elif key == "explain":
        app.details(list(view.evidence(row.match)))
        return
    elif key == "defer":
        view.diff.defer(row.match.before, row.match.after)
    elif key == "confirm":
        view.diff.confirm(row.match.before, row.match.after)
    elif key == "reject":
        view.diff.reject(row.match.before, row.match.after)
    else:
        raise ValueError("Unknown match action.")
    app._table(p._BUILDS, list(view.rows()), table.revision, snapshot=view)
