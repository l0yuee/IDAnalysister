"""Interactive matching for two explicitly selected, local build snapshots."""
from __future__ import annotations

from dataclasses import dataclass

from idanalysister import BuildIdentity, BuildMatch, ReviewSession
from idanalysister.ui import models

COMMANDS = {
    "Confirm this match": "confirm",
    "Reject this match": "reject",
    "Undo last match decision": "undo",
    "Transfer matched notes and close": "transfer",
}


@dataclass(frozen=True)
class _Row(models.Detail):
    match: BuildMatch | None = None


def _site_text(key):
    return f"{models.address(key[1])} → {models.address(key[0])}"


class ComparisonView:
    """Keep old addresses out of the jump column. Only destinations are live."""

    def __init__(self, book, previous):
        self.previous = previous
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
                   f"{len(delta.ambiguous_before)} ambiguous · {len(delta.truncated_before)} truncated")
        for match in (*matches, *candidates):
            yield _Row(match.after[1], match.status,
                       f"Old {_site_text(match.before)} · New {_site_text(match.after)} · {', '.join(match.reasons)}",
                       match)
        for before, after in delta.rejected:
            yield _Row(after[1], "Rejected", f"Old {_site_text(before)} · New {_site_text(after)}")
        for before, after in delta.configuration_changed:
            yield _Row(after, "Settings changed", f"{models.address(before)} → {models.address(after)}")
        for pair in delta.changed:
            details = [f"Arg{a.index} {', '.join(a.fields)}" for a in pair.arguments]
            if pair.caller_changed:
                details.append("caller")
            yield _Row(pair.after.call_ea, "Evidence changed", " · ".join(details))
        for key in delta.unmatched_before:
            yield _Row(None, "Unmatched old", _site_text(key))
        for key in delta.unmatched_after:
            yield _Row(key[1], "Unmatched new", _site_text(key))
        for site in delta.removed:
            yield _Row(None, "Removed", _site_text((site.func_ea, site.call_ea)))
        for site in delta.added:
            yield _Row(site.call_ea, "Added", _site_text((site.func_ea, site.call_ea)))
        for gap in delta.uncovered:
            yield _Row(gap.site.call_ea if gap.missing_from == "before" else None, "Not covered",
                       f"{models.address(gap.site.call_ea)} · {gap.missing_from} · {gap.reason}")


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
    path = p.ui.ask_file(False, "*.json", "Compare with a local review session containing build context (.json)")
    if path and current():
        view = ComparisonView(app.book, ReviewSession.open(path))
        if current():
            app._table(p._BUILDS, list(view.rows()), app.revision, snapshot=view)


def action(app, selected):
    from idanalysister.ui import plugin as p

    table, key, row = selected
    if app.tables.get(p._BUILDS) is not table:
        return
    app._require_current(table.revision)
    view = table.snapshot
    if app.book is not view.book or app.report is not view.report or view.book.readonly:
        raise ValueError("Build context changed. Compare the active report again.")
    if key == "transfer":
        count = view.book.transfer_notes(view.previous, view.diff.mapping)
        table.Close()
        app.refresh_review()
        p.ui.info(f"Transferred {count} notes. Review them and save this session to keep them.")
        return
    if key == "undo":
        if not view.diff.undo():
            raise ValueError("No decision to undo.")
    elif row.match is None:
        raise ValueError("Select a proposed or accepted match.")
    elif key == "confirm":
        view.diff.confirm(row.match.before, row.match.after)
    elif key == "reject":
        view.diff.reject(row.match.before, row.match.after)
    else:
        raise ValueError("Unknown match action.")
    app._table(p._BUILDS, list(view.rows()), table.revision, snapshot=view)
