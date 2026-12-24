"""Native project navigation. All comparisons use explicit snapshots and detached documents."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from idanalysister import DataType, MemoryRequest, MemorySummary, ReturnPolicy, SignaturePreset
from idanalysister.api.memory_presets import decode_summary, encode_summary
from idanalysister.api.reading import _object, _value, load_document
from idanalysister.api.reporting import _atomic_output
from idanalysister.api.targets import preview_targets
from idanalysister.api.trials import preview_signature
from idanalysister.conventions.templates import BUILTIN_TEMPLATES
from idanalysister.documents import save_evidence
from idanalysister.project import ReviewProject
from idanalysister.ui import models

PROJECT = "IDAnalysister · Project overview"
CAUSES = "IDAnalysister · Shared diagnostics"
PRESETS = "IDAnalysister · Preset trial"
OPINIONS = "IDAnalysister · Review opinions"
COUNTS = "IDAnalysister · Project counts"
TARGETS = "IDAnalysister · Target preview"
JOINT = "IDAnalysister · Joint call"
CHANGES = "IDAnalysister · Object changes"
NAVIGABLE = (PROJECT, CAUSES)
TRANSIENT = (*NAVIGABLE, PRESETS, OPINIONS, COUNTS, JOINT, CHANGES)
ACTIONS = {
    PROJECT: {"Open selected evidence": "open", "Save review project…": "save_project",
              "Preview project counts": "counts"},
    CAUSES: {"Review affected calls": "open"},
    PRESETS: {"Apply previewed preset": "apply", "Discard preview": "discard"},
    OPINIONS: {"Keep both opinions": "merge", "Discard preview": "discard"},
    COUNTS: {"Save these counts…": "save_counts"},
}
TOOLS = {
    "Filter by decision and tag": "filter_notes",
    "Shared diagnostics": "causes",
    "Decision history": "history_notes",
    "Undo last decision": "undo_note",
    "Try helper signature": "trial",
    "Undo last signature preset": "undo_preset",
    "Preview memory summary": "contract",
    "Inspect joint call without memory": "joint_raw",
    "Preview project counts": "counts",
    "Export decisions in this selection": "opinions",
    "Preview independent decisions": "merge",
    "Undo last opinion import": "undo_merge",
    "Compare an archived build": "archive",
}
READ_ONLY = {"filter_notes", "causes", "history_notes", "counts", "next_pending", "project"}


@dataclass(frozen=True)
class _Row(models.Detail):
    action: str = ""
    payload: object = None


@dataclass(frozen=True)
class _Document:
    document: dict

    def export_json(self, path):
        save_evidence(self.document, path)


def _project(app):
    if app.project is None or app.project.session is not app.book:
        app.project = ReviewProject(app.book)
    return app.project


def apply_policy(app):
    """The displayed snapshot supplies the policy, even after a failed query or a history change."""
    from idanalysister.ui.workbench import signatures

    data = app.request[2] if app.request else {}
    app.extractor.analysis_mode = data.get("analysis", "balanced")
    app.extractor.return_policy = (ReturnPolicy(signatures(app, app.revision))
                                   if data.get("returns") == "On" else None)


def attach(app, document, site=None, arg=None, *, settings=None):
    project = _project(app)
    project.attach(document, func_ea=site.func_ea if site else None, call_ea=site.call_ea if site else None,
                   arg_index=arg.index if arg else None, settings=settings, extractor=app.extractor)
    if PROJECT in app.tables:
        show(app)


def _summary(item):
    return json.dumps(item, ensure_ascii=False, separators=(",", ":"))


def _write(path, doc):
    with _atomic_output(path) as stream:
        stream.write(_summary(doc) + "\n")


def _save(app, title):
    from idanalysister.ui import plugin as p

    path = p.ui.ask_file(True, "*.json", title)
    if path:
        if Path(path).suffix.lower() != ".json":
            raise ValueError("Choose a .json file.")
        p._check_destination(Path(path))
    return path


def _scope_row(frame, index):
    build = frame.build.build_id if frame.build else "build unknown"
    return _Row(None, f"Snapshot {index+1}", f"{frame.report.call_count} calls · {build}", "frame", index)


def _overview(project):
    book = project.session
    frame = book.current
    yield _Row(None, "Project", " · ".join(f"{k} {v}" for k, v in project.overview().items()))
    for i, snapshot in enumerate(book.history):
        yield _scope_row(snapshot, i)
    for name in project.references:
        yield _Row(None, "Archived build", name, "reference", name)
    for key in book.queue(report=frame.report):
        target, call, index = key
        label = f"Arg{index}" if index is not None else "Call"
        yield _Row(None, book.status(*key), f"{call:#x} → {target:#x} · {label}", "site", key)
    if frame.parent is not None:
        delta = book.compare()
        for row in delta.changed:
            key = row.after.func_ea, row.after.call_ea, None
            fields = [f"Arg{a.index} {', '.join(a.fields)}" for a in row.arguments]
            yield _Row(None, "Evidence changed", f"{key[1]:#x} · " + " · ".join(fields), "site", key)
        for gap in delta.uncovered:
            index = frame.parent if gap.missing_from == "after" else book.cursor
            key = (gap.site.func_ea, gap.site.call_ea, None)
            yield _Row(None, "Not covered", f"{key[1]:#x} · {gap.reason} · missing {gap.missing_from}",
                       "historic", (index, key))
    for note in book.notes:
        if book.status(*note.key) == "uncovered":
            yield _Row(None, "Not covered", f"{note.key[1]:#x} · previous decision", "historic",
                       (note.snapshot, note.key))
    votes = {}
    opinions = project.reviews()
    for review in opinions:
        for row in review["rows"]:
            labels = votes.setdefault(tuple(row["key"]), set())
            if row["local"]:
                labels.add(row["status"])
            labels.add(row["incoming"]["decision"])
    for review in opinions:
        for row in review["rows"]:
            func, call, index = row["key"]
            other = row["incoming"]["decision"]
            label = "Conflict" if len(votes[tuple(row["key"])]) > 1 else "Opinion"
            text = f"{call} · {row['status']} / {review['reviewer']} {other} · {row['incoming']['comment']}"
            yield _Row(None, label, text, "site", (int(func, 16), int(call, 16), index))
    for row in project.attachments(book.cursor):
        doc = row["document"]
        loc = models.address(row["call_ea"]) or doc.get("caller_ea", "")
        yield _Row(None, doc["type"], f"{loc} · {row['id'][:12]} · open collected evidence", "attachment", row)
    for (target, call), site in frame.sites.items():
        yield _Row(None, "Call", f"{call:#x} → {target:#x} · {models.comment(site)}", "site", (target, call, None))


def show(app):
    app._table(PROJECT, list(_overview(_project(app))), app.revision, snapshot=(app.book, app.book.current, None))


def _detail(app, key):
    from idanalysister.ui import plugin as p

    app.book.current.check(key)
    site = app.book.current.sites[key[:2]]
    if key[2] is None:
        from idanalysister import ExtractionReport
        app._view(p._INSPECT, models.SiteRows(ExtractionReport(key[0], (site,))))
    else:
        app.details(list(models.evidence(site, site.argument(key[2]))))


def _open(app, row):
    from idanalysister.ui import plugin as p, workbench

    book = app.book
    if row.action == "frame":
        book.visit(row.payload)
        workbench._restore(app)
        if app.book is book:
            show(app)
    elif row.action == "site":
        _detail(app, row.payload)
    elif row.action == "historic":
        snapshot, key = row.payload
        # No old locations are emitted as jump targets for a different frame.
        site = book.history[snapshot].sites[key[:2]]
        app.details([models.Detail(None, f"Snapshot {snapshot+1}", models.comment(site))])
    elif row.action == "attachment":
        app.details(list(_evidence(row.payload)))
    elif row.action == "reference":
        archived = _project(app).reference(row.payload)
        app.details([models.Detail(None, label, str(value)) for label, value in archived.overview().items()])
    elif row.action == "cause":
        app._view(p._REVIEW, models.ReviewRows(app.current, book, keys=row.payload))


def _plain_rows(record, prefix=""):
    """Keep paths, spans, diagnostics and complete long values separate in the chooser."""
    if isinstance(record, dict):
        for field, value in record.items():
            name = f"{prefix}.{field}" if prefix else field
            yield from _plain_rows(value, name)
    elif isinstance(record, list):
        for i, value in enumerate(record):
            yield from _plain_rows(value, f"{prefix}[{i}]")
    else:
        text = str(record)
        if text:
            for i in range(0, len(text), 1900):
                yield models.Detail(None, prefix, text[i:i+1900])


def _evidence(row):
    from idanalysister import documents

    doc = row["document"]
    yield models.Detail(None, doc["type"], "Stored evidence · " + row["id"][:12])
    if doc["type"] == "CallPaths":
        yield from models.joint_paths(documents._paths(doc))
    elif doc["type"] == "MemoryReport":
        yield from models.memory_history(documents._memory(doc))
    elif doc["type"] == "DiscoveryReport":
        yield from models.discovered(documents._discovery(doc))
    elif doc["type"] == "JointCall":
        yield from _joint_rows(doc)
    elif doc["type"] == "MemoryChanges":
        yield from _change_rows(doc)
    else:
        yield from _plain_rows(doc)
    yield from _plain_rows(row["context"], "context")


def _joint_rows(doc):
    yield models.Detail(None, "Joint coverage", " · ".join(
        f"{k} {doc[k]}" for k in ("complete", "verified", "evidence_complete", "is_unique", "truncated")))
    for path in doc["paths"]:
        target = path["target"]
        yield models.Detail(int(target, 16) if target else None, f"Path {path['path_id']}",
                            f"{target} · conditions {path['verified']} · evidence {path['evidence_complete']}")
        for i, (raw, final) in enumerate(zip(path["raw_values"], path["values"], strict=True)):
            yield models.Detail(None, f"Arg{i}", f"{models.display(_value(raw))} → {models.display(_value(final))}")
        for step in path["decisions"]:
            yield models.Detail(int(step["ea"], 16), "Branch", step["detail"])
        if path["memory"]:
            for span in path["memory"]["spans"]:
                ea = span["ea"]
                yield models.Detail(None if ea is None else int(ea, 16), span["source"],
                                    f"+{span['offset']} · {span['data_hex'] or 'unknown'}")
        for field in ("assumptions", "origins", "returns", "reason", "target_evidence"):
            if path.get(field):
                yield from _plain_rows(path[field], field)
    for group in ("limits", "excluded", "unresolved"):
        yield from _plain_rows(doc[group], group)


def _change_rows(document):
    yield models.Detail(None, "Object observations", f"{document['before_ea']} → {document['after_ea']} · "
                        f"complete {document['complete']} · truncated {document['truncated']}")
    for i, path in enumerate(document["paths"], 1):
        yield models.Detail(None, f"Route {i}", path["reason"] or " → ".join(path["blocks"]))
        for field in path["fields"]:
            old = field.get("before", {}).get("data_hex")
            new = field.get("after", {}).get("data_hex")
            yield models.Detail(None, field["name"] or "Object",
                                f"+{field['offset']} · {field['change']} · {old} → {new}")
            for event in field.get("writes", ()):
                yield models.Detail(int(event["ea"], 16), event["kind"], event["detail"] or event["summary"])
            for period in ("before", "after"):
                for span in field.get(period, {}).get("spans", ()):
                    ea = span["ea"]
                    yield models.Detail(int(ea, 16) if ea else None, f"{period} {span['source']}",
                                        f"+{span['offset']} · {span['size']} bytes · {span['data_hex']}")
    yield from _plain_rows(document["failures"], "failure")


def _request(arg, data, port):
    if arg is None:
        raise ValueError("Select a pointer argument.")
    if bool(data["size"]) == bool(data["length"]):
        raise ValueError("Specify exactly one byte count or length argument.")
    kind = data.get("object", "Bytes")
    obj = None
    if kind == "Named":
        obj = port.get_named_type(data["typename"]) or DataType.named(data["typename"])
    elif kind != "Bytes":
        obj = DataType.integer(int(kind[1:]) // 8)
    if data["size"]:
        return MemoryRequest.argument(arg.index, models.number(data["size"]), data_type=obj)
    return MemoryRequest.argument(arg.index, length_from_arg=models.number(data["length"]),
                                  element_size=models.number(data["element"]), data_type=obj)


def inspect(app, key, selected, current):
    from idanalysister.ui import dialogs

    site, arg = selected
    data = {} if key == "joint_raw" else dialogs.memory_range(key)
    if data is None or not current():
        return
    if key == "joint_raw":
        arg = None
    request = None if key == "joint_raw" else _request(arg, data, app.extractor.port)
    extractor = app.extractor
    original = extractor.return_policy
    try:
        _observe(app, key, site, arg, data, request, current)
    finally:
        extractor.return_policy = original


def _observe(app, key, site, arg, data, request, current):
    from idanalysister.ui import plugin as p, workbench

    summaries = app.book.memory_presets if data.get("contracts") == "Use declared effects" else {}
    settings = dict(data, summaries={hex(t): encode_summary(s, app.book.architecture) for t, s in summaries.items()})
    apply_policy(app)
    options = workbench._options(app, site)
    if key == "memory":
        report = app.extractor.trace_memory(site.call_ea, request, func_ea=site.func_ea, summaries=summaries,
                                            after_call=data["timing"] == "After", **options)
        if current():
            attach(app, report, site, arg, settings=settings)
            app._table(p._MEMORY, list(models.memory_history(report)), app.revision, snapshot=report)
        return
    if key == "changes":
        from idanalysister.memory.changes import compare_memory

        before = models.parse_address(data["before"])
        document = compare_memory(app.extractor, before, site.call_ea, request, summaries=summaries,
                                  after_call=data["timing"] == "After", cancelled=p.ui.user_cancelled, **options)
        title, rows = CHANGES, _change_rows(document)
    else:
        from idanalysister.joint import inspect_call

        # The target layout belongs to the selected report. Later edits to a
        # preset must not quietly replace Auto with a different convention.
        specs = workbench.signatures(app, app.revision)
        specs.pop(site.func_ea, None)
        if app.extractor.return_policy is not None:
            app.extractor.return_policy = ReturnPolicy(specs)
        settings["signatures"] = [preset.to_dict() for preset in app.book.presets if preset.func_ea in specs]
        document = inspect_call(app.extractor, site.call_ea, site.func_ea, request=request,
                                signatures=specs, summaries=summaries, cancelled=p.ui.user_cancelled, **options)
        title, rows = JOINT, _joint_rows(document)
    if current():
        attach(app, document, site, arg, settings=settings)
        app._table(title, list(rows), app.revision, snapshot=_Document(document))


def single_target(extractor, token):
    if "," in token:
        raise ValueError("Choose exactly one target.")
    ea, = preview_targets(extractor, token).require()
    return ea


def _trial(app, site, current):
    from idanalysister.ui import dialogs, workbench

    helper = next((s.func_ea for a in site.arguments if a.return_trace for s in a.return_trace.steps), None)
    data = dialogs.trial(dict(helper=models.address(helper)))
    if not data or not current():
        return
    ea = single_target(app.extractor, data["helper"])
    count = models.number(data["count"]) if data["count"] else None
    width = None if data["width"] == "Auto" else models.number(data["width"])
    preset = SignaturePreset(ea, data["abi"], count, return_size=width)
    apply_policy(app)
    trial = preview_signature(app.extractor, site.call_ea, preset, func_ea=site.func_ea,
                              policy=ReturnPolicy(workbench.signatures(app, app.revision)),
                              engine_mode=app.request[2].get("engine", "raw") if app.request else "raw",
                              **workbench._options(app, site))
    rows = [models.Detail(ea, "Helper declaration", f"{trial.previous_source} → {trial.candidate_source} · "
                          f"{preset.abi} · {count} arguments · width {width}"),
            models.Detail(site.call_ea, "Scope", f"Single call, scalar returns on both sides, raw inputs · "
                          f"dependent arguments {trial.affected}"),
            models.Detail(None, "Before", models.comment(trial.before.call_sites[0])),
            models.Detail(None, "After", models.comment(trial.after.call_sites[0]))]
    rows.extend(models.differences(trial.difference, current_targets={site.func_ea}))
    if current():
        app._table(PRESETS, rows, app.revision, snapshot=(app.book, app.book.current, preset))


def _contract(app, site, current):
    from idanalysister.ui import dialogs

    data = dialogs.memory_summary(dict(target=hex(site.func_ea)))
    if not data or not current():
        return
    ea = single_target(app.extractor, data["target"])
    book = app.book
    kind = data["summary"]
    new = None
    if kind == "Custom effects":
        try:
            effects = json.loads(data["effects"], object_pairs_hook=_object)
        except (RecursionError, json.JSONDecodeError) as exc:
            raise ValueError("expected a JSON array of output effects") from exc
        if not effects:
            raise ValueError("describe at least one effect")
        new = decode_summary(dict(abi=data["abi"], effects=effects, name="custom",
                                  num_args=models.number(data["count"]) if data["count"] else None,
                                  returns_arg=models.number(data["returns_arg"]) if data["returns_arg"] else None,
                                  stack_cleanup=models.number(data["cleanup"]) if data["cleanup"] else None),
                             book.architecture)
    elif kind != "Remove preset":
        new = {"memcpy": MemorySummary.memcpy, "memmove": MemorySummary.memmove,
               "memset": MemorySummary.memset}[kind](BUILTIN_TEMPLATES.get(data["abi"]))
    rows = [models.Detail(ea, "Scope", "Only explicit memory queries that opt into all declared effects.")]
    old = book.memory_presets.get(ea)
    for label, summary in (("Before", old), ("After", new)):
        text = _summary(encode_summary(summary, book.architecture)) if summary else "No preset"
        rows.append(models.Detail(ea, label, text))
    if current():
        app._table(PRESETS, rows, app.revision, snapshot=(book, book.current, (ea, new)))


def _review(app, keys):
    from idanalysister.ui import plugin as p

    if not keys:
        p.ui.info("No matching review tasks.")
        return
    app._view(p._REVIEW, models.ReviewRows(app.current, app.book, keys=keys))


def _counts(app):
    data = _project(app).redacted()
    app._table(COUNTS, list(_plain_rows(data)), app.revision, snapshot=(app.book, app.book.current, data))


def _collaborate(app, key, current):
    from idanalysister.ui import builds, dialogs, plugin as p

    project = _project(app)
    if key == "archive":
        if not project.references:
            raise ValueError("No archived builds. Archive a comparison in the build window first.")
        answer = dialogs.tools(project.references)
        if answer and current():
            previous = project.reference(answer["action"])
            view = builds.ComparisonView(app.book, previous.session, reference=previous)
            log = project.extras.get("build_progress", {}).get(answer["action"])
            if log is not None:
                if type(log) is not dict:
                    raise ValueError("Invalid matching log.")
                view.diff.restore_progress(log)
            app._table(p._BUILDS, list(view.rows()), app.revision, snapshot=view)
    elif key == "opinions":
        data = dialogs.label("Reviewer alias")
        if not data or not current():
            return
        visible = {(site.func_ea, site.call_ea) for site in app.current.call_sites}
        keys = [n.key for n in app.book.notes if n.snapshot == app.book.cursor and n.key[:2] in visible]
        packet = project.opinions(data["label"], keys)
        path = _save(app, "Save private decisions with comments and addresses (.json)")
        if path and current():
            _write(path, packet)
    elif key == "merge":
        path = p.ui.ask_file(False, "*.json", "Open private review opinions")
        if path and current():
            packet = load_document(path)
            review = project.preview_merge(packet)
            rows = [models.Detail(None, review["reviewer"], "Already imported" if review["duplicate"]
                                  else "Preview only. Existing decisions are preserved.")]
            for row in review["rows"]:
                prior = row["local"] or {}
                other = row["incoming"]
                rows.append(models.Detail(None, "Conflict" if row["conflict"] else "Opinion",
                                          f"{row['key']} · {row['status']} {prior.get('comment','')} / "
                                          f"{other['decision']} {other['comment']}"))
            app._table(OPINIONS, rows, app.revision, snapshot=(app.book, app.book.current, packet))
    elif key == "undo_merge":
        reviews = project.reviews()
        if not reviews:
            raise ValueError("No imported opinions.")
        project.undo_merge(reviews[-1]["id"])
        show(app)


def command(app, key, selected, current):
    from idanalysister.ui import dialogs, plugin as p

    book = app.book
    if key == "tools":
        options = {k: v for k, v in TOOLS.items() if (not book.readonly or v in READ_ONLY)
                   and (selected or v not in ("contract", "trial", "joint_raw"))}
        data = dialogs.tools(options)
        if not data or not current():
            return
        key = options[data["action"]]
    if book.readonly and key not in READ_ONLY:
        raise ValueError("Read-only project.")
    if key == "project":
        show(app)
    elif key == "save_project":
        path = _save(app, "Save entire private review project with evidence and comments (.json)")
        if path and current():
            _project(app).save(path)
            p.ui.msg("IDAnalysister · Saved private project.\n")
    elif key == "next_pending":
        site, arg = selected
        position = book.next_pending((site.func_ea, site.call_ea, arg.index if arg else None), report=app.current)
        _review(app, [position] if position else [])
    elif key == "filter_notes":
        data = dialogs.reviews()
        if data and current():
            status = None if data["status"] == "Outstanding" else data["status"]
            _review(app, book.queue(report=app.current, status=status, tag=data["tag"] or None))
    elif key == "causes":
        rows = [_Row(None, c.kind, f"{c.calls} calls · {models.address(c.ea)} · {c.detail}", "cause", c.positions)
                for c in book.causes(report=app.current)]
        if rows:
            app._table(CAUSES, rows, app.revision, snapshot=(book, book.current, None))
        else:
            p.ui.info("No outstanding diagnostics in this selection.")
    elif key == "history_notes":
        rows = [models.Detail(None, e.action, f"Snapshot {e.note.snapshot+1} · {e.note.key} · {e.note.decision} · "
                              f"{e.note.comment} · {', '.join(e.note.tags)}" +
                              (f" · source {e.source}" if e.source else "")) for e in book.note_history]
        if rows:
            app.details(rows)
        else:
            p.ui.info("No decisions yet.")
    elif key in ("undo_note", "undo_preset"):
        ok = book.undo_note() if key == "undo_note" else book.undo_preset()
        if key == "undo_preset" and PRESETS in app.tables:
            app.tables[PRESETS].Close()
        if not ok:
            p.ui.info("No earlier edit to undo.")
        app.refresh_review()
    elif key == "trial":
        _trial(app, selected[0], current)
    elif key == "contract":
        _contract(app, selected[0], current)
    elif key == "joint_raw":
        inspect(app, key, selected, current)
    elif key == "counts":
        _counts(app)
    else:
        _collaborate(app, key, current)


def action(app, table, key, row):
    """Validate both the originating table and its frame before applying a preview."""
    from idanalysister.ui import plugin as p

    book, frame, data = table.snapshot

    def current():
        if app.tables.get(table.title) is not table or app.book is not book:
            return False
        app._require_current(table.revision)
        if frame.report is not book.current.report or frame.build != book.current.build:
            raise ValueError("Review snapshot changed. Reopen the preview.")
        return True

    if not current():
        return
    if key == "open":
        _open(app, row)
    elif key == "discard":
        table.Close()
    elif key == "save_project":
        command(app, key, None, current)
    elif key == "counts":
        _counts(app)
    elif key == "save_counts":
        path = _save(app, "Save previewed project counts (.json)")
        if path and current():
            _write(path, data)
    elif key == "merge":
        _project(app).merge(data)
        table.Close()
        show(app)
    elif key == "apply":
        if type(data) is SignaturePreset:
            book.set_preset(data)
        else:
            book.set_memory_preset(*data)
        table.Close()
        p.ui.info("Updated review presets for future queries. No IDB changes.")
