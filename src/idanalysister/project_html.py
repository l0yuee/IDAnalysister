"""Accessible, self-contained private review. No scripts or external resources."""
from __future__ import annotations

import json
from collections import defaultdict
from html import escape

_STYLE = """
:root { color-scheme: light dark; font: 16px/1.6 system-ui, sans-serif; }
body { max-width: 68rem; padding: 1rem; margin: auto; overflow-wrap: anywhere; }
article { margin: 1.6rem 0; border-top: 1px solid GrayText; }
h1,h2,summary { line-height: 1.35; }
h1 { font-size: 1.7rem; } h2 { font-size: 1.3rem; }
p { margin: .4rem 0; }
details { margin: .65rem 0; padding-inline-start: 1rem; border-inline-start: .18rem solid GrayText; }
details[open] { border-color: LinkText; }
summary { cursor: pointer; padding: .3rem 0; font-weight: 600; }
pre,code { white-space: pre-wrap; word-break: break-word; font-size: .9rem; }
pre { padding: .8rem; background: color-mix(in srgb, CanvasText 5%, Canvas); }
nav { display: flex; flex-wrap: wrap; gap: .7rem; } nav a { padding: .25rem .45rem; }
:target { outline: 2px solid LinkText; outline-offset: .3rem; }
"""


def _json(value):
    return escape(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False))


def _details(name, data):
    return f"<details><summary>{escape(name)}</summary><pre>{_json(data)}</pre></details>"


def _value(row):
    while row["type"] == "MemoryRef":
        row = row["value"]
    match row["type"]:
        case "Unknown":
            text = row["reason"]
        case "Symbolic":
            text = row["expr"]
        case "Concrete":
            text = json.dumps(row["value"], ensure_ascii=False)
        case _:
            text = row["type"]
    return escape(text if len(text) < 100 else text[:96] + "…")


def _display(document, label):
    kind = document["type"]
    yield f"<details><summary>{escape(kind)}</summary>"
    for key in ("complete", "paths_complete", "verified", "evidence_complete", "truncated"):
        if key in document:
            yield f"<code>{key} = {str(document[key]).lower()}</code> &nbsp; "
    if kind == "JointCall":
        for row in document["paths"]:
            values = ", ".join(_value(v) for v in row["values"])
            yield (f"<details><summary>{label('Path', '路径')} {row['path_id']} → "
                   f"<code>{escape(row['target'])} ({values})</code></summary>")
            if row["reason"]:
                yield f"<p>{escape(row['reason'])}</p>"
            if row["memory"]:
                yield f"<p>{label('Object', '对象')} · <code>{_value(row['memory']['value'])}</code></p>"
                yield _details(label("Byte ranges and writers", "字节范围与写入来源"), row["memory"]["spans"])
            yield _details(label("Branches", "分支条件"), row["decisions"])
            yield _details(label("Return values", "返回值"), row["returns"])
            yield "</details>"
    if kind == "MemoryChanges":
        for i, row in enumerate(document["paths"], 1):
            yield _details(f"{label('Path', '路径')} {i} · {label('Changes by field', '各字段变化')}", row["fields"])
    yield _details(label("Complete record", "完整记录"), document)
    yield "</details>"


def _review(project, label, prefix):
    book = project.session
    attached = defaultdict(list)
    for row in project.attachments():
        attached[row["snapshot"], row["func_ea"], row["call_ea"]].append(row)
    notes = defaultdict(list)
    for note in book.notes:
        notes[note.snapshot, *note.key[:2]].append(note)
    frames = book.history
    yield "<nav>"
    for i in range(len(frames)):
        yield f'<a href="#{prefix}-{i}">{label("Snapshot", "快照")} {i+1}</a>'
    yield "</nav>"
    for i, frame in enumerate(frames):
        build = escape(frame.build.build_id) if frame.build else label("Build unknown", "构建未记录")
        yield f'<article id="{prefix}-{i}"><h2>{label("Snapshot", "快照")} {i+1} · {build}</h2>'
        yield (f"<p>{label('Calls', '调用')} {len(frame.sites)} · "
               f"{label('Complete', '完整')} {str(frame.report.complete).lower()}</p>")
        if frame.parent is not None:
            diff = frames[frame.parent].report.diff_evidence(frame.report)
            yield _details(label("Evidence and coverage changes", "证据与覆盖变化"), diff.to_dict())
        for key, site in frame.sites.items():
            target, call = key
            yield f"<details><summary><code>{call:#x} → {target:#x}</code></summary>"
            for note in notes[i, *key]:
                yield _details(label("Recorded decision", "原判断"), note.to_dict())
            for arg in site.arguments:
                data = arg.to_dict()
                yield (f"<details><summary>Arg {arg.index} · {escape(data['evidence_level'])} · "
                       f"<code>{_value(data['processed_value'])}</code></summary><pre>{_json(data)}</pre></details>")
            for row in attached[i, *key]:
                yield from _display(row["document"], label)
                yield _details(label("Collection settings", "采集设置"), row["context"])
            yield "</details>"
        for row in attached[i, None, None]:
            yield from _display(row["document"], label)
        yield "</article>"
    if book.note_history:
        yield _details(label("Decision history", "判断历史"), [event.to_dict() for event in book.note_history])
    if project.reviews():
        yield _details(label("Independent opinions on active snapshot", "当前快照的独立意见"), project.reviews())


def render(project, language):
    if language not in ("en", "zh-CN"):
        raise ValueError("language must be en or zh-CN")

    def label(en, zh):
        return zh if language == "zh-CN" else en

    title = label("Private review", "本地复核")
    yield f'<!doctype html><html lang="{language}"><meta charset="utf-8">'
    yield '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
    yield '<meta name="viewport" content="width=device-width, initial-scale=1">'
    yield f"<title>{title} · IDAnalysister</title><style>{_STYLE}</style><body><main><h1>{title}</h1>"
    yield "<p>" + label("Contains addresses, data and notes. Keep private.",
                         "此页含地址、数据和备注，请妥善保管。") + "</p>"
    yield _details(label("Project counts", "项目统计"), project.overview())
    yield from _review(project, label, "current")
    for i, name in enumerate(project.references):
        yield f"<h2>{label('Reference', '参照构建')} · {escape(name)}</h2>"
        yield from _review(project.reference(name), label, f"ref-{i}")
    yield "</main></body></html>"
