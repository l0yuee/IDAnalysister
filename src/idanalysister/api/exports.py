"""Static, portable views of call-site reports. No IDA session is needed.

Use the JSON encoder's allowlist throughout. In particular, never interpolate
the repr of an arbitrary value supplied by a post-processor. Only one call's
evidence is converted at a time, even when exporting a large batch.
"""

from __future__ import annotations

import csv
import json
import unicodedata
from dataclasses import replace
from html import escape
from os import PathLike
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from idanalysister.api.results import BatchReport, ExtractionReport

    type _Report = BatchReport | ExtractionReport


class ExportMixin:
    def export_csv(self, path: str | PathLike[str]) -> None:
        """Export the current selection as UTF-8 CSV with a BOM."""
        export_csv(self, path)

    def export_html(self, path: str | PathLike[str]) -> None:
        """Export a self-contained report with expandable evidence."""
        export_html(self, path)


class _Selection:
    def __init__(self, report: _Report):
        from idanalysister.api.reporting import to_dict
        from idanalysister.api.results import ArgumentResult, BatchReport, CallSiteResult, ExtractionReport

        if type(report) is ExtractionReport:
            self.targets = (report,)
            metadata = to_dict(replace(report, call_sites=()))
        elif type(report) is BatchReport:
            self.targets = report.reports
            if any(type(target) is not ExtractionReport for target in self.targets):
                raise TypeError("expected an ExtractionReport per target")
            stripped = tuple(replace(target, call_sites=()) for target in self.targets)
            metadata = to_dict(replace(report, reports=stripped))
        else:
            raise TypeError("expected an ExtractionReport or BatchReport")
        # Statistics traverse the record hierarchy before the first site is rendered.
        for target in self.targets:
            for site in target.call_sites:
                if type(site) is not CallSiteResult or any(
                    type(arg) is not ArgumentResult for arg in site.arguments
                ):
                    raise TypeError("expected a CallSiteResult with ArgumentResult entries")
                if site.func_ea != target.func_ea:
                    raise ValueError("call site belongs to a different target")
        self.failures = metadata.get("failures", ())
        self.complete = metadata.get("complete", True)
        seen = {hex(target.func_ea) for target in self.targets}
        seen.update(failure["func_ea"] for failure in self.failures)
        self.pending = [ea for ea in metadata.get("requested_targets", ()) if ea not in seen]


def _sites(target: ExtractionReport):
    from idanalysister.api.analysis import site_status
    from idanalysister.api.reporting import to_dict

    for site in target.call_sites:
        yield to_dict(site), site_status(site)


def _compact(value) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def _display(value: dict) -> tuple[str, str, str]:
    """Render a validated value as (type, text, terminal failure code)."""
    path = []
    while value["type"] == "MemoryRef":
        path.append("[" + value["addr"] + "]")
        value = value["value"]
    kind = value["type"]
    if kind == "Concrete":
        kind += "/" + value["kind"]
        data = value["value"]
        if type(data) is dict and data.get("encoding") == "hex":
            text = "hex:" + data["data"]
        elif type(data) is int and abs(data) >= 10**15:
            # Even a JSON-safe integer can exceed spreadsheet precision.
            text = hex(data)
        else:
            text = data if type(data) is str else _compact(data)
    elif kind == "Unknown":
        text = value["reason"] + (" · " + value["detail"] if value["detail"] else "")
    elif kind == "Symbolic":
        text = value["expr"]
    else:
        text = value["base_expr"] + (" via " + value["via"] if value["via"] else "")
    if path:
        kind = "MemoryRef/" + kind
        text = " → ".join((*path, text))
    return kind, text, value.get("reason", "")


_COLUMNS = (
    "record",
    "func_ea",
    "caller_ea",
    "call_ea",
    "status",
    "arg_index",
    "label",
    "type_name",
    "source",
    "raw_type",
    "raw_value",
    "raw_reason",
    "processed_type",
    "processed_value",
    "reason",
    "candidates",
    "assumptions",
    "evidence",
    "trace_complete",
    "trace_truncated",
    "steps_used",
    "blocks_used",
    "target_cancelled",
    "cancelled",
    "complete",
    "error",
    "comparison",
    "instruction_value",
    "hexrays_value",
    "evidence_level",
    "query_scope",
    "raw_coverage",
    "raw_unique",
    "interpretation",
    "stop_ea",
    "last_definition",
    "limits",
    "suggestion",
    "return_trace",
)


# Values may come directly from an IDB. Make embedded control bytes and
# directional overrides visible instead of letting them reorder a diagnostic.
_VISIBLE_CONTROLS = {
    cp: f"\\u{cp:04x}"
    for span in (range(32), range(127, 160), range(0x202A, 0x202F), range(0x2066, 0x206A))
    for cp in span
    if cp not in (9, 10, 13)
}


def _csv_cell(value) -> str:
    # Quoting alone does not prevent spreadsheet formula execution. Account for
    # importers that skip whitespace, controls or a BOM, or fold fullwidth text.
    if value is None:
        return ""
    text = str(value).translate(_VISIBLE_CONTROLS)
    for char in text:
        if char in "\t\r\n":
            return "'" + text
        if char.isspace() or unicodedata.category(char).startswith("C"):
            continue
        if unicodedata.normalize("NFKC", char).startswith(("=", "+", "-", "@")):
            return "'" + text
        break
    return text


def _argument_columns(arg: dict) -> dict:
    raw_kind, raw, raw_reason = _display(arg["raw_value"])
    kind, processed, reason = _display(arg["processed_value"])
    review = arg["review"]
    fields = dict(
        record="argument",
        arg_index=arg["index"],
        label=arg["label"],
        type_name=arg.get("type_name"),
        source=arg["source"],
        evidence_level=arg["evidence_level"],
        raw_type=raw_kind,
        raw_value=raw,
        raw_reason=raw_reason,
        processed_type=kind,
        processed_value=processed,
        reason=reason,
        raw_coverage=review["coverage"],
        raw_unique=review["unique"],
        interpretation=review["interpretation"],
        stop_ea=review["stop_ea"],
        last_definition=review["last_definition"],
        limits=_compact(review["limits"]) if review["limits"] else "",
        suggestion=review["suggestion"],
        return_trace=_compact(arg["return_trace"]) if "return_trace" in arg else "",
    )
    if pair := arg.get("comparison"):
        fields.update(
            comparison=pair["status"],
            instruction_value=_compact(pair["raw"]),
            hexrays_value=_compact(pair["hexrays"]),
        )
    if (trace := arg["trace"]) is not None:
        for key in ("candidates", "assumptions", "evidence"):
            fields[key] = _compact(trace[key])
        fields.update(
            trace_complete=trace["is_complete"],
            trace_truncated=trace["truncated"],
            steps_used=trace["steps_used"],
            blocks_used=trace["blocks_used"],
        )
    return fields


def export_csv(report: _Report, path: str | PathLike[str]) -> None:
    """One row per argument, plus explicit records for empty or incomplete results."""
    from idanalysister.api.reporting import _atomic_output

    selection = _Selection(report)
    with _atomic_output(path, encoding="utf-8-sig") as stream:
        writer = csv.DictWriter(stream, fieldnames=_COLUMNS, quoting=csv.QUOTE_ALL)
        writer.writeheader()

        def row(**fields):
            fields.update(cancelled=report.cancelled, complete=selection.complete)
            writer.writerow({key: _csv_cell(value) for key, value in fields.items()})

        for target in selection.targets:
            context = dict(func_ea=hex(target.func_ea), target_cancelled=target.cancelled)
            if target.scope:
                context["query_scope"] = _compact(target.scope.to_dict())
            if not target.call_sites:
                row(**context, record="target")
            for site, status in _sites(target):
                call = dict(context, caller_ea=site.get("caller_ea"), call_ea=site["call_ea"], status=status)
                if not site["arguments"]:
                    row(**call, record="call")
                for arg in site["arguments"]:
                    row(**call, **_argument_columns(arg))
        for failure in selection.failures:
            row(record="error", func_ea=failure["func_ea"], error=failure["message"])
        for ea in selection.pending:
            row(record="pending", func_ea=ea)
        if not (selection.targets or selection.failures or selection.pending):
            row(record="batch")


_HEAD = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Call-site analysis · IDAnalysister</title>
<style>
*{box-sizing:border-box}
body{margin:0;color:#192e45;background:#f2f5f8;font:15px/1.5 system-ui,sans-serif}
main{max-width:1200px;margin:auto;padding:3vw}
header{border-top:5px solid #087469}
header,article,aside{background:white;padding:1.4rem;margin:0 0 1.2rem;border-radius:8px}
h1,h2,p,ol{margin:0 0 .6rem}h1{font-size:1.7rem}h2{font-size:1.1rem}
small{display:block;color:#4a6076}strong{font-size:1.45rem;display:block}
.metrics{display:flex;gap:.8rem 2.5rem;flex-wrap:wrap;margin:1.3rem 0}
aside,.unresolved{color:#96302b}aside{border-left:4px solid}
.fully_resolved{color:#016858}.partially_resolved{color:#875001}
table{width:100%;border-collapse:collapse;table-layout:fixed;text-align:left}
th,td{padding:.7rem;vertical-align:top;border-top:1px solid #dce4ed}
th{background:#ecf2f7;font-size:.85rem}
code,.data{font:14px/1.5 ui-monospace,Consolas,monospace;white-space:pre-wrap;unicode-bidi:isolate}
article,aside,li{overflow-wrap:anywhere}
summary{cursor:pointer;color:#155b96;font-weight:600}
ol,ul{padding-left:1.5rem}li+li{margin-top:.35rem}
details{margin:.7rem 0}details[open] summary{margin-bottom:.5rem}
@media(max-width:640px){th,td{display:block}thead{display:none}td::before{content:attr(data-label);display:block;font-weight:600}}
@media print{main{padding:0}article{break-inside:avoid}body{background:white}}
</style></head><body><main>
"""


def _html(text: str) -> str:
    return escape(text.translate(_VISIBLE_CONTROLS))


def _summary(report: _Report) -> str:
    stats = report.statistics()
    count = (
        ("Call sites", stats.total),
        ("Fully resolved", stats.fully_resolved),
        ("Partially resolved", stats.partially_resolved),
        ("Unresolved", stats.unresolved),
        ("No arguments", stats.empty),
    )
    metrics = "".join(f"<div><strong>{n}</strong>{label}</div>" for label, n in count)
    summary = (
        "<header><small>IDAnalysister</small><h1>Call-site analysis</h1>"
        "<p>Counts cover identified references in this selection. Resolution uses processed values.</p>"
        f'<div class="metrics">{metrics}</div><p>Arguments · {stats.concrete} concrete · '
        f"{stats.symbolic} symbolic · {stats.unknown} unknown</p>"
    )
    if stats.reasons:
        entries = "".join(f"<li><code>{_html(k.name)}</code> · {n}</li>" for k, n in stats.reasons.items())
        summary += f"<details><summary>Unknown reasons</summary><ul>{entries}</ul></details>"
    if stats.evidence_levels:
        entries = "".join(f"<li>{k.value} · {n}</li>" for k, n in stats.evidence_levels.items())
        summary += f"<details><summary>Evidence levels</summary><ul>{entries}</ul></details>"
    if stats.comparisons:
        entries = "".join(f"<li>{k.value} · {n}</li>" for k, n in stats.comparisons.items())
        summary += f"<details open><summary>Engine comparisons</summary><ul>{entries}</ul></details>"
    summary += "</header>\n"
    if not report.complete:
        title = "Analysis cancelled" if report.cancelled else "Incomplete analysis"
        summary += f"<aside><b>{title}</b> · Results may be partial.</aside>\n"
    return summary


def _value_html(value: dict) -> str:
    kind, text, _ = _display(value)
    while value["type"] == "MemoryRef":
        value = value["value"]
    sources = value.get("memory_origins", ())
    note = f"<small>Memory sources · {_html(', '.join(sources))}</small>" if sources else ""
    return f"<code>{_html(text) or '&quot;&quot;'}</code><small>{kind}</small>{note}"


def _trace_html(index: int, trace: dict) -> str:
    evidence, candidates = trace["evidence"], trace["candidates"]
    coverage = "complete" if trace["is_complete"] else "incomplete"
    truncated = " · truncated" if trace["truncated"] else ""
    chunks = [
        f"<details><summary>Arg {index} · {len(evidence)} events · {len(candidates)} candidates"
        f" · {coverage}{truncated}</summary>",
        f"<p>{trace['steps_used']} steps · {trace['blocks_used']} blocks</p>",
    ]
    if trace["assumptions"]:
        assumptions = "".join(f"<li>{_html(item)}</li>" for item in trace["assumptions"])
        chunks.append(f"<b>Assumptions</b><ul>{assumptions}</ul>")
    if candidates:
        chunks.append("<b>Raw candidates</b><ul>")
        for item in candidates:
            origins = ", ".join(item["origins"]) or "unavailable"
            chunks.append(f"<li>{_value_html(item['value'])}Origins · <code>{origins}</code></li>")
        chunks.append("</ul>")
    if evidence:
        chunks.append("<b>Evidence</b><ol>")
        for step in evidence:
            fields = [
                step["ea"],
                step["kind"],
                step["detail"],
                f"memory {step['address']}" if step["address"] is not None else None,
                f"{step['width']} B" if step["width"] is not None else None,
                f"depth {step['depth']}",
            ]
            text = _html(" · ".join(field for field in fields if field))
            chunks.append(f'<li class="data">{text}</li>')
        chunks.append("</ol>")
    return "".join(chunks) + "</details>"


def _site_html(site: dict, status: str) -> str:
    caller = site.get("caller_ea") or "unavailable"
    chunks = [
        f"<article><h2>Call <code>{site['call_ea']}</code> · "
        f'<span class="{status}">{status.replace("_", " ").capitalize()}</span></h2>',
        f"<p>Caller <code>{caller}</code> → Target <code>{site['func_ea']}</code></p>",
    ]
    if site["arguments"]:
        chunks.append(
            "<table><thead><tr><th>Argument</th><th>Processed value</th>"
            "<th>Raw value</th><th>Source</th></tr></thead><tbody>"
        )
        for arg in site["arguments"]:
            label = _html(arg["label"] or "")
            name = _html(arg.get("type_name") or "")
            chunks.append(
                f'<tr><td data-label="Argument">{arg["index"]} {label}<small>{name}</small></td>'
                f'<td data-label="Processed value">{_value_html(arg["processed_value"])}</td>'
                f'<td data-label="Raw value">{_value_html(arg["raw_value"])}</td>'
                f'<td data-label="Source">{_html(arg["source"])}<small>{arg["evidence_level"]}</small></td></tr>'
            )
        chunks.append("</tbody></table>")
        for arg in site["arguments"]:
            review = arg["review"]
            info = [f'Raw coverage {review["coverage"]}', f'interpretation {review["interpretation"]}']
            if review["unique"] is not None:
                info.append("unique" if review["unique"] else "uniqueness unconfirmed")
            for key, label in (("stop_ea", "stop"), ("last_definition", "last definition")):
                if review[key] is not None:
                    info.append(f"{label} {review[key]}")
            info.extend(review["limits"])
            if review["suggestion"]:
                info.append(review["suggestion"])
            chunks.append(f'<p>Arg {arg["index"]} · {_html(" · ".join(info))}</p>')
            if chain := arg.get("return_trace"):
                chunks.append(f'<details><summary>Arg {arg["index"]} · Return substitutions</summary>')
                for step in chain["steps"]:
                    chunks.append(f'<p><code>{step["call_ea"]}</code> · {_html(step["expression"])} → '
                                  f'{_value_html(step["value"])}</p>')
                chunks.append(_value_html(chain["value"]) + "</details>")
            if pair := arg.get("comparison"):
                chunks.append(
                    f'<details open><summary>Arg {arg["index"]} · {pair["status"]}</summary>'
                    f'<p>Instructions {_value_html(pair["raw"])}</p>'
                    f'<p>Hex-Rays {_value_html(pair["hexrays"])}</p></details>'
                )
            if arg["trace"] is not None:
                chunks.append(_trace_html(arg["index"], arg["trace"]))
    return "".join(chunks) + "</article>\n"


def export_html(report: _Report, path: str | PathLike[str]) -> None:
    """Write a static UTF-8 document with no scripts or network dependencies."""
    from idanalysister.api.reporting import _atomic_output

    selection = _Selection(report)
    with _atomic_output(path) as stream:
        stream.write(_HEAD)
        stream.write(_summary(report))
        for failure in selection.failures:
            stream.write(f"<aside>Target {failure['func_ea']} failed · {_html(failure['message'])}</aside>\n")
        for ea in selection.pending:
            stream.write(f"<aside>Target {ea} · No result recorded</aside>\n")
        for target in selection.targets:
            state = " · cancelled" if target.cancelled else ""
            stream.write(f"<h2>Target {target.func_ea:#x} · {target.call_count} call sites{state}</h2>\n")
            if target.scope:
                scope = _html(_compact(target.scope.to_dict()))
                stream.write(f"<details><summary>Query scope</summary><code>{scope}</code></details>\n")
            for site, status in _sites(target):
                stream.write(_site_html(site, status))
        stream.write("</main></body></html>\n")
