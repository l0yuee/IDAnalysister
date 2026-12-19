"""Share a projection of review outcomes without exporting address or payload fields."""
from __future__ import annotations

import csv
import json
from dataclasses import dataclass
from html import escape
from pathlib import Path

from idanalysister.api.exports import _Selection, _csv_cell
from idanalysister.api.reading import Report
from idanalysister.api.reporting import _atomic_output
from idanalysister.api.results import BatchReport
from idanalysister.api.returns import ReturnTrace

_COLUMNS = ("target", "call", "index", "level", "coverage", "interpretation", "reason", "conflict",
            "candidates", "assumptions", "truncated", "decision", "job_complete", "call_decision",
            "return_status", "limit_count")


def _return_status(trace: ReturnTrace | None) -> str | None:
    if trace is None:
        return None
    if trace.complete:
        return "complete"
    return "truncated" if trace.truncated else "unresolved"


@dataclass(frozen=True)
class RedactedPreview:
    """Only counters, fixed categories and document-local ordinal labels are shared."""

    rows: tuple[tuple[str | int | bool | None, ...], ...]
    complete: bool

    @property
    def columns(self):
        return _COLUMNS

    def to_dict(self) -> dict:
        return {"type": "RedactedReview", "schema_version": 1, "complete": self.complete,
                "rows": [dict(zip(_COLUMNS, r, strict=True)) for r in self.rows]}

    def export(self, path: str | Path) -> None:
        """Write the exact preview, never re-read a session after approval."""
        extension = Path(path).suffix.lower()
        if extension not in (".json", ".csv", ".html"):
            raise ValueError("choose .json, .csv or .html")
        encoding = "utf-8-sig" if extension == ".csv" else "utf-8"
        with _atomic_output(path, encoding=encoding) as stream:
            if extension == ".json":
                json.dump(self.to_dict(), stream, indent=2, allow_nan=False)
                stream.write("\n")
            elif extension == ".csv":
                writer = csv.writer(stream, quoting=csv.QUOTE_ALL)
                writer.writerow(_COLUMNS)
                writer.writerows([_csv_cell(v) for v in row] for row in self.rows)
            else:
                stream.write('<!doctype html><html lang="en"><meta charset="utf-8">'
                             '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
                             'style-src \'unsafe-inline\'"><title>Redacted review</title>'
                             '<style>body{margin:3vw;font:15px system-ui;color:#1c3542}'
                             'th,td{padding:.7em;border-bottom:1px solid #cadae5;text-align:left}'
                             'th{background:#edf6f4}</style><h1>Redacted review</h1>')
                stream.write(f'<p>Job complete · {self.complete}</p><table><thead><tr>')
                stream.write("".join(f"<th>{name}</th>" for name in _COLUMNS))
                stream.write("</tr></thead><tbody>")
                for row in self.rows:
                    stream.write("<tr>" + "".join(f"<td>{escape(str(v)) if v is not None else ''}</td>" for v in row)
                                 + "</tr>")
                stream.write("</tbody></table></html>\n")


def redacted_preview(report: Report, *, session=None) -> RedactedPreview:
    """Allowlist the projection. Omit even nested payloads, comments, tags and error text."""
    from idanalysister.api.workbench import DECISIONS, ReviewSession

    if session is not None and type(session) is not ReviewSession:
        raise TypeError("expected a ReviewSession")
    selection = _Selection(report)
    rows = []
    labels = {}

    def label_for(ea):
        return labels.setdefault(ea, f"T{len(labels)+1}")

    def empty(label, status, complete):
        rows.append((label, None, None, None, status, None, None, None, None, None, None, None,
                     complete, None, None, None))

    for target in selection.targets:
        label = label_for(hex(target.func_ea))
        if not target.call_sites:
            empty(label, "no_sites", report.complete)
        for call_id, site in enumerate(target.call_sites, 1):
            if session is not None and session.current.sites.get((site.func_ea, site.call_ea)) is not site:
                raise ValueError("review does not match the preview")
            call_decision = session.status(site.func_ea, site.call_ea) if session is not None else None
            for arg in site.arguments or (None,):
                index = arg.index if arg else None
                if index is not None and (type(index) is not int or not 0 <= index < 2**53):
                    raise ValueError("invalid argument index")
                decision = session.status(site.func_ea, site.call_ea, index) if session is not None else None
                if decision not in (*DECISIONS, None) or call_decision not in (*DECISIONS, None):
                    raise ValueError("invalid decision")
                review = arg.review if arg else None
                rows.append((
                    label, f"C{call_id}", index, arg.evidence_level.value if arg else None,
                    review.coverage if arg else "empty", review.interpretation if arg else None,
                    review.reason.name if arg and review.reason else None,
                    arg.has_conflict if arg else None, len(arg.candidates) if arg else None,
                    len(arg.assumptions) if arg else None, bool(arg.trace.truncated) if arg and arg.trace else None,
                    decision, report.complete, call_decision,
                    _return_status(arg.return_trace) if arg else None,
                    len(review.limits) if arg and (arg.trace is not None or review.limits) else None,
                ))
    if isinstance(report, BatchReport):
        for failure in selection.failures:
            empty(label_for(failure["func_ea"]), "failed", False)
        for pending in selection.pending:
            empty(label_for(pending), "pending", False)
    if not rows:
        empty(None, "empty", report.complete)
    return RedactedPreview(tuple(rows), report.complete)
