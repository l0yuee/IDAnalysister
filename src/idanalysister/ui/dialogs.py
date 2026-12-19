"""Native forms for the IDA plugin. All addresses use IDA-style hexadecimal."""

from __future__ import annotations

import ida_kernwin as ui

from idanalysister import ComparisonStatus, EvidenceLevel, UnknownReason
from idanalysister.conventions.templates import BUILTIN_TEMPLATES
from idanalysister.ui import models


def _ask(title, note, fields, defaults):
    """Compile and dispose each form once. No user data enters the form template."""
    layout = [f"IDAnalysister · {title}", "", note, ""]
    controls = {}
    for key, label, options in fields:
        layout.append(f"<{label}:{{{key}}}>")
        value = defaults.get(key, "")
        if options:
            controls[key] = ui.Form.DropdownListControl(
                items=list(options), selval=options.index(value) if value in options else 0, swidth=36
            )
        else:
            controls[key] = ui.Form.StringInput(value=value, swidth=44)
    form = ui.Form("\n".join(layout) + "\n", controls)
    try:
        form.Compile()
        if form.Execute() != 1:
            return None
        result = {}
        for key, label, options in fields:
            value = form[key].value
            if options:
                # A missing selection may be represented by -1. Indexing a
                # tuple with it would silently select the last engine or ABI.
                if type(value) is not int or not 0 <= value < len(options):
                    raise ValueError(f"Choose a valid option for {label}.")
                result[key] = options[value]
            else:
                result[key] = value.strip()
        return result
    finally:
        form.Free()


def settings(mode, defaults):
    fields = []
    if mode == "batch":
        fields.append(("addresses", "Target addresses (hex, comma separated)", None))
        fields.append(("progress", "Local checkpoint", ("Off", "Save", "Resume", "Resume and save as")))
    elif mode == "call":
        fields.append(("target", "Target (hex, required for indirect calls)", None))
    elif mode in ("track", "origin"):
        fields.append(("index", "Parameter index (zero based)", None))
    fields.extend(
        [
            ("abi", "Calling convention", ("Auto", *BUILTIN_TEMPLATES)),
            ("count", "Argument count (decimal)", None),
        ]
    )
    note = "Leave count blank only for Auto with a recognized prototype."
    if mode in ("origin", "return"):
        fields.extend(
            [
                ("depth", "Maximum depth (0 to 16)", None),
                ("chain", "Optional caller chain (hex, comma separated)", None),
            ]
        )
        note += "\nConvention and count apply to the target at the cursor."
        note += "\nList outer call instruction addresses in order, nearest caller first."
    elif mode not in ("track", "summary"):
        note += "\nTypes by index, e.g. 0:buffer@1, 1:u32, 2:f64, 3:utf8, 4:named=Item."
        fields.append(("engine", "Engine mode", ("raw", "fallback", "compare")))
        fields.append(("returns", "Resolve scalar returns", ("Off", "On")))
        fields.append(("types", "Argument types", None))
        if mode == "batch":
            note += "\nSave writes a private checkpoint when done or cancelled. Resume reads a local file."
    return _ask("Analysis settings", note, fields, defaults)


def arguments(data):
    count = models.number(data["count"]) if data["count"] else None
    convention = BUILTIN_TEMPLATES.get(data["abi"])
    if convention and count is None:
        raise ValueError("Enter a decimal argument count for an explicit calling convention.")
    options = dict(convention=convention, num_args=count)
    if "depth" in data:
        options["max_depth"] = models.number(data["depth"])
        if data["chain"]:
            # Unlike a list of batch targets, a chain can revisit the same site.
            options["caller_chain"] = tuple(models.parse_address(ea) for ea in data["chain"].split(","))
    return options


def filters(defaults):
    fields = [
        ("status", "Call status", ("Any", "fully_resolved", "partially_resolved", "unresolved", "empty")),
        ("caller_ea", "Caller entry (hex)", None),
        ("func_ea", "Target entry (hex)", None),
        ("start_ea", "From address (hex, inclusive)", None),
        ("end_ea", "Until address (hex, exclusive)", None),
        ("arg_index", "Argument index (zero based)", None),
        ("kind", "Value kind", ("Any", "concrete", "symbolic", "unknown")),
        ("evidence_level", "Evidence level", ("Any", *(level.name for level in EvidenceLevel))),
        ("coverage", "Raw coverage", ("Any", "complete", "partial", "truncated", "uncollected")),
        ("assumption", "Exact assumption code", None),
        ("limit", "Limit reason contains", None),
        ("stop_ea", "Stop instruction (hex)", None),
        ("reason", "Unknown reason", ("Any", *(reason.name for reason in UnknownReason))),
        ("comparison", "Engine comparison", ("Any", *(s.value for s in ComparisonStatus))),
        (
            "type_name",
            "Argument type",
            (
                "Any",
                "c_string",
                "wide_string",
                "integer",
                "custom",
                "buffer",
                "string",
                "float",
                "enum",
                "flags",
                "struct",
                "array",
                "pointer",
                "named",
            ),
        ),
        ("text", "Search text", None),
        ("raw", "Match value", ("Processed", "Raw")),
    ]
    data = _ask(
        "Filter calls",
        "Matching calls retain all arguments. Type integer includes int and hex.\n"
        "Export includes the matching calls, independently of IDA's quick filter.",
        fields,
        defaults,
    )
    if data is None:
        return None
    options = {}
    for key, _, choices in fields:
        value = data[key]
        if not value or (choices and value == "Any"):
            continue
        if key.endswith("_ea"):
            value = models.parse_address(value)
        elif key == "arg_index":
            value = models.number(value)
        elif key == "raw":
            value = value == "Raw"
        options[key] = value
    return data, options


def annotation(previous):
    from idanalysister.api.workbench import DECISIONS

    defaults = {} if previous is None else dict(decision=previous.decision, comment=previous.comment,
                                                 tags=", ".join(previous.tags))
    return _ask("Review decision", "Saved in the review session. The database is unchanged.", [
        ("decision", "Decision", DECISIONS), ("comment", "Note", None), ("tags", "Tags (comma separated)", None),
    ], defaults)


def memory_range():
    return _ask("Inspect memory", "Read the selected pointer before the call. Choose bytes or a length argument.", [
        ("size", "Byte count", None), ("length", "Length argument index", None),
        ("element", "Element width in bytes", None),
    ], {"size": "16", "element": "1"})


def signature(defaults):
    return _ask("Save target signature", "Use this preset for this target in batch queries.", [
        ("abi", "Calling convention", ("Auto", *BUILTIN_TEMPLATES)),
        ("count", "Argument count", None), ("types", "Types by index", None),
        ("width", "Return size in bytes (zero for void)", ("Auto", "0", "1", "2", "4", "8")),
    ], defaults)


def history(book):
    choices = tuple(f"{i+1} · {f.report.call_count} calls · {f.request[0] if f.request else 'imported'}"
                    for i, f in enumerate(book.history))
    return _ask("Review history", "Switch between saved snapshots.", [
        ("entry", "Snapshot", choices),
    ], {"entry": choices[book.cursor]})


def build_settings(defaults):
    return _ask("Capture build context",
                "Use one stable module key and a distinct ID for each binary.\n"
                "This saves local hints for the full report. Symbols may contain private names.", [
                    ("module", "Stable module key", None),
                    ("identifier", "Exact binary identifier", None),
                    ("base", "Image base (hex)", None),
                    ("size", "Optional image size in bytes (hex)", None),
                    ("symbols", "Function symbols", ("Omit", "Include")),
                ], defaults)


def changes():
    return _ask("Evidence changes", "Keep new rows matching the previous snapshot.", [
        ("field", "Changed field", ("Any", "raw", "processed", "engines", "level", "coverage", "assumptions",
                                    "candidates", "origins", "evidence", "returns", "metadata", "configuration",
                                    "caller", "added", "removed")),
    ], {})
