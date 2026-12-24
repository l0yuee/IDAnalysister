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
        fields.append(("addresses", "Targets (names or hex, comma separated)", None))
        fields.append(("preview", "Target list", ("Run", "Preview only")))
        fields.append(("progress", "Local checkpoint",
                       ("Off", "Save", "Resume", "Resume and save as", "Periodic updates")))
    elif mode == "call":
        fields.append(("target", "Target (name or hex for indirect calls)", None))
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
        fields.append(("analysis", "Analysis policy", ("balanced", "strict", "exploratory")))
        note += "\nTypes by index, e.g. 0:buffer@1, 1:u32, 2:f64, 3:utf8, 4:named=Item."
        fields.append(("engine", "Engine mode", ("raw", "fallback", "compare")))
        fields.append(("returns", "Resolve scalar returns", ("Off", "On")))
        fields.append(("types", "Argument types", None))
        if mode == "batch":
            note += "\nUse 0xFace for an address and name:Face for a hex-like name."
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


def memory_range(mode="memory"):
    fields = [
        ("size", "Byte count", None), ("length", "Length argument index", None),
        ("element", "Element width in bytes", None),
        ("object", "Object type", ("Bytes", "u8", "u16", "u32", "u64", "Named")),
        ("typename", "Named object (optional)", None),
        ("contracts", "Saved memory summaries", ("Ignore", "Use declared effects")),
    ]
    if mode == "changes":
        fields.append(("before", "Earlier instruction (hex)", None))
    if mode != "joint":
        fields.append(("timing", "Read selected call", ("Before", "After")))
    return _ask("Inspect memory", "Choose fixed bytes or a length argument.", fields, {"size": "16", "element": "1"})


def tools(options):
    return _ask("Analysis and review tools", "Choose a task for this snapshot.", [
        ("action", "Operation", tuple(options)),
    ], {})


def reviews():
    return _ask("Review tasks", "Match the exact tag on one decision. Leave it blank to include all tags.", [
        ("status", "Decision", ("Outstanding", "pending", "needs_review", "confirmed", "rejected", "all")),
        ("tag", "Tag", None),
    ], {})


def periodic():
    return _ask("Periodic checkpoint", "Select a trusted local index. Keep its adjacent .parts folder.\n"
                "A matching index can resume and will be updated in place.", [
        ("every", "Save every N calls", None),
        ("chunk", "Calls per part", None),
        ("strategy", "Reuse policy", ("reuse", "auto", "recompute")),
    ], {"every": "256", "chunk": "128"})


def trial(defaults):
    return _ask("Try helper signature", "Compare two runs on this call. No preset or IDB edits.", [
        ("helper", "Helper name or address", None),
        ("abi", "Calling convention", ("Auto", *BUILTIN_TEMPLATES)),
        ("count", "Argument count", None),
        ("width", "Return size in bytes", ("Auto", "0", "1", "2", "4", "8")),
    ], defaults)


def memory_summary(defaults):
    return _ask("Preview memory summary", "Only declare verified direct targets and all relevant effects.\n"
                "For custom effects enter a JSON array, e.g. a write with kind, argument and size.", [
        ("target", "Callee name or address", None),
        ("abi", "Calling convention", ("Auto", *BUILTIN_TEMPLATES)),
        ("summary", "Effect", ("memcpy", "memmove", "memset", "Custom effects", "Remove preset")),
        ("effects", "Effects JSON", None),
        ("count", "Custom argument count", None),
        ("returns_arg", "Returns argument (optional)", None),
        ("cleanup", "Stack cleanup bytes (optional)", None),
    ], defaults)


def pair(defaults, action):
    labels = [("old_target", "Earlier target (hex)"), ("old_call", "Earlier call (hex)"),
              ("new_target", "Current target (hex)"), ("new_call", "Current call (hex)")]
    skip = {"add": "old_call", "remove": "new_call"}.get(action)
    return _ask("Record a verified correspondence", "Use addresses from the two reports. All fields are hexadecimal.",
                [(k, v, None) for k, v in labels if k != skip], defaults)


def label(title):
    return _ask(title, "Use a short local alias without personal details.", [("label", "Alias", None)], {})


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
