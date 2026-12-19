"""Native forms for the IDA plugin. All addresses use IDA-style hexadecimal."""

from __future__ import annotations

import ida_kernwin as ui

from idanalysister import UnknownReason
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
        return {
            key: options[form[key].value] if options else form[key].value.strip() for key, _, options in fields
        }
    finally:
        form.Free()


def settings(mode, defaults):
    fields = []
    if mode == "batch":
        fields.append(("addresses", "Target addresses (hex, comma separated)", None))
    elif mode == "call":
        fields.append(("target", "Indirect target (hex, blank for direct calls)", None))
    elif mode == "track":
        fields.append(("index", "Parameter index (zero based)", None))
    fields.extend(
        [
            ("abi", "Calling convention", ("Auto", *BUILTIN_TEMPLATES)),
            ("count", "Argument count (decimal)", None),
        ]
    )
    note = "Leave count blank only for Auto with a recognized prototype."
    if mode != "track":
        note += "\nOptional types by index, e.g. 0:c_string, 1:wide_string, 2:int, 3:hex."
        fields.append(("types", "Argument types", None))
    return _ask("Analysis settings", note, fields, defaults)


def arguments(data):
    count = models.number(data["count"]) if data["count"] else None
    convention = BUILTIN_TEMPLATES.get(data["abi"])
    if convention and count is None:
        raise ValueError("Enter a decimal argument count for an explicit calling convention.")
    return dict(convention=convention, num_args=count)


def filters(defaults):
    fields = [
        ("status", "Call status", ("Any", "fully_resolved", "partially_resolved", "unresolved", "empty")),
        ("caller_ea", "Caller entry (hex)", None),
        ("start_ea", "From address (hex, inclusive)", None),
        ("end_ea", "Until address (hex, exclusive)", None),
        ("arg_index", "Argument index (zero based)", None),
        ("kind", "Value kind", ("Any", "concrete", "symbolic", "unknown")),
        ("reason", "Unknown reason", ("Any", *(reason.name for reason in UnknownReason))),
        ("type_name", "Argument type", ("Any", "c_string", "wide_string", "integer", "custom")),
        ("text", "Search text", None),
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
        options[key] = value
    return data, options
