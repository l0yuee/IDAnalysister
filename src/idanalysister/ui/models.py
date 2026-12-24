"""IDB-independent presentation and input validation for the native choosers."""

from __future__ import annotations

import json
import re
from bisect import bisect_right
from dataclasses import dataclass

from idanalysister import (
    AggregateValue,
    ArgTypeSpec,
    Concrete,
    DataType,
    EvidenceLevel,
    MemoryRef,
    Symbolic,
    Unknown,
)
from idanalysister.api.analysis import site_status
from idanalysister.core.values import MutatedRegion


def address(ea: int | None) -> str:
    return f"{ea:#x}" if ea is not None else ""


def parse_address(text: str) -> int:
    try:
        ea = int(text.strip(), 16)
        if 0 <= ea < (1 << 64) - 1:
            return ea
    except ValueError:
        pass
    raise ValueError("Expected a hexadecimal address, for example 401000.")


def targets(text: str) -> tuple[int, ...]:
    return tuple(dict.fromkeys(parse_address(item) for item in text.split(",")))


def number(text: str) -> int:
    if text.isascii() and text.isdecimal():
        return int(text)
    raise ValueError("Use non-negative decimal numbers for counts and indices.")


def types(text: str, count: int | None) -> dict[int, ArgTypeSpec]:
    presets = {
        "c_string": ArgTypeSpec.c_string,
        "wide_string": ArgTypeSpec.wide_string,
        "int": ArgTypeSpec.integer,
        "hex": lambda i: ArgTypeSpec.integer(i, hex_format=True),
    }
    result = {}
    if text:
        for part in text.split(","):
            index, _, name = part.partition(":")
            index = number(index.strip())
            name = name.strip()
            if index in result or (count is not None and index >= count):
                raise ValueError(f"Duplicate or out-of-range index {index}.")
            if name in presets:
                result[index] = presets[name](index)
            elif re.fullmatch(r"[iu](8|16|32|64|128)", name):
                result[index] = ArgTypeSpec.typed(index, DataType.integer(int(name[1:]) // 8, name[0] == "i"))
            elif name in ("f32", "f64"):
                result[index] = ArgTypeSpec.typed(index, DataType.floating(int(name[1:]) // 8))
            elif name in ("utf8", "utf16", "utf32"):
                result[index] = ArgTypeSpec.typed(index, DataType.string("utf-" + name[3:]))
            elif name.startswith("buffer@"):
                length = number(name[7:])
                if length == index or (count is not None and length >= count):
                    raise ValueError("Specify a different argument as the buffer length.")
                result[index] = ArgTypeSpec.buffer(index, length)
            elif name.startswith("named="):
                result[index] = ArgTypeSpec.typed(index, DataType.named(name[6:].strip()))
            else:
                raise ValueError("Expected a type like 0:c_string, 1:i32, 2:f64, 3:buffer@1 or 4:named=Item.")
    return result


def clean(value, limit=512) -> str:
    """Keep IDA color controls, surrogate codepoints and line breaks out of cells."""
    text = str(value)
    return "".join(ch if ch.isprintable() else " " for ch in text[:limit]) + ("…" if len(text) > limit else "")


def display(value) -> str:
    if isinstance(value, Unknown):
        return value.reason.name + (f" ({clean(value.detail)})" if value.detail else "")
    if isinstance(value, Concrete):
        item = value.value
        if type(item) is AggregateValue:
            try:
                return clean(json.dumps(item.to_dict(), ensure_ascii=False), 2048)
            except (TypeError, ValueError):
                return "Invalid aggregate"
        if type(item) is int:
            return f"{item:#x}"
        if type(item) in (bytes, bytearray, str, float, bool, type(None)):
            return clean(repr(item))
        return clean(type(item).__name__)
    if isinstance(value, Symbolic):
        return clean(value.expr)
    if isinstance(value, MutatedRegion):
        return f"Mutated: {clean(value.base_expr)} ({clean(value.via)})"
    if isinstance(value, MemoryRef):
        path = []
        while isinstance(value, MemoryRef):
            if len(path) >= 64 or type(value.addr) is not int or not 0 <= value.addr < 1 << 64:
                return "Invalid memory reference"
            path.append(f"[{address(value.addr)}]")
            value = value.value
        return " → ".join((*path, display(value)))
    return clean(type(value).__name__)


def comment(site) -> str:
    values = ", ".join(f"arg{a.index}={display(a.processed_value)}" for a in site.arguments)
    return f"{address(site.func_ea)}({values})"


def _review_reason(arg):
    return "CONFLICT" if arg.has_conflict else arg.evidence_level.name


def _needs_review(session, site, index=None):
    if session is None:
        return False
    key = site.func_ea, site.call_ea, index
    return session.note(*key) is not None and session.status(*key) == "needs_review"


def _outstanding(session, site, arg=None):
    if session:
        key = (site.func_ea, site.call_ea, arg.index if arg else None)
        if session.note(*key):
            return session.status(*key) in ("pending", "needs_review")
    return arg is not None and (arg.evidence_level is not EvidenceLevel.PROVEN or arg.has_conflict)


class OverviewRows:
    """One line per transfer. Keep the columns stable across heterogeneous targets."""

    visible_args = 4

    def __init__(self, report, session=None):
        self.sites = report.call_sites
        self.session = session

    def __len__(self):
        return len(self.sites)

    def at(self, row):
        if not 0 <= row < len(self):
            raise IndexError(row)
        return self.sites[row], None

    def cells(self, row, named_address):
        site, _ = self.at(row)
        review = sum(_outstanding(self.session, site, arg) for arg in site.arguments)
        review += _outstanding(self.session, site)
        conflicts = sum(a.has_conflict for a in site.arguments)
        flags = f"{review} to review" if review else ""
        if conflicts:
            flags += f" · {conflicts} conflict" + ("s" if conflicts != 1 else "")
        values = ["—"] * self.visible_args
        extra = 0
        for arg in site.arguments:
            if 0 <= arg.index < self.visible_args:
                value = clean(display(arg.processed_value), 256)
                if arg.has_conflict:
                    value = "CONFLICT"
                elif not arg.is_known and len(arg.candidates) > 1:
                    value = f"{len(arg.candidates)} alternatives · {value}"
                values[arg.index] = value
            else:
                extra += 1
        return [
            address(site.call_ea),
            named_address(site.caller_ea),
            named_address(site.func_ea),
            site_status(site).replace("_", " "),
            flags,
            *values,
            f"+{extra}" if extra else "",
        ]


class ReviewRows:
    """Include stale decisions even if the latest automatic evidence is proven."""

    def __init__(self, report, session=None, *, keys=None):
        self.with_status = session is not None
        self.session = session
        if session is not None:
            if keys is None:
                keys = session.queue(report=report)
            self.rows = []
            for key in keys:
                site = session.current.sites[key[:2]]
                arg = site.argument(key[2]) if key[2] is not None else None
                reason = _review_reason(arg) if arg is not None else "CALL"
                if reason != "CONFLICT" and _needs_review(session, site, key[2]):
                    reason = "NEEDS_REVIEW"
                self.rows.append((site, arg, reason))
            return
        groups = {
            key: [] for key in ("CONFLICT", "NEEDS_REVIEW", "UNKNOWN", "MULTIPLE", "PARTIAL", "SYMBOLIC",
                                "ASSUMPTION_BASED")
        }
        for site in report.call_sites:
            for arg in site.arguments:
                reason = _review_reason(arg)
                if reason != "PROVEN":
                    groups.setdefault(reason, []).append((site, arg, reason))
        self.rows = [row for group in groups.values() for row in group]

    def __len__(self):
        return len(self.rows)

    def at(self, row):
        if not 0 <= row < len(self):
            raise IndexError(row)
        return self.rows[row]

    def cells(self, row, named_address):
        site, arg, reason = self.at(row)
        if arg is None:
            return [address(site.call_ea), named_address(site.caller_ea), named_address(site.func_ea),
                    "Call", reason, "", self.session.status(site.func_ea, site.call_ea)]
        if arg.has_conflict:
            note = "Instructions " + clean(display(arg.comparison.raw), 160)
            note += " · Hex-Rays " + clean(display(arg.comparison.hexrays), 160)
        elif len(arg.candidates) > 1:
            note = f"{len(arg.candidates)} candidates"
        elif arg.assumptions:
            note = clean(", ".join(arg.assumptions))
        elif arg.trace and arg.trace.truncated:
            note = "Trace truncated"
        else:
            note = arg.source
        if self.with_status:
            review = arg.review
            unique = {True: "unique", False: "not unique", None: "uncollected"}[review.unique]
            why = f" ({review.reason.name})" if review.reason else ""
            state = self.session.status(site.func_ea, site.call_ea, arg.index)
            note = f"{state} · {note} · raw {review.coverage}, {unique} · {review.interpretation}{why}"
        return [
            address(site.call_ea),
            named_address(site.caller_ea),
            named_address(site.func_ea),
            f"arg{arg.index}",
            reason,
            display(arg.processed_value),
            clean(note),
        ]


class SiteRows:
    """One row per argument or one for a zero-argument call. Format only visible rows."""

    def __init__(self, report):
        # BatchReport.call_sites flattens the target reports. Do that once,
        # not once per painted row (which would make sorting quadratic).
        self.sites = report.call_sites
        self.ends = []
        self.statuses = []
        n = 0
        for site in self.sites:
            n += max(len(site.arguments), 1)
            self.ends.append(n)
            self.statuses.append(site_status(site).replace("_", " "))

    def __len__(self):
        return self.ends[-1] if self.ends else 0

    def at(self, row):
        if not 0 <= row < len(self):
            raise IndexError(row)
        i = bisect_right(self.ends, row)
        site = self.sites[i]
        start = self.ends[i - 1] if i else 0
        argument = site.arguments[row - start] if site.arguments else None
        return site, argument, self.statuses[i]

    def cells(self, row, named_address):
        site, arg, status = self.at(row)
        cells = [address(site.call_ea), named_address(site.caller_ea), named_address(site.func_ea), status]
        if arg is None:
            return cells + ["—", "", ""]
        label = f"arg{arg.index}"
        if arg.type_name:
            label += f" ({arg.type_name})"
        if arg.comparison:
            label += " · " + arg.comparison.status.value
        if len(arg.candidates) > 1:
            label += f" · {len(arg.candidates)} alternatives"
        return cells + [clean(label), display(arg.raw_value), display(arg.processed_value)]


@dataclass(frozen=True)
class Detail:
    ea: int | None
    kind: str
    text: str


def evidence(site, arg, *, branches_only=False):
    """Include both the referring instruction and a jumpable referenced address."""
    from idanalysister.core.bitslice import origins_of

    yield Detail(site.call_ea, "Call", f"arg{arg.index} · {arg.source}")
    yield Detail(site.func_ea, "Target", address(site.func_ea))
    yield Detail(None, "Evidence level", arg.evidence_level.name)
    yield Detail(site.call_ea, "Raw", display(arg.raw_value))
    yield Detail(site.call_ea, "Processed", display(arg.processed_value))
    for ea in dict.fromkeys((*origins_of(arg.raw_value), *origins_of(arg.processed_value))):
        yield Detail(ea, "Memory source", address(ea))
    review = arg.review
    yield Detail(None, "Raw coverage", f"{review.coverage} · unique {review.unique}")
    yield Detail(None, "Interpretation", review.interpretation)
    if review.stop_ea is not None or review.suggestion:
        yield Detail(review.stop_ea, "Review", review.suggestion or "Inspect stopping point")
    if review.last_definition is not None:
        yield Detail(review.last_definition, "Last recorded definition", address(review.last_definition))
    if arg.return_trace:
        for step in arg.return_trace.steps:
            args = ", ".join(map(display, step.arguments))
            yield Detail(step.call_ea, f"Return · {step.depth}",
                         f"{address(step.func_ea)}({args}) · {step.expression} → {display(step.value)}")
        yield Detail(site.call_ea, "Substitution", display(arg.return_trace.value))
    if arg.comparison:
        yield Detail(site.call_ea, "Comparison", arg.comparison.status.value)
        yield Detail(site.call_ea, "Instructions", display(arg.comparison.raw))
        yield Detail(site.call_ea, "Hex-Rays", display(arg.comparison.hexrays))
    if not arg.trace:
        return
    yield Detail(None, "Coverage", f"Complete: {arg.is_complete} · truncated: {arg.trace.truncated}")
    for assumption in arg.assumptions:
        yield Detail(None, "Assumption", assumption)
    for i, candidate in enumerate(arg.candidates, 1):
        for origin in candidate.origins or (None,):
            yield Detail(origin, f"Candidate {i}", display(candidate.value))
    steps = arg.path_evidence if branches_only else arg.evidence
    if branches_only and not steps:
        yield Detail(None, "Branches", "No branch events were recorded for this argument.")
    for step in steps:
        detail = step.detail
        if step.width:
            detail += f" ({step.width} B)"
        yield Detail(step.ea, step.kind, "  " * min(step.depth, 12) + detail)
        if step.address is not None:
            yield Detail(step.address, "Address", address(step.address))


def tracking(result, reg_name):
    def location(loc):
        if loc.reg is not None:
            where = f"{reg_name(loc.reg)} bits {loc.bit_offset}..{loc.bit_offset + loc.size * 8 - 1}"
        else:
            where = f"{loc.space}{loc.stack_offset:+#x} ({loc.size} B)"
        return f"{where} = {display(loc.value)}"

    if result.failure:
        yield Detail(result.target_ea, "Failed", display(result.failure))
        return
    slot = result.entry
    if slot:
        where = reg_name(slot.reg) if slot.reg is not None else f"SP+{slot.stack_offset:#x}"
        yield Detail(result.func_ea, "Entry", f"arg{result.arg_index} in {where} ({slot.size} B)")
    yield Detail(result.target_ea, "Before cursor", f"At entry location: {display(result.value)}")
    if not result.stack_complete:
        yield Detail(None, "Incomplete", "Stack information unavailable")
    for label, locations in (("Copy", result.live_locations), ("Derived", result.derived_values)):
        for loc in locations:
            yield Detail(result.target_ea, label, location(loc))
    for access in (*result.definitions, *result.uses):
        yield Detail(access.ea, access.role, f"{access.mnemonic} · {location(access.location)}")
    for ea in result.last_uses:
        yield Detail(ea, "Last use" if result.last_use == ea else "Possible last use", address(ea))


def _count(items, noun):
    return f"{len(items)} {noun}{'' if len(items) == 1 else 's'}"


def function_summary(result, reg_name):
    """Keep call, target and exit addresses independently navigable."""
    ea = result.func_ea
    if result.failure:
        yield Detail(ea, "Failed", display(result.failure))
    if result.layout_failure:
        yield Detail(ea, "Layout", display(result.layout_failure))
    if result.failure:
        return
    yield Detail(ea, "Function", f"{_count(result.calls, 'call')} · {_count(result.return_sites, 'exit')}")
    if result.is_wrapper:
        yield Detail(result.wrapper_target, "Wrapper target", address(result.wrapper_target))
    for i, slot in enumerate(result.entries):
        if slot is None:
            yield Detail(ea, "Entry", f"arg{i} · unknown location")
        else:
            where = reg_name(slot.reg, slot.size) if slot.reg is not None else f"SP{slot.stack_offset:+#x}"
            yield Detail(ea, "Entry", f"arg{i} in {where} ({slot.size} B)")
    yield Detail(ea, "Return", display(result.return_value.value))
    for site in result.return_sites:
        yield Detail(site, "Exit", address(site))
    for index in result.modified_arguments:
        yield Detail(ea, "Observed write", f"To or through arg{index}")
    if result.unknown_effects:
        yield Detail(ea, "Effects", "Additional effects are possible.")
    for call in result.calls:
        target = address(call.target_ea) or "unknown target"
        yield Detail(call.call_ea, "Tail jump" if call.is_tail else "Call", target)
        if call.target_ea is not None:
            yield Detail(call.target_ea, "Target", target)
        if call.failure:
            yield Detail(call.call_ea, "Unavailable", display(call.failure))
        for i, argument in enumerate(call.arguments):
            if argument.is_forwarded:
                yield Detail(call.call_ea, "Forward", f"entry arg{argument.arg_index} → target arg{i}")
            else:
                yield Detail(call.call_ea, f"Target arg{i}", display(argument.value))


def origins(result):
    """Path values include all substitutions. Steps retain their local values."""
    label = "Return" if result.arg_index is None else f"Argument {result.arg_index}"
    yield Detail(result.call_ea, label, display(result.value))
    status = "Complete" if result.complete else "Incomplete"
    if result.truncated:
        status += " · truncated"
    counts = f"{_count(result.paths, 'path')} · {_count(result.candidates, 'known value')}"
    yield Detail(None, "Coverage", f"{status} · {counts}")
    for i, path in enumerate(result.paths, 1):
        source = path.steps[-1].call_ea if path.steps else result.call_ea
        yield Detail(source, f"Path {i}", display(path.value))
        for step in path.steps:
            transfer = "tail jump" if step.tail_call else "call"
            parameter = "return" if step.arg_index is None else f"arg{step.arg_index}"
            edge = f"{address(step.caller_ea) or '?'} → {address(step.func_ea) or '?'}"
            text = f"{transfer} {edge} · {parameter} = {display(step.value)}"
            yield Detail(step.call_ea, f"Path {i} · depth {step.depth}", text)


def summary(report):
    stats = report.statistics()
    lines = [
        f"{stats.total} calls · {stats.fully_resolved} fully resolved · "
        f"{stats.partially_resolved} partial · {stats.unresolved} unresolved · {stats.empty} without arguments",
        f"Arguments · {stats.concrete} concrete · {stats.symbolic} symbolic · {stats.unknown} unknown",
    ]
    lines.extend(f"{key.name} · {count}" for key, count in stats.reasons.items())
    lines.extend(f"Evidence · {key.name} · {count}" for key, count in stats.evidence_levels.items())
    lines.extend(f"Comparison · {key.value} · {count}" for key, count in stats.comparisons.items())
    lines.append(f"Query completed · {report.complete}")
    if report.cancelled:
        lines.append("Cancelled. Only completed call sites are included.")
    failures = getattr(report, "failures", ())
    if failures:
        lines.append(f"Failed targets · {len(failures)}")
        lines.extend(f"{address(f.func_ea)} · {clean(f.message)}" for f in failures[:8])
        if len(failures) > 8:
            lines.append("Export the report for the remaining errors.")
    return "\n".join(lines)


def differences(diff, *, current_targets=()):
    def detail(ea, kind, text, present):
        # The old snapshot can refer to a different revision. Its numeric
        # addresses remain useful as labels, never as navigation commands.
        return Detail(ea, kind, text) if present else Detail(None, kind, f"{address(ea)} · {text}")

    yield Detail(None, "Compared", f"{len(diff.changed)} changed · {len(diff.added)} new · "
                 f"{len(diff.removed)} removed · {len(diff.uncovered)} not covered")
    for target in diff.configuration_changed:
        yield detail(target, "Configuration", "Query settings changed", target in current_targets)
    for target in diff.scope_changed:
        yield detail(target, "Scope", "Reference coverage changed", target in current_targets)
    for target in diff.unknown_scope:
        yield detail(target, "Scope", "No comparable query metadata", target in current_targets)
    for gap in diff.uncovered:
        yield detail(gap.site.call_ea, "Not covered", f"{gap.missing_from} · {gap.reason}", gap.missing_from == "before")
    for label, rows in (("New", diff.added), ("Removed", diff.removed)):
        for site in rows:
            yield detail(site.call_ea, label, comment(site), label == "New")
    for pair in diff.changed:
        if pair.caller_changed:
            yield Detail(pair.after.call_ea, "Caller", f"{address(pair.before.caller_ea)} → {address(pair.after.caller_ea)}")
        for change in pair.arguments:
            def describe(arg):
                if arg is None:
                    return "absent"
                review = arg.review
                alternatives = ", ".join(display(c.value) for c in arg.candidates)
                parts = [f"{display(arg.processed_value)} [{arg.evidence_level.value}]",
                         f"raw {display(arg.raw_value)}", review.coverage]
                if alternatives:
                    parts.append("candidates " + alternatives)
                if review.stop_ea is not None:
                    parts.append("stop " + address(review.stop_ea))
                return " · ".join((*parts, *arg.assumptions, *review.limits))

            index = change.index
            yield Detail(pair.after.call_ea, f"Arg{index} · {', '.join(change.fields)}",
                         f"{describe(pair.before.argument(index))} → {describe(pair.after.argument(index))}")


def joint_paths(result):
    yield Detail(result.call_ea, "Coverage", f"Raw instruction values · complete {result.complete} · unique {result.is_unique}")
    for limit in result.limits:
        yield Detail(None, "Limit", limit)
    for i, combination in enumerate(result.combinations, 1):
        yield Detail(result.call_ea, f"Combination {i}", ", ".join(map(display, combination.values)))
        for path in combination.paths:
            yield Detail(None, f"Path {path.path_id}", "Checked predicates" if path.verified else "Feasibility unverified")
            for choice in path.decisions:
                yield Detail(choice.ea, choice.kind, f"{choice.detail} · checked {choice.verified}")
                if choice.condition_ea is not None:
                    yield Detail(choice.condition_ea, "Condition", choice.detail)
                if choice.target is not None:
                    yield Detail(choice.target, "Destination", address(choice.target))
            for index, origins in enumerate(path.origins):
                for ea in origins:
                    yield Detail(ea, f"Arg{index} definition", display(path.values[index]))
            for assumption in path.assumptions:
                yield Detail(None, "Assumption", assumption)
    for label, rows in (("Excluded", result.excluded), ("Unresolved", result.unresolved)):
        for path in rows:
            location = path.decisions[-1].ea if path.decisions else path.blocks[-1] if path.blocks else None
            yield Detail(location, label, path.reason)
            if path.values:
                yield Detail(location, "Route values", ", ".join(map(display, path.values)))


def memory_history(result):
    yield Detail(result.target_ea, result.evidence_level.name, display(result.value))
    for failure in result.failures:
        yield Detail(None, "Unavailable", display(failure))
    for n, path in enumerate(result.paths, 1):
        yield Detail(None, f"Route {n}", display(path.raw_value))
        for span in path.spans:
            data = "unknown" if span.data is None else span.data[:256].hex()
            yield Detail(span.ea, span.source, f"+{span.offset} · {span.size} bytes · {data}")
        for event in path.history():
            yield Detail(event.ea, event.kind, f"{event.direction} · {event.detail}")
        for assumption in path.assumptions:
            yield Detail(None, "Assumption", assumption)


def discovered(report):
    yield Detail(report.caller_ea, "Caller", f"{len(report.call_sites)} transfers · "
                 f"{report.target_count} targets · {report.unresolved_count} incomplete")
    if report.scan_failure:
        yield Detail(None, "Incomplete scan", display(report.scan_failure))
    for call in report.call_sites:
        yield Detail(call.call_ea, "Indirect" if call.indirect else "Direct",
                     "Complete" if call.complete else "Incomplete")
        for target in call.targets:
            yield Detail(target.func_ea, "Target", address(target.func_ea))
            for evidence in target.evidence:
                yield Detail(evidence.slot_ea, evidence.kind, "Verified" if evidence.verified else "Tentative")
                for ea in evidence.origin_eas:
                    yield Detail(ea, "Definition", address(ea))
                for ea in evidence.thunk_eas:
                    yield Detail(ea, "Thunk", address(ea))
            if target.result:
                yield Detail(call.call_ea, "Arguments", comment(target.result))
            if target.failure:
                yield Detail(call.call_ea, "Signature", display(target.failure))
        for gap in call.unresolved:
            yield Detail(gap.slot_ea, "Unresolved", f"{gap.import_name or ''} {display(gap.failure)}")
