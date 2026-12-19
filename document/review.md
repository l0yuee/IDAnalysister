# Evidence, decisions and local history

[简体中文](review.zh-CN.md) · [Plugin walkthrough](ui.md) · [Data migration](migration.md)

## What needs attention?

An instruction may establish a pointer while the string it addresses remains unreadable. Check three different questions before relying on a result.

| Question | Inspect | Example |
|---|---|---|
| Was the requested work done? | `report.complete`, `cancelled`, batch `requested_targets` and `failures`, each target's `scope` | A cancelled batch omits a caller. Its absence cannot establish removal. |
| Did the instruction search cover the alternatives? | `arg.review.coverage`, `unique`, `raw_reason`, `arg.candidates` and origins | Two valid alternatives may give complete coverage with no unique answer. |
| Did interpretation succeed? | `arg.review.interpretation`, `reason`, `arg.processed_value`, `arg.has_conflict` and `arg.assumptions` | An unreadable string can have a unique pointer and an unknown interpretation. |

`uncollected` means tracing was off. `partial` means evidence was collected with missing outcomes. `truncated` includes trace capacity limits. Even if the raw candidate set is unique, a truncated event log precludes `PROVEN`. Check `limits`, `last_definition`, `stop_ea` and `suggestion`. A named stop can be absent. `is_known` includes symbolic results and does not imply a single concrete value. [Path combinations](paths.md) provide a separate check for arguments that must coexist.

## Compare evidence without IDA

Run the following example in standalone Python. The two reports agree on 25. The second depends on an additional assumption.

```python
from dataclasses import replace
from idanalysister import (ArgumentResult, ArgumentTrace, CallSiteResult, Candidate,
                           Concrete, ExtractionReport, QueryScope)

value = Concrete(25)
trace = ArgumentTrace(candidates=(Candidate(value, (0x1000,)),), is_complete=True)
arg = ArgumentResult(0, value, value, trace=trace)
call = CallSiteResult(0x1005, 0x2000, (arg,), 0x1000)
old = ExtractionReport(0x2000, (call,), scope=QueryScope(num_args=1, tracing=True))
weaker = replace(arg, trace=replace(trace, assumptions=("platform_convention",)))
new = replace(old, call_sites=(replace(call, arguments=(weaker,)),))

assert not old.diff(new).changed
delta = old.diff_evidence(new)
assert set(delta.changed[0].arguments[0].fields) == {"level", "assumptions"}
assert new.filter_changes(old, field="level").call_count == 1
assert new.filter(assumption="platform_convention").call_count == 1
assert old.diff_evidence(new.filter(start_ea=0x3000)).uncovered
```

`diff` preserves the v1 value comparison. `diff_evidence` joins by target and call addresses. It compares candidates, origins, coverage, assumptions, values, engine results, return bindings and significant events. Reordering trace events alone leaves the result unchanged. `configuration_changed` and `scope_changed` are target lists. `unknown_scope` flags missing context. Only a complete, unfiltered enumeration of known references can substantiate an absence on the opposite side. That means the reference set changed, not necessarily the program. Use [build matching](builds.md) if the addresses moved.

`filter(coverage="partial")`, `filter(truncated=True)`, `filter(limit="path")` and `filter(stop_ea=0x1000)` return whole calls. Multiple argument criteria must match the same position. `group_by_argument(0, evidence=True)` and `deduplicate(evidence=True)` keep different evidence separate. Without this switch, the original grouping semantics apply. Use `extract_call_report` for a scoped single call and `extract_call` for the original `CallSiteResult`.

## Keep decisions separate from analysis

Continue the example in a private directory. Use a stable, non-secret identifier for one database. Keep paths out of the identifier. This field associates snapshots with a database and cannot authenticate a file.

```python
from idanalysister import ReviewSession, SignaturePreset, redacted_preview

book = ReviewSession("example-r1", architecture="x86")
book.record(old)
book.set_preset(SignaturePreset(0x2000, "cdecl", 1, "0:u32", return_size=4))
book.select(old.filter(arg_index=0), filters={"arg_index": "0"}, position=(0x2000, 0x1005, 0))
book.annotate(0x2000, 0x1005, 0, decision="confirmed", comment="checked manually")
book.record(new)
assert book.status(0x2000, 0x1005, 0) == "needs_review"
book.save("history.json")

again = ReviewSession.open("history.json", database_id="example-r1")
assert again.compare().changed
assert again.back().position == (0x2000, 0x1005, 0)
preview = redacted_preview(again.current.selection, session=again)
print(preview.to_dict())
preview.export("summary.csv")
```

- Use `annotate(target, call, ...)` for a call or include a zero-based argument index. Decisions are `pending`, `confirmed`, `rejected` and `needs_review`. The original note stays accessible. `status` returns `uncovered` when the current snapshot lacks that call or index. Opaque settings, differing evidence or configuration and transferred notes require another review.
- `record` creates a child of the current snapshot. `visit(i)` selects a saved snapshot. `back()` follows its parent. `select` records the visible calls in original order, display filters and position. Use the current frame's report for selecting or sharing. A subset retains its restricted scope after reopening.
- `book.targets(entries, convention=..., num_args=...)` applies saved presets before shared defaults. `preset.as_spec()` provides the optional return width to [return analysis](returns.md). Each preset uses a built-in convention or `Auto`.
- `book.set_build(identity, ex.fingerprint_calls(book.current.report))` saves context while the relevant database is open. Later use `matches = book.compare_build(previous)`. Inspect proposals, `confirm`, `reject` or `undo`, then explicitly call `book.transfer_notes(previous, matches.mapping)`. Existing decisions cannot be overwritten. Export the comparison separately to preserve its decisions.
- `ReviewSession.open(path)` without a matching identity returns a read-only history. Viewing notes and producing a redacted preview remain possible. Keep raw reports, sessions, progress files and build comparisons private. A session file contains the original data, some of which may identify the input. The JSON reader limits files to 128 MiB.

For revision-aware use, record an opaque local identifier with `book.record(report, revision_id="r1")`. Supply both `database_id` and the current `revision_id` to `ReviewSession.open`. A missing or mismatched revision opens that frame read-only. A fresh query on the same database can append a new revision. Previously confirmed notes then require another review. Only notes covered by the matched source frame are eligible for transfer.

A bare `CallSiteResult` contains no signature. Its imported settings are opaque. Use `extract_call_report` if decisions need to survive a reanalysis. Custom locator behavior is also treated as opaque. A failed return substitution can leave a complete raw symbolic value. Check `arg.return_trace.failure` and `arg.review.limits` separately, or use `report.filter(limit="return step")`.

## Share a projection

`redacted_preview` creates a fixed set of columns for JSON, CSV and static HTML. It replaces target and call addresses with document-local labels and omits values, origin addresses, arbitrary strings, symbols, filenames, comments, tags, diagnostic text and nested evidence. It includes counts, argument indices, fixed reason codes and separate call and argument decisions. Partial, pending and failed targets remain visible. Exporting a preview writes its existing rows even if the book has since changed.

`truncated` refers to the event log. `return_status` describes the optional return substitution and is blank when no substitution trace is present. A raw symbolic argument can have complete coverage while substitution is `truncated` by a budget or `unresolved` for another reason. A successful substitution is `complete`. `limit_count` counts distinct recorded limits, with no diagnostic text. Without an event log or a recorded limit the count is blank.

Review the remaining structure for sensitivity. Counts, ordering and decision categories can themselves reveal information. Ordinary `export_json`, `export_csv` and `export_html` retain raw material. There is no network upload or encryption step.
