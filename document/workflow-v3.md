# Review a project in IDA

[简体中文](workflow-v3.zh-CN.md) · [Plugin installation](ui.md) · [Decisions](review.md) · [Build comparisons](builds.md)

This guide covers v3.0. Start from the disassembly context menu. The actions preserve the original analysis results and leave IDB symbols, types and instructions unchanged. Save any material you need in a private location before closing the database.

## 1. Check the same targets in Python and the plugin

In **Analyze multiple targets…**, choose **Preview only**. Enter comma-separated names and hexadecimal addresses. Use `0xFace` to force an address and `name:Face` to force a symbol. A bare hexadecimal token denotes an address when no matching symbol exists. If both interpretations are possible, add a prefix. The preview lists the original tokens, results and alternatives. A `duplicate` points to a previously resolved address. A `missing`, `ambiguous` or `invalid` entry prevents the whole batch from starting. When both `_Work@4` and `_Work@8` exist, enter an exact spelling or address. Suggested spellings are hints only.

```python
from idanalysister import ParamExtractor, preview_targets

with ParamExtractor(analysis_mode="strict") as ex:
    plan = preview_targets(ex, ["receiver", "0x2000", "name:Face"])
    for choice in plan.choices:
        print(choice.status, choice.address, choice.matches)
    if plan.valid:
        result = ex.extract_batch(plan.require(), "cdecl", 2, trace=True)
```

Replace the sample targets, calling convention and argument count with ones from your database. Choose **Run** to analyze a batch. The analysis policy (`balanced`, `strict` or `exploratory`) governs the use of evidence. Independently, the engine mode (`raw`, `fallback` or `compare`) controls Hex-Rays. Existing Python methods still interpret string targets as names. Use `preview_targets` first for mixed input.

## 2. Work through the queue

- Select **Review arguments** in **Arguments** or **Call overview**. The queue prioritizes conflicts, decisions requiring a second look and unknowns. **Next pending review** selects the next position and wraps at the end. Confirming or rejecting a position retires it from the default queue. Whole-call and per-argument decisions remain separate. Human decisions never change evidence levels.
- Under **Analysis and review tools…**, use **Filter by decision and tag** to find completed items. **Shared diagnostics** groups tasks by stopping location, budget, signature or helper function. Double-click a group to review the affected positions. Each group counts distinct target and call address pairs. A call may occur in several groups.
- **Review decision…** edits the verdict, note and tags. **Decision history** retains edits and transfer origins. **Undo last decision** withdraws the latest decision in the session. If evidence, settings or revisions change, a rerun can flag an earlier verdict as `needs_review`. Uncovered positions remain separate. The offline methods `book.queue()`, `book.causes()`, `book.next_pending()` and `book.undo_note()` use the current selection for task lists.
- **Try helper signature** compares two scalar return analyses at one call. Both enable substitution, use the same budgets and call layout, and compare the effect of adding or revising a helper declaration. The trial uses raw arguments and skips the displayed call's type processors. Inspect the source of the earlier declaration (missing, guessed, database or explicit) and which arguments depend on the helper. A `partial` declaration still relies on prototype information. Use **Apply previewed preset** for future queries, **Discard preview** to abandon the trial or **Undo last signature preset** to revert the most recent save. In a script, `preview_signature(ex, call_ea, SignaturePreset(helper, "fastcall", 2, return_size=4), convention="fastcall", num_args=1)` exposes `before`, `after` and `difference`. The original extractor keeps its policy.

## 3. Check related evidence together

Select a pointer argument and choose **Inspect joint call…**. Clear the byte count to specify a length argument and element width. Choose the object type, including a named IDA type when applicable. Use **Inspect joint call without memory** from the tools menu for arguments alone. Each path lists its target, conditions, raw and interpreted values, definitions, return steps and writes. Check `complete`, `verified` and `evidence_complete` separately. A branch passing A with 4 and another passing B with 8 allow only those two pairs. Path numbers are local to each query.

**Inspect pointer memory…** offers pre-call and post-call observations. **Compare pointer memory…** also needs an earlier instruction address inside the same function. The selected direct call identifies the range for both observations. Review changes, known byte ranges and writes for the object and its fields. A source change matters even when the final bytes are identical. Unmodeled writes, uncertain aliasing and truncation can leave bytes unknown.

To describe a verified direct callee, choose **Preview memory summary** in the tools menu. Use a built-in copy, move or fill contract, or enter an ordered JSON array under **Custom effects**. This example reads two bytes at the address in argument 0 and then writes two bytes starting at offset 2. `data` holds hexadecimal bytes. Omit `data` if the output is unknown.

```json
[{"kind":"read","argument":0,"size":2},{"kind":"write","argument":0,"offset":2,"size":2,"data":"1234"}]
```

Check the argument count, ABI, optional returned argument, stack cleanup and all relevant effects before applying the preset. Future memory queries use saved declarations only when you choose **Use declared effects**. Choose **Remove preset** to delete one. Incomplete declarations can produce wrong results. The evidence retains the `declared_call_summary` assumption for review.

## 4. Save and recover

- Path combinations, memory, field comparisons and joint calls attach to the current snapshot. **Discover calls from this function** also attaches the scan when the caller occurs in the current snapshot and the revision matches. Otherwise the scan opens in a separate window only. Ordinary reports and **Save review session…** remain available. Use **Save review project…** to keep attachments, imported opinions and archived builds.
- In the disassembly menu, use **Open review session or project…**. **Project overview** covers the whole snapshot. Double-click a snapshot, pending task, change, coverage gap, attachment or call. Historical addresses remain text. When the database or revision differs, use the read-only view with navigation and reanalysis disabled. Evidence missing from older sessions remains unavailable. Keep the originals and save a separate project copy.
- **Periodic updates** uses a private index and an adjacent `.parts` directory. Choose the save interval, chunk size and reuse strategy. The same index can resume and receive subsequent updates. Only one writer should use it at a time. The original **Save** and **Resume** actions use a separate single-file format. Check the output window for reuse counts and reasons. The overhead of saving and validating a checkpoint can exceed the cost of rerunning a simple task.

## 5. Compare builds and retain disagreements

Use **Capture build context…** on both full reports, then **Compare saved build…** to open the old session or project. Each candidate lists supporting, opposing and missing features. **Compare pair evidence** opens both sides. Check even a single suggestion. A changed code shape does not establish a semantic change. Missing evidence cannot establish deletion.

Use **Confirm an independently verified pair…** to add a manual match. **Mark verified addition…** and **Mark verified removal…** require complete target coverage on the opposite side. **Defer this match** sets a suggestion aside. **Undo last match decision** reverses a step. Use **Save matching progress…** to retain a decision log, then **Resume matching progress…** from a newly opened comparison. The two reports, builds, fingerprints and candidate limit must match. **Export build comparison JSON…** saves a separate summary. **Archive build and decisions in project…** stores a read-only reference and the current log. Save the project, then use **Compare an archived build** from the tools menu to resume from that point.

**Preview matched notes** shows the source and any existing destination notes. After checking for conflicts choose **Transfer matched notes and close**. A conflict or absent destination position stops the entire transfer. Existing decisions remain intact. Every transferred decision requires another review.

For independent opinions on one snapshot, use **Export decisions in this selection**, **Preview independent decisions** and **Keep both opinions**. Repeated imports do not create duplicates. **Undo last opinion import** withdraws the most recent import. Full projects, opinions, decision logs and ordinary reports can include addresses, notes and raw bytes. **Preview project counts** shows only fixed metrics and attachment type totals. Check whether even those counts are safe to share.

## Verify the workflow

From a checkout with development dependencies run `python -m pytest -q tests/unit/api/test_v3_workflow.py tests/unit/ui/test_project_view.py`. Offline callback tests cover ambiguity, policy parity, undo, provenance, object comparison, project recovery, conflicting opinions and build decisions. [Native form tests](../tests/integration/test_batch.py) check compilation in IDA. Interactive desktop behavior and human timings require separate validation.
