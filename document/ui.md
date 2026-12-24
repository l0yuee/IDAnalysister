# Review call arguments in IDA

[简体中文](ui.zh-CN.md) · [User manual](user_manual.md) · [v3.0 project workflow](workflow-v3.md)

The optional plugin uses IDA's native forms, choosers and timers. It requests traces in the default balanced mode. The plugin does not patch code, rename symbols or apply comments. Local files require an explicit save, checkpoint or export choice. IDA and its decompiler can still generate analysis metadata.

## Start a query

Install the package into the Python environment used by IDA. Copy [the plugin entry point](../plugins/idanalysister_plugin.py) to the `plugins` subdirectory of your IDA user directory and restart IDA. See [installation and first use](user_manual.md#315-native-ida-plugin) for details.

In the disassembly, right-click and choose **IDAnalysister**. **Analyze this call…** uses the instruction at the cursor. For an indirect call, supply its assumed destination. **Find callers of this function…** lists known callers of the enclosing function. **Analyze multiple targets…** accepts comma-separated names and hexadecimal addresses. Use **Preview only** to check spelling, ambiguity and duplicates. Choose the analysis policy independently of the engine. Enter addresses in hexadecimal, counts in decimal and argument indices starting at zero.

For example, given an x86 cdecl target whose first argument points to bytes and second argument holds the byte count, select **cdecl**, enter **2** and use `0:buffer@1, 1:u32` under **Argument types**. Choose **compare** to see discrepancies with Hex-Rays. Without a licensed decompiler the instruction answer remains available. See [types](types.md) and [argument locations](abi.md) for the layout rules. An interpretation reads static database bytes that may differ from runtime contents.

## Move between views

| View | How to open it | What it shows |
|---|---|---|
| Arguments | Run a query or choose **Show last results** | A row for each argument, with separate raw and processed values. A zero-argument call has a placeholder row. |
| Call overview | Right-click a result and choose **Show call overview** | One row per call. The first four processed arguments have separate columns. **More** counts additional arguments. **Review** includes all positions, even those outside the first four. |
| Selected call | Choose **Inspect this call** | All arguments at the selected transfer, including positions beyond Arg3. The current filter stays in place. |
| Review | Choose **Review arguments** | Positions requiring inspection in the current selection. Conflicts come first, followed by unknowns, multiple candidates, partial evidence, symbolic values and assumption-based results. |
| Evidence | Choose **Evidence and alternatives** or **Branch evidence** on an argument | The evidence level, values, comparison, assumptions, candidates and recorded events. The branch command narrows the event list to control flow. |

Double-click a call or argument row to visit the call instruction. In Evidence, double-click an addressed row to visit the corresponding instruction or data. **Trace argument origin…** preselects the current argument index, calling convention and count for a separate bounded trace. The results of that trace do not replace the call report.

A conflict has the evidence level `MULTIPLE`. The review list marks it `CONFLICT` and shows both engine values. An unknown processed value can have partial evidence when the raw value is known. **Review arguments** omits `PROVEN` rows unless a decision needs review. These levels describe available evidence under the analysis model. They do not estimate probabilities. The list can be empty, for example after filtering to calls with no arguments.

## Narrow a report and export it

1. In **Arguments** or **Call overview**, choose **Show conflicts only** or **Show unknowns only**. Each shortcut starts from the original query and retains all arguments of matching calls. Unknowns refer to processed values.
2. Choose **Filter calls…** to refine the criteria. Select **Target entry** for a specific batch target, **Caller entry** for a specific caller, or an address interval with an inclusive start and exclusive end. Argument criteria must match the same position. **Match value** switches the call status, kind, failure reason and text search between processed and raw values. The evidence level and engine comparison stay attached to the argument.
3. A filter with no matches leaves the previous selection intact. **Clear filter** restores the original report. The overview and review list follow the active selection. Changing the selection closes any open call detail or evidence window. IDA's own quick filter affects only the display.
4. **Statistics** and **Export call results…** use the active report selection. **Export this call…** writes every argument of just the selected call as a single-target report and retains the cancellation flag. Choose a `.json`, `.csv` or `.html` destination. Check addresses, strings and evidence before sharing.

## Review sessions and reruns

**Analyze again…** opens the original settings. **Analyze this call…** fills in the selected call and target. Successful queries retain their parent, filter and selection. **Return to parent report** restores the parent. **Review history…** selects an earlier snapshot. **Compare with previous report** shows changes in values, alternatives, evidence and settings. **Show changed calls…** selects calls by change type. Missing coverage is listed separately. **Preview call comment** displays text only.

1. Choose **Review decision…** to record a decision, note and tags. Use the overview for an entire call or an argument row for one position. **Show review notes** shows current status alongside the notes. A change of evidence, settings or build can return a previous decision to **NEEDS_REVIEW**. **Filter calls…** accepts raw coverage, exact assumption codes, a limit substring and a stop address.
2. In Arguments or Call overview, **Save target signature…** stores the ABI, count, types and optional return width. Batch analysis uses these overrides before its defaults. Enable **Resolve scalar returns** for bounded direct calls using supplied signatures or existing prototypes. Inspect substitutions in Evidence. This option starts off.
3. Choose **Save review session…** before closing the database. In the disassembly, use **Open review session or project…**. Use **Save review project…** to retain attachments, independent opinions and archived builds. The plugin derives a stable local identity from the database path, available input digest, image base and architecture. It stores a separate revision digest per report. Unidentifiable databases receive a temporary identity. A different database opens read-only. A different revision also disables navigation, reanalysis and ordinary export from that snapshot. On the same database, start a new query from the disassembly to create a current snapshot and recheck retained notes.
4. Choose **Preview redacted export** and inspect the remaining columns. In the new chooser use **Save redacted preview…** for those exact rows as JSON, CSV or HTML. Ordinary reports, progress files and sessions contain unredacted evidence. See [evidence and decisions](review.md).

The **Empty report** window keeps history, notes, comparison, saving and redacted preview accessible when no calls were returned. In the review queue a **Call** row applies to the whole call. Rows labeled with an argument index record independent decisions. Addresses found only in a previous snapshot remain text. Path and memory queries use the displayed report's convention and count. Editing a preset affects later queries.

## Paths, memory and targets

- **Show argument combinations** lists raw argument tuples, branch decisions, excluded and unresolved outcomes on [shared paths](paths.md). Combining independent candidate lists can create spurious pairs.
- On a pointer argument choose **Inspect pointer memory…**. Specify a fixed byte count, or clear that field and enter a length argument index and element size in bytes. The chooser shows writes, spans and uncertainty from [memory replay](memory.md). Declare call effects in Python or choose **Preview memory summary** in **Analysis and review tools…**.
- In disassembly use **Discover calls from this function** for outgoing direct and indirect transfers. Inspect slots, thunks, definitions and unresolved routes. With signature presets available the plugin also attempts argument analysis. [Discovery](discovery.md) is separate from incoming references to a known callee.

## Build comparisons and checkpoints

Choose **Capture build context…** on each full report. Use a stable module key, different identifiers for different binaries and the verified image base. Optionally supply the image size and include symbol names. Save the old session. On the new report use **Compare saved build…** to load it. Only live destinations in the new image are jump targets. Use **Confirm this match**, **Reject this match** and **Undo last match decision** on candidate rows. **Export build comparison JSON…** keeps the matching decisions separately. **Transfer matched notes and close** imports accepted pairs for review and will not overwrite existing notes. Save the current session afterwards.

Under **Analyze multiple targets…**, **Local checkpoint** defaults to **Off**. **Save** writes private progress on completion or cancellation. **Resume** reads a trusted file. **Resume and save as** also asks for a separate destination. Supply the same targets and settings. References are re-enumerated and calls reused only after identity, settings and dependency checks. Inspect the reuse count in the output window. Closing or editing the database can prevent saving. See [incremental analysis and build comparison](builds.md).

## Cancellation and database edits

Batch work runs cooperatively on IDA's UI thread. Cancel from the progress window to retain completed calls. Inspect the cancellation and failed-target counts before interpreting statistics. While a job is active, finish or cancel it before using other result commands.

If the database changes, run a new query from the disassembly. Old snapshots cannot be used for navigation, reruns or export. Closing the database releases the views and cancels outstanding work. If a chooser cannot refresh, reopen the current report with **Show last results**.
