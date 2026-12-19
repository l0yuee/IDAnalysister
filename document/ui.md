# Review call arguments in IDA

[简体中文](ui.zh-CN.md) · [User manual](user_manual.md)

The optional plugin uses IDA's native forms, choosers and timers. It requests traces in the default balanced mode. The plugin does not patch code, rename symbols or apply comments. Report files are written only when you choose an export command. IDA and its decompiler can still generate analysis metadata.

## Start a query

Install the package into the Python environment used by IDA. Copy [the plugin entry point](../plugins/idanalysister_plugin.py) to the `plugins` subdirectory of your IDA user directory and restart IDA. See [installation and first use](user_manual.md#315-native-ida-plugin) for details.

In the disassembly, right-click and choose **IDAnalysister**. **Analyze this call…** uses the instruction at the cursor. For an indirect call, supply its assumed destination. **Find callers of this function…** lists known callers of the enclosing function. **Analyze multiple targets…** accepts comma-separated function entries. Enter addresses in hexadecimal, counts in decimal and argument indices starting at zero.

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

A conflict has the evidence level `MULTIPLE`. The review list marks it `CONFLICT` and shows both engine values. An unknown processed value can have partial evidence when the raw value is known. **Review arguments** omits `PROVEN` rows. These levels describe available evidence under the analysis model. They do not estimate probabilities. The list can be empty, for example after filtering to calls with no arguments.

## Narrow a report and export it

1. In **Arguments** or **Call overview**, choose **Show conflicts only** or **Show unknowns only**. Each shortcut starts from the original query and retains all arguments of matching calls. Unknowns refer to processed values.
2. Choose **Filter calls…** to refine the criteria. Select **Target entry** for a specific batch target, **Caller entry** for a specific caller, or an address interval with an inclusive start and exclusive end. Argument criteria must match the same position. **Match value** switches the call status, kind, failure reason and text search between processed and raw values. The evidence level and engine comparison stay attached to the argument.
3. A filter with no matches leaves the previous selection intact. **Clear filter** restores the original report. The overview and review list follow the active selection. Changing the selection closes any open call detail or evidence window. IDA's own quick filter affects only the display.
4. **Statistics** and **Export call results…** use the active report selection. **Export this call…** writes every argument of just the selected call as a single-target report and retains the cancellation flag. Choose a `.json`, `.csv` or `.html` destination. Check addresses, strings and evidence before sharing.

**Analyze again…** reruns the original query with editable settings. **Analyze this call…** uses the selected address and target and reuses the latest settings. Confirming a successful single-call analysis replaces the report. Save a batch first if you need to compare it later. **Preview call comment** only displays text.

## Cancellation and database edits

Batch work runs cooperatively on IDA's UI thread. Cancel from the progress window to retain completed calls. Inspect the cancellation and failed-target counts before interpreting statistics. While a job is active, finish or cancel it before using other result commands.

If the database changes, run a new query from the disassembly. Old snapshots cannot be used for navigation, reruns or export. Closing the database releases the views and cancels outstanding work. If a chooser cannot refresh, reopen the current report with **Show last results**.
