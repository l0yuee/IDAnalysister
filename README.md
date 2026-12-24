<p align="right"><a href="README.zh-CN.md">中文</a></p>

# idanalysister

A Python framework for IDA Pro (IDAPython). Find call sites, extract
arguments, follow their values within a function and trace scalar values
across direct calls. It uses public `ida_*` APIs. Unresolved values carry
diagnostics, and invalid query options raise explicit exceptions.

See [`document/architecture.md`](document/architecture.md) for the full
design write-up and [`document/user_manual.md`](document/user_manual.md)
for a task-by-task usage guide (中文版用户手册:
[`document/user_manual.zh-CN.md`](document/user_manual.zh-CN.md)).

## 3.0.0 · Review a project offline

Connect a candidate target, arguments, scalar returns and object bytes on one path. Save the supporting evidence with the review, reopen it without IDA and compare independent opinions. The IDA plugin, Python API and local command line share the same project format.

| Start here | What to try |
|---|---|
| [Project walkthrough](document/project-v3.md) | Save an investigation, exchange decisions on matching snapshots, compare a build and export a private HTML review. |
| [Evidence engine](document/engine-v3.md) | Check joint paths, field changes and bounded loops. Declare mixed scalar AAPCS64 arguments. |
| [IDA workflow](document/workflow-v3.md) | Preview names, group unresolved calls, try a signature and resume a partially reviewed match list. |
| [Commands and checkpoints](document/automation-v3.md) | Validate a task, run a batch on a local copy, resume progress and inspect reuse decisions. |

After installing the package, run these commands in the checkout with a new directory name. The example uses synthetic data. The full archive and HTML contain private evidence.

```sh
python examples/project_offline.py review-v3
python -m idanalysister validate review-v3/case.json
python -m idanalysister overview review-v3/case.json
```

Open `review-v3/review.html`. The two real pairs in this fixture are `(0x3000, 4)` and `(0x4000, 8)`. Even with both pairs present, the branch input remains unknown. See the [evaluation](benchmarks/README.md) and [migration notes](document/migration.md). The public API version is `(3, 0)`. Existing call reports, v2 sessions and v2 settings remain readable. Recompute old checkpoints.

## Fixed in 2.0.1

Existing calls remain supported. See [what differs from 2.0.0](document/migration.md#from-200-to-201) and the [2.0.1 audit and regression cases](document/audit-2.0.1.md). Recreate saved batch progress after updating.

- **Fewer outdated values.** System calls, AVX stores, `__finally` blocks, code shared between functions and copies of a pointer were cases where an older value could be reported as certain. Values computed from a variable's content in the file now say so.
- **More call sites.** Calls through a jump stub count as calls of the function behind it.
- **Names.** `extract_calls("CreateFileA", "stdcall", 7)` works, and a misspelled name gets suggestions.

## What's new in 2.0.0

Start with a call, a target function or a caller. Review the raw evidence and joint argument choices, save decisions locally, then compare the next run. The instruction engine supports x86, x86-64 and a bounded little-endian AArch64 subset. Hex-Rays remains optional.

| Milestone | Analyst workflow |
|---|---|
| 1.1 | [Find changed evidence](document/review.md) even when a displayed value stays the same. Check coverage, assumptions and interpretation separately. |
| 1.2 | [Inspect arguments together](document/paths.md) on each incoming path. See rejected, unverified and incomplete paths. |
| 1.3 | [Explain scalar returns](document/returns.md) through direct calls and wrappers using opt-in signatures and budgets. |
| 1.4 | [Trace memory](document/memory.md) across overlapping writes, bounded objects and declared call effects. |
| 1.5 | [Resume a private review](document/ui.md) with notes, signature presets, filters and selection. Preview a redacted export before saving. |
| 1.6 | [Discover calls](document/discovery.md) through thunks, register assignments and read-only slots. Keep unresolved routes visible. |
| 1.7 | [Compare builds and resume batches](document/builds.md). Review proposed matches before transferring notes. |
| 2.0 | [Analyze AAPCS64 integer arguments](document/aarch64.md) and [migrate v1 data](document/migration.md). |

These milestones shipped together in 2.0.0 with API `(2, 0)`, version 1 call reports and version 2 sessions and settings.

In the [2.0 measurements](benchmarks/README.md), the original compiler matrix went from 46/72 calls with exact candidate sets at every position to 62/72 by default and 71/72 with helper signatures and return substitution. The separate held-out source yielded 68/72. These are fixture-specific results.

In an open AArch64 database, substitute the address of a direct call with two integer arguments. Pick a private output location. The saved history includes full evidence. The preview contains category labels and counts.

```python
from idanalysister import AAPCS64, ParamExtractor, ReviewSession, redacted_preview

with ParamExtractor() as ex:
    report = ex.extract_call_report(0x401050, convention=AAPCS64, num_args=2, trace=True)
    paths = ex.extract_paths(0x401050, convention=AAPCS64, num_args=2)

for group in paths.combinations:
    print(group.values, [p.path_id for p in group.paths])
print(paths.complete, paths.truncated)

book = ReviewSession("example-build", architecture="aarch64")
book.record(report)
book.save("local-review.json")
preview = redacted_preview(report, session=book)
print(preview.to_dict())
```

[Run the benchmarks](benchmarks/README.md) to measure unique answers, complete alternatives, whole calls, target discovery, memory and restart behavior. Keep the historical fixture and the independent holdout separate.

### Try an offline review

With the package installed, run the [self-contained example](examples/review_offline.py) from the checkout in Python 3.13 or later. Use a new directory. The example uses a simulated x86 caller, with no IDA or input file required.

```sh
python examples/review_offline.py review-demo
```

Open `report.html` and compare it with `redacted.html`. In `paths.json` the only pairs are `(0x3000, 4)` and `(0x4000, 8)`. `memory.json` shows the two distinct byte ranges. `history.json` retains the original decision. `changes.json` shows why switching from an explicit convention to a platform assumption requires review even though the values are unchanged. Both reports and history use synthetic data here.

## Evidence review introduced in 1.0.0

**Which arguments need review?** In an open x86 database, replace the target address, convention and argument count below. This example collects evidence, requests independent decompiler results where available, and lists arguments with conflicting answers or multiple alternatives.

```python
from idanalysister import FASTCALL, EvidenceLevel, ParamExtractor

with ParamExtractor(analysis_mode="exploratory", engine_mode="compare") as ex:
    report = ex.extract_calls(0x402000, convention=FASTCALL, num_args=2)

print(report.statistics().evidence_levels)
for site in report.filter(evidence_level=EvidenceLevel.MULTIPLE).call_sites:
    for arg in site.arguments:
        if arg.evidence_level is EvidenceLevel.MULTIPLE:
            print(hex(site.call_ea), arg.index, arg.comparison, arg.candidates)
report.export_json("review.json")
```

- [Review evidence and choose a policy](document/user_manual.md#318-evidence-and-analysis-policies). The default remains balanced, with tracing off. Strict mode withholds answers that depend on unverified assumptions.
- [Check the public API and runtime](document/compatibility.md). The package root and `idanalysister.extensions` preserve the documented v1 signatures. Reports retain schema version 1.
- [Reuse extension packs](document/extensions.md) for instruction locators, argument processors and conventions. Each session can use an independent snapshot.
- [Open the native review list](document/ui.md), compare calls side by side in the overview, inspect a single call and export it.
- [Reproduce the accuracy and performance checks](benchmarks/README.md). The original 1.0.0 baseline recorded 179 correct constants, 27 unknowns, 10 symbolic answers and zero incorrect constants in 216 cases. These figures describe the integer fixtures only.

## Types and verification in 0.6.0

Compare instruction and Hex-Rays results, decode structured arguments and use one argument to interpret another. For this x86 fastcall example, ECX points to a buffer and EDX holds its byte count. Replace the call address with one in your database.

```python
from idanalysister import FASTCALL, ArgTypeSpec, DataType, ParamExtractor

specs = {
    0: ArgTypeSpec.buffer(0, length_from_arg=1, max_length=64),
    1: ArgTypeSpec.typed(1, DataType.integer(4)),
}
with ParamExtractor(engine_mode="compare") as extractor:
    site = extractor.extract_call(0x40100A, convention=FASTCALL, num_args=2, arg_types=specs, trace=True)

arg = site.argument(0)
print(arg.comparison.status if arg.comparison else arg.raw_value, arg.processed_value)
site.export_json("verified.json")
```

If the count is four, the interpreter reads four bytes, including embedded zeros. A conflicting count prevents the read. Without a decompiler, a known instruction result appears as `raw_only`. Inspect both sources in [the comparison guide](document/user_manual.md#317-types-and-engine-comparison).

- Declare [arrays, structures, pointers, enums, flags, strings and IDA local types](document/types.md).
- Describe [register pairs, scattered locations and scalar floats](document/abi.md) via a prototype or a custom convention.
- Run [accuracy checks](benchmarks/README.md) on fixed fixtures, compare a baseline or build the optional compiler matrix.

## Interprocedural analysis in 0.5.0

Summarize a function, recognize simple wrappers and tail jumps, and trace
arguments or return values across direct calls. In this x86 fastcall example,
two callers pass 41 and 72 to a wrapper. Its first instruction calls
`leaf(x)`, which returns `x + 1`. Replace the sample addresses and signatures
with those from your database.

```python
from idanalysister import FASTCALL, FunctionSpec, ParamExtractor

wrapper, leaf = 0x402000, 0x403000
inner_call, left_call = 0x402000, 0x401005
specs = {ea: FunctionSpec(FASTCALL, 1, 4) for ea in (wrapper, leaf)}

with ParamExtractor() as extractor:
    summary = extractor.summarize_function(wrapper, signatures=specs)
    origin = extractor.trace_origin(inner_call, 0, max_depth=3, signatures=specs)
    left = extractor.trace_origin(inner_call, 0, caller_chain=(left_call,), signatures=specs)
    returned = extractor.trace_return(left_call, signatures=specs)

site = summary.call(inner_call)
print(summary.wrapper_target, site.forwarding if site else summary.failure)
print(origin.candidates, origin.complete, origin.is_unique)
print(left.value, returned.value)
origin.export_json("origin.json")
```

The inner argument has two candidates. The selected caller passes 41
and receives 42. Check `is_unique` before treating any candidate as the
answer. The native plugin offers the same three queries from the
disassembly view. See [scoping, limits and diagnostics](document/user_manual.md#316-tracing-values-across-functions).

## Batch analysis in 0.4.0

Analyze multiple functions, group calls by caller or argument, and export a
selection to CSV, offline HTML or JSON. This x86 example uses two cdecl
functions with two parameters each. Replace the addresses with entries in
your database. The HTML file contains calls with at least one unknown value.

```python
from idanalysister import CDECL, ParamExtractor

with ParamExtractor() as extractor:
    report = extractor.extract_batch([0x401000, 0x402000], CDECL, 2, trace=True)

print(report.statistics(), report.complete, report.failures)
review = report.filter_unknown()
review.export_html("review.html")
report.export_csv("calls.csv")
```

The optional [IDA plugin](plugins/idanalysister_plugin.py) lets you review
arguments, jump to evidence and cancel batches from the disassembly view.
IDB edits invalidate caches automatically. See [batch queries](document/user_manual.md#314-batch-analysis-and-reports)
and [plugin setup](document/user_manual.md#315-native-ida-plugin) for the
installation steps, progress callbacks and partial results.

## Argument tracking in 0.3.0

Track register and stack arguments through a function. The entry location
can be overwritten while a copy survives elsewhere. `track_argument` reports
both, plus derived expressions, definition sites and observable reads.
Use the function entry and target instruction addresses from your IDB.
This example follows the fifth Microsoft x64 argument, at entry RSP + 0x28.

```python
from idanalysister import MS_X64, ParamExtractor

extractor = ParamExtractor()
result = extractor.track_argument(0x401000, 4, 0x401030, MS_X64, 5)
print(result.entry, result.value, result.failure)
print(result.live_locations, result.derived_values)
print(result.definitions, result.uses, result.last_uses)
```

The [tracking guide](document/user_manual.md#313-track-argument-copies-and-derived-values)
explains `entry_layout`, explicit custom stack offsets, query failures,
last-use semantics and JSON export. `resolve_argument_at` reads the original
location immediately before the target.

## Call-site evidence in 0.2.0

Use `extract_call` to inspect a single instruction, or pass `trace=True` to
either call query to collect definitions, assumptions, failure details and
branch alternatives. The original raw result stays conservative.

```python
from idanalysister import CDECL, ParamExtractor

# Replace this direct call address and convention with ones from your IDB.
site = ParamExtractor().extract_call(0x401050, convention=CDECL, num_args=1, trace=True)
arg = site.argument(0)
print(arg.raw_value, arg.candidates, arg.is_complete, arg.assumptions)
print(site.to_json())
```

See [reviewing evidence and exporting JSON](document/user_manual.md#312-review-a-single-call-and-export-evidence)
and the [offline benchmark](benchmarks/README.md). Tracing defaults to off.

## The problem it solves

Reverse-engineering a piece of software — especially malware — almost
always comes down to the same question, over and over: *"What value did
the caller pass into argument N of this function, at this specific call
site?"* or *"What has this argument turned into by the time execution
reaches this point?"* Answering it by hand means:

- Manually reading backward through the disassembly from every call site,
  chasing register assignments, stack pushes, and memory dereferences.
- Re-deriving the calling convention every time (is it cdecl? fastcall?
  does IDA's guess even match reality?).
- Writing a new one-off IDAPython script for practically every sample,
  because the argument might be an immediate, a global, a stack variable,
  a struct field reached through a pointer, or the return value of an
  earlier call — and compilers mix these forms freely even within one
  function.
- Manually dereferencing pointers into strings, formatting integers, or
  writing throwaway decryption code inline in the script.
- Doing it all again, slightly differently, inside the function body when
  the question is "what does this look like *after* it's been decrypted,
  right before this particular call" rather than "at the call site."

`idanalysister` turns this from **write a new script** into **describe
what you want**: point it at a function, tell it (or let it infer) the
calling convention, optionally say what type each argument is, and get
back fully-resolved values — with the same declarative call working
whether the argument is a register, an immediate, a dereferenced global, a
stack slot, a struct field behind a pointer, a value forwarded from a
previous call's return, or the surviving pointer identity after a loop has
mutated what it points to.

## Key capabilities

- **Recover arguments** from supported register assignments, stack writes, pushes and memory references. Trace definitions, ambiguous branches and unresolved reads.
- **Choose an ABI** with an IDA prototype, an explicit layout or a built-in template. Templates include x86 cdecl, stdcall, fastcall and thiscall, Microsoft x64, System V AMD64 and AAPCS64 integer arguments.
- **Follow data** within a function and through bounded direct calls. Inspect overwritten bytes, scalar returns and the original symbolic expression.
- **Interpret values** using strings, arrays, structures, integer widths, flags or registered processors. Keep addresses, contents and evidence separate.
- **Inspect uncertainty** through named `Unknown` reasons, candidates, assumptions and limits. See the [analysis boundaries](document/architecture.md#what-is-still-assumed) and [ABI notes](document/abi.md).
- **Check another engine** with opt-in Hex-Rays fallback or comparison. Instruction analysis remains the default.

## Project layout and module responsibilities

```
src/idanalysister/
  api/            the public entry point most users interact with
  core/           the analysis engine — no IDA imports anywhere in this package
  locators/       one small file per instruction-form family — the extension point
  conventions/    calling-convention templates, inference, and a custom builder
  postproc/       post-processors (string/hex/int/struct extraction) + a name registry
  typespec/       binds a post-processor chain to an argument index
  config/         builds all of the above from a plain dict (for declarative/JSON config)
  adapters/       IDA analysis APIs, IDB notifications and test doubles
  interproc/      function summaries and bounded argument and return tracing
  ui/             optional native IDA forms, tables and actions
```

| Module | Responsibility |
|---|---|
| `api.facade` | `ParamExtractor` — the composition root and main class you construct and call. Owns one adapter, one instruction cache, one locator registry, and orchestrates every extraction/resolution request. |
| `api.results` | The result shapes returned to you: `CallSiteResult`, `ArgumentResult` (raw value, post-processed value, label, and which engine produced it), `ExtractionReport`. |
| `core.values` | The value vocabulary every result is expressed in: `Concrete`, `MemoryRef`, `Symbolic`, `MutatedRegion`, `Unknown`. |
| `core.diagnostics` | `UnknownReason` — the enumerated, inspectable reasons a value could not be resolved. |
| `core.insn_model` | A normalized, architecture-agnostic instruction/operand representation built once from IDA's decoder. |
| `core.insn_cache` | Memoizes instruction decoding and cross-reference lookups for the lifetime of one session (the <100ms/call-site performance requirement). |
| `core.cfg_model` | A queryable control-flow graph wrapper used by both resolution engines. |
| `core.stack_positions` | Where each register points into the stack, at every point of a function: whether `[ebp-8]`, `[esp+18h]` and `[esi+4]` are the same cell. |
| `core.frame_model` | One function's stack frame: which cell a stack operand names, and which locals a callee can change. |
| `core.bitslice` | Takes part of a value (`al` out of `eax`, one byte out of a stored dword) and sign-extends it. |
| `core.engine_backward` | The backward def-use resolver that powers call-site argument extraction (drives every "form" listed above). |
| `core.engine_forward` | The forward, loop-aware symbolic propagation engine that powers intra-function resolution. |
| `core.merge` | The "never guess" rule: how two control-flow paths' values are combined (agree → keep it, disagree → `Unknown`). |
| `core.state` | The per-register/per-stack-slot snapshot the forward engine tracks while walking the function. |
| `locators.base` | The `Locator` interface and per-session `LocatorRegistry` — the extension mechanism. |
| `locators.register_locators`, `.memory_locators`, `.immediate_locators`, `.stack_locators`, `.arithmetic_locators`, `.call_return_locators` | The built-in instruction-form handlers, one family per file. |
| `locators.extension_points` | A complete, runnable example showing how to add support for a new instruction form yourself. |
| `conventions.templates` | The built-in calling-convention constants: `CDECL`, `STDCALL`, `FASTCALL`, `THISCALL`, `MS_X64`, `SYSV_X64`, `AAPCS64`. |
| `conventions.inference` | Builds a convention automatically from a function prototype IDA already recognizes. |
| `conventions.custom_builder` | `ConventionBuilder` — a fluent API for describing any nonstandard convention declaratively. |
| `postproc.base`, `.builtins`, `.registry` | The post-processor interface, the built-in ones (C string, wide string, hex, int cast, struct field), and a name-based registry for your own. |
| `typespec.argtype` | `ArgTypeSpec` — "argument N has this type/post-processing," the thing you actually pass in. |
| `config.schema` | Turns a plain `dict` (e.g. loaded from JSON/YAML) into a convention + argument-type configuration. |
| `adapters.ida_port` | Database access for analysis, including change notifications. |
| `api.batch`, `api.analysis`, `api.exports` | Cooperative jobs, report queries, CSV and HTML. |
| `api.paths`, `interproc.substitution`, `memory`, `discovery` | Joint choices, return bindings, object replay and candidate targets. |
| `api.review`, `api.workbench`, `api.sharing`, `api.reading` | Evidence comparison, local history, redacted summaries and offline parsing. |
| `api.builds`, `api.incremental`, `adapters.aarch64` | Site matching, saved batch progress and AArch64 decoding. |
| `ui.plugin` | Disassembly actions, argument lists and evidence navigation. |
| `adapters.ida_port_impl` | The real implementation, backed by `ida_ua`, `idautils`, `ida_gdl`, `ida_bytes`, `ida_funcs`, `ida_frame`, `ida_typeinf`, `ida_nalt`, `ida_idp`. |
| `adapters.ida_operand_decode`, `.x86_implicit` | Pure helpers for what IDA's operands leave out: the real base and index of a SIB byte, and what an instruction changes without naming it. |
| `adapters.fake_port` | An in-memory stand-in used by the test suite so the analysis core can be tested without a running IDA instance. |
| `adapters.hexrays_backend` | The optional, opt-in Hex-Rays microcode cross-check. |

## Installation

```sh
cd IDAnalysister
python3.13 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Then, inside IDA (or a script driven by `idalib`):

```python
import sys
sys.path.insert(0, "/path/to/IDAnalysister/src")

from idanalysister import ParamExtractor, CDECL

extractor = ParamExtractor()
report = extractor.extract_calls(func_ea=0x00401000, convention=CDECL, num_args=2)
for site in report.call_sites:
    print(hex(site.call_ea), [a.raw_value for a in site.arguments])
```

For a complete walkthrough of every module and situation (custom
conventions, typed/post-processed output, intra-function resolution,
extending with new instruction forms, declarative config, the optional
Hex-Rays fallback), see
[`document/user_manual.md`](document/user_manual.md).

## Running the tests

```sh
pytest tests/unit                          # no IDA installation required
pytest tests/integration -m requires_ida   # requires a local IDA Pro + idalib install
```

`tests/unit` exercises the entire analysis core against an in-memory fake
IDA adapter. `tests/integration` runs the real adapter against small,
hand-written NASM binaries in headless IDA sessions. Each session uses a
temporary directory for its database. Building the ELF fixtures requires
`nasm` and either `ld` or `ld.lld`. AArch64 tests use Clang's integrated assembler. A few tests need a Hex-Rays license
(`-m "requires_ida and not requires_hexrays"` leaves those out).

## Requirements

- IDA Pro ≥ 9.3
- Python ≥ 3.13 (IDAPython)
- Only IDA's public `ida_*` modules — no private/undocumented interfaces
