# 2.0.1 audit and regression cases

[简体中文](audit-2.0.1.zh-CN.md) · [Migration](migration.md) · [Measurement guide](../benchmarks/README.md)

This audit started from `bef0f7e` and compared it with 2.0.0 at `d3f17b1`. The version remains 2.0.1. Existing scripts remain usable. A change to the analysis settings signature causes old checkpoint results to be recomputed.

## Reproducing a regression

In the MSVC x64 `frame` build of the [local fixture](../benchmarks/callers.c), `pass_call` passes the return value of `add_pair(5, 8)` to `receive_values`. With return substitution and the helper signatures enabled, the original 2.0.1 build returned a symbol and reported a missing incoming edge.

Two functions end with tail jumps to the same destination. IDA represents that destination with an empty exit block in each caller. The entry check had treated the other caller's jump as an extra path into this function. Checking only blocks containing instructions recovers `13` while retaining conservative handling of genuinely shared code. Calls with exact candidate sets in all positions recovered from 70/72 to 71/72 in this suite. See the [native regression](../tests/integration/test_revision_adapter.py).

## Reading the results

| Case | Behavior after the fixes |
|---|---|
| Calls through jump stubs | Follow up to four levels and check incoming transfers separately for each stub. Keep the jump of an uncalled stub. An adjustor that changes arguments cannot serve as a transparent jump. A jump back into the caller through a stub is a loop. Recursive calls remain visible. |
| Names and declarations | Ordinary and incremental batches, summaries and individual queries use the same name lookup. If both `_Work@4` and `_Work@8` exist, supply the exact decorated name or address. Extending a zero-argument declaration preserves `prototype_extension` and, when applicable, `guessed_prototype` in the trace. |
| x86 stack and results | A call to the next instruction pushes a return address. Verified PC thunks retain their known register writes. Exceptional paths and handlers inside the same function cannot inherit normal return values. Unknown stack positions, possible aliasing or unmodeled writes can yield `Unknown`. |
| AArch64 and widths | An indirect large structure result uses X8 under AAPCS64. Ordinary integer arguments still start at X0. Mixed segments cannot establish a database-wide 32-bit mode. Address-size overrides can invalidate a full-width pointer. |
| Hex-Rays comparison | Require a verifiable physical location and compatible width. Duplicate locations, overlapping stack ranges, nonzero register offsets and split arguments without a complete location cannot be filled by index. The instruction result remains available when the second engine lacks a comparable answer. |
| Review and restart | The native adapter checks thread affinity even on a cache hit. Selective restart checks callers of changed PC thunks and stack probes. Omit `changed_addresses` if the edit list or the cross-references may be incomplete. |

## Equal values from different sources

Suppose two calls pass `42` computed as `[A] + 1` and `[B] + 1`. The default comparison still groups equal values. Use `before.diff_evidence(after)` to identify the changed source. For a pointer derived from multiple reads, a single read-only source cannot rule out an alias with a local object.

```python
from idanalysister.core.bitslice import origins_of

for site in report.call_sites:
    for arg in site.arguments:
        reads = origins_of(arg.raw_value)
        print(hex(site.call_ea), arg.index, [hex(ea) for ea in reads])
```

`Concrete.from_memory` holds the first source. `Concrete.memory_origins` stores the remaining sources. `origins_of` includes reads along a `MemoryRef` chain. In full JSON, the optional `memory_origins` list includes all sources. Ordinary HTML and the UI evidence view can also show addresses. Rerun the analysis to obtain source data missing from an old report. Inspect `redacted_preview` before sharing. Counts and order can still disclose information.

## Verification

Run these commands from the checkout with the development dependencies installed. The first runs offline. The others require the [native environment](compatibility.md), plus the relevant compilers for the matrix.

```sh
python -m pytest -q tests/unit
python -m pytest -q -rs tests/integration
python -m benchmarks.accuracy --suite returns --baseline benchmarks/baselines/v2/returns.json --fail-on-regression --fail-on-false-concrete --fail-on-extra-candidate
```

See the [calls and checkpoints](../tests/unit/api/test_revision_callers.py), [writes and control flow](../tests/unit/core/test_revision_call_effects.py), [memory sources](../tests/unit/test_revision_provenance.py) and [adapter](../tests/unit/adapters/test_revision_adapter.py) regression tests. Native checks also cover [AAPCS64 structure results](../tests/integration/test_revision_aapcs64.py) and [thread affinity](../tests/integration/test_effects.py).

Headless tests ran on Windows x64 with IDA 9.4 and Python 3.13. The offline suite also ran on Python 3.14. Across 54 GCC, Clang and MSVC builds, exact calls matched the frozen baselines at 62/72 by default, 71/72 with helper signatures and 68/72 on the independent source. These measurements apply only to these fixtures. Real IDA 9.3, Linux, macOS and manual desktop interaction were outside this validation.
