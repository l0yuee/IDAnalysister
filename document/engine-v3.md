# Call evidence, object changes and scalar AAPCS64

[简体中文](engine-v3.zh-CN.md) · [Paths](paths.md) · [Object memory](memory.md) · [AArch64](aarch64.md)

## Inspect a call along one history at a time

In an open database, pass an active `ParamExtractor` and a call instruction address. The example assumes the target accepts a pointer and a byte count under the x86 FASTCALL convention. The optional helper is a pure two-argument integer function with a four-byte return. Use a signature only when you have evidence for it.

```python
from idanalysister import FASTCALL, FunctionSpec, MemoryRequest, inspect_call, read_evidence

def inspect_buffer(ex, site, helper):
    report = inspect_call(
        ex, site, convention=FASTCALL, num_args=2,
        request=MemoryRequest.argument(0, length_from_arg=1),
        signatures={helper: FunctionSpec(FASTCALL, 2, 4)},
        max_paths=64, max_steps=10000, max_bytes=65536,
    )
    for row in report["paths"]:
        print(row["target"], row["values"], row["verified"], row["reason"])
        if row["memory"] is not None:
            print(row["memory"]["size"], row["memory"]["spans"])
    return read_evidence(report)
```

`JointCall` schema 1 shares the route, branch choices and work account between target discovery, argument recovery, optional return substitution and the object read. Omit `func_ea` to discover supported indirect destinations. Omit `request` to skip the object read. A pointer or length conflict stops the affected read. An unknown length never selects an arbitrary range. Earlier calls without a usable effect contract or a proven pure return can invalidate memory. `summaries` maps function addresses to explicit [memory effects](memory.md).

- `path_id` belongs to this query only. `blocks`, `decisions`, `origins` and `target_evidence` describe the history. Never join paths across reports by ordinal.
- `raw_values` retains the original arguments. A checked helper result can refine `values` only if replay agrees. `returns` records the invocation, trace, failure and indices in `used_by` when applied. A narrow declared return provides only the low bits. A wider read requires independent evidence.
- `complete` concerns coverage of the selected model. `verified` concerns control decisions and target evidence. `evidence_complete` also requires the requested argument and object results. Unverified conditions can still have two fully described outcomes. `is_unique` compares the target and argument tuple across complete evidence. Check spans separately for different object contents.
- Review `assumptions`, `reason`, `excluded`, `unresolved` and `limits`. A limit or cancellation prevents uniqueness. An analysis revision change rejects mixed evidence. Local reports may include addresses, names and raw bytes. Review redaction before sharing.

The [joint tests](../tests/unit/test_engine_v3.py) include the two valid pointer-length pairs, branch-specific helper returns, a conflicting length and truncation. Separate extraction APIs remain available for independent queries.

## Recognize compiler-generated selections

On x86 and x64, a checked direct leaf consisting of at most eight contiguous immediate register moves and a plain near return can preserve untouched volatile inputs. Partial and implicit writes invalidate the affected parent. The scan consumes the walk budget. A missing instruction, nested transfer or unsupported write prevents this proof.

Path replay follows selected one-bit masks, adjacent `NOT` and `AND` and narrow updates after `SBB`. Repeated comparisons can share the identity of a stable stack slot. A possible alias, overlapping write, changed base or intervening call breaks the link. Unresolved flags leave the alternatives unverified. See the [compiler regression source](../benchmarks/layout.c) and [stack and alias tests](../tests/unit/test_memory_changes_v3.py).

## Compare one object across two observations

Both points must be instruction heads in the same function. The later point selects the location and extent on each route. The earlier point reads the same bytes before its instruction, even if the pointer has yet to be assigned. A route that skips the earlier point carries a reason. For an argument request the later point must be a direct call. Use the same address twice with `after_call=True` to preview an output contract.

```python
from idanalysister import DataType, FASTCALL, MemoryEffect, MemoryRequest, MemorySummary, compare_memory

def preview(ex, site, target):
    shape = DataType.struct({"id": (0, DataType.integer(2)),
                             "flags": (2, DataType.integer(2))}, size=4)
    request = MemoryRequest.argument(0, 4, data_type=shape)
    effect = MemorySummary((MemoryEffect.write(0, 2, offset=2),), FASTCALL, 1)
    return compare_memory(ex, site, site, request, after_call=True, summaries={target: effect})
```

In `MemoryChanges` schema 1 the first `fields` row covers the whole range. Subsequent rows describe top-level fields, including resolved `DataType.named` layouts. A missing declaration preserves available raw bytes and records `layout_failure`. Inspect each side's `known_bytes` and `spans`, plus the intervening `writes`. Route coverage alone cannot certify a typed value.

| `change` | Interpretation |
|---|---|
| `changed`, `source_changed`, `unchanged` | Different bytes, identical bytes with a different last writer, or identical bytes and sources |
| `defined`, `invalidated` | Only the later or only the earlier observation has every byte |
| `partial`, `unknown`, `unknown_extent` | Some known bytes, none, or a field without a usable extent |

`trace_memory` and `compare_memory` support a narrow x86/x64 initialization loop. A single contiguous block must have a self-edge and a fall-through exit, one fixed counter update, a provable non-wrapping count and a `JNE` or `JNZ` back edge. A supported pre-test can skip the loop. The replay checks every access, write stride and object boundary. The body is limited to 64 instructions including the branch and 4096 iterations, subject to the smaller work budget. Unproven counts, stores outside the object and observations inside the loop stop recovery. Both new queries accept `cancelled`, a zero-argument callback returning true to stop.

## Use a mixed little-endian AAPCS64 prototype

```python
from idanalysister import aapcs64_scalars

def mixed(ex, site, target):
    kinds = ("i32", "f64", "f32", "ptr")
    abi = aapcs64_scalars(*kinds)
    layout = ex.entry_layout(target, abi, len(kinds))
    return layout, ex.extract_call(site, convention=abi, num_args=len(kinds))
```

This maps to X0's low 32 bits, D0, S1 and X1. Supported explicit kinds are `i8`, `u8`, `i16`, `u16`, `i32`, `u32`, `i64`, `u64`, `ptr`, `f32` and `f64`. Integer and scalar FP banks advance independently. Each bank holds eight inputs. Overflow arguments share eight-byte stack slots in argument order, starting at SP+0. A supported IDA prototype can supply the layout directly. X8 remains the indirect result location.

Scalar moves, selected loads, stores, register pairs and pre/post-index writeback preserve the distinction between old and updated bases. An index is extended before scaling, including `UXTW` and `SXTW`. General SIMD, FP arithmetic, platform-specific variadic allocation and unverified aggregate layouts remain outside this model.

Run `python -m pytest -q tests/unit/test_engine_v3.py tests/unit/test_memory_changes_v3.py tests/unit/test_mixed_a64_v3.py` offline. With Clang and idalib, `python -m pytest -q -rs tests/integration/test_mixed_a64.py` compiles the [independent fixture](../tests/integration/fixtures/mixed_a64.c) to a temporary little-endian object. It checks 18 arguments, both overflow banks, forwarding, origins and signed versus unsigned indexing without executing the object.
