# Object memory and output arguments

[简体中文](memory.zh-CN.md) · [Types](types.md) · [User manual](user_manual.md)

Use `ParamExtractor.trace_memory()` to answer a separate question from scalar argument extraction. Given one pointer or region, what bytes reach an instruction, which writes supplied them, and how should the bytes be interpreted? The analysis replays the caller in memory. It never executes the input program or changes the database. Existing `extract_call()` processors keep their static database behavior.

## Read a packet just before a call

This x86 example expects ECX to hold a pointer and EDX to hold the number of two-byte elements. Replace the example addresses, calling convention and declaration with the ones in the open database.

```python
from idanalysister import FASTCALL, DataType, ParamExtractor
from idanalysister.memory import MemoryRequest, MemorySummary

header = DataType.struct({
    "tag": (0, DataType.integer(2)),
    "count": (2, DataType.integer(2)),
}, size=4)
request = MemoryRequest.argument(0, length_from_arg=1, element_size=2, data_type=header)

with ParamExtractor() as ex:
    report = ex.trace_memory(0x401100, request, convention=FASTCALL, num_args=2,
                             summaries={0x402000: MemorySummary.memmove()})

print(report.location, report.raw_value, report.value, report.evidence_level)
for path in report.paths:
    if path.size is not None and path.size >= 4:
        print(path.blocks, path.history(offset=2, size=2))
    for span in path.spans:
        print(span.offset, span.size, span.source, span.ea, span.data)
```

The mapping declares the behavior of a **verified direct callee** at 0x402000. Omit it if no such callee exists. For three-argument copies or fills, supply the helper's own convention or let the framework ask its prototype.

- `MemoryRequest.argument(0, 16, offset=4)` selects 16 bytes beginning four bytes after argument 0. A fixed `size` is always bytes. A dynamic size is `length_from_arg` multiplied by `element_size`, which defaults to 1. The count must come from another argument on the same route.
- `MemoryRequest.stack(-32, 8)` reads eight bytes at the caller's **entry SP minus 32**. Known frame-pointer copies and exact pointer displacements share these coordinates. A declared stack object bounds the selected range.
- `MemoryRequest.absolute(0x405000, 8)` selects an absolute address. Both fixed forms accept an arbitrary instruction head in a function. A pointer argument requires a call or tail jump. Pass `func_ea` to declare an assumed indirect target.
- `data_type` describes the object **inline**, including structure padding and array stride. A pointer field loads a pointer from the reconstructed bytes and follows it in the same state. A named layout uses the current IDB. Dynamic `DataType.buffer()` sizes are byte counts and require the appropriate call context and `num_args`. For text use `DataType.string("utf-16-le", max_length=64)` or UTF-8 or UTF-32LE. The bound includes the aligned terminator in bytes. A missing terminator or invalid encoding leaves the interpretation unknown.

## Declare an output contract

Use `after_call=True` to inspect an output with the original argument bindings. This example models a function that reads two bytes, replaces the next two, then may update four more.

```python
from idanalysister import FASTCALL, ParamExtractor
from idanalysister.memory import MemoryEffect, MemoryRequest, MemorySummary

update = MemorySummary((
    MemoryEffect.read(0, 2),
    MemoryEffect.write(0, 2, offset=2, data=b"OK"),
    MemoryEffect.inout(0, 4, offset=4),
), convention=FASTCALL, num_args=1, name="update_record")

with ParamExtractor() as ex:
    report = ex.trace_memory(0x401150, MemoryRequest.argument(0, 8),
                             summaries={0x403000: update}, after_call=True)
print(report.preview_comment())
for path in report.paths:
    print(path.history(2, 2), path.spans)
```

A summary declares **all** relevant effects of that function. The API trusts the declaration only as an explicit assumption. Verify the target, ABI, length units, offsets, copy behavior, outputs and stack cleanup before applying it. Effects run in declaration order, with pointer and count arguments captured once before the call.

| Contract | Effect |
|---|---|
| `MemorySummary((), convention=FASTCALL, num_args=1)` | Declares no application memory effects. The ABI still clobbers volatile registers and scratch stack. |
| `MemoryEffect.read(0, 4)` | Records an input range. |
| `MemoryEffect.write(0, 4)`, `MemoryEffect.inout(0, 4)` | Marks output bytes unknown. Optional exact `data` must match the fixed size. |
| `MemoryEffect.copy(0, 1, length_from_arg=2)` | Copies input 1 into output 0. Unknown input bytes remain unknown. Use `source_offset` and `offset` for byte displacements. |
| `MemoryEffect.fill(0, 8, value=0)` | Repeats a byte. `value_from_arg` takes the low byte of a scalar. |
| `MemorySummary.memcpy()`, `.memmove()`, `.memset()` | Conventional three-argument contracts returning the destination. An overlapping memcpy leaves the destination unknown. A move snapshots the input before the write. |

For other functions, `returns_arg` declares which input reaches the return register. `stack_cleanup` gives the number of argument bytes popped by the callee when IDA provides no delta. Unknown direct or indirect calls invalidate the object model. An unknown destination or unknown output count can alias any tracked byte. Such a write also disables fallback to stale database bytes. An exact later write can establish its own bytes again.

For x86 callee cleanup, declare the full `num_args` or `stack_cleanup` if the database lacks a stack delta and a complete prototype. Referenced argument indices alone cannot determine the next SP. On x64 an unresolved or System V callee can overwrite RSI and RDI even when the database defaults to Microsoft x64.

Even a function with no declared writes can use its call frame. An unknown stack pointer or one redirected into absolute data can expose both address spaces to that frame. Replay then invalidates both before applying verified output ranges. Declared stack bounds apply to nested pointer fields and contract ranges. Implicit string or masked stores and variable bit indices can affect bytes outside the printed operand. A possible overlap keeps earlier values out of the final answer.

## Interpret evidence and limits

| Result | Meaning |
|---|---|
| `report.location` | Common pointer location across complete routes. Different pointers can lead to identical bytes. |
| `report.raw_value` | All requested bytes or an explicit unknown. |
| `report.value` | Type interpretation. Complete fields can decode despite missing padding. |
| `report.paths_complete`, `report.failures` | Whether every selected route was replayed, with reasons for incomplete analysis. |
| `path.spans` | Runs of adjacent bytes sharing a last writer. Missing or withheld data uses `None`. |
| `path.events`, `path.history(offset, size)` | Ordered accesses and the subset that may touch a field. Unknown aliases are retained. Copy events include a separate source read. |
| `report.assumptions` | Static snapshots, declared effects, guessed layouts, inferred platform defaults and similar caveats. |

The engine keeps assumptions conservatively for the rest of each route. Strict mode withholds assumed content, including span payloads. It also requires a complete raw region before returning a typed answer. The read-only `preview_comment()` does not include object contents. `to_dict()`, `to_json()` and `export_json(path)` include the full report, which can contain sensitive addresses or data. Review before sharing.

Object replay supports x86 and x64 scalar moves, stack operations, exact displacements, selected arithmetic and bounded byte overlays. On little-endian AArch64 it uses the adapter's normalized scalar loads and stores, narrow accesses, integer register pairs and exact pre/post-index writeback. For AAPCS64 use `convention=AAPCS64`. Integer arguments 0 through 7 use X0 through X7. The first stack argument starts at the call-site SP for both BL and a tail B. An unresolved store can invalidate all bytes.

Stack and absolute coordinates are separate. [Counted x86/x64 loops](engine-v3.md) require a proven bound and write range. Other cycles and inconsistent edges leave the aggregate answer unknown. A missing flowchart permits a straight-line fallback with an assumption, stopping at unverified transfers. Replay checks simple zero and immediate comparison guards without general constraint solving. Runtime aliases, threads and external writes can differ from the static model.

Defaults allow 64 paths and 65,536 bytes per object or effect, at most 1 MiB when explicitly raised. The shared step budget is the extractor's `max_steps` multiplied by 50, capped at 100,000, or the query's explicit `max_steps`. Replay also caps byte work at 2 MiB and static reads at 16,384. Event capacity is bounded by `max_paths * max_evidence` and 100,000. Type reads default to 1,024 elements and depth 8. The `truncated` flag includes type and object limits. Incomplete routes never certify a unique answer.

Run `python -m pytest -q tests/unit/test_object_memory.py tests/unit/test_object_memory_contracts.py tests/unit/test_object_memory_limits.py tests/unit/test_object_memory_aarch64.py` for the offline checks.
