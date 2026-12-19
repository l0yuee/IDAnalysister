[简体中文](discovery.zh-CN.md) · [User manual](user_manual.md) · [Direct returns](returns.md)

# Discover call targets in one caller

Use `discover_calls` to inspect outgoing transfers in a selected function. It starts at the caller's entry and walks reachable flow-chart blocks. This is useful when a register call has no incoming cross-reference at its eventual target. The query reads the database without adding references, editing prototypes or running the program. Existing `extract_calls` searches by callee and keeps its original behavior.

## Review a call

Replace the example addresses with the entry of a caller, a call instruction in that function and the candidate entries from your own database. Run this in IDAPython. The example uses two different x86 layouts.

```python
from idanalysister import ConventionBuilder, FASTCALL, FunctionSpec, ParamExtractor

signatures = {
    0x402000: FunctionSpec(FASTCALL, 2),
    0x403000: FunctionSpec(ConventionBuilder().reg(0, "edx").build(), 1),
}
with ParamExtractor() as ex:
    scan = ex.discover_calls(0x401000)
    for site in scan.call_sites:
        print(hex(site.call_ea), [hex(t.func_ea) for t in site.targets], site.complete)
    print(scan.scan_failure, scan.unresolved_count)

    call = ex.discover_call(0x401020, signatures=signatures, analyze=True)
    for target in call.targets:
        for proof in target.evidence:
            print(proof.kind, proof.origin_eas, proof.slot_ea, proof.thunk_eas)
            print(proof.blocks, proof.decisions, proof.verified, proof.arguments)
        print(target.result, target.failure)
    for gap in call.unresolved:
        print(gap.failure, gap.slot_ea, gap.import_name, gap.blocks)
```

Use `include_direct=False` on a scan to select instructions whose operands are indirect. A direct call to a marked thunk has a direct operand even when the thunk itself reads through a pointer. Single-site queries accept a call or a non-local unconditional jump. The scan skips branches within the caller and indirect jumps with ordinary local successors, which may be switch dispatches.

### How to read the result

- `site.target(ea)` returns the matching candidate or `None`. Each distinct function entry has its own evidence and optional argument result. Repeated addresses retain their separate histories. `origin_eas` starts at the transfer and follows relevant definitions backward. `slot_ea` identifies a pointer read, and `thunk_eas` follows transparent jumps in execution order.
- `complete` concerns enumeration under the selected model. A call is complete when at least one target was found and no unresolved alternatives remain. `is_unique` also requires exactly one distinct entry. `verified` records support for this particular route, including checked branch outcomes. Enumerating two structurally possible routes does not prove that both occur at runtime.
- `analyze=True` replays each candidate's selected paths using its own explicit `FunctionSpec` or recognized prototype. The example can yield two values in ECX and EDX on the first branch and only EDX on the other. A missing layout produces `target.failure` for that candidate. A budget failure during argument replay is likewise separate from target coverage. Check both the target and its arguments.
- `proof.arguments` keeps the raw tuple from that history. `target.result` merges only histories for that entry. The query uses raw analysis, without type processors, decompiler fallback or return substitution. Strict mode can withhold arguments that rely on indirect-target assumptions. The default `analyze=False` skips argument work.
- Check `scan_failure` before interpreting an empty scan. Database or locator changes during the query invalidate the snapshot. A scan can otherwise contain partial results. `truncated` indicates a target-enumeration or scan budget limit.

### Supported sources and stop conditions

The reader handles direct near calls, register copies, simple address arithmetic, x86 LEA and conditional moves, and selected AArch64 ADR, ADRP, ADRL and LDR sequences. It follows marked thunks whose first instruction is a transparent jump. Imports retain their declared name and slot in `unresolved` when the runtime target is unavailable. The contents of a writable import slot never supply a numeric destination.

A pointer read needs a full machine word inside one loaded, readable, non-writable segment. A conflicting or ambiguous visible store can invalidate it. Unknown array indices allow bounded enumeration only for declared pointer arrays at the matching scale. Each slot is checked independently. The unresolved index remains visible even when all inspected elements agree. Arbitrary neighboring data, TLS-relative addresses, partial register writes, opaque instructions and intervening register clobbers stop the relevant walk. An indirect numeric candidate needs a recognized function entry and a decodable instruction.

In a relocatable object, a function can begin at address zero. A direct transfer or an exact AArch64 ADR or ADRL address, including a full-width copy, can identify that entry when its code is present. A zero-valued slot, a MOV of zero or a page address alone remains unresolved.

| Option | Default | Range and scope |
|---|---:|---|
| `max_targets` | 16 | 1–256 distinct destinations per call |
| `max_paths` | 64 | 1–4096 histories per call and per target argument replay |
| `max_steps` | 4096 | 0–1048576 shared work units per query, including scanning, path decoding, slot reads and argument replay |
| `max_sites` | 1024 | 1–65536 reported transfers for `discover_calls` |

Each history visits a block at most once. Repeated visits leave an explicit limit. A thunk chain can contain eight jumps, a pointer definition chain can contain 32 levels, and enumeration inspects at most 256 slots per array. Existing decoder and argument budgets also apply.

## Evaluate and export

The [offline discovery benchmark](discovery_metrics.md) reports site coverage, missed and incorrect targets, unresolved calls and argument pairing errors for 11 synthetic cases.

Use independent ground truth for the entire selected caller. An empty tuple records a known call with no expected static target. Any discovered target absent from the reference counts as unexpected, so a partial reference can overstate false positives.

```python
score = scan.score({0x401020: (0x402000, 0x403000), 0x401030: ()})
print(score.recall, score.precision, score.false_positives)
print(score.missing, score.missed_calls, score.unresolved_calls)
scan.export_json("caller.json")
```

Each distinct pair of call address and target entry counts once. Recall divides matches by expected pairs. Precision divides matches by observed pairs. An empty denominator produces `None`. `missed_calls` counts reference sites absent from the scan, and `unresolved_calls` lists observed incomplete sites, including partial ones. A scan, one call and the score all offer `to_dict()`, `to_json()` and atomic `export_json(path)`. This diagnostic JSON contains addresses, values and any import names. Review it before sharing.

Run `python -m pytest -q tests/unit/test_discovery.py tests/unit/test_discovery_paths.py tests/unit/test_discovery_adapters.py` for the offline fixtures, including writable slots, transparent imports, two candidate signatures, repeated addresses, bounded scans and AArch64 register transfers.
