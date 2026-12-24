[简体中文](paths.zh-CN.md) · [User manual](user_manual.md)

# Joint argument paths

Use `extract_paths` to ask which raw values can travel together to one call. Suppose a caller passes either `(A, 4)` or `(B, 8)`. Combining the two ordinary per-argument candidate lists would also produce `(A, 8)` and `(B, 4)`. This query instead resolves **every slot on one shared history**, then groups equal tuples. Inspect the branch evidence before relying on any tentative combination.

## Review one call

The example assumes an x86 database, a direct call at the chosen address and a fastcall target with two integer or pointer arguments. Change those inputs to match the program.

```python
from idanalysister import FASTCALL, ParamExtractor

with ParamExtractor() as ex:
    paths = ex.extract_paths(0x401030, convention=FASTCALL, num_args=2,
                             max_paths=64, max_combinations=32, max_loop_visits=1)

print(paths.complete, paths.is_unique, paths.limits)
for group in paths.combinations:
    print(group.values)
    for path in group.paths:
        print(path.path_id, path.verified, path.assumptions, path.origins)
        for step in path.decisions:
            print(hex(step.ea), step.detail, step.target, step.condition_ea)
for skipped in paths.excluded + paths.unresolved:
    print(skipped.blocks, skipped.reason)

print(paths.to_json(indent=2))
```

`func_ea` may be supplied as the second argument. A direct target must agree with the instruction. For an indirect call supply the assumed target explicitly. This adds an assumption to the result. Ordinary ABI inference, explicit calls, tail transfers and slot validation use the extractor's normal rules. The query only reads raw instruction evidence. It skips type processors, return substitution and the optional decompiler, and leaves the ordinary call report unchanged.

## Read the evidence

| Result | Meaning |
|---|---|
| `combinations` | Distinct raw tuples. Each has `values` in argument order and all supporting `paths`. Integer and pointer labels may agree on one number. Floating-point signed zeros remain distinct. |
| `path_id`, `blocks` | Identifier within this query and the sequence of block starts from function entry to the call. Repeated starts are separate loop visits. |
| `origins` | One tuple of definition addresses per argument, in backward lookup order. A value inferred solely from a predicate may have no defining write. |
| `decisions` | Incoming edges and conditional operations in execution order. `ea` is the decision, `condition_ea` the known flag producer or tested instruction. `target` is the chosen successor when applicable. `taken=None` means the polarity could not be identified. |
| `verified` | Every recorded decision on this history was settled by known facts, all slots produced concrete values and the history relied on no reported assumptions. This applies only to the supported static model. An unknown input surviving a consistency check remains unverified. |
| `excluded` | A necessary condition contradicts the selected route, for example `x == 5` followed by `(x & 1) == 0` without a write to `x`. |
| `unresolved` | A broken edge, decoding failure, unsupported slot or unresolved value. Inspect `reason` and any available partial `values`. |
| `complete` | At least one tuple was recovered, with no unresolved histories, missing coverage assumptions or budget cuts. It describes coverage of the selected model. |
| `is_unique` | Coverage is complete and only one distinct tuple remains. Check the supporting histories' `verified` flags separately. |
| `truncated`, `limits` | A cap was reached. Collected tuples remain available, and both completeness and uniqueness are false. |

`to_dict()` and `to_json()` produce a standalone `CallPaths` document. Use `paths.export_json("paths.json")` to write it atomically. Addresses use hexadecimal strings. Path identifiers are local to the query and may change after a control-flow graph edit. The document contains locations, values and trace details. Review these before sharing.

## What the analysis can prove

- Register equality, zero and nonzero tests, selected bit masks and mutually inverse condition codes are checked against the current register version. A simple register copy can preserve the relation. Repeated reads of a [stable stack slot](engine-v3.md) can share an identity. Partial writes, possible aliases, unknown transformations and intervening calls discard affected identities. Other repeated memory reads receive separate identities.
- The x86/x64 model covers common `CMP`, `TEST`, `AND`, conditional moves, `SETcc` and self-subtraction with carry. AArch64 register and bit tests use `CBZ`, `CBNZ`, `TBZ` and `TBNZ`. A whole-register equality can supply a missing entry value under the explicit `branch_constraint` assumption. A test of the low 32 bits cannot by itself determine a 64-bit register. Strict mode withholds assumption-dependent or evidence-truncated slots.
- The ordinary x86/x64 locators also recognize constant integer shifts, increments, decrements, negation, bitwise operations, register arithmetic and single-index scaled address computations. `SETcc` and `SBB reg,reg` are replayed through subsequent arithmetic, including partial-register assembly. The raw primary value remains unknown when the flags are unresolved. Candidate replay preserves each final value.
- On x64, a 32-bit immediate in a 64-bit `MOV` is sign-extended. A write to a 32-bit register clears its parent's upper half. The distinction matters when testing a high bit. A register-indexed memory `BTS`, `BTR` or `BTC` can modify an adjacent word. These and implicit masked or string stores can invalidate earlier memory values.
- Missing conditional successors and inconsistent direct transfers leave the history unresolved. Unsupported predicates can leave infeasible histories in the result. The checker does not solve general formulas, prove that a caller is reachable from the program entry, or model all memory aliases. Ordinary `extract_call` candidates still describe one argument at a time.

## Bound the work

| Setting | Default | Allowed |
|---|---:|---:|
| `max_paths` | 64 | 1–4096 |
| `max_combinations` | 32 | 1–4096 |
| `max_loop_visits` per block | 1 | 1–16 |

The path budget includes excluded and unresolved histories. The combination budget counts distinct successful tuples. Increasing the loop budget permits additional occurrences with separate value caches. A remaining back edge still marks the query truncated. Push counting without stack deltas cannot reliably distinguish repeated occurrences of the same push.

The extractor's step, block and trace limits still apply. Safety caps bound a route to 1,024 blocks and at most 10,000 decoded instructions or ten times the configured step budget, whichever is smaller. An additional work budget covers expansions, replay and grouping. A database or locator revision change discards the in-flight tuples. Refresh the query before navigating to a saved address.
