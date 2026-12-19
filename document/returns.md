[简体中文](returns.zh-CN.md) · [User manual](user_manual.md) · [ABI layouts](abi.md)

# Explain direct returns in a call report

A call to `receive_values(add_pair(5, 8), 33, 77)` may leave the first argument as `Symbolic("ret(0x401012)")`. The symbol identifies an earlier call. With an explicit contract for the helper, the optional return pass can show which inputs were bound, how the result was computed and where evaluation stopped.

## Run one query

Open the corresponding x86 database. Replace the three sample addresses with the helper entry, the call to the helper and the later call to the receiver. The helper takes two unsigned 32-bit CDECL inputs and returns four bytes in EAX.

```python
from idanalysister import CDECL, FunctionSpec, ParamExtractor, ReturnPolicy

helper, invocation, consumer = 0x402000, 0x401012, 0x401020
policy = ReturnPolicy({helper: FunctionSpec(CDECL, 2, 4)})

with ParamExtractor(return_policy=policy) as ex:
    result = policy.explain(ex, invocation)
    print(result.original, result.value, result.failure)
    for step in result.steps:
        print(hex(step.call_ea), step.arguments, step.expression, step.value)

    site = ex.extract_call(consumer, convention=CDECL, num_args=3, trace=True)
    first = site.argument(0)
    print(first.raw_value, first.evidence_level, first.return_trace)
```

For a fully resolved addition, the input values are 5 and 8, the expression may read `(arg0 + arg1)`, and the final value is `Concrete(13)`. Optimizations may change the expression. A specialized helper can have no inputs and return 13 directly. Describe the actual compiled contract.

- `ReturnPolicy.explain(extractor, call_ea)` inspects one invocation without requiring a later consumer. You can use it with an existing extractor even if that extractor has no return policy.
- Supplying the policy to `ParamExtractor` enables refinement in `extract_call`, `extract_calls`, `start_batch` and `extract_batch`. The default remains disabled. Only symbolic instruction results are considered. Already concrete arguments, arbitrary unknowns and unverified indirect calls are left untouched.
- `return_trace` is present on an argument when this pass attempted to refine it. It retains `original`, `value`, `steps`, `failure`, `complete` and `truncated`. Successful steps run from inner invocations back to the consumer and include the direct target, call address, bound arguments, local expression, depth, tail-call flag and return sites. The JSON argument includes this trace when available.
- A complete trace concerns this return computation. The consuming argument may still be withheld under strict analysis or marked as an engine conflict. Check the final argument, its assumptions and the batch completion flag.

## Evidence and limits

The evaluator reuses the forward frame and call model. It verifies a typed dependency in the caller before considering substitution. Text in a symbolic expression cannot by itself establish the source. Each invocation gets independent bindings. Only function-local formulas are shared inside a query. A new extraction builds fresh summaries so changes to a prototype or function cannot reuse earlier bindings.

Use explicit `FunctionSpec` entries for each helper or supply known, non-guessed database prototypes with a declared integer return width. Widths are in bytes. Set zero for a void return. A guessed prototype, a missing width, unsupported control flow, an external write or a recursive dependency can stop the calculation. The original symbol is retained. Inspect `trace.failure.reason` and `trace.failure.detail`. Partial steps may still explain the obstruction.

The pass supports fixed-width register and verified stack inputs, identity forwarding, integer adjustments and extensions, selected binary integer operations, scaled LEA, nested direct calls and tail jumps. It requires consistent return sites. Globals, arbitrary pointer effects, floating-point arithmetic and unknown callees are outside this pure-integer model. It never executes analyzed code.

On x86, PUSH and CALL write below the current stack pointer. If the analysis cannot place that write below the function's entry SP, it keeps the original return symbol. A POP into memory or a segment-relative store also stops substitution. Only a recognized ABI can establish stack cleanup and register preservation across calls. A custom layout's display name supplies no such guarantees.

| Policy setting | Default | Meaning |
|---|---:|---|
| `max_depth` | 4 | Nested return invocations, from 0 to 16 |
| `max_functions` | 128 | Distinct summaries including the caller, from 1 to 1024 |
| `max_steps` | 4096 | Instruction simulation and relation substitutions, from 0 to 65536 |
| `max_paths` | 64 | Invocation contexts and extra return sites, from 1 to 4096 |

These bounds are shared by the attempted substitutions for a single call report. Existing decoder, frame, CFG and expression limits also apply. Exhaustion leaves a diagnostic with `BUDGET_EXCEEDED`. In a traced query the single raw candidate is updated only when the original evidence is complete. Caller assumptions remain visible. The strict policy can withhold the result before it reaches a sibling parameter or a type processor. The optional engine comparison sees the refined integer and can still report a disagreement.

## Microsoft x64 home slots

An explicit `MS_X64` template or a verified Microsoft x64 prototype reserves 32 bytes for register spills above the return address. The analysis follows stores through RSP or a frame pointer with a verified relation to RSP. Reassigning the frame register to an unrelated pointer, writing beyond the home area, or merely naming a custom layout `"ms_x64"` cannot establish a local spill.

For two 32-bit integers in a 64-bit database, declare both the ABI and the narrower register views. This example assumes an active extractor named `ex` and a known helper entry.

```python
from idanalysister.conventions.inference import PrototypeConvention
from idanalysister.core.ida_types import ArgLocation, FunctionPrototype

inputs = tuple(ArgLocation(i, True, ex.port.register_by_name(name), size=4)
               for i, name in enumerate(("rcx", "rdx")))
abi = PrototypeConvention(FunctionPrototype("ms_x64", inputs, return_size=4))
policy = ReturnPolicy({helper: FunctionSpec(abi, 2, 4)})
```

## AAPCS64 integer calls

For a little-endian AArch64 database, use `FunctionSpec(AAPCS64, 2, 8)` for a helper adding two machine words and returning one. A direct BL followed by a helper containing `add x0, x0, x1` and `ret` can recover the sum. The AAPCS64 template assigns the first eight machine-word parameters to X0–X7 and the next two to SP+0 and SP+8. The return register is X0. The link register holds the return address, so both ordinary calls and tail branches retain the same stack offset convention. Declare the exact type and width for narrower values. The split and floating transport described below is specific to x86 and x64.

## Forward unchanged split and floating inputs

For x86 and x64, `summarize_function` and `trace_origin` can follow a split integer or finite scalar float through a short, unbranched wrapper. Declare the exact locations at both ends. The physical pieces, order, width and floating-point interpretation must agree. Stack fragments can be retained across a tail jump when their physical positions are unchanged. A preceding caller may also provide a fully resolved local value, including an XMM low lane. The original `entry_layout` slot remains `None` for these non-scalar locations.

```python
from idanalysister import ConventionBuilder, FunctionSpec, ParamExtractor

abi = ConventionBuilder().reg_pair(0, "eax", "edx", floating=True).build()
wrapper, sink, jump = 0x402000, 0x403000, 0x402008
specs = {ea: FunctionSpec(abi, 1, 4) for ea in (wrapper, sink)}
with ParamExtractor() as ex:
    summary = ex.summarize_function(wrapper, signatures=specs)
    print(summary.call(jump).forwarding)
    print(ex.trace_origin(jump, 0, signatures=specs).candidates)
```

A changed register view, overlapping fragments, an intervening call or uncertain stack movement prevents an identity claim. The analysis preserves both signs of floating zero. Arithmetic between floating inputs, x87 and floating returns remain unsupported.

## Regression checks

From the checkout run `python -m pytest -q tests/unit/test_return_substitution.py tests/unit/test_return_transport.py tests/unit/test_return_aarch64.py tests/unit/interproc`. The cases cover caller isolation, repeated helper invocations, partial writes, branch agreement, side effects, engine disagreement and interrupted analysis. See the [evaluation guide](../benchmarks/README.md) for comparing the compiled observations under matching signatures.
