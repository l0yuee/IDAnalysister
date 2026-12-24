[简体中文](aarch64.zh-CN.md) · [User manual](user_manual.md) · [Compatibility](compatibility.md)

# Read AArch64 integer and pointer arguments

Use the `AAPCS64` template for scalar integer and pointer arguments in a little-endian, 64-bit Arm database. The native adapter checks the processor, bitness and byte order. A 32-bit Arm database, a big-endian Arm database or an incompatible built-in convention cannot use this template. The configuration name is `aapcs64`. For a session check, see [compatibility](compatibility.md).

## Inspect one call

With the database open, replace `site` with the instruction address of a direct `BL` to a function taking ten integer or pointer arguments. The example explicitly states the calling convention and argument count.

```python
from idanalysister import AAPCS64, ParamExtractor

site = 0x401050
with ParamExtractor() as ex:
    result = ex.extract_call(site, convention=AAPCS64, num_args=10, trace=True)
    for arg in result.arguments:
        print(arg.index, arg.raw_value, arg.evidence_level, arg.assumptions)
    layout = ex.entry_layout(result.func_ea, AAPCS64, 10)
    print(layout[8].stack_offset, layout[9].stack_offset)
    paths = ex.extract_paths(site, convention=AAPCS64, num_args=10)
    print(paths.complete, [group.values for group in paths.combinations])
```

For the [ten-argument fixture](../tests/integration/fixtures/arguments_a64.S), the expected numbers at the call in `pass_ten` are `17, 23, 0x12345678, 40, 42, 44, 46, 48, 50, 52`. The last two come from stack stores. The layout prints `0 8`.

`raw_value` is the resolved value before declared type processing. A load can produce a `MemoryRef` containing both the address and the value read. A wide immediate can come from several machine instructions combined by IDA. Inspect the source, assumptions and trace to understand the evidence behind a displayed value. [Joint paths](paths.md) use instruction evidence only and keep combinations separate when multiple arguments depend on the same decision.

If the convention is omitted, a recognized prototype supplies the argument locations. Without a usable prototype, specify `num_args` to use the platform template. The result then records `platform_convention`. Strict mode can withhold an assumption-dependent value. A template alone cannot establish how many arguments the caller passed.

## Locations and calls

| Location | Interpretation |
|---|---|
| `X0` through `X7` | Arguments 0 through 7 in order. Each `Wn` names the low 32 bits of `Xn`. A write to `Wn` clears the upper 32 bits. |
| `[SP]`, `[SP+8]`, … | Argument 8 onward in eight-byte slots. The same offsets apply at callee entry and at a tail transfer. There is no shadow area. |
| `X0` or `W0` | Scalar return. See [return explanations](returns.md) to bind a direct helper call to its inputs. |
| `X29`, `X30` | Frame pointer alias `FP` and link register alias `LR`. A link instruction writes the return address in `X30`. |
| `XZR`, `WZR` | Reads produce zero and writes are discarded. The stack pointer has a separate identity. |

An intervening call invalidates `X0` through `X18` and `X30`. Treatment of platform register `X18` is conservative. A symbolic return can still identify the preceding call. Stored argument values depend on usable frame and stack-delta information.

Direct `BL` and unconditional `B` are accepted at a call site. Check that a `B` actually transfers to another function before interpreting it as a tail call. For `BLR` or `BR`, an explicit target passed to `extract_call` is recorded as `explicit_indirect_target`. Conditional `B.<cond>`, `CBZ`, `CBNZ`, `TBZ` and `TBNZ` are excluded as call sites. The last four also constrain [path selection](paths.md) when the tested register or bit is known. A condition that the model cannot establish remains unverified.

## Supported instruction forms and limits

When a large structure is returned indirectly under AAPCS64, the result address uses X8. Integer arguments still begin at X0. The first eight use X0–X7 and subsequent word-sized arguments begin at stack offsets 0 and 8. The [native regression](../tests/integration/test_revision_aapcs64.py) checks this layout. It does not attempt to decode the returned structure.

- The adapter preserves register widths and recognizes `MOV`, `MOVZ`, `MOVN`, `MOVK`, `ADR`, `ADRP` and IDA's combined `ADRL`. A standalone `MOVK` needs evidence for the preserved bits. Arithmetic wraps to the destination width.
- Three-operand integer forms include `ADD`, `SUB`, `MUL`, `AND`, `ORR`, `EOR`, `LSL`, `LSR` and `ASR`. The adapter recovers the shift on an immediate addition or subtraction. An unsupported extension or shift on a register operand stops constant folding.
- Backward lookup handles scalar `LDR` and `STR` families, unscaled and selected sign-extending variants, and distinct halves of `LDP`, `STP`, `LDNP`, `STNP` and `LDPSW`. The native decoder checks the encoding for the actual transfer width. For example, IDA can expose `STRB W5` with canonical name `STR` and a four-byte register, even though it changes only one byte.
- Pre-indexed access uses the adjusted address. Post-indexed access uses the old address. Both record an implicit base-register write. The next register value can remain unknown. Pair support in backward lookup does not guarantee forward propagation. The native adapter preserves a plain scaled `Xm` index for queries that can resolve it. It rejects extended indices such as `Wm, SXTW` to avoid looking up the wrong slot.
- A dynamic index, an opaque atomic write, ambiguous writeback or unsupported operand can stop recovery. A pointer authentication instruction can invalidate a register. The analysis does not check pointer signatures or execute the code. General SIMD, floating-point argument classification, platform-specific variadic rules and aggregate allocation fall outside this scalar template. Check the actual prototype and [ABI layout](abi.md).

## Verify locally

Run `python -m pytest -q tests/unit/test_aarch64.py tests/unit/test_aarch64_adapter.py` for offline coverage. Synthetic fixtures use `FakeIdaPort(architecture="aarch64")` and obtain register numbers from `register_by_name`. Supply the signed displacement on the memory operand and pass `pre=True` or `post=True` to `add_instruction` for writeback. A third-party port should report `architecture() == "aarch64"` and expose matching normalized instructions, register views and roles. A legacy port that only supplies pointer width retains x86 conventions.

With the native test prerequisites installed, run `python -m pytest -q -rs tests/integration/test_aapcs64.py`. The [native tests](../tests/integration/test_aapcs64.py) exercise ten arguments, two correlated branch outcomes, scalar returns, stack entry, wide constants, mixed-width memory updates, indirect targets and rejection of conditional call sites. Review any skips before treating the native run as evidence.
