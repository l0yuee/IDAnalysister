# Split and floating-point arguments

[简体中文](abi.zh-CN.md)

The x86/x64 caller analysis can reconstruct one argument from several registers, from the stack, or from both. All offsets and sizes are in bytes. Results use little-endian order.

## Use a prototype

With a typed target in IDA, call `ex.extract_call(call_ea)` without a convention. For example, the following x86 prototypes describe a pair and a mixed location.

```c
void __usercall pair32(__int64 value@<edx:eax>);
void __usercall mixed32(__int64 value@<0:eax,4:^0.4>);
void __cdecl stack_fp32(float v, double x);
```

If EAX holds `0x01234567` and EDX holds `0x76543210`, the first prototype gives a single `Concrete(0x7654321001234567)`. For the second prototype, the high four bytes come from the top of the stack just before the call. IDA scattered locations can contain more than two pieces. Their logical offsets determine the order. The last prototype uses the declared scalar widths to decode floating-point arguments.

## Specify a layout

Run this example in IDAPython with a database open. Pass the address of a call instruction to `inspect_call(call_ea)` or `inspect_call(call_ea, mixed)`.

```python
from idanalysister import ArgPart, ConventionBuilder, ParamExtractor

abi = (
    ConventionBuilder("pair_and_float")
    .reg_pair(0, "eax", "edx")
    .reg(1, "xmm0", size=4, floating=True)
    .build()
)

mixed = (
    ConventionBuilder("mixed")
    .split(0, ArgPart(0, 4, reg_name="eax"), ArgPart(4, 4, stack_offset=0))
    .stack_offset(1, 4, size=8, floating=True)
    .build()
)

def inspect_call(call_ea, convention=abi):
    with ParamExtractor() as ex:
        result = ex.extract_call(call_ea, convention=convention, num_args=2, trace=True)
        return [arg.raw_value for arg in result.arguments]
```

- `reg_pair(index, low, high, part_size=4)` takes the least significant register first. Set `part_size=8` for a pair of 64-bit registers.
- `split(index, *parts)` accepts two or more `ArgPart(offset, size, ...)` values. The offset is relative to the low byte of the result. Give each part exactly one source via `reg_name`, a port-specific numeric `reg`, or `stack_offset`. Each part occupies 1, 2, 4 or 8 bytes. Parts must cover one continuous range from byte zero, without overlap, up to 16 bytes in total.
- A stack offset starts at the caller's SP before a regular call. For an x86 or x64 tail jump, the extractor skips the existing return address. [AAPCS64 integer calls](returns.md#aapcs64-integer-calls) use a link register and no extra stack offset. Use `stack_offset` for an x86 double pushed in halves. A `stack_push` slot holds at most one machine word.
- `floating=True` decodes IEEE 754 binary32 or binary64. Set `size=4` or `size=8` on a register or stack slot. For `reg_pair` and `split`, the combined size determines the format. The location controls where bits come from. [Data types](types.md) control subsequent interpretation.

## Interpret the result

A complete split integer is unsigned. JSON serializes integers above `2**53 - 1` as hexadecimal strings. A finite scalar such as `-0.5` produces `Concrete(-0.5, ValueKind.FLOAT)`. A scalar loaded from a known address can retain its `MemoryRef` wrapper. Signed zero is preserved. Non-finite values yield an unknown result.

The resolver follows low lanes through common MOVSS, MOVSD, MOVD, MOVQ and register copies, including supported VEX forms. It recognizes identical-source vector XOR zeroing. Unsupported arithmetic, x87, masked writes, interrupted register lifetimes or missing fragments can leave a value unknown. It never substitutes a known low half for a missing high half.

All fragments share the same per-argument search budget and branch choices. Enable `trace=True` to inspect `fragment` events and candidate paths. Split and floating-point locations have no scalar slot in `entry_layout`. On x86 and x64, function summaries and origin queries can follow [verified direct forwarding](returns.md#forward-unchanged-split-and-floating-inputs) when all pieces remain unchanged.
