# Interpreting typed arguments in v0.6.0

[中文版](types.zh-CN.md) · [User manual](user_manual.md)

A calling convention locates the bytes of each argument. An `ArgTypeSpec` interprets the resolved value. The extractor collects the raw values for **one call** before processing any of them. Changing the display format of a length argument cannot change a sibling's buffer length.

## Run an example without IDA

The first argument points to a six-byte header, the second to data and the third supplies its length. The data contains an embedded zero byte.

```python
from idanalysister import ArgTypeSpec, CallContext, Concrete, DataType
from idanalysister.adapters.fake_port import FakeIdaPort

port = FakeIdaPort(pointer_size=4)
port.set_memory(0x4000, b"\x03\x00\xfe\xff\x04\x00")
port.set_memory(0x5000, b"A\x00B-extra")
values = (Concrete(0x4000), Concrete(0x5000), Concrete(3))
header = DataType.struct({
    "mode": (0, DataType.flags(2, {1: "read", 2: "write"})),
    "samples": (2, DataType.array(DataType.integer(2, signed=True), 2)),
}, size=6)
types = {
    0: ArgTypeSpec.typed(0, header, label="header"),
    1: ArgTypeSpec.buffer(1, length_from_arg=2, max_length=16),
    2: ArgTypeSpec.integer(2, hex_format=True),
}

def interpret(i):
    context = CallContext(0x1010, 0x2020, i, values)
    return types[i].postprocessors.run(values[i], port, context=context)

record = interpret(0).value
assert record["mode"].value == "read | write"
assert record["samples"].value[0] == Concrete(-2)
assert interpret(1).value == b"A\x00B"
assert interpret(2).value == "0x3"
print(record.to_dict())
```

With an actual IDB, use `extractor.extract_calls(target_ea, CDECL, 3, types, trace=True)` on a matching x86 declaration. Import `CDECL` and `ParamExtractor` from `idanalysister`. The extractor builds the context automatically for single calls, caller lists and batches. Read `site.argument(1).raw_value` for the pointer, `processed_value` for the bytes and `assumptions` for the recorded assumptions. An IDB snapshot does not establish that these bytes remained unchanged at runtime.

## Type declarations

Use `ArgTypeSpec.typed(index, data_type, label=None, *, max_bytes=65536, max_elements=1024, max_depth=8)`. Sizes, offsets and read limits are in **bytes**. All layouts are little-endian.

| DataType factory | Interpretation |
|---|---|
| `integer(size, signed=False)` | Mask to 1, 2, 4, 8 or 16 bytes, then apply signed two's complement if requested. |
| `floating(size)` | Decode a 4- or 8-byte IEEE 754 bit pattern. Already decoded floats are rounded to the declared precision. Non-finite values become unknown. |
| `enum(size, values, signed=False)` | Look up an integer in a mapping such as `{1: "ready"}`. Keep the numeric value when unmapped. |
| `flags(size, values)` | Match masks in declaration order, consuming matched bits. Show remaining bits in hexadecimal. A key of zero names the all-clear value. Put combined masks first to give them priority. |
| `string(encoding="utf-8", max_length=4096)` | Read strict UTF-8, UTF-16LE or UTF-32LE up to an aligned zero terminator. The byte limit includes the terminator. Use `"utf-16-le"` or `"utf-32-le"` for wide text. |
| `buffer(length_from_arg, max_length=4096)` | Read exactly the sibling's raw byte count. Embedded zeros are data. A zero count permits a null pointer. |
| `array(element, count)` | Decode consecutive elements using the declared element size as the stride. |
| `struct(fields, size=None)` | Map each field name to an `(offset, DataType)` pair. Without a size, use the largest field end. Specify the actual size for arrays of padded structures. |
| `pointer(target)` | Follow an address to a target. `DataType.pointer(DataType.pointer(DataType.integer(4)))` reads a pointer followed by a 32-bit integer. |
| `named(name)` | Look up the local IDA type at query time via `port.get_named_type(name)`. Missing types and unsupported layouts yield `Unknown`. |

Top-level numbers are passed by value. A top-level string, buffer, array or structure uses the raw value as an address. In a structure, those fields are inline. An inline string or buffer reserves `max_length` bytes. Use `pointer(...)` for a field containing an address instead. Named types use the same rules after lookup.

For a buffer alone, `ArgTypeSpec.buffer(index, length_from_arg, max_length=4096, label=None)` sets its read budget to `max_length`. The length must be a concrete nonnegative integer from a different argument. Unsupported or missing lengths do not trigger speculative reads. Negative lengths, exceeded limits, incomplete reads and invalid encodings yield `Unknown`. There is no silent truncation or partial aggregate. A failed interpretation leaves the corresponding raw value available.

An aggregate is a `Concrete` whose payload is an immutable `AggregateValue`. Index by field name or zero-based array index to get another `Concrete`. Its `to_dict()` returns `kind` and `items`. Byte strings use hexadecimal encoding and integers outside the JSON-safe range become hexadecimal strings. Grouping preserves scalar kinds and the sign of floating zero.

## Configuration

The same declarations work with dictionaries loaded from JSON. The numeric keys under `arg_types` refer to arguments. Enum and flag keys are decimal integers or their decimal string forms.

```python
from idanalysister.config.schema import build_from_config

config = {
    "num_args": 3,
    "convention": "cdecl",
    "arg_types": {
        "0": {"type": "struct", "label": "header", "size": 6, "fields": {
            "mode": {"offset": 0, "type": "flags", "size": 2,
                     "values": {"1": "read", "2": "write"}},
            "samples": {"offset": 2, "type": "array", "count": 2,
                        "element": {"type": "integer", "size": 2, "signed": True}},
        }},
        "1": {"type": "buffer", "length_from_arg": 2, "max_length": 16},
        "2": {"type": "integer", "hex": True},
    },
}
abi, count, types = build_from_config(config)
```

Other type tags are `float` with `size`, `enum` with `size` and `values`, `pointer` with a nested `target`, `named` with `name` and `string` with optional `encoding` and `max_length`. Attach `max_depth`, `max_elements` and `max_bytes` to the top-level argument declaration. Legacy `integer` without `size`, `c_string`, `wide_string` and registered custom processors keep their existing meanings.

In a custom convention, `floating: true` describes a floating-point **location**. Use `parts` for a single scalar stored in multiple locations. Each part specifies its byte offset from the least significant byte, size and either a register name or a stack offset. This x86 example combines ECX and EDX, followed by a separate float at the top of the caller's stack.

```json
{"convention": {"custom": [
    {"index": 0, "parts": [
        {"offset": 0, "size": 4, "reg": "ecx"},
        {"offset": 4, "size": 4, "reg": "edx"}
    ]},
    {"index": 1, "stack_offset": 0, "size": 4, "floating": true}
]}, "num_args": 2}
```

## Budgets, evidence and extensions

- A single interpretation can read at most 1 MiB, decode at most 4,096 array elements and fields in total and nest at most 16 levels. The default limits are smaller. Each child, pointer target or named-type expansion consumes a depth level. Root depth is zero. Additional checks bound layout complexity, cached type declarations and expanded labels. Budget exhaustion produces `BUDGET_EXCEEDED`.
- The legacy string and fixed-field readers also reject requests above 1 MiB and prevent address wraparound. Their existing `max_len` settings still count code units. The new `DataType.string` uses a byte limit.
- With `trace=True`, inspect `memory_read`, `argument_length` and `named_type` events. Successful database reads record `static_memory_snapshot`. Trace limits may reduce the displayed evidence.
- To access sibling values, subclass `ContextProcessor` and implement `process_context(self, value, port, context, recorder)`. Use `context.argument(i)` for the raw value and return a `ValueLattice`. The recorder is optional. Standalone chains may have no context. Legacy processors still implement `process(value, port)`.
