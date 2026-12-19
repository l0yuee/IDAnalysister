# Measuring pointer and object recovery

[简体中文](interpretation_metrics.zh-CN.md) · [Memory API](memory.md) · [Benchmarks](../benchmarks/README.md)

Run these commands from the repository root. Each case builds its own simulated 32-bit x86 caller with `FakeIdaPort`. No IDA installation or external binary is required.

```shell
python -m benchmarks.interpretation --fail-on-regression --fail-on-false-concrete
python -m pytest -q tests/unit/test_interpretation_metrics.py
```

## Measured results

The [14 reference cases](../benchmarks/interpretation.py) each query argument 0 using `trace_memory`. Every case contributes one result to each row. The reference answers are handwritten separately from the simulated instructions. The table describes this fixed corpus only.

| Question | Correct known answers | Correctly withheld | Incorrect concrete | Missed known |
|---|---:|---:|---:|---:|
| Address space and byte offset | 13/13 | 1/1 | 0 | 0 |
| Complete requested bytes | 8/8 | 6/6 | 0 | 0 |
| Typed result including kind | 6/6 | 8/8 | 0 | 0 |

The denominators differ because the request may identify an object while its contents remain uncertain. Conversely, decoding a two-byte field may succeed when the last two bytes of a four-byte window are absent. Scores use the aggregate `MemoryReport.location`, `raw_value` and `value`. A stack offset is relative to the caller's entry SP. An absolute address with the same bit pattern counts as a different location.

| Case | What the result must preserve |
|---|---|
| `stack_overlap` | A two-byte overwrite in the middle of a four-byte stack object yields `AXY` and a trailing zero. Both stores appear in the field history. |
| `exact_alias`, `possible_alias` | Copying the pointer into a second register permits the update from `new` to `few`. An unbound second pointer may alias the object and invalidates the prior contents. |
| `unresolved_pointer` | An unbound pointer has no location or readable content. |
| `declared_output`, `unspecified_output`, `unknown_call` | The original pointer remains identifiable after the call. Only a contract providing exact output bytes supports the string `sun`, with an explicit assumption. |
| `string_limit`, `invalid_encoding` | The raw bytes are known. A terminator beyond the bound exhausts the string budget. Invalid UTF-8 also blocks decoding, without exhausting the budget. |
| `element_count`, `byte_count` | The same count of three selects six bytes with two-byte elements and three bytes with one-byte elements. Only the first window contains the complete UTF-16LE string `AB` and its terminator. |
| `snapshot`, `strict_snapshot` | Balanced analysis can read `old` under a static snapshot assumption. Strict analysis retains the address and withholds the content. |
| `partial_field` | The first two bytes decode to `0x1234`. Missing trailing bytes keep the complete object unknown and the evidence partial. |

## Reading the JSON

Each case includes expected and observed answers, the evidence level, assumptions and truncation. Bytes are hexadecimal strings. An expected `null` requires an unknown location or an explicit `Unknown` value. Each channel has its own totals.

- `correct` and `correct_unknown` count exact known answers and required unknowns separately. Divide them by `known_expected` and `unknown_expected` respectively.
- `false_concrete` includes a wrong location, byte sequence, kind or decoded value, and any concrete claim where withholding was required.
- `missed` means an expected known answer became unknown. `missing` marks an absent report. `invalid` identifies an unexpected result shape. Missing reports stay in all three denominators.

The command prints JSON even on a scoring failure. `--fail-on-false-concrete` exits with status 1 for any false concrete answer. `--fail-on-regression` exits with status 1 for any mismatch in the three channels. The [tests](../tests/unit/test_interpretation_metrics.py) additionally check history, assumptions and unknown reasons, then inject stale bytes, invalid types and missing reports to exercise the scorer.
