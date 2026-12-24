<p align="right"><a href="user_manual.zh-CN.md">中文</a></p>

# idanalysister — User Manual

For 3.0 start with [project review](project-v3.md), [joint evidence](engine-v3.md), the [IDA workflow](workflow-v3.md) and [batch commands](automation-v3.md). The sections below retain the independent query workflows.

This manual is organized around **what you're trying to do**, not the
package's internal structure — jump to the section that matches your
situation. A concise per-module reference follows for when you need to go
deeper (writing an extension, reading diagnostics, etc.). For *why* things
are built the way they are, see [`architecture.md`](architecture.md).

## Contents

1. [Installation and setup](#1-installation-and-setup)
2. [Core concepts in five minutes](#2-core-concepts-in-five-minutes)
3. Situations
   - [3.1 Extract arguments with a known calling convention](#31-extract-arguments-with-a-known-calling-convention)
   - [3.2 Let IDA infer the calling convention for you](#32-let-ida-infer-the-calling-convention-for-you)
   - [3.3 Describe a custom or nonstandard calling convention](#33-describe-a-custom-or-nonstandard-calling-convention)
   - [3.4 Get typed, human-readable output](#34-get-typed-human-readable-output)
   - [3.5 Write your own post-processor (e.g. a decryption routine)](#35-write-your-own-post-processor-eg-a-decryption-routine)
   - [3.6 Resolve a value at a point *inside* a function (3.3 in requirement.md)](#36-resolve-a-value-at-a-point-inside-a-function)
   - [3.7 Handle an instruction form the framework doesn't recognize](#37-handle-an-instruction-form-the-framework-doesnt-recognize)
   - [3.8 Configure everything declaratively (dict / JSON / YAML)](#38-configure-everything-declaratively-dict--json--yaml)
   - [3.9 Turn on the optional Hex-Rays fallback](#39-turn-on-the-optional-hex-rays-fallback)
   - [3.10 Tune performance and resolution budgets](#310-tune-performance-and-resolution-budgets)
   - [3.11 Read and diagnose an `Unknown` result](#311-read-and-diagnose-an-unknown-result)
   - [3.12 Review a single call and export evidence](#312-review-a-single-call-and-export-evidence)
   - [3.13 Track argument copies and derived values](#313-track-argument-copies-and-derived-values)
   - [3.14 Batch analysis and reports](#314-batch-analysis-and-reports)
   - [3.15 Native IDA plugin](#315-native-ida-plugin)
   - [3.16 Tracing values across functions](#316-tracing-values-across-functions)
   - [3.17 Types and engine comparison](#317-types-and-engine-comparison)
   - [3.18 Evidence and analysis policies](#318-evidence-and-analysis-policies)
   - [3.19 From discovery to handoff](#319-from-discovery-to-handoff)
4. [Module-by-module reference](#4-module-by-module-reference)
5. [Testing your own extensions](#5-testing-your-own-extensions)
6. [Troubleshooting / FAQ](#6-troubleshooting--faq)
7. [Running the test suite](#7-running-the-test-suite)

---

## 1. Installation and setup

```sh
cd IDAnalysister
python3.13 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Inside IDA (or an `idalib`-driven headless script), put `src/` on the
path before importing:

```python
import sys
sys.path.insert(0, "/path/to/IDAnalysister/src")

from idanalysister import ParamExtractor, CDECL, STDCALL, FASTCALL, THISCALL, MS_X64, SYSV_X64
```

`import idanalysister` itself works fine outside IDA too (that's how the
unit test suite runs) — only constructing `ParamExtractor()` with no
explicit `port=` argument requires a live IDA/`idalib` session, since
that's the point at which it builds the real adapter
(`adapters.ida_port_impl.IdaPortImpl`).

## 2. Core concepts in five minutes

**`ParamExtractor`** (`idanalysister.ParamExtractor`) is the one class you
construct. It owns everything else internally (an IDA adapter, an
instruction cache, a locator registry) and provides these queries.

- `extract_call(call_ea, func_ea=None, convention=None, num_args=None, arg_types=None, *, trace=False)` analyzes one call or tail jump.
- `extract_calls(func_ea, convention=None, num_args=None, arg_types=None, *, trace=False, cancel=None, on_progress=None)` resolves known references to the target.
- `extract_batch(targets, ...)` analyzes several functions. Use `start_batch(targets, ...)` for manual scheduling (§3.14).
- `resolve_argument_at(func_ea, arg_index, target_ea, convention=None, num_args=None)` —
  requirement 3.3: resolve one argument's value at a specific point inside
  `func_ea`'s body.
- `entry_layout(func_ea, convention=None, num_args=None)` shows the incoming register views and stack offsets.
- `track_argument(func_ea, arg_index, target_ea, convention=None, num_args=None)` reports copies, derived values and observed accesses (§3.13).
- `summarize_function`, `trace_origin` and `trace_return` report local relations, argument origins and per-call returns (§3.16).
- Use `DataType`, `ArgTypeSpec.buffer` and `engine_mode="compare"` to interpret and verify arguments (§3.17).

**Every resolved value** is one of five shapes
(`idanalysister.core.values`), and you'll pattern-match on these constantly:

| Type | Meaning |
|---|---|
| `Concrete(value, kind)` | Fully known — an immediate, folded arithmetic, or memory content. |
| `MemoryRef(addr, value)` | A dereferenced read: `addr` is where it came from, `value` is what was there (chain further if `value` is itself a pointer). |
| `Symbolic(expr)` | Tracked precisely through data flow but not a compile-time constant — e.g. `"arg0"` (still the original argument, unmodified) or `"ret(0x4010a0)"` (a specific call's return value). |
| `MutatedRegion(base_expr, via)` | Memory relative to a tracked pointer was written with a non-constant index (e.g. inside a loop) — the pointer may still be exactly known even though its content isn't tracked as scalar state. |
| `Unknown(reason, detail)` | Could not be statically determined; `reason` is a `core.diagnostics.UnknownReason` — see [§3.11](#311-read-and-diagnose-an-unknown-result). |

A `Symbolic` can also name a *part* of a value: `"(arg0 & 0xff)"` is the low
byte of the original argument.

Every `ValueLattice` has an `.is_known` property (`False` only for
`Unknown`, and for a `MemoryRef` whose `value` is `Unknown`). `ArgumentResult` (what you get back per argument) additionally
carries `.raw_value`, `.processed_value` (after post-processing, identical
to raw if you didn't declare a type), `.label`, and `.source` (`"raw"` or
`"hexrays_fallback"`).

---

## 3.1 Extract arguments with a known calling convention

The common case: you know (or are willing to assume) the convention.

```python
from idanalysister import ParamExtractor, CDECL

extractor = ParamExtractor()
report = extractor.extract_calls(func_ea=0x00401000, convention=CDECL, num_args=2)

print(f"{report.call_count} call sites")
for site in report.call_sites:
    print(hex(site.call_ea))
    for arg in site.arguments:
        print(f"  arg{arg.index} = {arg.raw_value!r}")
```

Built-in templates, from `idanalysister.conventions.templates` (also
re-exported at the top level: `from idanalysister import CDECL, STDCALL,
FASTCALL, THISCALL, MS_X64, SYSV_X64`):

| Constant | Convention |
|---|---|
| `CDECL` | All arguments pushed right-to-left; caller cleans the stack. |
| `STDCALL` | Same layout as cdecl from the caller's side (callee cleans the stack, which this framework doesn't need to observe). |
| `FASTCALL` | MSVC `__fastcall`: first two args in `ecx`, `edx`; rest pushed. |
| `THISCALL` | MSVC `__thiscall`: `this` in `ecx`; rest pushed. |
| `MS_X64` | Microsoft x64 ABI: first four args in `rcx`, `rdx`, `r8`, `r9`; rest at `[rsp+0x20]`, `[rsp+0x28]`, ... |
| `SYSV_X64` | System V AMD64 ABI (Linux/macOS): first six args in `rdi`, `rsi`, `rdx`, `rcx`, `r8`, `r9`; rest at `[rsp+0]`, `[rsp+8]`, ... |
| `AAPCS64` | Little-endian AArch64 integers and pointers in `X0` through `X7`, then eight-byte slots starting at `[SP]`. |

`num_args` is required here — a template alone has no way to know how many
arguments a specific call actually has.

For a named function and a built-in convention, use `extractor.extract_calls("CreateFileA", "stdcall", 7)`.
This also works for `func_ea` in path, memory and function summary queries, for the caller in `discover_calls` and for ordinary and incremental batch targets. A single string denotes one target. A `BatchTarget` may have its own function and convention names. Unresolved or ambiguous names raise `ValueError` and may include suggestions. Supply an exact decorated name or address if several declarations match. Keep instruction addresses and signature map keys numeric.

Calls through verified jump stubs are listed under the destination. A trace records the first stub in a `jump_stub` event. An uncalled stub keeps its own jump even when another stub or a direct call reaches the same destination. See [audit examples](audit-2.0.1.md).

"Pushed" describes where the argument ends up, not the instruction that put
it there. `CDECL` also finds arguments stored with `mov [esp+N], ...` (older
mingw and gcc versions), and those pushed before a nested call, as in
`g(f(2), 1)`.

## 3.2 Let IDA infer the calling convention for you

If IDA has already recognized the function's prototype (via signature
matching, a user-applied type, or its own analysis), you can omit both
arguments:

```python
report = extractor.extract_calls(func_ea)  # convention AND arity read from IDA's prototype
```

Internally this calls `idanalysister.conventions.inference.infer(func_ea,
port)`, which reads `ida_typeinf.func_type_data_t`/`argloc_t` directly —
so it correctly handles mixed register+stack conventions (including x86-64,
where the ABI isn't encoded in `callcnv_t` itself) with no guessing. If IDA
has no prototype, the platform's usual convention is used, and you'll need
to supply `num_args` yourself (a `ConventionError` is raised otherwise, so
you find out immediately rather than getting silently wrong results):

| Database | Convention without a prototype |
|---|---|
| 32-bit x86 | `CDECL` |
| x86-64 PE | `MS_X64` |
| x86-64 ELF, Mach-O | `SYSV_X64` |
| other x86-64 files | Pass `convention` explicitly to avoid `ConventionError`. |
| little-endian AArch64 | `AAPCS64` |

If IDA's prototype says the function takes no arguments but you pass a
non-zero `num_args`, yours wins and the same table applies.

If the prototype has *some* arguments and `num_args` asks for more, the
additional ones are looked up where the prototype's own convention would put
them, each the size of a pointer. Use this for the variable part of a
`printf`, or when IDA has guessed too few arguments. If the prototype places
its arguments in a way none of the built-in conventions would, the
additional ones are `Unknown`.

For a declared argument, the extractor reads the width given by its type.
For example, a one-byte stack argument uses only the first byte of its
slot. If the type requires all eight bytes and only four are defined, the
result is `Unknown`.

You can also call inference explicitly and inspect it:

```python
from idanalysister.conventions.inference import infer

convention = infer(func_ea, extractor.port)
if convention is not None:
    print(convention.name, convention.arg_count)
```

## 3.3 Describe a custom or nonstandard calling convention

For hand-rolled, obfuscated, or otherwise nonstandard conventions, combine
locating strategies declaratively — no new resolver code:

```python
from idanalysister.conventions.custom_builder import ConventionBuilder

convention = (
    ConventionBuilder("my_convention")
    .reg(0, "rcx")            # argument 0 lives in rcx at call time
    .reg(1, "rdx")            # argument 1 lives in rdx
    .stack_offset(2, 0x28)    # argument 2 is the value at [rsp+0x28] at call time
    .stack_push(3, 0)         # argument 3 comes from a push sequence; position 0 = the last push before the call
    .build()
)
report = extractor.extract_calls(func_ea, convention=convention, num_args=4)
```

The name passed to `.reg()` selects the register width. For example,
`.reg(0, "cx")` reads the low 16 bits of `ecx`, and `.reg(0, "ch")` reads
bits 8 through 15.

`.stack_push(index, position)`: `position` counts from the *top* of the
stack at call time — `0` is where the last `push` before the `call` leaves
its value (the "leftmost" not-yet-in-a-register argument in a right-to-left
push order), `1` is the slot of the one pushed before that, and so on. This
matches how
`CDECL`/`FASTCALL`/etc. are themselves defined internally, so mixing a
custom prefix with a push-based tail behaves exactly like the built-in
templates do.

An index with no `.reg()`/`.stack_offset()`/`.stack_push()` declared
raises `idanalysister.errors.ConventionError` as soon as `slots()` is
evaluated — a configuration mistake is caught immediately rather than
producing a silently wrong result.

## 3.4 Get typed, human-readable output

Declare what each argument *is* and get post-processed output alongside
the raw value:

```python
from idanalysister.typespec.argtype import ArgTypeSpec

arg_types = {
    1: ArgTypeSpec.c_string(1, label="filename"),
    2: ArgTypeSpec.wide_string(2, label="message"),
    3: ArgTypeSpec.integer(3, hex_format=True, label="flags"),
}
report = extractor.extract_calls(func_ea, convention=CDECL, num_args=4, arg_types=arg_types)

for site in report.call_sites:
    filename = site.argument(1)
    print(filename.label, "=", filename.processed_value)
```

`arg.raw_value` is unaffected by `arg_types` — it's always the direct
resolution result. `arg.processed_value` is `raw_value` run through the
declared post-processor chain (or identical to `raw_value` if no type was
declared for that index, or if `raw_value` was already `Unknown`, in which
case post-processing is skipped entirely rather than operating on garbage).

Built-in `ArgTypeSpec` constructors:

| Constructor | Produces |
|---|---|
| `ArgTypeSpec.c_string(index, label=None, max_len=4096)` | Dereferences a pointer-shaped value into a narrow (UTF-8/Latin-1) C string. |
| `ArgTypeSpec.wide_string(index, label=None, max_len=4096)` | Same, but UTF-16LE. |
| `ArgTypeSpec.integer(index, hex_format=False, label=None)` | Coerces to a plain integer; optionally formats as a hex string. |
| `ArgTypeSpec.custom(index, *postprocessors, label=None)` | Runs an arbitrary chain of `PostProcessor` instances — see §3.5. |

## 3.5 Write your own post-processor (e.g. a decryption routine)

Subclass `idanalysister.postproc.base.PostProcessor`. `process(value, port)`
receives the previous step's `ValueLattice` and the active `IdaPort` (for
memory reads), and must return a `ValueLattice` — never raise (the chain
wraps it defensively anyway, but a well-behaved processor returns
`Unknown` on its own failure paths):

```python
from idanalysister.postproc.base import PostProcessor
from idanalysister.core.values import Concrete, MemoryRef, ValueKind, unknown
from idanalysister.core.diagnostics import UnknownReason

def _address_of(value):
    if isinstance(value, Concrete) and isinstance(value.value, int):
        return value.value
    if isinstance(value, MemoryRef) and isinstance(value.value, Concrete) and isinstance(value.value.value, int):
        return value.value.value
    return None

class XorDecrypt(PostProcessor):
    name = "xor_decrypt"

    def __init__(self, key: bytes, length: int):
        self.key = key
        self.length = length

    def process(self, value, port):
        addr = _address_of(value)
        if addr is None:
            return unknown(UnknownReason.UNSUPPORTED_OPERAND_SHAPE)
        raw = port.read_bytes(addr, self.length)
        if raw is None:
            return unknown(UnknownReason.MEMORY_READ_FAILED)
        decoded = bytes(b ^ self.key[i % len(self.key)] for i, b in enumerate(raw))
        return Concrete(decoded, ValueKind.BYTES)
```

Use it directly:

```python
arg_types = {0: ArgTypeSpec.custom(0, XorDecrypt(key=b"\x5a", length=16))}
```

Chain several steps — they run in order, short-circuiting on the first
`Unknown`:

```python
ArgTypeSpec.custom(0, XorDecrypt(key=b"\x5a", length=16), SomeOtherStep())
```

Or register it by name so it can be referenced from declarative config
(§3.8) instead of imported directly:

```python
from idanalysister.postproc.registry import register_postprocessor
register_postprocessor("xor_decrypt", XorDecrypt)
```

`port` here is the same `IdaPort` interface the whole framework uses —
useful methods for a post-processor: `read_bytes(addr, size)`,
`read_int(addr, size, signed=False)`, `read_cstring(addr, max_len)`,
`read_wstring(addr, max_len)`, `is_mapped(addr)`.

## 3.6 Resolve a value at a point inside a function

The scenario requirement.md calls out explicitly: an argument is a
pointer to encrypted data, the function decrypts it in place, and you want
the value *right before a particular call*, after decryption:

```python
value = extractor.resolve_argument_at(
    func_ea=0x00401000,
    arg_index=0,
    target_ea=0x00401050,   # the instruction address you care about
    convention=MS_X64,
    num_args=1,
)
```

What comes back:

- If the argument's register was never reassigned along every path
  reaching `target_ea` (the common case — a buffer pointer surviving a
  decryption loop that mutates the buffer through a variable index, not
  the pointer itself), you get `Symbolic("arg0")` — i.e. "still exactly
  the original argument."
- If it was reassigned to a compile-time-constant value on every reaching
  path, you get `Concrete(...)`.
- If different paths disagree, or a loop's tracked value never
  stabilizes, you get `Unknown(DIVERGENT_PATHS)` /
  `Unknown(LOOP_NON_CONVERGENT)`.
- If the argument was saved to a local variable, the address of that local
  was passed to a call, and the value is read back afterwards, you get
  `Unknown`: the callee may have changed it (see
  [§3.11](#311-read-and-diagnose-an-unknown-result)).

Since 0.3.0 the original location can also be an entry stack slot. Use
`entry_layout` to check the location and `track_argument` to find copies
after it is overwritten. A missing layout yields
`Unknown(UNSUPPORTED_OPERAND_SHAPE)`. See [§3.13](#313-track-argument-copies-and-derived-values).

**The engine resolves the pointer's identity, not decrypted bytes.** If
you need the actual decrypted content, first confirm the pointer resolved
to something concrete/symbolic-and-known, then use a custom post-processor
(§3.5) to read and decode memory at that address yourself — the engine
deliberately does not try to guess "this looks like an XOR loop" and
fabricate decrypted bytes.

## 3.7 Handle an instruction form the framework doesn't recognize

If `extract_calls`/`resolve_argument_at` reports
`Unknown(UNSUPPORTED_INSTRUCTION)` for an instruction your target binary
uses, add a `Locator` — no core files change. Follow
`src/idanalysister/locators/extension_points.py` (a complete, runnable
example: `not reg`, bitwise complement):

```python
from idanalysister.locators.base import Locator, LocatorOutcome
from idanalysister.core.insn_model import OperandKind
from idanalysister.core.values import Concrete, ValueKind

class MyLocator(Locator):
    name = "my_form"

    def matches(self, instr):
        # cheap shape check only: mnemonic + operand kinds
        return instr.mnem == "my_mnemonic" and instr.operand(0).kind is OperandKind.REG

    def extract(self, instr, dest_operand, ctx):
        # ctx.resolve_register(reg, before_ea) / ctx.resolve_memory(base_reg, disp, before_ea, size)
        # recurse for source operands that aren't already known.
        return LocatorOutcome.resolved(Concrete(0, ValueKind.INT))

extractor = ParamExtractor()
extractor.registry.register(MyLocator())
```

Notes:

- `matches()` only needs to recognize the *shape* — the resolver has
  already confirmed (via IDA's own `CF_CHG*` operand-write flags) that
  this instruction genuinely writes the register/memory location being
  queried before it ever calls `extract()`. You never need to check "is
  this the right definition," only "what value does this produce."
- Return `LocatorOutcome.not_applicable()` for any operand shape you don't
  handle — never guess a value for a shape you're unsure about.
- If you also want this instruction's effect modeled correctly during
  **forward** resolution (§3.6), override `apply_forward(self, instr,
  state)` too (see `arithmetic_locators.py`'s `AddSubRegImmLocator` for a
  worked example of both). If you skip it, the safe default conservatively
  invalidates whatever register the instruction writes during forward
  walks — correct but imprecise.
- If your instruction only *moves* a value to or from memory, override
  `copied_value(self, instr, read)` and return `read(source_operand)`.
  Without it, forward resolution does not carry the value across, because
  operand flags cannot tell a move from a computation.
- Pass the operand's size when you read a register
  (`ctx.resolve_register(op.reg, instr.ea, op.dtype_size)`): `cx` and `ecx`
  share a register number. `locators._common.read_operand` does this for
  any kind of operand.
- `extractor.registry` is private to that `ParamExtractor` instance;
  registering something on one extractor never affects another, and
  there's no need to touch `locators/base.py`'s `default_registry()`
  unless you want your locator to ship as a built-in for everyone.

## 3.8 Configure everything declaratively (dict / JSON / YAML)

For the majority of tasks, skip importing convention/type-spec classes
entirely and express the whole request as a plain `dict` — handy for
config files, CLI tools, or a UI built on top of this package:

```python
from idanalysister.config.schema import build_from_config

config = {
    "convention": "fastcall",
    "num_args": 3,
    "arg_types": {
        1: {"type": "c_string"},
        2: {"type": "integer", "hex": True},
    },
}
convention, num_args, arg_types = build_from_config(config)
report = extractor.extract_calls(func_ea, convention, num_args, arg_types)
```

A custom convention as config:

```python
{"convention": {"custom": [
    {"index": 0, "reg": "rcx"},
    {"index": 1, "stack_offset": 0x28},
    {"index": 2, "stack_push": 0},
]}}
```

A custom (previously-registered, see §3.5) post-processor as config:

```python
{"arg_types": {0: {"type": "custom", "postprocessors": [("xor_decrypt", {"key": b"\x5a", "length": 16})]}}}
```

Use non-negative integer counts and indices. Decimal strings are accepted
for JSON keys. Each custom slot needs exactly one location, and the
`hex` option takes a boolean. Ambiguous locations, duplicate argument
type indices after conversion, and invalid counts raise `ValueError`.

No YAML dependency is bundled — load YAML yourself
(`yaml.safe_load(open(path))`) and pass the resulting `dict` in; `config.schema`
only interprets the plain Python structure, the same as if it came from
JSON.

## 3.9 Turn on the optional Hex-Rays fallback

If a licensed Hex-Rays decompiler is available for the target
architecture, you can let it fill in values the raw engine leaves
`Unknown`:

```python
extractor = ParamExtractor(use_hexrays_fallback=True)
report = extractor.extract_calls(func_ea, convention=CDECL, num_args=2)
for arg in report.call_sites[0].arguments:
    print(arg.index, arg.raw_value, arg.source)  # source: "raw" or "hexrays_fallback"
```

This is always opt-in and never changes a value the raw engine already
resolved. Its answers are matched by where an argument is passed (register
or stack offset), so a prototype that differs from yours can't shift them.
`arg.source` tells you exactly which engine is responsible for
each value, so a Hex-Rays-derived result is never silently indistinguishable
from a raw one. If Hex-Rays isn't licensed/available, this flag is a no-op
(logged, not an error) and everything still works via the raw engine alone.
See [`architecture.md` §10](architecture.md#10-hex-rays-optional-never-primary-adaptershexrays_backendpy)
for why this is opt-in rather than the default. Note that Hex-Rays
cross-checking currently only covers call-site extraction (3.1), not
forward resolution (3.6/3.3).

## 3.10 Tune performance and resolution budgets

```python
extractor = ParamExtractor(
    max_steps=200,     # per-query instruction-step budget
    max_blocks=64,      # backward basic-block budget per query
    cache_size=4096,     # instruction/xref cache size (LRU), shared across all calls on this extractor
)
```

Raise `max_steps`/`max_blocks` if you're seeing
`Unknown(BUDGET_EXCEEDED)` on legitimately large-but-reasonable functions;
lower them for tighter worst-case latency on very large binaries. Reuse
one `ParamExtractor` across multiple `extract_calls`/`resolve_argument_at`
calls rather than constructing a new one each time, to benefit from
`cache_size`.

`resolve_argument_at` simulates the function from its start to the target
instead of searching backward for one definition. Its limit is 50
instructions per step of `max_steps`: 10,000 by default, with code in loops
counted each time it is simulated.

Both engines also scan the function to track stack addresses. This scan
has a separate limit of 20,000 instructions. If it stops early, queries
that need the missing stack information return `Unknown` with the cause.

IDB changes refresh caches automatically by default (§3.14).
In manual mode, after patching one instruction call `extractor.cache.invalidate(ea)` with
its start address. This also refreshes cross-references to both the old and
new call targets. For changes spanning several instructions or affecting
instruction boundaries, call `extractor.cache.invalidate()`.

## 3.11 Read and diagnose an `Unknown` result

```python
from idanalysister import MemoryRef, Unknown

value = arg.raw_value
while isinstance(value, MemoryRef):
    value = value.value
if isinstance(value, Unknown):
    print(value.reason, value.detail)
```

| `UnknownReason` | What it means | What to do |
|---|---|---|
| `NO_DEFINITION_FOUND` | Walked back to the function entry (or forward-analysis start) without a defining write, or the walk crossed a `call` through a caller-saved register, whose value the callee is free to destroy; or it is a stack location, and the stack pointer moved by an unknown amount since (`alloca`, `and esp, -16`). | Often means the value genuinely comes from further up the call chain, or the function relies on a register the caller already set up — expected in many cases. If `detail` mentions a call, the value was set before that call in a volatile register, so it is not what the callee left behind. |
| `DIVERGENT_PATHS` / `DIVERGENT_SYMBOLIC` | Two control-flow paths disagree on the value. | Not a bug — the framework refuses to guess. Consider `resolve_argument_at` with a `target_ea` on the specific path you care about. |
| `BUDGET_EXCEEDED` | Hit the step/block cap. | Raise `max_steps`/`max_blocks` (§3.10). |
| `UNSUPPORTED_INSTRUCTION` | No `Locator` recognizes this instruction as a definition. | Add one — §3.7. |
| `UNSUPPORTED_OPERAND_SHAPE` | A locator matched the mnemonic but not this exact operand combination; an argument slot couldn't be resolved to a register/offset at all; the operand is indexed (`[base+index*scale]`) or `fs:`/`gs:`-relative, so it names no single static address; a write covered only part of the tracked register (`mov al, 5` into `eax`) or of the queried memory; or an indexed or `rep` write, or one through a pointer of unknown value, may have aliased the queried location. | Read `detail` — it names the instruction and the exact reason. A convention mismatch is the most common cause, so check `convention`/`num_args` first; otherwise extend the matching locator. |
| `MEMORY_READ_FAILED` | The computed address has no data in the IDB. | Expected for stack/heap addresses with no local definition, or truly unmapped regions. |
| `INDIRECT_CONTROL_FLOW` | Reserved for indirect call/jump cases that break static certainty. | Informational. |
| `LOOP_NON_CONVERGENT` | The value changes from one loop iteration to the next (a loop counter, a moving pointer). | The value genuinely isn't a single constant at that point. |
| `ADAPTER_ERROR` / `INTERNAL_ERROR` | An underlying IDA call or an unexpected internal exception was caught at a safety boundary. | Check IDA's own analysis of that address; file a bug if it looks like a framework defect. |
| `MUTATED_MEMORY_CONTENT` | The value is in a local variable whose address was taken, and a call made since may have changed it. With the Hex-Rays fallback: the value is the content of a writable global. | If you know the callee only touches the variable it was given, declare that variable's type in IDA's stack view — see below. |

**Locals passed by address.** After `fill(&x)`, the framework no longer
trusts what it saw written to `x`. How much of the stack frame that covers
depends on what IDA knows about `x`:

- `x` has a declared type (`int`, `char[16]`, a struct): exactly `x`.
- `x` has no type, only IDA's automatic `_BYTE`/`_DWORD` placeholder:
  everything from `x` up to the return address. The binary does not record
  where an untyped object ends, and IDA shows each field of a struct as a
  separate variable.

So if `Unknown(MUTATED_MEMORY_CONTENT)` hides values you need, give the
variable its type in IDA's stack view and rerun the query. In manual mode
call `extractor.cache.invalidate()` first.

**What can still be outdated.** Global and heap memory is assumed to
survive calls, and two pointers with unknown values are assumed to point to
different places. See [`architecture.md` §6](architecture.md#what-is-still-assumed).

---

## 3.12 Review a single call and export evidence

Suppose two branches assign 1 and 2, then the caller adds 4 after the merge. With `trace=True` the raw answer stays `Unknown(DIVERGENT_PATHS)`. The alternatives at the call are 5 and 6, each with the addresses of the definitions used to derive it. Replace the example address with the start of a direct call in your IDB and choose the appropriate convention.

```python
from idanalysister import CDECL, ParamExtractor

extractor = ParamExtractor(max_evidence=128, max_candidates=8)
site = extractor.extract_call(0x401050, convention=CDECL, num_args=1, trace=True)
arg = site.argument(0)
print(arg.raw_value, arg.processed_value, arg.source)
print(arg.assumptions, arg.is_complete, arg.is_unique, arg.trace.truncated)
for step in arg.evidence:
    print(step.kind, step.ea, step.detail, step.address, step.width, step.depth)
for candidate in arg.candidates:
    print(candidate.value, [hex(ea) for ea in candidate.origins])

report = extractor.extract_calls(site.func_ea, CDECL, 1, trace=True)
print(report.to_json(indent=None))
site.export_json("call-site.json")
```

### Pick the query

- `extract_call(call_ea, func_ea=None, convention=None, num_args=None, arg_types=None, *, trace=False)` returns one `CallSiteResult` without enumerating other references. A direct call or tail jump supplies its own target. Pass the assumed callee as `func_ea` for an indirect transfer. A memory operand may name a pointer slot.
- `extract_calls(func_ea, ..., trace=True)` uses IDA's known references and filters decoded conditional jumps. Unrecognized indirect calls can be absent. The two entry points share argument resolution.
- Invalid addresses, a single query at a non-instruction or ordinary jump, conflicting targets, missing indirect targets and invalid trace options raise `ValueError`. Invalid layouts raise `ConventionError`. For unresolved values inspect `Unknown.reason` and `detail`. The forward API `resolve_argument_at` is unchanged.

### Review the evidence

| Field | Interpretation |
|---|---|
| `arg.trace` | With tracing off this is `None`, the evidence, assumptions and candidates are empty tuples, and both coverage flags are `None` |
| `arg.evidence` | In query order. Begin at `convention` and `slot`, follow `definition` and its nesting `depth`, then inspect `computed` as each definition returns. Width is in bytes. An optional `ea` identifies an instruction or block, and `address` can identify the memory read |
| `arg.assumptions` | Deduplicated codes encountered across the primary walk and replays. Review these as model assumptions, without assigning numerical confidence |
| `arg.path_evidence` | A filtered view of merges, conditional moves, path choices, alternative outcomes, loops and limits |
| `arg.candidates` | Each raw `value` has supporting definition addresses in `origins`. Values can be symbolic or memory references. Candidates bypass post-processing and never replace the primary answer |
| `arg.is_complete` | Whether the model and budget covered the alternatives. Missing results, unresolved pointer alias assumptions, incomplete control flow or exhausted candidate limits prevent a complete set |
| `arg.is_unique` | True only for a complete set with one distinct alternative. The independent `is_known` property describes the processed result |
| `arg.trace.truncated` | An event, origin or candidate was omitted due to a cap. Truncating events alone preserves candidate coverage |
| `steps_used / blocks_used` | Cumulative step and predecessor-block counters for the primary walk and replays, including budget checks. They measure work independently of elapsed time |

Start with `raw`, `stop` and `error`, then inspect `merge`, `path`, `alternative` and `limit`. A path entry such as `merge@0x130=0x110` selects the incoming block at 0x110 for the merge at 0x130. A conditional move selects operand 0 for the prior destination or 1 for the source. For `MemoryRef`, look inside `value` for a failed read. A successful Hex-Rays fallback changes `raw_value` and `source`. The `raw` event and candidates retain the primary engine's findings. The `postprocess` events cover the steps that actually ran.

### Review the assumptions

- `platform_convention`, `guessed_prototype` and `prototype_extension` indicate a platform default, an IDA type guess or a layout extended past the declared parameters.
- `explicit_indirect_target` and `indirect_xref_target` distinguish an assumed target supplied by the caller from one provided by IDA references.
- `static_memory_snapshot` uses IDB bytes, including built-in string and structure reads. Writable bytes can change at runtime. `nonstack_memory_survives_call` assumes non-stack data survived a call. `unresolved_pointers_distinct` assumes unresolved pointers do not alias.
- `argument_padding` treats unwritten bytes of an untyped stack argument as padding. Check `push_sequence_without_stack_delta` for a fallback push count, `downward_stack_adjustment` for a dynamic stack change and `linear_fallback` for a straight-line scan without a containing block.

The defaults retain 128 events and 8 distinct alternatives per argument. Both limits must be positive integers. Each argument allows at most `min(64, 4 * max_candidates)` additional runs, each subject to the original step and block budgets. The resolver avoids fixing an incoming edge or conditional move inside a loop. Static alternatives do not establish execution feasibility. Keep custom locators free of side effects because they may run again. Custom post-processors run on the primary result only and are responsible for explaining their own reads.

### JSON and performance

`ArgumentResult`, `CallSiteResult` and `ExtractionReport` support `to_dict()`, `to_json(indent=2)` and `export_json(path, indent=2)`. The root carries `schema_version=1` and `type`. Addresses, pointers and integers outside ±(2**53−1) use hexadecimal strings. Bytes use `{"encoding":"hex","data":"00ff"}`. Enums use member names. Set indent to `None` or 0 through 32. The encoder rejects memory references deeper than 64 levels, non-finite floats and unsupported extension objects.

The writer replaces the destination after closing a temporary UTF-8 file in the same directory. Choose the path carefully and check reports for sensitive strings, data and addresses before sharing. Run `python -m benchmarks.run --iterations 500 --batch-size 32` to compare cold and warm caches, branch costs and tracing overhead. The [benchmark guide](../benchmarks/README.md) explains the synthetic adapter and why these timings cannot predict IDA latency.

## 3.13 Track argument copies and derived values

Consider a Microsoft x64 function that saves its fifth argument in RBX, clears the incoming slot and computes an offset address.

```asm
mov rbx, [rsp+28h]
mov qword [rsp+28h], 0
lea rax, [rbx+10h]
call example
```

Just before the call, `resolve_argument_at` reads the incoming slot and returns `Concrete(0)`. The tracking query also finds the original `arg4` in RBX and the derived value `(arg4 + 0x10)` in RAX. Replace the addresses with your function entry and the start of the target instruction. Indices start at zero.

```python
from idanalysister import MS_X64, ParamExtractor

extractor = ParamExtractor()
func_ea, target_ea = 0x401000, 0x401030
print(extractor.entry_layout(func_ea, MS_X64, 5)[4])

result = extractor.track_argument(func_ea, 4, target_ea, MS_X64, 5)
print(result.entry, result.value, result.failure)
for loc in (*result.live_locations, *result.derived_values):
    print(loc.reg, loc.bit_offset, loc.space, loc.stack_offset, loc.size, loc.value.expr)
for event in result.uses:
    print(hex(event.ea), event.mnemonic, event.role, event.location)
print(result.last_use, result.last_uses)
result.export_json("argument-4.json")
```

### Check the entry layout

`entry_layout(func_ea, convention=None, num_args=None)` returns a tuple indexed by argument. Each `EntrySlot` records its `index`, byte width `size` and either a register number `reg` or a byte `stack_offset` relative to **SP at function entry**. The entry offset includes the near call's return address. The coordinate stays fixed as the prologue adjusts SP. These are the built-in template positions for ordinary integer arguments.

| Convention | First stack argument index | Before call | At entry |
|---|---:|---:|---:|
| x86 cdecl / stdcall | 0 | 0 | 4 |
| x86 fastcall | 2 | 0 | 4 |
| x86 thiscall | 1 | 0 | 4 |
| Microsoft x64 | 4 | 0x20 | 0x28 |
| System V AMD64 | 6 | 0 | 8 |

Microsoft x64 shadow space is already included in the caller offset. Omit the convention and count to use an available IDA prototype's layout and widths. Missing, split, overlapping and ambiguous slots are `None` without shifting later indices. Supply an explicit entry offset for a custom stack parameter. This example describes a two-byte second argument in a 32-bit function.

```python
from idanalysister.conventions.custom_builder import ConventionBuilder

custom = (ConventionBuilder("custom32")
          .reg(0, "ecx")
          .stack_push(1, 0, entry_stack_offset=4, size=2)
          .build())
print(extractor.entry_layout(func_ea, custom, 2))
```

`stack_push` and `stack_offset` describe the caller. `entry_stack_offset` independently describes the callee. Omitting the latter still allows backward extraction. A configuration entry can likewise use `{"index":1,"stack_push":0,"entry_stack_offset":4,"size":2}`. Widths are 1, 2, 4 or 8 bytes. A pushed slot fits in one machine word. A custom register can specify a narrower view via `reg(0, "ecx", size=2)`. The default allocation limit for explicit and inferred counts is 65,536 arguments. Adjust it with `ParamExtractor(max_arguments=...)`.

### Interpret ArgumentTrackingResult

| Field | Meaning |
|---|---|
| `entry`, `value` | The entry location and its contents just before the target. A replacement value can be a constant, another symbol or unknown |
| `live_locations` | Register views and stack cells proven to contain the original argument on all analyzed incoming paths |
| `derived_values` | Proven transformations such as fixed offsets, slices, zero extension and sign extension. In `zext32(...)`, 32 is the source width in bits. The destination width is in `size` bytes |
| `definitions` | Instructions writing a copy or derived value, with role `write`. The entry seed has no instruction |
| `uses` | Explicit reads with role `read`, `base` or `index`. One instruction can have multiple uses. A register cleared by XOR with itself consumes no argument |
| `last_uses`, `last_use` | Possible final observed read addresses found by following the CFG backward. A unique `last_use` requires all incoming paths to have a read and agree on its final address |
| `failure`, `stack_complete` | Whole-query failures give a reason and empty location and access tuples. Register tracking can succeed with `stack_complete=False` when the frame scan is incomplete |

`TrackedLocation.reg` is the canonical parent number. The `bit_offset` is 0 for AL and 8 for AH, which can both hold copies. Stack locations use `(space, stack_offset, size)`. Only offsets in `space == "stack"` are relative to entry SP. Keep dynamic spaces and unresolved frame-pointer space separate. A widened register can have a derived value and an exact low-width copy at the same time.

Each `ArgumentAccess` has `ea`, `mnemonic`, `operand_index`, `role` and `location`. Events appear in block address and instruction order, including proven accesses on individual branches. The current target has yet to execute, although accesses from an earlier loop iteration can reach it. Reads whose identity was lost at a join, implicit call arguments, arbitrary heap contents and runtime path feasibility are outside this model. Expression chains are bounded at 24 levels. An unfinished walk publishes no partial copies. Tracking reports support the same JSON methods as §3.12.

## 3.14 Batch analysis and reports

Suppose one target accepts a C string and a second uses a different calling convention. Give each function a `BatchTarget`, then select calls where the string could not be resolved. Substitute real function entries and conventions from the open IDB. The examples write reports in the working directory.

```python
from idanalysister import ArgTypeSpec, BatchTarget, CDECL, FASTCALL, ParamExtractor

requests = [
    BatchTarget(0x401000, CDECL, 2, {0: ArgTypeSpec.c_string(0, label="name")}),
    BatchTarget(0x402000, FASTCALL, 1),
]
with ParamExtractor() as extractor:
    report = extractor.extract_batch(requests, trace=True)

print(report.requested_targets, report.complete, report.cancelled, report.failures)
for group in report.group_by_argument(0):
    print(group.value, group.count)
print(report.group_by_caller().keys(), report.unique_values(1))
print(report.statistics(), report.statistics(raw=True))
review = report.filter(arg_index=0, type_name="c_string", kind="unknown")
review.export_html("strings.html")
report.deduplicate().export_csv("distinct.csv")
report.export_json("batch.json")
```

### Execution and cancellation

- For common options use `extractor.extract_batch([ea1, ea2], CDECL, 2)`. Common options apply only to integer addresses. A `BatchTarget(func_ea, convention=None, num_args=None, arg_types=None)` supplies its own settings. Omitting both convention and count requires a usable prototype.
- Targets keep first-seen order, with call sites sorted by address within each target. Identical requests run once. Conflicting plans for one address raise `ValueError`. Reuse the same configuration object when repeating a request, since independently constructed processor chains can differ.
- `BatchReport.reports` contains one `ExtractionReport` per analyzed target. `call_sites` flattens them. Target preparation errors go in `failures` and subsequent targets continue. A successful target with no calls has an empty report. `complete` indicates that the requested targets finished without a target failure. Individual arguments can still be `Unknown`.
- Both `extract_calls` and `extract_batch` accept two keyword callbacks. Returning true from `cancel()` stops before the next step. `on_progress(p)` runs after each step. Callback exceptions propagate. Single-target configuration errors still raise `ConventionError`.
- Use `start_batch` for manual scheduling. Each `step()` prepares one target or examines one reference and returns true if work remains. Alternatively call `job.run(cancel=..., on_progress=...)`. In `job.progress`, `completed_targets` includes failed attempts, `processed_refs` and `total_refs` describe the current target and `completed_sites` counts calls across the batch. Conditional branches and direct transfers to a different target are skipped.

```python
from idanalysister import CDECL, ParamExtractor

def progress(p):
    print(p.completed_targets, p.total_targets, p.completed_sites, p.func_ea)

with ParamExtractor() as extractor:
    job = extractor.start_batch([0x401000, 0x402000], CDECL, 2)
    while job.step():
        progress(job.progress)
        if job.progress.completed_sites >= 100:
            job.cancel()
    partial = job.result()

print(partial.cancelled, partial.complete, partial.call_count)
```

Cancellation is cooperative. A single resolver or post-processor operation can take time. Advance jobs on IDA's main thread. Calling `result()` before completion raises `RuntimeError`. Cancellation keeps completed sites only and marks any open target report as `cancelled`. A target still in preparation may have no report. Compare `requested_targets`, `reports` and `failures` to check coverage. Start a new job to obtain a full result.

### Selection, statistics and comparison

Both single-target and batch reports support these operations. Filters produce new reports, keeping all arguments of matching calls and preserving coverage metadata. Value queries use processed values by default. Pass `raw=True` to inspect the originals. Statistics cover the selected references recognized by IDA. Unidentified indirect calls may be missing.

| Operation | Meaning |
|---|---|
| `filter(caller_ea=..., start_ea=..., end_ea=..., status=...)` | Optional caller entry, half-open range of call instruction addresses and whole-site status |
| `filter(arg_index=..., type_name=..., kind=..., reason=..., text=...)` | All argument conditions must match one argument. Declared types are `c_string`, `wide_string`, `integer` and `custom`. Reasons accept an `UnknownReason` or its name. Case-insensitive text search covers labels, types, sources and values |
| `filter_known()`, `filter_unknown()` | Nonempty sites with all arguments known, including symbolic expressions, or sites with any unknown. Pass an index to check only that argument |
| `statistics()` | `total` counts calls. All constants, all unknowns, other nonempty calls and calls without arguments map to `fully_resolved`, `unresolved`, `partially_resolved` and `empty`. The `concrete`, `symbolic`, `unknown` and `reasons` counts are per argument. A lone symbolic argument counts as partially resolved |
| `group_by_caller()` | Dictionary mapping caller entries to tuples of sites, using `None` for missing callers |
| `group_by_argument(i)`, `unique_values(i)` | First-seen tuples of `ValueGroup(value, sites)` or values. Skip missing indices and group by dereferenced contents. Payload types, constant kinds and unknown diagnostics remain distinct |
| `deduplicate()` | Keep the first call per target and argument values. Preserve zero-argument calls and calls containing unknowns |
| `before.diff(after)` | Match by target and call address. Return `added`, `removed` and pairs of `changed` sites. Compare caller, raw and processed values, read addresses, types, labels and sources. Ignore traces. Duplicate keys raise an error |

Check coverage and filters before interpreting a diff. Cancellation and failed targets can also cause apparent additions or removals. Grouping and comparison of custom containers are bounded at 32 levels and 4,096 nodes per payload. Other opaque objects compare by identity.

### Export and cache lifetime

- `export_json` preserves structured results and large integers in JSON schema version 1. Optional fields include `caller_ea` on sites and `type_name` on arguments. `export_html` creates an offline, script-free report with expandable evidence and alternatives. Use `trace=True` at analysis time for evidence.
- `export_csv` writes UTF-8 with a BOM and one row per argument. Other `record` values include `call` for zero arguments, `target` for no matching calls, `error`, `pending` and `batch` for an empty batch. Addresses and long integers use hex. Formula-like fields get a leading apostrophe. Candidate, assumption and evidence cells contain JSON.
- All exporters replace the destination only after writing a temporary file successfully. Review addresses, strings and evidence for sensitive information before sharing.
- By default queries and batch steps check the IDB change counter and notifications. Patches, reference edits, function, stack frame and type changes invalidate caches. A database or locator registry change during a batch stops the job and reports a diagnostic. Run again to refresh. Type annotations for other addresses generated by Hex-Rays during fallback only invalidate caches. If hook registration fails, queries start with cold caches.
- Prefer `with ParamExtractor() as extractor` or call `close()` at session end to detach hooks. Create a fresh instance after closing. With `auto_invalidate=False` or third-party adapters without change tracking, call `extractor.cache.invalidate()` after edits.

## 3.15 Native IDA plugin

1. Install the package in IDA's Python 3.13+ environment. From the repository root run `python -m pip install .` using that interpreter. Check that `import idanalysister` works in IDA's console. The package must be importable at plugin startup.
2. Copy [idanalysister_plugin.py](../plugins/idanalysister_plugin.py) to the `plugins` subdirectory of the IDA user directory and restart IDA. In the console, use `import ida_diskio` and `print(ida_diskio.get_user_idadir())` to locate that directory. Headless scripts need only the package.
3. Right-click the disassembly and open **IDAnalysister**. Choose **Analyze this call** for a single transfer. Supply the target for an indirect call. Choose **Find callers of this function** or enter comma-separated function addresses in **Analyze multiple targets**. Use hexadecimal addresses, decimal counts and zero-based decimal indices. Enter a count for explicit conventions. Optional type presets include `0:c_string, 1:wide_string, 2:int, 3:hex`.
4. The argument window shows the caller, target, status, raw value and processed value per parameter. Double-click to jump. Right-click for **Evidence and alternatives** to review sources, failures, assumptions and candidates, or **Branch evidence** for path events. Double-click an addressed event to visit code or data. Use **Analyze again** to change the convention or count. **Preview call comment** leaves the IDB unchanged.
5. **Filter calls** queries the original report. **Statistics** and **Export call results** use the selected calls. Choose `.json`, `.csv` or `.html` by file extension. IDA's quick filter only affects the display. Use **Clear filter** for the full selection and **Show last results** to reopen the most recent call report.
6. Choose **Track a parameter to cursor** on a target instruction and enter an argument index. Review entry location, surviving copies, derived values, definitions and use addresses in a separate window. Right-click this window and choose **Export tracking JSON** to save just this tracking result. The call report remains separate.

Batches advance on a main-thread timer with a cancellable progress window. After a detected IDB change, the plugin blocks jumps, exports and reuse of stale addresses. It also checks export destinations against the active IDB and input file. Run a new analysis using current addresses. Closing the database releases the session, timer and windows.

## 3.16 Tracing values across functions

### Choose the query

| Query | Address | Result |
|---|---|---|
| `summarize_function(func_ea)` | Function entry | A `FunctionSummary` describing inputs, calls, return and observed writes |
| `trace_origin(call_ea, arg_index, max_depth=3)` | Direct call or tail jump | An `OriginResult` for one actual argument, indexed from zero |
| `trace_return(call_ea, max_depth=3)` | Direct call or tail jump | An `OriginResult` for the scalar returned by this invocation |

These queries run on demand. Existing extraction, tracking and batch jobs keep their scope. Use instruction start addresses. Check function boundaries, prototypes and transfers in the disassembly first.

In the plugin, right-click inside a function for **Summarize this function**. At a call site choose **Trace argument origin** or **Trace return value**. Use automatic inference or enter the convention and argument count. Enter depth in decimal and an optional comma-separated list of hexadecimal caller instruction addresses, nearest first. Double-click an address row to jump. The windows offer **Export summary JSON**, **Export origin JSON** and **Export return JSON** respectively.

### Two callers share a wrapper

In this x86 fastcall example the call at `0x401005` invokes `wrapper(41)` and the one at `0x401105` invokes `wrapper(72)`. The wrapper's first instruction, at its entry `0x402000`, calls `leaf(x)` and the wrapper returns that result. The leaf at `0x403000` returns `x + 1`. Replace the addresses and signatures with your own and choose a writable export directory.

```python
from idanalysister import FASTCALL, FunctionSpec, ParamExtractor

wrapper, leaf = 0x402000, 0x403000
inner_call, left_call = 0x402000, 0x401005
specs = {ea: FunctionSpec(FASTCALL, 1, 4) for ea in (wrapper, leaf)}

with ParamExtractor() as extractor:
    summary = extractor.summarize_function(wrapper, signatures=specs)
    origin = extractor.trace_origin(inner_call, 0, max_depth=3, signatures=specs)
    left = extractor.trace_origin(inner_call, 0, caller_chain=(left_call,), signatures=specs)
    returned = extractor.trace_return(left_call, signatures=specs)

site = summary.call(inner_call)
print(summary.wrapper_target, site.forwarding if site else summary.failure)
print(origin.candidates, origin.complete, origin.is_unique)
print(left.value, returned.value)
origin.export_json("origin.json")
```

- `summary.wrapper_target` points to the leaf. The pair in `site.forwarding == ((0, 0),)` maps input 0 to destination argument 0 unchanged. A call can reorder or repeat arguments and supply constants. Read a destination with `site.argument(i)` and check the relation's `value` for a constant.
- `origin.candidates` contains 41 and 72. Both contexts resolve, so `complete=True`. The values disagree, giving `is_unique=False` and a combined value of `Unknown(DIVERGENT_PATHS)`.
- `caller_chain=(left_call,)` restricts the inner query to the first caller, producing 41. Asking for the return at that outer call automatically binds the same invocation and gives 42. The other caller's 72 stays out of this result.

### Signatures and relations

Omit `signatures` when prototypes are reliable. Otherwise map **function entry addresses** to `FunctionSpec(convention=None, num_args=None, return_size=None)`. Direct options override the corresponding fields for the initial target. For a summary this is the function being summarized. For both traces it is the callee at the cursor. Set other functions' contracts separately in the mapping. Manual settings in the plugin also apply only to the initial target.

- If a prototype is missing, supply a convention and count. With only a count the analysis tries the database default. An initial argument query without a prototype can use `arg_index + 1` as a lower bound for the count. No other function inherits that bound. Each function supports up to 256 arguments. A smaller `ParamExtractor(max_arguments=...)` further restricts this. Choose `MS_X64` or `SYSV_X64` according to the 64-bit ABI.
- Set `FunctionSpec.return_size` or pass `return_size=` to a summary or return query. Supported widths are 1, 2, 4 and 8 bytes up to the machine word size. Zero declares `void`. Without an explicit width or declared return type, the analysis assumes a machine-word integer register result. Check IDA's guesses and supply signatures where needed. Known void, floating-point and multi-register returns cannot yield a scalar answer.
- `summary.entries` lists locations by index, with `None` for an unavailable entry. `calls` lists reachable calls and `is_tail` marks tail jumps. `return_sites` lists exits and `return_value` merges the exit relations. A relation can refer to an input through `arg_index` or to an earlier call through `return_call_ea`. Its ordered `transforms` describe bit slices, sign or zero extension and constant adjustments. Substitute a known input with `apply(Concrete(41))`. Arithmetic wraps at the specified width.
- `modified_arguments` lists observed writes to entry stack slots or through addresses derived from inputs. Reusing a parameter register alone does not modify the caller's data. `unknown_effects=True` flags possible additional effects, including calls. `is_wrapper` recognizes simple forwarding patterns and jump thunks. It gives no guarantee of purity.
- `failure` marks a failed walk. `layout_failure` marks an unavailable entry layout, which may still allow independent constants. Each call can also carry its own `failure`. A detected database or locator registry change during analysis discards the result with `ANALYSIS_CHANGED`. Rerun the query.

### Limit scope and read the evidence

Both traces accept these controls. Invalid options raise `ValueError` or `TypeError`.

| Option | Default | Meaning |
|---|---|---|
| `max_depth` | 3 | 0–16. Reading the current argument starts at zero. Entering a callee for its return or expanding one caller costs one. Substitution at an already bound call costs nothing extra |
| `max_paths` | 64 | 1–4096 retained calling contexts |
| `max_functions` | 128 | 1–1024 function summaries per query |
| `caller_chain` | `None` | A list or tuple of up to 16 enclosing call instruction addresses, starting with the immediate caller of the current function. Each edge is checked. Automatic reference lookup resumes beyond this prefix |

Read `result.paths` for each context's final `value`. Its `steps` run from the query toward the source. Each step shows the local value before substitution, with `arg_index=None` for a return. Results, relations, paths and steps support `to_dict()`, `to_json()` and `export_json(path)` using JSON schema version 1. Addresses are hexadecimal strings.

`complete` covers the verified direct calls in scope and depends on the quality of IDB references and prototypes. Indirect calls, recursive dependencies, uncertain memory effects and unsupported expressions can leave paths unresolved. Exhausting a depth, path, function or internal work budget sets `truncated=True` and returns `BUDGET_EXCEEDED`. Completed candidates remain available for review. Check `is_unique` even when the list contains only one candidate.

## 3.17 Types and engine comparison

### Read a buffer with its length

In this x86 fastcall example, ECX points to bytes and EDX holds their count. Replace the example address with the address of the call in your IDB. The example writes `verified.json` in the current directory.

```python
from idanalysister import FASTCALL, ArgTypeSpec, DataType, ParamExtractor

specs = {
    0: ArgTypeSpec.buffer(0, length_from_arg=1, max_length=64),
    1: ArgTypeSpec.typed(1, DataType.integer(4)),
}
with ParamExtractor(engine_mode="compare") as extractor:
    site = extractor.extract_call(0x40100A, convention=FASTCALL, num_args=2, arg_types=specs, trace=True)

arg = site.argument(0)
print(arg.comparison.status if arg.comparison else arg.raw_value, arg.processed_value)
site.export_json("verified.json")
```

A four-byte length preserves all four bytes, including embedded zeros. A length above 64, an unresolved pointer to nonempty data or an incomplete read leaves the interpretation unknown. The pointer remains in `raw_value`. Reads describe the IDB snapshot. Check whether the program could have changed the bytes before the call.

The extractor chooses all arguments before interpreting any of them. A context-aware processor receives a `CallContext` for this call. Its `raw_values` tuple includes the selected, unprocessed inputs. Formatting the count as hexadecimal cannot change the buffer length. Legacy processors still work.

- [Data types and configuration](types.md) covers signed integers, floats, enums, flags, strings, arrays, structures, pointer chains, buffers and IDA local types. A top-level structure uses an address. Specify field offsets and padding in bytes. The default limits for `ArgTypeSpec.typed` are 65,536 bytes, 1,024 elements and depth 8 per interpretation. Read a nested result with `arg.processed_value.value["samples"].value[0]` after checking its kind.
- [Split and floating-point locations](abi.md) explains how to use a prototype, `ConventionBuilder.reg_pair`, `split` or `floating=True`. An interpretation alone cannot move an argument to XMM0. Support covers finite scalar binary32 and binary64 values and contiguous fragments up to 16 bytes. Entry tracking and interprocedural summaries exclude split and floating-point locations.

### Decide which evidence to use

Set `engine_mode` on `ParamExtractor`, or override it for one `extract_call`, `extract_calls`, `start_batch` or `extract_batch` operation. The default `raw` uses instructions alone. The `fallback` mode (§3.9) fills unresolved positions and marks substitutions as `hexrays_fallback`. The older `use_hexrays_fallback=True` constructor option selects that mode. Combining it with a different constructor mode raises `ValueError`.

The `compare` mode requests all positions from Hex-Rays once per call site. Inspect `arg.comparison.raw` and `arg.comparison.hexrays` even with tracing off. Both precede post-processing. Comparison unwraps memory reads, keeps their addresses in the evidence, permits equal integer and pointer literals, and distinguishes positive from negative floating zero. An unavailable decompiler leaves its side unknown. Substitutions must fit the declared width and floating-point type.

| `arg.comparison.status` | Selected `raw_value` | `source` |
|---|---|---|
| `agreement` | Both results match. Keep the instruction result. | `raw` |
| `raw_only` | Only instructions produced a known result. | `raw` |
| `hexrays_only` | Only the decompiler produced a known result. | `hexrays` |
| `conflict` | Both are known and disagree. Return `Unknown(ENGINE_CONFLICT)` and skip interpretation. | `conflict` |
| `unresolved` | Both are unknown. Keep the instruction diagnostic. | `raw` |

A conflicting length cannot drive a buffer read. Agreement still depends on the prototype and the two engines' assumptions. A detected edit during extraction invalidates the comparison. Check for `ANALYSIS_CHANGED` and rerun on a stable IDB. An argument can have `comparison=None` outside compare mode or after a failed extraction.

For a report, use `report.filter_conflicts(index=0)`, `report.filter(comparison="agreement")` or `report.statistics().comparisons`. Diff and deduplication retain differences in either source. JSON adds an optional `comparison` object and uses `kind` and `items` for aggregate data. CSV appends `comparison`, `instruction_value` and `hexrays_value`. HTML includes both results and status counts.

In the IDA call, function or batch dialog, choose **Engine mode** and enter **Argument types** such as `0:buffer@1, 1:u32, 2:f64, 3:utf8, 4:named=Item` for a five-argument call. Signed and unsigned widths range from 8 to 128 bits in powers of two. Float choices are `f32` and `f64`. String choices include `utf8`, `utf16` and `utf32`. Open **Evidence and alternatives** for both values or use **Filter calls… → Engine comparison**.

### Measure accuracy

From the checkout run `python -m benchmarks.accuracy --json > baseline.json`. After a change run `python -m benchmarks.accuracy --baseline baseline.json --fail-on-regression`. Use `--suite compiled` with IDA to compare compiler configurations. The [evaluation guide](../benchmarks/README.md) defines the denominators and how to read missing builds, incorrect constants, unknowns, symbolic values and candidate coverage. These fixtures score raw integer arguments only.

## 3.18 Evidence and analysis policies

For an x86 fastcall function with two inputs, substitute its entry address in this example. The report stays usable after the extractor closes. The JSON file includes every observed call.

```python
from idanalysister import FASTCALL, EvidenceLevel, ParamExtractor

with ParamExtractor(analysis_mode="exploratory", engine_mode="compare") as ex:
    report = ex.extract_calls(0x402000, convention=FASTCALL, num_args=2)

print(report.statistics().evidence_levels)
for site in report.filter(evidence_level=EvidenceLevel.MULTIPLE).call_sites:
    for arg in site.arguments:
        if arg.evidence_level is EvidenceLevel.MULTIPLE:
            print(hex(site.call_ea), arg.index, arg.comparison, arg.candidates)
report.export_json("review.json")
```

### Choosing a policy

Set `analysis_mode` at construction with an `AnalysisMode` member or its lowercase string. The policy applies to single calls, caller lists and batches. Forward tracking, summaries and origin queries retain their own completeness rules.

| Mode | Behavior |
|---|---|
| `balanced` | The 0.6 default. Pass `trace=True` to collect evidence and alternatives. An untraced concrete result receives `PARTIAL`. |
| `exploratory` | Collect traces and bounded candidates automatically, even when `trace` is omitted. Candidates do not replace the primary value. |
| `strict` | Automatically collect traces. Withhold known inputs that lack a complete, untruncated trace with one candidate and no recorded assumptions. Check the interpretation again after processing. |

An answer withheld by strict mode carries `UnknownReason.UNVERIFIED_EVIDENCE`. The trace retains candidates for review. If only the interpretation needs an assumption, the raw input remains available. For example, a known pointer can survive while a string obtained by reading static bytes is withheld. A withheld count cannot drive a sibling buffer read. A conflict takes precedence and remains `ENGINE_CONFLICT`.

`engine_mode` selects engines independently (§3.17). When only Hex-Rays supplies a value, `decompiler_only` records that dependency. Other assumptions include an undecoded reference, inferred calling convention, incomplete alias information, snapshot reads and custom locators or processors. Codes are available as `arg.assumptions`. An interpretation can inherit assumptions from its raw length argument.

### Reading the levels

| EvidenceLevel | Interpretation |
|---|---|
| `MULTIPLE` | The engines conflict or more than one candidate was recovered. Examine both sources and the paths. |
| `SYMBOLIC` | The answer describes a relationship or a mutated region. |
| `ASSUMPTION_BASED` | A result uses recorded assumptions or a decompiler-only value. Strict mode may already have withheld it. |
| `PARTIAL` | Coverage is incomplete, tracing was off, or the raw data or some candidates remain after an unsuccessful interpretation. |
| `UNKNOWN` | No supported answer or candidate is available. Check the diagnostic. |
| `PROVEN` | A concrete answer has complete, unique, untruncated instruction evidence and no recorded assumptions within this model. |

Even `PROVEN` depends on the supplied convention, the code and control flow visible in the database, and the implemented instruction semantics. The levels do not estimate statistical confidence. Use `arg.is_known` for the availability of a processed value. Evidence levels describe the full argument even when a report query selects raw values.

Use `report.filter(func_ea=0x402000, arg_index=0, evidence_level="PARTIAL")` to select matching calls and `report.statistics().evidence_levels` to count individual arguments. JSON and CSV include `evidence_level`. HTML shows the levels alongside the source. In the [native UI](ui.md), choose **Review arguments** to inspect non-proven answers and **Show call overview** to compare sites.

See [runtime checks and API compatibility](compatibility.md), [session-local extensions](extensions.md) and [reproducing the evaluation](../benchmarks/README.md).

## 3.19 From discovery to handoff

In an x86-64 System V database substitute the entries of a caller, a receiver and a helper. This example assumes both callees accept two eight-byte integers and return an eight-byte scalar. Choose a private working directory before saving.

```python
from idanalysister import FunctionSpec, ParamExtractor, ReturnPolicy, ReviewSession, SYSV_X64

caller = 0x401000
target = 0x402000
helper = 0x403000
signature = FunctionSpec(SYSV_X64, 2, 8)
policy = ReturnPolicy({helper: signature}, max_depth=3, max_paths=32)
book = ReviewSession("sample-r1", architecture="x86_64")
with ParamExtractor(return_policy=policy) as ex:
    outgoing = ex.discover_calls(caller, signatures={target: signature}, analyze=True)
    print(outgoing.target_count, outgoing.unresolved_count)
    report = ex.extract_calls(target, SYSV_X64, 2, trace=True)
    book.record(report)
    for site in report.call_sites:
        first = site.argument(0)
        if first and first.return_trace:
            print(first.return_trace.original, first.return_trace.steps)
        if first and len(first.candidates) > 1:
            paths = ex.extract_paths(site.call_ea, target, SYSV_X64, 2)
            print(paths.complete, [item.values for item in paths.combinations])
book.save("review-local.json")
```

1. [Discover outgoing calls](discovery.md) and inspect gaps, target origins and per-target contracts. `extract_calls` separately enumerates known incoming references. Completeness for one scope does not imply completeness for the other.
2. Check [return bindings](returns.md), the original expression and stopping reason. [Object replay](memory.md) attributes bytes when interpreting a pointer. Use [common paths](paths.md) to determine which alternatives can occur together.
3. Record decisions with [evidence comparison and redacted previews](review.md). The [native plugin](ui.md) can save the current view, restore a parent report and select matching calls. Keep the unredacted history private.
4. For large queries see [resumable batches and build matching](builds.md). Verify module and image identities before accepting a match. Use separate denominators for arguments, combinations and discovery in the [benchmarks](../benchmarks/README.md).
5. For [little-endian AArch64](aarch64.md), use `AAPCS64` and verify widths and prototypes. Before porting scripts consult [migration and parallel validation](migration.md) and the [compatibility matrix](compatibility.md).

---

## 4. Module-by-module reference

Most users only ever need `api`, `conventions`, `typespec`, `postproc`,
and `config`. The rest (`core`, `locators`, `adapters`) matter when you're
extending the framework or debugging its behavior.

### `api` — what you call

- **`api.comparison`** exposes `EngineComparison` and `ComparisonStatus` through the package root. See §3.17 for selection and reporting.

- **`api.facade.ParamExtractor`** — construct one per analysis session.
  Use `extract_call`, `extract_calls`, `extract_batch`, `start_batch`, `entry_layout`, `track_argument`
  or `resolve_argument_at`. Public
  attributes include the active `registry` and `port`.
- **`api.batch`**, **`api.analysis`** and **`api.exports`** provide batch jobs, report queries and file exports (§3.14). The optional **`ui`** package hosts the native plugin (§3.15).
- **`interproc`** provides the signatures and relations in §3.16. Use `ParamExtractor.summarize_function`, `trace_origin` and `trace_return`. Import `FunctionSpec`, `FunctionSummary`, `CallRelation`, `ValueRelation`, `Transform`, `OriginResult`, `OriginPath` and `OriginStep` from the package root.
- **`core.tracking`** records `TrackedLocation` and `ArgumentAccess` events
  for the public `ArgumentTrackingResult` in §3.13.
- **`core.evidence`** provides `EvidenceStep`, `Candidate` and the frozen
  `ArgumentTrace`. See §3.12 for the result properties and JSON schema.
- **`api.results`** — `CallSiteResult` (one call site: `.call_ea`,
  `.func_ea`, `.arguments`, `.argument(index)`), `ArgumentResult` (one
  argument: `.index`, `.raw_value`, `.processed_value`, `.label`,
  `.source`, `.is_known`), `ExtractionReport` (`.func_ea`, `.call_sites`,
  `.call_count`).

### `core` — the analysis engine (no `ida_*` imports anywhere)

- **`core.values`** — the value vocabulary (§2).
- **`core.diagnostics`** — `UnknownReason` (§3.11).
- **`core.insn_model`** — `Instruction`/`Operand`, the normalized view of
  a decoded instruction every `Locator` works with.
- **`core.insn_cache`** — `InstructionCache`, an LRU cache over decoding
  and cross-reference lookups.
- **`core.cfg_model`** — `CfgModel`/`build_cfg`, a queryable
  control-flow-graph wrapper.
- **`core.engine_backward`** — `BackwardResolver`, the engine behind 3.1.
  You'd touch this directly only for advanced use (e.g. calling
  `resolve_register`/`resolve_memory`/`resolve_at_instruction`/
  `collect_push_sequence` yourself instead of going through
  `ParamExtractor`).
- **`core.stack_positions`** — `StackPositions`, where each register points
  into the stack at every point of a function.
- **`core.frame_model`** — `FrameModel`, one function's stack frame: which
  cell a stack operand names, and which locals a callee can reach.
- **`core.bitslice`** — taking part of a value (`al` out of `eax`) and
  sign-extending it.
- **`core.engine_forward`** — `ForwardSymbolicEngine`, the engine behind
  3.3 (see §3.6).
- **`core.merge`** — `join`/`join_all`, the control-flow-merge rule.
- **`core.state`** — `AbstractState`, the forward engine's per-location
  value snapshot.

### `locators` — the extension mechanism

- **`locators.base`** — `Locator` (the interface), `LocatorRegistry`,
  `ResolutionContext` (what `extract()` receives), `default_registry()`
  (builds a registry with every built-in locator).
- **`locators.register_locators`** — `mov reg,reg`/`mov reg,imm`/
  `lea reg,[global]`/`xchg`/`cmov`.
- **`locators.arithmetic_locators`** — `lea reg,[base+disp]`/
  `add`,`sub reg,imm` (constant folding, both backward and forward) and
  zeroing with `xor`/`sub reg,reg`.
- **`locators.memory_locators`** — `mov reg,[mem]` in every addressing
  shape that names one static cell (global, `[reg+off]`). Indexed
  (`[base+index*scale]`) and `fs:`/`gs:`-relative operands resolve to
  `Unknown(UNSUPPORTED_OPERAND_SHAPE)`: the first names a whole family of
  addresses, the second an offset into a segment whose base the database
  does not know.
- **`locators.immediate_locators`** — `mov [mem],imm`.
- **`locators.stack_locators`** — `push` (any operand shape),
  `mov [mem],reg`.
- **`locators.call_return_locators`** — a prior call's return register
  used as an argument.
- **`locators.extension_points`** — the worked example for §3.7.

### `conventions` — where an argument lives

- **`conventions.base`** — `ArgSlot`, `SlotKind`, `CallingConvention`
  (the interface).
- **`conventions.templates`** — `CDECL`, `STDCALL`, `FASTCALL`,
  `THISCALL`, `MS_X64`, `SYSV_X64`, `by_name(name)`.
- **`conventions.inference`** — `infer(func_ea, port)`,
  `PrototypeConvention`.
- **`conventions.custom_builder`** — `ConventionBuilder` (§3.3).

### `postproc` / `typespec` — turning a value into what you actually want

- **`postproc.base`** — `PostProcessor` (the interface),
  `PostProcessorChain`.
- **`postproc.builtins`** — `CStringDeref`, `WideStringDeref`,
  `HexFormat`, `IntCast`, `StructFieldDeref`.
- **`postproc.registry`** — `register_postprocessor(name, factory)`,
  `create(name, **kwargs)` (§3.5, §3.8).
- **`typespec.argtype`** — `ArgTypeSpec` (§3.4).

### `config` — declarative configuration

- **`config.schema`** — `build_from_config(config: dict)` (§3.8).

### `adapters` — the IDA boundary (touch this only when extending IDA support itself)

- **`adapters.ida_port.IdaPort`** — the interface every layer above is
  written against.
- **`adapters.ida_port_impl.IdaPortImpl`** — the real implementation; this
  is what `ParamExtractor()` builds by default inside IDA.
- **`adapters.fake_port.FakeIdaPort`** — an in-memory implementation for
  tests (§5) — build instructions/memory/functions by hand, no IDA needed.
- **`adapters.ida_operand_decode`**, **`adapters.x86_implicit`** — pure
  helpers for what IDA's operands leave out: the real base and index of a
  SIB byte, and what an instruction changes without naming it.
- **`adapters.hexrays_backend`** — `HexraysBackend`, `available()` (§3.9).

---

## 5. Testing your own extensions

A custom `Locator`, `CallingConvention`, or `PostProcessor` is plain
Python and can be unit-tested without IDA using
`adapters.fake_port.FakeIdaPort`:

```python
from idanalysister.adapters.fake_port import FakeIdaPort
from idanalysister.core.insn_model import Instruction, Operand, OperandKind
from idanalysister.core.ida_types import BasicBlockInfo
from idanalysister import ParamExtractor

port = FakeIdaPort(pointer_size=4)
port.add_instruction(
    Instruction(
        ea=0x401000, mnem="my_mnemonic", itype=1, size=3,
        operands=(Operand(kind=OperandKind.REG, number=0, reg=0, dtype_size=4),),
        operand_written=(True,),
        operand_read=(False,),   # CF_USE bits: set for a read-modify-write operand
    )
)
port.set_function(0x401000, 0x401100, blocks=(BasicBlockInfo(0x401000, 0x401100, (), ()),))

extractor = ParamExtractor(port=port)
extractor.registry.register(MyLocator())
# ... call extractor.extract_calls / resolve_argument_at and assert on the result
```

See `tests/unit/conftest.py` for small helper builders (`reg`, `imm`,
`mem_direct`, `mem_displ`, `insn`) that make constructing test fixtures
less verbose, and `tests/unit/locators/test_extension_points.py` for a
complete before/after example (a locator unregistered vs. registered).

## 6. Troubleshooting / FAQ

**"`ConventionError: num_args must be specified...`"** — you passed a
template-based convention (or none, and IDA has no recognized prototype)
without `num_args`. Supply it explicitly.

**"`ConventionError: no recognized prototype...`"** — a 64-bit raw binary
does not say whether it follows the Microsoft or the System V convention.
Pass `convention=MS_X64` or `convention=SYSV_X64`.

**Every argument comes back `Unknown(NO_DEFINITION_FOUND)`** — double
check `func_ea` is actually the function whose *call sites* you want
analyzed (not the caller), and that `convention`/`num_args` match reality;
a wrong register/offset for a slot will walk back through unrelated code
forever and find nothing.

**A value shows `from_memory=0x...`** — it was computed from what the file
contains at that address. If the program changes that variable before the
call, the argument is different. A `MemoryRef` means the same.

**"`WrongThreadError: IDA can only be used from its main thread`"** — wrap
the call in `ida_kernwin.execute_sync(...)`.

**I'm not inside IDA and want to experiment** — everything except
`ParamExtractor()`'s default port construction works fine outside IDA;
pass `port=FakeIdaPort(...)` explicitly (§5).

**Can I call this from a headless/idalib script?** — yes; see
`tests/integration/conftest.py` for a complete `idapro.open_database(...)`
+ `ParamExtractor()` example.

## 7. Running the test suite

```sh
pytest tests/unit                          # no IDA installation required
pytest tests/integration -m requires_ida   # requires a local IDA Pro + idalib install
```
