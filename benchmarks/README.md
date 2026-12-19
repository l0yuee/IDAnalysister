[中文](README.zh-CN.md)

# Evaluating call-site extraction

Use Python 3.13+ from the checkout root. The commands import this checkout's
`src` and the benchmark modules live outside the wheel. The default suites run
offline with `FakeIdaPort`.

## Version 1.0.0 reference measurements

Run the two portable checks after changing the analysis engine. Each command
checks individual results against a versioned reference, including old candidates
lost and unexpected candidates added. Preserve the captured files when testing
a change. Refresh them only after reviewing the individual differences.

```sh
python -m benchmarks.accuracy --baseline benchmarks/baselines/synthetic.json --fail-on-regression --fail-on-false-concrete
python -m benchmarks.accuracy --suite extended --baseline benchmarks/baselines/extended.json --fail-on-regression --fail-on-false-concrete
```

| Reference | Arguments | Correct constants | Incorrect constants | Unknown | Symbolic | Missing | Expected candidates covered |
|---|---:|---:|---:|---:|---:|---:|---:|
| [Original synthetic cases](baselines/synthetic.json) | 11 | 10 | 0 | 1 | 0 | 0 | 12/12 |
| [Extended synthetic cases](baselines/extended.json) | 13 | 12 | 0 | 1 | 0 | 0 | 14/14 |
| [Compiler matrix](baselines/compiled.json) | 216 | 179 | 0 | 27 | 10 | 0 | 195/234 |

The Windows x64 capture used CPython 3.13.9. The compiled run used IDA 9.4,
GCC 13.4.0, Clang 19.1.7 and MSVC 19.52.37032. All 18 configurations
completed. The measured precision was 179/179 and resolution was 179/216
(82.87%). This small corpus exercises raw integer extraction. It cannot
estimate accuracy on arbitrary databases, floating-point results or decoded
structures. Both synthetic suites deliberately include an ambiguous argument
with two valid candidates. Returning a single constant there would be wrong.

## Accuracy and regression checks

```sh
python -m benchmarks.accuracy
python -m benchmarks.accuracy --json > baseline.json
python -m benchmarks.accuracy --baseline baseline.json --fail-on-regression
```

Save the baseline as UTF-8. Rerun the last command after a code change,
keeping the same suite, build selections and toolchain. Use a separate
filename for the new output. The baseline is read as data. It cannot choose
a compiler, source file or database.

Each sample represents one raw integer argument of one static call. Tests
use `extract_calls(..., trace=True)` and independent expected value sets.
The offline suite includes x86 cdecl pushes, Microsoft x64 register and
stack arguments, a System V x64 tail jump, wraparound, sign extension,
memory reads and a diamond with two possible values. `--suite extended` keeps
the original sample IDs and denominators separate. It covers writes to register
aliases, POP with an SP-relative destination, a wide stack value, mixed
fragments, register pairs, a stack tail call, integer moves through XMM
registers and a branch with correlated register halves.

| JSON metric | Calculation |
|---|---|
| `precision` | Correct concrete answers / all concrete answers |
| `resolution_rate` | Concrete answers, including incorrect ones / all expected samples |
| `false_concrete_rate` | Incorrect concrete answers / all expected samples |
| `unknown_rate` | Explicit unknowns plus missing samples / all expected samples |
| `candidate_coverage` | Distinct expected alternatives present in the trace candidates / total expected alternatives, counted per argument |
| `regression_count` | Number of distinct sample keys that regressed relative to the baseline |

An answer is correct only if the oracle permits one integer and the raw
answer equals it. Choosing 29 from `{29, 31}` as a certain value is a false
concrete. Reporting both as candidates of an unknown value covers two
alternatives. A resolved `MemoryRef` is scored using its contents. Symbolic
answers have their own count. No post-processed value is scored. These
metrics describe this corpus only and provide no confidence score for a
particular result.

JSON schema v1 reports numeric ratios between 0 and 1. Empty denominators
and a missing baseline for the regression count produce `null` (`n/a` in
the table). The `samples` list preserves stable keys, status, raw integer,
expected alternatives, observed candidates and any unknown reason. Integers
in sample records use hexadecimal strings for lossless interchange.

The `regressions` list identifies removed or newly missing samples, new false
concretes, lost correct answers, lost expected candidates and newly introduced
unexpected candidates. A symbolic relation that becomes unknown is flagged as
`lost_symbolic` even when it had no integer candidates. A missing observation
is flagged as `missing`. Several causes on one key count once. Check
`unexpected_candidates` even at full candidate coverage. An extra candidate
may combine halves from mutually exclusive branches. The fixed suites reject
a baseline missing any current key or changing its expected values. Duplicate
JSON keys and non-finite numbers are invalid.

The CLI returns 1 for a detected regression with `--fail-on-regression` or
for any incorrect constant with `--fail-on-false-concrete`. The latter also
works without a baseline. A triggered gate takes precedence over missing data.
Invalid options, incompatible baselines, missing samples and unavailable
builds return 2. A complete run without a triggered gate returns 0.

### Optional compiler matrix

```sh
python -m benchmarks.accuracy --suite compiled --compiler gcc --bits 64 --profile release --json
python -m benchmarks.accuracy --suite compiled --compiler msvc
python -m benchmarks.accuracy --suite compiled
python -m benchmarks.accuracy --suite compiled --json > matrix.json
python -m benchmarks.accuracy --suite compiled --baseline matrix.json --fail-on-regression --fail-on-false-concrete
```

Configure a local IDA Pro installation with `idapro`/idalib and put the
compilers on `PATH`. For MSVC use a Visual Studio developer prompt with
`cl.exe`. Windows GCC probes the corresponding MinGW cross-compiler first.
Run in a separate Python process. Each configuration compiles the bundled
`benchmarks/callers.c` to a temporary object, opens a private database in
headless IDA, measures 12 argument positions and discards the database.
The program is never linked or executed.

| Option | Choices |
|---|---|
| `--compiler` | `gcc`, `clang`, `msvc` |
| `--bits` | `32` (x86 cdecl), `64` (Microsoft or System V x64) |
| `--profile` | `debug` disables optimization, `frame` optimizes while requesting frame pointers and disabling inlining where available, `release` enables normal optimization |

Each selector defaults to `all`. The matrix uses three unsigned 32-bit
parameters, including on x64. The source exercises direct constants, local
arithmetic, a helper eligible for inlining, conditional values and possible
tail calls. The compiler decides the final code shape. In particular MSVC
x64 does not offer the x86 `/Oy` switch. The JSON `configurations` array
records compiler versions when available, requested flags, build status
and results by profile. A compiled baseline must match the operating system,
normalized C source fingerprint, selected configurations and flags. For builds
measured on both sides the compiler and IDA versions must be known and equal.
An unmeasured configuration can only contain missing observations.
Capture a fresh baseline after a toolchain change or when upgrading from a
report without those fields. The checked-in matrix is a reference for its
specific environment. Compiler flags, executable paths and input data always
come from the checkout and local environment.

Unrecognized or ambiguous caller sites count as missing. A missing compiler,
failed build, unavailable IDA or unsupported object cannot silently reduce
the denominator. Such a configuration contributes 12 missing samples to
the overall rates. Restrict the selectors to locally supported configurations
for an engine-only comparison.

For example, if only MSVC and GCC are on `PATH`, a complete matrix request
can measure 12 configurations (144 argument positions). It also retains
six `no_compiler` entries for Clang (72 missing positions). In this case
the CLI writes the JSON report and exits with status 2. The top-level totals
include all requested configurations. `measured.counts` and `measured.metrics`
cover only measured builds, including any calls missing within those builds.
Regression checks always use the full request.

### Scoring another fixed corpus

From a checkout with the local package on the Python path, supply an
exhaustive oracle and a mapping of actual `ArgumentResult` objects.
The argument IDs should remain stable across builds.

```python
from benchmarks.scoring import evaluate
from idanalysister import ArgumentResult, Concrete

expected = {"caller/0": (17,), "caller/1": (29, 31)}
value = Concrete(17)
observed = {"caller/0": ArgumentResult(0, value, value)}
report = evaluate(expected, observed)
print(report["counts"], report["metrics"])
```

Unrecognized keys, non-integer or duplicate alternatives, and empty answer
sets are errors. An omitted observation stays in the denominator.

## Native IDA latency

With the dev dependencies, idalib, NASM and ld or ld.lld available, run this command from the checkout in a separate process. It opens only temporary databases built from the bundled assembly. No sample path is accepted.

```sh
python -m benchmarks.ida_latency --iterations 200 --max-p95-ms 100 --json
```

The [native capture](baselines/ida_latency.json) used Windows x64, Python 3.13.9 and IDA 9.4. The figures below are the nearest-rank P95 in milliseconds across 200 timed single-call queries per cell.

| Case | Cold | Cold with trace | Warm | Warm with trace |
|---|---:|---:|---:|---:|
| x86 stack argument after a low-byte write | 0.9706 | 0.9218 | 0.1053 | 0.1475 |
| x64 two XMM values and one integer | 0.7755 | 0.8510 | 0.1978 | 0.2818 |

Cold runs use a fresh extractor per query. Warm runs reuse one extractor. The native library stays loaded. Each cell discards one warm-up, checks every answer and times only `extract_call`. Assembly, database opening, auto-analysis, session construction and verification are outside the timer. Hex-Rays and GUI latency are excluded. These two small cases cannot bound arbitrary functions.

Exit 0 means every row met the P95 limit. Exit 1 means at least one row exceeded it. Exit 2 indicates invalid settings, an unavailable fixture or failed answer verification.

## Performance

```sh
python -m benchmarks.run
python -m benchmarks.run --iterations 500 --batch-size 32 --json > perf.json
python -m benchmarks.run --iterations 500 --batch-size 32 --baseline perf.json --max-slowdown-pct 20 --fail-on-regression --max-p95-ms 100
```

Each row measures 100 queries by default with a simulated Microsoft x64
caller and one argument in ECX. Each case runs with tracing enabled and
disabled. Every result is checked outside the timer.

| Case | Timed query | Expected result |
|---|---|---|
| `single` | `extract_call` after a single assignment | 1 |
| `branch` | `extract_call` after two branches merge | `Unknown(DIVERGENT_PATHS)`, candidates 1 and 2 with tracing |
| `batch` | `extract_calls` for 32 sites by default | Values from 1 through the batch size |

After one untimed warm-up, `warm` reuses the extractor and `cold` creates
a new one before each timer starts. The process stays alive. Mean and
nearest-rank P50, P95 and P99 measure **whole queries** in milliseconds.
Throughput divides total sites by total timed seconds. `decodes` and
`xrefs` count adapter calls per timed query.

A separate untimed query counts instruction cache lookups and reports the
fraction served without a decode. `peak_python_bytes` measures the peak
Python allocations tracked by `tracemalloc` during that query, including
the instrumentation. It is `null` if another profiler owns the tracer.
Native allocations and total process memory are outside this measure.

Keep machine, Python release, iteration count and batch size fixed for
comparisons. These synthetic measurements include in-memory adapter costs
and exclude IDA and Hex-Rays.

### Reading the performance check

The [versioned performance reference](baselines/performance.json) used 500
queries per row on Windows x64 and CPython 3.13.9. Each cell below is the P95
in milliseconds for one whole query, including all 32 sites for the batch.

| Case | Cold | Cold with trace | Warm | Warm with trace |
|---|---:|---:|---:|---:|
| Single | 0.0359 | 0.0501 | 0.0295 | 0.0495 |
| Branch | 0.0616 | 0.1559 | 0.0476 | 0.1440 |
| Batch | 0.9475 | 1.4238 | 0.8863 | 1.3712 |

Use a local capture from the same machine. The comparison checks the report
version, workload, adapter, OS, interpreter, architecture, runtime settings,
iteration count and batch size. Runtime settings include Python development
mode and the requested `PYTHONMALLOC` allocator when allowed by the interpreter.
The comparison requires exactly one valid row for each
combination of case, trace and cache mode. These tags cannot establish CPU
speed, system load or power settings. Reproduce a slowdown on a quiet machine
before attributing it to a code change.

Each row compares P95 with its matching baseline using the unrounded values.
`--max-slowdown-pct` defaults to 20. With `--fail-on-regression`, a larger
increase returns 1. `--max-p95-ms` applies an independent absolute limit to
every row and returns 1 on a breach, even without a baseline. Equality passes.
The JSON `comparison` object lists the per-row changes and the two counts.
Incompatible reports or options return 2. The example thresholds are
adjustable. This offline test cannot certify latency inside a live IDA session.
