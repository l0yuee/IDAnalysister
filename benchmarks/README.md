[中文](README.zh-CN.md)

# Evaluating call-site extraction

Use Python 3.13+ from the checkout root. The commands import this checkout's
`src` and the benchmark modules live outside the wheel. The default suites run
offline with `FakeIdaPort`.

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
memory reads and a diamond with two possible values.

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
concretes, previously correct answers lost and expected candidates lost.
Several causes on one key count once. A changed oracle for the same key
requires a fresh baseline. The CLI returns 1 for detected regressions when
`--fail-on-regression` is set, 2 for invalid options, invalid baselines or
unavailable builds, and 0 for a completed measurement without a triggered
gate. A regression takes precedence over incomplete builds.

### Optional compiler matrix

```sh
python -m benchmarks.accuracy --suite compiled --compiler gcc --bits 64 --profile release --json
python -m benchmarks.accuracy --suite compiled --compiler msvc
python -m benchmarks.accuracy --suite compiled
python -m benchmarks.accuracy --suite compiled --json > matrix.json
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
and results by profile. Check the reported build status and compiler flags
when comparing runs.

Unrecognized or ambiguous caller sites count as missing. A missing compiler,
failed build, unavailable IDA or unsupported object cannot silently reduce
the denominator. Such a configuration contributes 12 missing samples to
the overall rates. Restrict the selectors to locally supported configurations
for an engine-only comparison.

For example, if only MSVC and GCC are on `PATH`, a complete matrix request
can measure 12 configurations (144 argument positions). It also retains
six `no_compiler` entries for Clang (72 missing positions). In this case
the CLI writes the JSON report and exits with status 2. Compare measured
configurations by summing their individual counts before computing ratios.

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

## Performance

```sh
python -m benchmarks.run
python -m benchmarks.run --iterations 500 --batch-size 32 --json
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
