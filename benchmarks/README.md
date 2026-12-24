[中文](README.zh-CN.md)

# Evaluating call-site extraction

Use Python 3.13+ from the checkout root. The commands import this checkout's
`src` and the benchmark modules live outside the wheel. The default suites run
offline with `FakeIdaPort`.

## Version 3.0.0

We measured the following self-built C cases on Windows x64, Python 3.13.9 and IDA 9.4. Each row covers four source cases across 18 combinations of GCC, Clang, MSVC, x86, x64 and optimization profile. The first two rows analyze identical sources with different settings. The 90 runs cover 72 distinct source/build pairs. Keep the denominators separate.

| Recorded suite | Correct single answer | Exact alternative sets | All positions exact | Branch calls with exact tuples |
|---|---:|---:|---:|---:|
| [Default](baselines/v3/compiled.json) | 188/198 | 18/18 | 62/72 | 18/18 |
| [Helper declarations and return substitution](baselines/v3/returns.json) | 198/198 | 18/18 | 72/72 | 18/18 |
| [Earlier holdout](baselines/v3/holdout.json) | 162/162 | 54/54 | 72/72 | 36/36 |
| [Repeated condition](baselines/v3/layout.json) | 162/162 | 54/54 | 72/72 | 36/36 |
| [New validation source](baselines/v3/warehouse.json) | 160/162 | 54/54 | 70/72 | 36/36 |

All five rows had zero incorrect concrete answers, unexpected integer candidates and unexpected tuples. The raw defaults retain ten symbolic inputs. With explicit helper declarations, `pass_call` on GCC x64 with frame pointers recovers the other arguments across a constant leaf. The MSVC `select_format` cases now recover both candidates. During development, `grid` in [layout.c](layout.c) exposed twelve extra tuples from repeated tests on the same stack input. This source is now a regression fixture. The separate [warehouse.c](warehouse.c) validation still has two unknown second arguments in `cartons` on MSVC debug builds, one per bitness. These outcomes remain in the denominator.

Each row has 36, 36, 72, 72 or 72 unverified paths respectively. Exact agreement with the expected tuples does not imply proven runtime feasibility. The sources are small. No general accuracy claim follows from this matrix.

```sh
python -m benchmarks.accuracy --suite layout --baseline benchmarks/baselines/v3/layout.json --fail-on-regression --fail-on-false-concrete --fail-on-extra-candidate
python -m benchmarks.accuracy --suite warehouse --baseline benchmarks/baselines/v3/warehouse.json --fail-on-regression --fail-on-false-concrete --fail-on-extra-candidate
python -m benchmarks.build_review
python -m benchmarks.automation
python -m pytest -q tests/unit/test_v3_measurements.py
```

For the other three rows change both suite name and file stem. Use the matching toolchain versions in the JSON files. Unit tests independently recount each saved observation without IDA. The compiled matching experiment uses two Clang 19.1.7 x86 objects from [build_review.c](build_review.c). The matcher offered 25 candidate pairs, including all four true pairs and 21 wrong ones, with zero automatic pairings. A reviewer simulated from independent caller identities confirmed four matches, marked one addition and one removal and verified undo. Similar code can make the candidate list expensive to review. See [checkpoint costs](../document/automation-v3.md) and the [unmeasured human study](../document/review_study.md).

## Version 2.0.0 results

### Integer arguments and correlated branches

Each run used Windows x64, CPython 3.13.9, IDA 9.4, GCC 13.4.0, Clang 19.1.7 and MSVC 19.52.37032. All 18 compiler, bitness and optimization combinations completed for each suite. The 72 calls in each row repeat four source cases. The first three rows share [callers.c](callers.c). All variants of [holdout.c](holdout.c) form a separate family. Do not combine them into an estimate of accuracy on arbitrary databases.

| Reference | Unique correct | Multiple complete | All positions exact | Branch calls with exact tuples | Tuples covered |
|---|---:|---:|---:|---:|---:|
| [1.0 frozen](baselines/compiled.json) | 179/198 | 8/18 | 46/72 | unavailable | unavailable |
| [2.0 default](baselines/v2/compiled.json) | 186/198 | 18/18 | 62/72 | 18/18 | 36/36 |
| [2.0 with helper signatures](baselines/v2/returns.json) | 196/198 | 18/18 | 71/72 | 18/18 | 36/36 |
| [2.0 independent source](baselines/v2/holdout.json) | 162/162 | 50/54 | 68/72 | 32/36 | 64/72 |

- `analyst.unique_recovered` counts correct definite answers for single-answer arguments. `multiple_exact` requires every legitimate alternative and no extras. `calls_exact` requires exact candidate sets at every argument position. `calls_observed` was 72/72 for every row and only covers known transfers in this fixture.
- `joint_paths` measures actual combinations from `extract_paths` against the source-level tuple sets. Truncated or unresolved results cannot be exact. In the three 2.0 runs, 36, 36 and 64 paths respectively still had unverified feasibility. Exact agreement with these fixtures does not prove general path feasibility. No 2.0 run returned an incorrect definite integer, unexpected integer candidate or extra tuple.
- The default run recovered all 17 formerly unsupported observations. The ten symbolic first arguments of `pass_call` remained symbolic until `--suite returns` enabled scalar substitution with the helper signatures. All ten then yielded 13. Two other positions still lacked a definition on GCC x64 `frame`. Four MSVC `frame` and `release` observations of `select_format` stayed incomplete on the held-out source. Their missing alternatives remain in the denominators.

Reproduce the runs in separate processes with the toolchain described below. A changed toolchain requires a separate reference. `--fail-on-extra-candidate` rejects any additional integer candidate or joint tuple even without a baseline. `--fail-on-regression` also checks previously observed branch tuples and completeness when present in the reference.

```sh
python -m benchmarks.accuracy --suite compiled --baseline benchmarks/baselines/v2/compiled.json --fail-on-regression --fail-on-false-concrete --fail-on-extra-candidate
python -m benchmarks.accuracy --suite returns --baseline benchmarks/baselines/v2/returns.json --fail-on-regression --fail-on-false-concrete --fail-on-extra-candidate
python -m benchmarks.accuracy --suite holdout --baseline benchmarks/baselines/v2/holdout.json --fail-on-regression --fail-on-false-concrete --fail-on-extra-candidate
```

### Independent offline checks

```sh
python -m pytest -q tests/unit/test_v2_baselines.py tests/unit/test_joint_scoring.py
python -m benchmarks.interpretation --fail-on-regression --fail-on-false-concrete
python -m benchmarks.discovery
python -m benchmarks.matching
python -m benchmarks.scale --sites 32
```

- [Memory interpretation](../document/interpretation_metrics.md) scores addresses, complete byte ranges and typed results separately. In 14 cases the three layers recovered 13/13, 8/8 and 6/6 known answers. They retained all 1, 6 and 8 expected unknowns.
- [Discovery](../document/discovery_metrics.md) found 11/11 reference sites and 9/12 target edges with zero extra edges. Four sites remained partly or fully unresolved.
- [Build matching](../document/matching.md) matched all four rebased calls automatically. Across changed binaries the 16 suggestions included 13 of 14 true pairs and three incorrect suggestions. They require confirmation.
- [Paired review study](../document/review_study.md) records first evidence, completion time, repeated operations and review errors. There are no human timing results in this release.

### Generated batches with idalib

```sh
python -m benchmarks.scale --sites 1000 --native --hexrays
python -m benchmarks.scale --sites 10000 --native --hexrays
```

The [six trials](baselines/v2/scale.json) used the Windows environment above on an Intel Core Ultra 9 285K, NASM 2.16.03 and LLD 22.1.2. Each trial ran in a new process on a temporary x64 ELF with one integer argument and up to 32 calls per sender. Setup declared the known `marker` prototype in the disposable database. Median database opening, analysis and prototype setup were 950.85 and 1,209.02 ms for 1,000 and 10,000 calls respectively, excluded from batch time.

Cold starts a new extractor per profile. Warm repeats the query on that extractor. Both share the opened database. Internal decompiler and OS caches may persist. `compare` includes Hex-Rays and reported agreement at every site. Totals include reference enumeration and show the median and range of three runs in milliseconds. Paired columns show medians for cold / warm.

| Sites | Profile | Cold ms (range) | Warm ms (range) | Step P95 ms | Python peak MiB | Cancel ms |
|---:|---|---:|---:|---:|---:|---:|
| 1,000 | raw | 72.22 (69.82–74.77) | 18.92 (18.62–19.03) | 0.104 / 0.021 | 2.03 / 0.43 | 0.010 / 0.005 |
| 1,000 | raw + trace | 85.49 (82.43–86.08) | 33.21 (33.03–33.97) | 0.121 / 0.041 | 3.19 / 1.63 | 0.009 / 0.006 |
| 1,000 | compare + trace | 332.29 (329.44–334.40) | 136.99 (134.86–137.12) | 0.296 / 0.178 | 3.97 / 2.21 | 0.009 / 0.009 |
| 10,000 | raw | 697.84 (693.83–710.33) | 188.68 (187.60–196.06) | 0.102 / 0.021 | 20.51 / 4.24 | 0.044 / 0.024 |
| 10,000 | raw + trace | 870.90 (855.70–878.25) | 342.99 (340.42–344.40) | 0.124 / 0.042 | 34.17 / 17.80 | 0.033 / 0.025 |
| 10,000 | compare + trace | 3,362.11 (3,348.05–3,455.81) | 1,445.86 (1,380.29–1,529.04) | 0.291 / 0.203 | 37.80 / 21.16 | 0.035 / 0.029 |

Peak counts additional Python allocations in a separate `tracemalloc` run and excludes IDA’s native allocations. Cancellation measures the time from requesting cancellation between steps to obtaining a partial report. Long steps can delay this opportunity. The maximum individual step across all measurements took 35.91 ms. Desktop event dispatch was outside this test.

All six traced raw batches resumed after cancellation halfway through and matched a fresh complete extraction. At 1,000 / 10,000 sites they reused 500 / 5,000 results. Median save times were 14.39 / 154.83 ms and median resume times were 115.95 / 933.61 ms including loading and validation. The recovery test establishes correctness. It does not promise a speedup for small, inexpensive calls.

### Small queries and the offline reference

The [native single-site run](baselines/v2/ida_latency.json) used 200 queries per profile in the same Windows environment. P95 times for cold, cold with trace, warm and warm with trace were 0.5313, 0.5543, 0.0824 and 0.1102 ms on the x86 fixture, and 0.7057, 0.8053, 0.1666 and 0.2181 ms on x64.

The [offline run](baselines/v2/performance.json) used 500 queries per row and batches of 32 against the [1.0 reference](baselines/performance.json). All 12 rows met the 20% relative and 100 ms absolute limits in the final run. The largest increase was 5.33%. The second of two earlier runs exceeded the relative limit for both traced branch profiles.

The [paired measurements](baselines/v2/paired.json) retain those two earlier P95 readings in order, then five pairs before and five after the batch and raw-query optimizations. Each pair ran 1.0 and the working tree in separate processes on the same machine, alternating which version ran first. All five final 2.0 runs met the historical limits. Against the concurrent 1.0 measurements, a single cold query without tracing had a median P95 of 35.5 versus 28.0 µs (+26.8%). Two of five pairs exceeded 20% on this row. Median P50 was 25.9 versus 25.6 µs. System load affects the tail. Repeat the measurements on your workload.

```sh
python -m benchmarks.ida_latency --iterations 200 --max-p95-ms 100 --json
python -m benchmarks.run --iterations 500 --batch-size 32 --baseline benchmarks/baselines/performance.json --max-slowdown-pct 20 --fail-on-regression --max-p95-ms 100
```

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
`benchmarks/callers.c` or `benchmarks/holdout.c` to a temporary object, opens a private database in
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
