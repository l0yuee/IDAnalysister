# IDAnalysister 1.x compatibility

[简体中文](compatibility.zh-CN.md) · [User manual](user_manual.md)

## Check a session

Run this on IDA's main thread with a database open, or in standalone Python to check an offline installation. It does not open a database or attempt to load a license.

```python
from idanalysister import API_VERSION, REPORT_SCHEMA_VERSION, __version__, check_compatibility

print(__version__, API_VERSION, REPORT_SCHEMA_VERSION)
runtime = check_compatibility()
print(runtime.compatible, runtime.issues, runtime.processor, runtime.bits)
print(runtime.ui_available, runtime.hexrays_available)
```

`compatible` covers the minimum observed API surface for instruction analysis on x86 or x64. It does not validate individual function signatures, code quality, or the behavior of every SDK call. Standalone Python normally reports `ida_unavailable` and can still run the portable examples and tests. An unknown or older kernel reports `unsupported_ida`. Check the processor and bitness if the issues include `unsupported_processor` or `unsupported_bitness`. A `missing_api:` prefix identifies a required module with an unavailable entry point.

`ui_available` requires a desktop IDA session and the native chooser, form, action and timer APIs. `hexrays_available` stays `None` until you request `check_compatibility(probe_hexrays=True)` in a compatible session. That option calls the decompiler's initialization routine. Neither feature is required for instruction analysis.

## Supported interfaces

- Import public names from `idanalysister` or [`idanalysister.extensions`](extensions.md). Their `__all__` lists define the supported surface. Implementation modules and private attributes may change. In particular, avoid calling the UI's internal controllers or mutating a running job.
- `__version__` identifies the installed release. `API_VERSION` is a pair of major and minor integers. Within 1.x, existing imports, accepted argument forms and documented return meanings remain supported. New optional arguments and result attributes may appear. Inspect enum names rather than their numeric order. Consumers should handle unfamiliar diagnostics conservatively.
- `REPORT_SCHEMA_VERSION` versions serialized results independently. The JSON root still uses `schema_version=1`. Ignore additional fields and read CSV columns by name. The 1.0 addition is `evidence_level`. Previous snapshots can lack this field. A missing level gives no proof. HTML is intended for readers.
- Invalid settings raise `ValueError`, `TypeError` or `ConventionError` as appropriate. Missing evidence uses `Unknown` and a named diagnostic. For partial batches also inspect `complete`, `cancelled` and `failures`. Use a context manager to release IDB hooks.
- The [Python contract](../tests/contracts/api-v1.json) records names, callable parameters, defaults and enum names. The [report fixture](../tests/contracts/report-v1.json) fixes an example JSON document and the ordered CSV header. Review each change to these files with its migration impact.

## Upgrading from 0.6

Existing call sites keep `analysis_mode="balanced"` and `engine_mode="raw"` by default. The positional constructor and `use_hexrays_fallback=True` still work. Use [the three policies](user_manual.md#318-evidence-and-analysis-policies) to choose evidence collection. Query budgets and cache size must be nonnegative integers, and boolean flags take booleans. Some partial MOV writes can now yield a full value when all remaining bits have definitions. Comparisons may now report a conflict where an older engine returned unknown.

To isolate existing custom code, replace global processor registration with an explicit `ExtensionRegistry`, then use `ex.build_from_config(config)`. The existing `registry=` parameter still accepts a locator registry. Passing it alongside `extensions=` is ambiguous and raises `ValueError`.

## Verification matrix

| Environment | Verification in this release |
|---|---|
| Windows x64, Python 3.13.9 and 3.14.5 | Offline unit tests, public signatures, examples and installed wheel imports |
| Windows x64, IDA 9.4, Python 3.13.9 | Headless x86 and x64 fixtures, optional Hex-Rays, compiled native forms and chooser callbacks |
| IDA 9.3, the minimum supported version | Simulated legacy interface tests. A live 9.3 installation was unavailable |
| Interactive desktop | Simulated events, navigation, cancellation and session replacement. Actual visual layout and mouse interaction require desktop verification |
| Linux and macOS | Offline jobs configured in [CI](../.github/workflows/compatibility.yml). They were not run locally |

Run `python -m pip install ".[dev]"` and `python -m pytest -q tests/unit` in a checkout. A licensed IDA installation, matching idalib Python runtime, NASM and ld or ld.lld are required for the native suite. Use `python -m pytest -q -rs tests/integration` and check skips before interpreting coverage. For release measurements and the distinction between native and simulated timing, see [benchmarks](../benchmarks/README.md).
