# IDAnalysister 3.0 compatibility

[简体中文](compatibility.zh-CN.md) · [User manual](user_manual.md)

The [3.0 interface contract](../tests/contracts/api-v3.json) covers the Python API and extensions. Tests still compare each 1.x and 2.x public name against the earlier signatures. The [local project](project-v3.md) is a new container with its own version. A v3 archive requires a v3 reader. Legacy call reports keep their own version number. The matrix below describes the original 2.0 verification. See [3.0 measurements](../benchmarks/README.md) for this release.

The 3.0 checks used Windows x64, Python 3.13 with headless IDA 9.4 for native integration, and Python 3.13 and 3.14 for offline tests. They did not cover IDA 9.3, Linux, macOS or a manual walkthrough of the desktop menus. Workload counts come from fixed examples. No team review times were measured.

## Check a session

Run this on IDA's main thread with a database open, or in standalone Python to check an offline installation. It does not open a database or attempt to load a license.

```python
from idanalysister import API_VERSION, REPORT_SCHEMA_VERSION, __version__, check_compatibility

print(__version__, API_VERSION, REPORT_SCHEMA_VERSION)
runtime = check_compatibility()
print(runtime.compatible, runtime.issues, runtime.processor, runtime.bits)
print(runtime.ui_available, runtime.hexrays_available)
```

`compatible` covers the minimum observed API surface for instruction analysis on x86, x64 or little-endian AArch64. The AArch64 backend covers a bounded integer subset. Big-endian Arm reports `unsupported_endianness`. It does not validate individual function signatures, code quality, or the behavior of every SDK call. Standalone Python normally reports `ida_unavailable` and can still run the portable examples and tests. An unknown or older kernel reports `unsupported_ida`. Check the processor and bitness if the issues include `unsupported_processor` or `unsupported_bitness`. A `missing_api:` prefix identifies a required module with an unavailable entry point.

`ui_available` requires a desktop IDA session and the native chooser, form, action and timer APIs. `hexrays_available` stays `None` until you request `check_compatibility(probe_hexrays=True)` in a compatible session. That option calls the decompiler's initialization routine. Neither feature is required for instruction analysis.

## Supported interfaces

- Import public names from `idanalysister` or [`idanalysister.extensions`](extensions.md). Their `__all__` lists define the supported surface. Implementation modules and private attributes may change. In particular, avoid calling the UI's internal controllers or mutating a running job.
- `__version__` identifies the installed release. `API_VERSION` is a pair of major and minor integers. 2.0 retains the documented 1.x imports and calling forms. The processor layer and portable histories have separate versioned contracts. New optional arguments and result attributes may appear. Inspect enum names rather than their numeric order. Consumers should handle unfamiliar diagnostics conservatively.
- `REPORT_SCHEMA_VERSION` versions serialized results independently. The JSON root still uses `schema_version=1`. Ignore additional fields and read CSV columns by name. The 1.0 addition is `evidence_level`. Previous snapshots can lack this field. A missing level gives no proof. HTML is intended for readers.
- Invalid settings raise `ValueError`, `TypeError` or `ConventionError` as appropriate. Missing evidence uses `Unknown` and a named diagnostic. For partial batches also inspect `complete`, `cancelled` and `failures`. Use a context manager to release IDB hooks.
- The [Python contract](../tests/contracts/api-v1.json) records names, callable parameters, defaults and enum names. The [report fixture](../tests/contracts/report-v1.json) fixes an example JSON document and the ordered CSV header. Review each change to these files with its migration impact.
- [API v2](../tests/contracts/api-v2.json) and [representative v2 documents](../tests/contracts/report-v2.json) extend the tests to joint paths, return traces, object memory, discovery, builds, review history and portable settings. [Migration](migration.md) gives a data-only workflow and a parallel verification procedure.

## Upgrading from 0.6

Existing call sites keep `analysis_mode="balanced"` and `engine_mode="raw"` by default. The positional constructor and `use_hexrays_fallback=True` still work. Use [the three policies](user_manual.md#318-evidence-and-analysis-policies) to choose evidence collection. Query budgets and cache size must be nonnegative integers, and boolean flags take booleans. Some partial MOV writes can now yield a full value when all remaining bits have definitions. Comparisons may now report a conflict where an older engine returned unknown.

To isolate existing custom code, replace global processor registration with an explicit `ExtensionRegistry`, then use `ex.build_from_config(config)`. The existing `registry=` parameter still accepts a locator registry. Passing it alongside `extensions=` is ambiguous and raises `ValueError`.

## 2.0 adapter compatibility and review checks

The IDA adapter selects available address-based APIs for function and segment information, flow graphs, stack deltas, frame offsets and thunks. The legacy implementation uses function and segment objects. Failed reads retain diagnostic or unknown results. The [offline checks](../tests/unit/adapters/test_ida_sdk.py) cover both API families, valid address zero and invalid graph edges. Real IDA validation uses temporary databases created from the repository fixtures.

The regression suite includes [JSON and evidence round trips](../tests/unit/api/test_interop_acceptance.py), [review history and sharing](../tests/unit/api/test_workbench.py) and [desktop callbacks](../tests/unit/ui/test_workflow_acceptance.py). These checks cover stale call decisions, hidden arguments, old-address navigation, signature changes, empty results and reopening sessions. Keep the raw history private even when a redacted preview has been exported.

## Verification matrix

| Environment | Verification in this release |
|---|---|
| Windows x64, Python 3.13.9 and 3.14.5 | Offline unit tests, public signatures, examples and installed wheel imports |
| Windows x64, IDA 9.4, Python 3.13.9 | Headless x86, x64 and little-endian AArch64 fixtures, optional Hex-Rays, compiled native forms and chooser callbacks |
| IDA 9.3, the minimum supported version | Simulated legacy interface tests. A live 9.3 installation was unavailable |
| Interactive desktop | Simulated events, navigation, cancellation and session replacement. Actual visual layout and mouse interaction require desktop verification |
| Linux and macOS | Offline jobs configured in [CI](../.github/workflows/compatibility.yml). They were not run locally |

Run `python -m pip install ".[dev]"` and `python -m pytest -q tests/unit` in a checkout. A licensed IDA installation, matching idalib Python runtime, NASM and ld or ld.lld are required for the native x86 suite. The AArch64 inputs require Clang with an AArch64 assembler. Use `python -m pytest -q -rs tests/integration` and check skips before interpreting coverage. For release measurements and the distinction between native and simulated timing, see [benchmarks](../benchmarks/README.md).
