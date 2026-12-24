# Moving from 1.x or 2.x to 3.0

[简体中文](migration.zh-CN.md) · [Compatibility](compatibility.md) · [Review workflow](review.md)

## Upgrade a 2.0.1 review

Install the new wheel in the IDAPython interpreter, check `python -m idanalysister --version` in the intended interpreter and restart the plugin. Back up the original sessions and settings. The package API is `(3, 0)`. The report, session and configuration versions remain 1, 2 and 2 respectively. Newly captured note edits and presets have optional history fields. Older readers may drop these additions on save.

```sh
python -m idanalysister validate session.json
python -m idanalysister project session.json -o project.json
python -m idanalysister overview project.json
python -m idanalysister html project.json -o review.html
```

Use new destinations. Check the snapshot and note counts, argument values, assumptions and scope before adopting the copy. The project keeps the source identity. A bare report has no live revision and opens with the offline identity unless explicitly supplied. No missing history or path correlations can be recovered by migration. Select the original files with the original package to roll back. Older progress files are not project inputs. Keep them separate and start a new batch with a new index after upgrading.

`load_evidence` validates diagnostic query files independently. Never import a redacted summary as a complete report. See the [project guide](project-v3.md) for access checks, selective exchange and limits.

## Earlier formats

## Choose the right reader

| Input | Python interface | Version and contents |
|---|---|---|
| Call, target or batch JSON | `load_report(path)` or `read_report(data)` | Call schema 1. A single `CallSiteResult` becomes a one-site `ExtractionReport` with restricted scope. |
| Local review history | `ReviewSession.open(path, database_id=...)` | Session schema 2. Contains call snapshots, selected rows, presets, local notes and optional build context. |
| Plain analysis settings | `migrate_config(data, architecture=...)` | Unversioned v1 query or version 1 dictionary to `AnalysisConfig` version 2. Keys are `type`, `schema_version`, `architecture` and `query`. |
| Saved batch progress | `ex.start_incremental(..., checkpoint=path)` | A separate, trusted local file. The extractor validates settings and freshness before reuse. |

The processor and review APIs are version 2.0. Use `API_VERSION` to select Python features and `REPORT_SCHEMA_VERSION` for call documents. Report schema 1 remains available during parallel verification. Evidence and scope fields are additive. CSV consumers should select columns by name. CSV, HTML, redacted summaries and specialized path, memory or discovery exports are not inputs to the call reader.

## Migrate offline

Keep original files. Use a new destination. No IDA installation, database access or dynamic import from a file is needed. Replace the identifier and architecture with the intended association. The plugin uses its own database fingerprint, so an offline identifier generally opens read-only there.

```sh
python -m idanalysister.migrate report calls-v1.json review-v2.json --database-id demo-r1 --architecture x86
python -m idanalysister.migrate config settings-v1.json settings-v2.json --architecture x86
```

The CLI uses exclusive creation and refuses an existing file. It accepts UTF-8 JSON up to 128 MiB and rejects duplicate keys, malformed records, inconsistent counts and unsupported versions. Choose `x86`, `x86_64`, `aarch64` or the default `auto`. Unspecified architecture in a migrated history becomes `unknown`. A live extractor checks a portable config against the database. Use explicitly installed [extensions](extensions.md) for custom names in Python. Config files cannot load plugins.

```python
from idanalysister import CDECL, ReviewSession, build_from_config, load_report, migrate_config
from idanalysister import migrate_report

old = load_report("calls-v1.json")
book = ReviewSession.open("review-v2.json", database_id="demo-r1")
assert book.current.report == old
assert migrate_report(old.to_dict()).current.report == old

query = {"convention": "cdecl", "num_args": 2, "arg_types": {"1": {"type": "integer"}}}
settings = migrate_config(query, architecture="x86")
assert build_from_config(settings)[:2] == (CDECL, 2)
```

`read_report` reconstructs data and recomputes derived status. Missing old evidence grades cannot confer proof. A missing scope cannot establish removal. Old aggregate fields without scalar type metadata preserve the stored payload with an unknown kind. The old format cannot distinguish every formatted string from a canonical large hexadecimal integer. New exports carry the needed type hints. A reader can check internal consistency but cannot authenticate file provenance.

## Run both versions before switching

1. Use separate Python environments with the same fixture, addresses, signature, engine and budgets. Save a v1 reference before making database edits.
2. On 2.0 run the same default query first. Compare `before.diff(after)`, `before.diff_evidence(after)` and the [benchmark gates](../benchmarks/README.md). Inspect lost candidates and previously unknown entries that became concrete. Compare assumptions separately when the old scope is missing.
3. Enable returns, path combinations, memory replay or discovery explicitly. Review disagreements on the original instructions. For a moved image, compare [build identities](builds.md) before transferring any note.
4. Retain the original JSON and environment until verified. To roll back, use that copy with 1.x. Old readers do not consume version 2 session, configuration or progress documents.

## From 2.0.0 to 2.0.1

Scripts run unchanged. These results can differ for the same database:

- Some values are now `Unknown`. The reason is a write 2.0.0 did not see, or a path into the code that IDA's flow chart leaves out.
- `extract_calls` lists the callers of a jump stub instead of the stub's own jump. The jump is still listed if nobody calls the stub.
- A computed `Concrete` stores the first read address in `from_memory` and the rest in `memory_origins`. Raw JSON now has an optional `memory_origins` list containing **all** those addresses in hexadecimal. Value equality and the default diff keep their original behavior. `diff_evidence` detects source changes. Old reports cannot reconstruct missing sources.
- Hex-Rays answers are matched by register or stack offset instead of by index.
- A prototype without arguments, such as `int __fastcall f()`, determines the convention if you pass `num_args`.
- A 64-bit x86 database is treated as 32-bit only when all relevant code segments are known to be 32-bit. Mixed-mode analysis remains limited.
- A call from another thread than IDA's main one raises `WrongThreadError` instead of returning an empty report.

Checkpoints from 2.0.0 and from the initial 2.0.1 build predate these dependency checks. Their results are recomputed. Reports and review histories stay readable. Keep full JSON private and review the [audit and regression cases](audit-2.0.1.md) before comparing old and new runs.
