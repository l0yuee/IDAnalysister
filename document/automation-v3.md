# Local tasks and checkpoint recovery

[简体中文](automation-v3.zh-CN.md) · [Call reports and migration](migration.md) · [Database edits](builds.md)

Install the wheel or run `python -m pip install .` in the checkout. Use Python 3.13 or later. The `idanalysister` console script and `python -m idanalysister` run the same commands. Run `python -m idanalysister --help` to list them. The offline commands work without IDA. Choose new output names ending in `.json` for UTF-8 data and `.html` for private offline review. A checkpoint index is the one file explicitly updated as the job advances.

## Review without IDA

Try these commands from the source checkout in an environment with the package installed. Choose an unused demo directory.

```sh
python examples/review_offline.py my-review
python -m idanalysister diagnose
python -m idanalysister validate my-review/report.json
python -m idanalysister validate my-review/paths.json
python -m idanalysister filter my-review/report.json --arg-index 0 --raw --kind concrete -o my-review/subset.json
python -m idanalysister diff my-review/report.json my-review/subset.json -o my-review/delta.json
python -m idanalysister project my-review/history.json -o my-review/project.json
python -m idanalysister overview my-review/project.json
python -m idanalysister html my-review/project.json --language en -o my-review/private.html
python -m idanalysister causes my-review/project.json -o my-review/causes.json
python -m idanalysister queue my-review/project.json -o my-review/tasks.json
python -m idanalysister redact my-review/project.json -o my-review/public-counts.json
```

- `diagnose` reports capabilities of the current interpreter. Standalone Python normally reports `ida_unavailable`. Only an explicit `--probe-hexrays` requests a decompiler check in a compatible session.
- `validate` checks call reports, sessions, projects, standalone evidence, versioned analysis settings, tasks and both checkpoint formats. Checking a chunked index reads **all** referenced parts. This checks structure and internal consistency. Treat files and checkpoint directories as trusted local data.
- `filter` accepts the same predicates as `report.filter`. Addresses such as `--func-ea 3000` are hexadecimal. Argument indices are decimal and start at zero. Try `--coverage truncated`, `--evidence-level UNKNOWN` or `--reason NO_DEFINITION_FOUND`. `diff` compares evidence at corresponding addresses and keeps unobserved calls separate from removals. Use [build review](builds.md) first if addresses moved.
- `project` creates an archive from a report or session. For a bare report, set `--database-id` if the default `offline-import` is unsuitable. Existing session identities are preserved. `migrate report` and `migrate config` retain the [older conversion commands](migration.md).
- For projects and sessions these commands use the full active snapshot. `queue` lists pending positions by default. Use `--status all --tag checked` to include reviewed items with the tag. `causes` shows common diagnostic locations and affected positions. Both files contain private addresses. `overview` prints aggregate counts.
- `redact` produces a category preview for a call report or session and counts for a project. Inspect the result before sharing. Counts and order can still reveal information. Other outputs, checkpoints, input identities, previewed names and console logs should remain private.

## Run a named batch with IDA

Save the example as `job.json` and replace the target names and addresses with entries in the same trusted x86 database. Configure one common query per task. Separate incompatible signatures into different tasks.

```json
{
  "type": "AnalysisTask",
  "schema_version": 1,
  "architecture": "x86",
  "targets": ["name:Face", "0x3000"],
  "query": {"convention": "fastcall", "num_args": 2},
  "analysis_mode": "balanced",
  "engine_mode": "raw",
  "trace": true,
  "budgets": {"max_steps": 200, "max_evidence": 128}
}
```

```sh
python -m idanalysister validate job.json
python -m idanalysister preview job.json --database sample.i64
python -m idanalysister run job.json --database sample.i64 --checkpoint progress.json --every 256 --chunk-size 128 --strategy auto -o calls.json
```

Only `preview` and `run` start the licensed idalib executor. Use its Python environment on the main thread. Close a packed database before copying. The executor opens a private temporary copy of a single local input and discards it when finished. Separate auxiliary files are outside that copy. Input content and task settings are fingerprinted. The execution summary gives the package version, identities, settings, completion state, failed target indices in resolved order, timing and reuse counts. Keep the original task together with the resulting report.

Target resolution follows the IDA plugin. Use `name:Face` for a hex-like symbol and `0xFace` for an address. Duplicate inputs share one evaluation. Invalid, missing or ambiguous targets stop the batch before execution. `preview` shows individual choices and hints. A failed target preparation during a valid job is recorded alongside successful targets.

The `query` uses [portable settings](migration.md). The defaults are architecture `auto`, analysis `balanced`, engine `raw` and trace on. Other policies are `strict` and `exploratory`. Other engine modes are `compare` and `fallback`. To enable bounded scalar returns, add a `returns` object. For example, `{"signatures":{"0x2000":{"convention":"fastcall","num_args":2,"return_size":4}},"max_depth":2}` declares one helper. Signature keys use canonical lower-case hexadecimal addresses. Files can use built-in processors. They cannot register or load code.

Exit status is `0` for success, `2` for invalid input or a file error, `3` for unavailable native execution, `4` for an incomplete run with a partial report and `130` for an interrupt. An unknown argument in a complete report is a valid analysis outcome. See `validate job.json` for the effective budgets. The CLI caps `max_arguments` at 65,536 and the other integer budgets at 1,000,000.

## Recover a job

Repeat the same run with the same checkpoint and a new output name. The index and its sibling `progress.json.parts` directory must travel together. Use a dedicated local path with a single writer. Each part holds up to 128 sites by default, from one target. The job publishes the index by atomic replacement only after all new parts close. Periodic publication occurs every 256 completed calls by default. Completion and cooperative cancellation also flush the tail. A forced exit can lose unpublished progress. A failed write leaves the prior index readable. Spare parts left by interrupted or older runs can occupy space. Retire the entire dedicated checkpoint after verifying the final report.

```python
from idanalysister import CheckpointPolicy, ParamExtractor, resume_job, run_incremental

policy = CheckpointPolicy("progress.json", every=256, chunk_size=128, strategy="reuse")
with ParamExtractor() as ex:
    job = resume_job(ex, [0x3000], "fastcall", 2, database_id="sample-v1",
                     profile_id="two-args", policy=policy, trace=True)
    report, stats = run_incremental(job)
print(report.complete, stats.reuse_status, stats.reuse_reasons)
```

Choose a reliable identity for the exact database and profile. For custom progress handling, advance `job.step()` between UI events. `run_incremental` accepts cancellation and progress callbacks between steps. A single long step, including a save, can delay cancellation. Keep IDA access on the main thread. The original `start_incremental` and single-document `save_checkpoint` remain available. Give the new index its own path.

`reuse` reads parts on demand and attempts to reuse verified sites. `recompute` validates the index and skips reading the old payloads. `auto` compares cumulative part read and validation cost per row against measured evaluation cost for that target. If reading is as expensive, subsequent calls of that target are recomputed. This is a heuristic. It excludes future writes, so it cannot guarantee the shortest total time.

Each completed call contributes one reason. Typical values are `reused`, `not_saved`, `invalid_part`, `plan_changed`, `retry_failure`, `affected_or_incomplete` and `cheaper_to_recompute`. Damaged parts are recomputed. A damaged index stops the job. Revision and [dependency checks](builds.md) still apply. Omit `changed_addresses` unless the complete edit list is known. Never infer reuse eligibility from an address alone. The CLI conservatively treats any input-file content change as a different database.

## Local measurement

Run `python -m benchmarks.automation --sites 128 --repeats 3`. The generated x64 model passes one integer. The longer variant adds two dependent additions and 30 writes to a different register per call. Each job stops at 64 calls, saves every 33 calls in parts of up to 16, then restarts. Every result is compared against a fresh run including provenance. These are Windows x64 Python 3.13.9 offline medians in milliseconds. Python peak allocations in KiB come from a separate run under `tracemalloc`.

| Input | Strategy | Reused | Restart total | Read | Validate | Evaluate | Save | Cancel | Peak KiB |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Light | reuse | 64 | 25.91 | 1.87 | 2.75 | 2.51 | 14.17 | 4.33 | 503 |
| Light | auto | 0 | 31.79 | 0.58 | 0.65 | 4.63 | 22.11 | 4.83 | 453 |
| Light | recompute | 0 | 31.33 | 0.20 | 0.13 | 4.89 | 22.60 | 4.25 | 415 |
| Longer | reuse | 64 | 34.00 | 2.12 | 3.39 | 9.04 | 14.44 | 4.70 | 852 |
| Longer | auto | 64 | 33.60 | 2.07 | 3.33 | 9.29 | 14.19 | 4.86 | 923 |
| Longer | recompute | 0 | 43.72 | 0.19 | 0.13 | 18.25 | 21.58 | 4.43 | 948 |

Fresh runs without periodic saves took 7.19 and 21.56 ms respectively. Read includes JSON parsing. Restart also includes planning and reference enumeration. Cancellation timing covers the first run's pending save after a cancellation request between steps. These samples measure recovery costs in a simulated environment. They do not establish a speedup in IDA or predict desktop responsiveness.
