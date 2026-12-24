# Cross-build review and incremental batches

[简体中文](builds.zh-CN.md) · [Review sessions](review.md) · [Matching results](matching.md) · [Benchmarks](../benchmarks/README.md)

Two workflows have different units of reuse. Cross-build review aligns observations in two reports and lets you copy notes for accepted pairs. An incremental batch resumes work against **one database**, checking the current references before reusing any argument result. Both keep the database read-only.

## Compare two builds

Capture each report and its fingerprints while that database is open. Reuse an existing `ExtractionReport` or `BatchReport` when available. Example addresses are for a small x86 fixture.

```python
from idanalysister import FASTCALL, ParamExtractor

def capture(target, caller):
    with ParamExtractor() as ex:
        report = ex.extract_calls(target, convention=FASTCALL, num_args=1, trace=True)
        hints = ex.fingerprint_calls(report, window=5, names={target: "consume", caller: "display"})
    return report, hints
```

Stable names are optional analyst inputs. The context contains the transfer and up to 64 preceding instructions in its basic block, stopping at an earlier control transfer. It keeps operand forms, widths and access modes and drops addresses, register IDs and literal values. Structure describes the architecture and the caller's block degrees. One pass per caller examines up to 100,000 instructions in at most 20,000 blocks. Missing features stay empty. Capture checks the current call and owner, then checks that the database revision stayed stable.

To save a report and its fingerprints together, call `session.record(report)` on a writable `ReviewSession`, then `session.set_build(image, hints)` and `session.save(path)`. Here `image` is the corresponding `BuildIdentity` shown below. After loading both sessions with `ReviewSession.open(path)`, select the matching snapshots and use `new_session.compare_build(old_session)`. It returns the same kind of comparison as the standalone API.

For separate files, use `report.export_json(path)` and `read_report(load_document(path))` from `idanalysister.api.reading`. Store hints as rows such as `[hex(func_ea), hex(call_ea), hint.to_dict()]`, then reconstruct each key with `int(text, 16)` and the hint with `SiteFingerprint.from_dict(row[2])`. Keep both files tied to their source image.

```python
from idanalysister import BuildIdentity, compare_builds

# earlier, old_hints = capture(0x3000, 0x1000) in the original database
# current, new_hints = capture(0x7000, 0x5300) in the later database
review = compare_builds(
    earlier, current,
    before_build=BuildIdentity("demo", "image-1", 0x1000, 0x3000),
    after_build=BuildIdentity("demo", "image-2", 0x5000, 0x3000),
    before_fingerprints=old_hints, after_fingerprints=new_hints,
)
for suggestion in review.candidates:
    print(suggestion.before, suggestion.after, suggestion.reasons)
print(review.ambiguous_before, review.truncated_before)
```

Use a stable module identifier and a **verified, exact image ID** such as your local file digest. A release label may refer to more than one binary. The last two arguments give the preferred or loaded image base used by the report and its size in bytes. Supply the size to exclude addresses in other images. An omitted size treats every valid address at or above the base as in range.

- The same module and identical image ID permit automatic matches only when the target and call relative addresses both agree within the supplied ranges. Conflicting known sizes prevent this. The comparison rebases typed pointers, memory references and structured origins before comparing evidence. Plain integers remain numeric, even when they resemble addresses.
- Different images of the same module produce suggestions from pairs of matching features. The ranking counts agreements. Even a unique candidate needs review. Repeated code, reordered functions and inlining can create many candidates or none. The default limit is 16 per old site, configurable up to 256, with 100,000 suggestions overall. Truncated rows may omit better matches.
- Each site key is `(target_ea, call_ea)`. Use `review.confirm(old_key, new_key)` only after independent verification. You can confirm a pair missed by the suggestions. `review.reject(old_key, new_key)` rejects a suggestion or retracts a match. `review.undo()` reverses the last manual action. Accepted matches remain one-to-one.
- `review.mapping` contains accepted pairs only. Once both review sessions show the corresponding snapshots, call `new_session.transfer_notes(old_session, review.mapping)`. Transferred notes require review. Existing notes are protected. Finish matching first, since undoing a comparison decision does not delete notes already copied into another session.
- `changed` compares arguments and caller evidence on accepted pairs. Inspect `configuration_changed` separately. The original reports retain their own addresses. Across distinct images, changed addresses and locations can be expected even for correct matches.
- `added` and `removed` require full coverage of the opposite target's known references. Incomplete coverage of the same image appears in `uncovered`. Distinct builds leave unpaired sites in `unmatched_before` and `unmatched_after`. After checking the corresponding target and its callers, use `mark_removed(old_key, after_target=...)` or `mark_added(new_key, before_target=...)` for verified absences. An inlined call may have no one-to-one counterpart.
- `review.export_json(path)` records a review summary, including unresolved and rejected pairs. `review.score({old_key: new_key, deleted_key: None})` compares accepted matches against an independent answer key and reports correct, wrong, unmatched and expected-absent counts. A missing match alone never establishes deletion.

## Resume a large batch

Choose a stable, local `database_id` unique to this database and its revision history. Change it after cloning, reverting a database, or resetting its counter. Set `profile_id` to identify additional settings that influence results, such as adapter configuration. Keep paths and secrets out of both identifiers.

```python
from pathlib import Path
from idanalysister import FASTCALL, ParamExtractor

path = Path("local-batch.json")
options = dict(database_id="demo-db-1", profile_id="analysis-1",
               convention=FASTCALL, num_args=1, trace=True)
with ParamExtractor() as ex:
    job = ex.start_incremental([0x3000, 0x4000],
                               checkpoint=path if path.exists() else None, **options)
    chunks = 0
    while job.step_many(128):
        chunks += 1
        if chunks % 8 == 0:
            job.save_checkpoint(path)
    job.save_checkpoint(path)
    report = job.result()
    print(job.reuse_status, job.reused_sites, job.analyzed_sites, report.complete)
```

Each step prepares one target or visits one reference. A chunk can finish early. For a responsive UI call `step()` from an IDA timer on the owning thread. Cancellation is cooperative, so a single expensive operation can delay it. Between steps, `job.cancel()` preserves the completed prefix. `job.checkpoint()` returns a dictionary suitable for the next `checkpoint=` argument. `save_checkpoint(path)` writes the same data atomically. Saves include the completed prefix of a partially visited target. Saving every site can dominate runtime on large tasks. A plain `job.run()` drains any remaining steps.

### Invalidation rules

For selective recovery, include addresses of changed helper functions. Editing a PC thunk or stack probe can change how the caller's instruction is decoded even if its bytes are identical. The job checks incoming references to the edited functions and recomputes affected callers. When more than 4,096 function owners change, the job recomputes the batch. Omit `changed_addresses` if the complete set of edits or cross-references is uncertain.

Keep analysis settings fixed while a batch runs. Both ordinary and incremental jobs cancel when they detect a change to the return policy, budgets, analysis mode or a supported processor declaration. The partial report keeps the original query scope and completed sites. Start a new job to apply the edits. Custom extensions can contain opaque state. Avoid changing it while a job is active.

- Each resume enumerates current references, recreates the plan and checks the call instruction, owner, target prototype, argument layout, processor settings and query scope. Failed targets are retried. A matching ID alone cannot authorize reuse.
- Even on an unchanged revision, a transient adapter, memory or analysis failure can require another attempt. Checks include nested reads, both comparison engines and return evidence. A fallback can hide an earlier failure, so sites that needed it are recomputed.
- Database, profile, package version, architecture, analysis mode, budgets, tracing, engine, return policy or locator changes can disable reuse. Unsupported custom settings or an unavailable revision counter force recomputation. A database edit during analysis cancels the job. Save a checkpoint before editing and start a fresh job afterwards.
- A different revision normally causes full recomputation. Only supply `changed_addresses` when it is a **complete** list of changed code and data addresses since the checkpoint. Include old and new owner starts for moved or deleted code and address ranges affected by metadata changes. When uncertain, omit this option.
- Selective reuse is limited to raw analysis without return tracing. A change in a caller, target, explicit dependency or recorded read extent invalidates the affected sites. Truncated evidence or named layouts prevent selective reuse. For untraced arguments the caller must declare all extra dependencies for each eligible site, on both runs, for example `dependencies={(0x3000, 0x1005): (0x9000, 0x9001)}`. Every entry denotes an individual address. An empty tuple explicitly declares no external dependencies.
- `reuse_status` states the overall eligibility. Inspect `reused_sites` and `analyzed_sites` to see how many individual sites passed. Compare `job.result().to_dict()` with a fresh run on the same snapshot when validating a new adapter.

Checkpoints are local UTF-8 JSON documents with an `IncrementalCheckpoint` tag, schema version, hashed identity and settings, revision, per-target and per-site checks, dependencies, the full batch report and a checksum for accidental corruption. The file limit is 128 MiB. Split larger jobs by target. Only load trusted project files. The reports, fingerprints and checkpoints may contain addresses, symbols, decoded data or analyst notes. Review them before sharing and keep local analysis artifacts out of source control.

Run `python -m pytest -q tests/unit/test_builds.py tests/unit/test_incremental.py` to exercise relocation, review decisions, invalidation, cancellation and resuming a 10,000-site offline fixture.
