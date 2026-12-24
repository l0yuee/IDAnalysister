# Reviewing a project in 3.0

[简体中文](project-v3.zh-CN.md) · [IDA workflow](workflow-v3.md) · [Joint evidence](engine-v3.md) · [Commands](automation-v3.md) · [Migration](migration.md)

## From 2.0.1 to 3.0.0

Version 2.0.1 recovered arguments and explained their origins. Analysts still had to connect specialized exports themselves. Version 3.0 groups evidence by snapshot and can replay related facts on a common path. These milestones ship together as 3.0.0.

| Milestone | Workflow | Boundary |
|---|---|---|
| 2.1 | Preview names and addresses, group shared causes and visit pending items | Resolve ambiguity explicitly. A decision leaves engine evidence intact. |
| 2.2 | Save paths, object data, caller discovery and decision history | Missing observations in older reports stay missing. |
| 2.3 | Inspect targets, inputs, scalar returns and object data on one route | Coverage, verification and evidence completeness are separate. |
| 2.4 | Handle constant leaves and masked alternatives, test helper declarations | Missing signatures and possible writes still constrain results. |
| 2.5 | Compare fields, declare side effects and replay simple counted loops | Invalidated bytes stay unknown. Review bytes and types separately. |
| 2.6 | Declare mixed AAPCS64 scalar inputs and handle extended indices and writeback | Bounded little-endian support. General vectors and platform variadics remain outside scope. |
| 2.7 | Run tasks, save periodically and compare the cost of chunked recovery | Recompute if dependencies are incomplete. Restarts can cost more than simple queries. |
| 2.8 | Explain candidates, pair manually, mark additions or removals and resume review | A single suggestion can be wrong. Transferred decisions need review. |
| 2.9 | Exchange selected opinions, preview conflicts and validate migration copies | Keep independent opinions side by side and allow withdrawal. |
| 3.0 | Open projects, drill down in offline HTML and retain reference builds | Reading captured evidence works without IDA. New queries require an analysis environment. |

## Try it without IDA

Install the package and run the [project example](../examples/project_offline.py) in the checkout. Choose a new directory.

```sh
python examples/project_offline.py review-v3
python -m idanalysister validate review-v3/case.json
python -m idanalysister overview review-v3/case.json
python -m idanalysister html review-v3/case.json -o review-v3/another.html
```

Open `review.html` and expand the call and `JointCall`. The two paths use four bytes at `0x3000` and eight at `0x4000`. The reviewers disagree about the first argument. `initial.json` precedes the second opinion and `case.json` retains both. `revised.json` models another build and includes the earlier one as a read-only reference. `candidates.json` contains suggestions. Only `counts.json` limits the output to counts.

## Capture and reopen

This snippet uses the same synthetic example. For actual work select your database identity, revision and ABI. Check ambiguous input with `preview_targets`. Start a new snapshot after changing signatures or control flow.

```python
from examples.review_offline import CALL, RECEIVER, fixture
from idanalysister import FASTCALL, MemoryRequest, ParamExtractor, ReviewProject, ReviewSession, inspect_call

book = ReviewSession("demo", architecture="x86")
project = ReviewProject(book)
with ParamExtractor(fixture()) as ex:
    book.record(ex.extract_calls(RECEIVER, FASTCALL, 2, trace=True), revision_id="r1")
    req = MemoryRequest.argument(0, length_from_arg=1)
    doc = inspect_call(ex, CALL, convention=FASTCALL, num_args=2, request=req)
    project.attach(doc, extractor=ex, settings={"max_paths": 64})
    book.annotate(RECEIVER, CALL, 0, decision="confirmed", comment="Checked both ranges")
project.save("demo-case.json")

offline = ReviewProject.open("demo-case.json")
print(offline.overview())
for entry in offline.attachments(offline.session.cursor):
    print(entry["document"]["type"], entry["context"])
offline.export_html("demo-case.html", language="zh-CN")
```

`read_evidence`, `load_evidence` and `save_evidence` handle `CallPaths`, `MemoryReport`, `DiscoveryReport`, `DiscoveredCall`, `JointCall` and `MemoryChanges`. Path numbers are local to each query. The public `origins_of(value)` returns known memory origins. `project.attach` checks the site and argument. Pass `func_ea` when several target functions share one call. A caller-wide scan can attach to a frame containing that caller. Context records the package version, policies, budgets and available declarations. Supply query-specific options in `settings`. Missing metadata stays absent.

The project container is `ReviewProject` version 1. Opening defaults to read-only. Editing requires matching database and revision identities. Switching frames can change access. `overview()` counts pending work across the complete active snapshot. `gaps` measures coverage gaps in a comparison. `uncovered` counts notes missing from the current selection of analyzed calls. `archive(name, other)` includes the other project's active history, attachments and opinions, omitting nested archives. Access that read-only copy with `reference(name)`.

When attaching evidence or reopening a project, conflicting known architectures in the session, saved query scope and extractor cause an error. With an extractor, the context also lists built-in locators in dispatch order and marks custom implementations as `opaque`. Two databases can share an architecture. Check the database and revision identities separately.

## Exchange decisions

Start both reviews from the same snapshot. `opinions` includes the selected decisions, tags and comments. Omitting positions selects all notes recorded on the active frame. `preview_merge` checks identity, revision, build and report fingerprint. `merge` keeps incoming opinions separately. Importing the same set twice is idempotent. Peer votes never upgrade the engine result. Compare different builds separately first.

```python
peer = ReviewProject.open("demo-case.json", database_id="demo", revision_id="r1")
peer.session.annotate(RECEIVER, CALL, 0, decision="needs_review")
packet = peer.opinions("reviewer-B", [(RECEIVER, CALL, 0)])
print(project.preview_merge(packet))
receipt = project.merge(packet)
print(project.reviews())
project.undo_merge(receipt)
```

Projects, raw attachments, HTML and opinion packets contain private material. Inspect them before sharing. `redacted()` produces a count-only summary that cannot be reimported. Counts may still be sensitive. Checksums detect accidental changes and do not authenticate authors. Use trusted local files only. Split projects over 128 MiB by build or scope. Python `save`, `save_evidence` and `export_html` can replace existing files. CLI reports require a new destination.

## Reproduce

```sh
python -m pytest -q tests/unit/test_review_project.py tests/unit/test_evidence_validation.py tests/unit/test_v3_measurements.py
```

The [evaluation notes](../benchmarks/README.md) separate native testing, offline measurements, previously unseen source cases and human study status. Small fixtures cannot predict accuracy or human effort on an arbitrary program.
