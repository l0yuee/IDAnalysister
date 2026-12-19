# Cross-build matching on synthetic inputs

[简体中文](matching.zh-CN.md) · [Comparison API](builds.md) · [Fixture and scorer](../benchmarks/matching.py)

**This is an offline simulation.** Five small pairs of x86 programs exercise the review rules. The run uses normalized instructions in `FakeIdaPort` and a simulated reviewer with access to the source identities. It measures correspondence in these fixtures only. It cannot estimate accuracy on real binaries or the time a human analyst will need.

## Reproduce

From the repository root, with the project's test dependencies installed, run the following commands.

```console
python -m benchmarks.matching
python -m pytest -q tests/unit/test_matching_metrics.py
```

The first command prints JSON. The second checks denominators, false matches, hidden source labels, missing fingerprints, incomplete extraction and undo. Both run without IDA, an input database or network access.

## How the answer key is built

The generator models a helper that returns its input. Four callers set ECX using an immediate, a register copy, an increment or a zeroing operation. A source manifest specifies roles, relative addresses, patterns and argument values. A separate offset table states where the call should occur within each pattern. The run stops if extracted sites or values disagree with this manifest.

The image ID comes from the layout and instructions specified by the manifest, excluding role names and load addresses. The bases are 0x1000 and 0x5000. With each database open, the script calls `extract_calls(..., FASTCALL, 1, trace=True)` and `fingerprint_calls(report)` without symbol names. It supplies only the reports, image identities and captured fingerprints to `compare_builds()`. After matching, a separate scorer pairs the source roles to determine which calls should correspond.

- **Relocation** preserves the original layout and image ID.
- **Reorder** moves all functions and inserts one NOP before a call.
- **Inlining** replaces a call with the helper's register copy. A newly introduced caller has the former call's operand shapes but a different purpose.
- **Duplicates** swaps the order of two identical setup sequences and moves both callers.
- **Deletion** removes an entire caller without adding a replacement.

## Observed results

The following run used IDAnalysister 2.0.0, Python 3.13.9 and fixture `synthetic-x86-v1`. The 14 metric tests passed. Each case starts with four calls. “Missing” counts surviving pairs without an automatic match. “Absent” counts old calls without a counterpart in the answer key. Neither count implies a confirmed deletion.

| Case | New calls | Auto correct | Auto wrong | Missing | Absent | Candidate hits / eligible | Wrong candidates | Ambiguous old calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Relocation | 4 | 4 | 0 | 0 | 0 | — | 0 | 0 |
| Reorder | 4 | 0 | 0 | 4 | 0 | 3/4 | 0 | 0 |
| Inlining | 4 | 0 | 0 | 3 | 1 | 3/3 | 1 | 0 |
| Duplicates | 4 | 0 | 0 | 4 | 0 | 4/4 | 2 | 2 |
| Deletion | 3 | 0 | 0 | 3 | 1 | 3/3 | 0 | 0 |

Candidate recall is the fraction of true, still-unpaired correspondences present in the candidate list. The denominator includes calls lacking usable fingerprints. A zero denominator prints JSON `null`. The four changed images produced 16 suggestions covering 13 of 14 surviving correspondences. Three suggestions were wrong. None was truncated. Pure relocation produced no changes, additions or removals.

The NOP caused one missed suggestion. In the inlining case, the unrelated new call was a **unique but incorrect** suggestion. Repeated code produced two ambiguous old calls. These are distinct reasons to check the candidate against the source and nearby control flow before transferring a note.

## Review and undo

Each trial makes one decision and undoes it. The relocation trial retracts one match, leaving three correct and one missing. Inlining and duplicates deliberately confirm a wrong pair, each producing one recorded error. The other trials confirm a correct pair. All five trials restore the entire original comparison.

The simulated reviewer then rejects false suggestions, confirms surviving pairs using the independent identities and marks verified additions and absences. “Outside” counts confirmations made without a candidate. The last column counts undo operations in this second pass.

| Case | Confirmed | Outside | Rejected | Added | Removed | Final correct / wrong / missing | Undone |
|---|---:|---:|---:|---:|---:|---:|---:|
| Relocation | 0 | 0 | 0 | 0 | 0 | 4 / 0 / 0 | 0 |
| Reorder | 4 | 1 | 0 | 0 | 0 | 4 / 0 / 0 | 4 |
| Inlining | 3 | 0 | 1 | 1 | 1 | 3 / 0 / 0 | 6 |
| Duplicates | 4 | 0 | 2 | 0 | 0 | 4 / 0 / 0 | 6 |
| Deletion | 3 | 0 | 0 | 0 | 1 | 3 / 0 / 0 | 4 |

The inlined **call site** disappeared while the operation remained. The deletion case removed the caller entirely. All second passes ended with zero pending candidates and restored the original comparison after undo. The perfect final correspondence reflects access to the synthetic answer key. Automatic matches and suggested pairs are measured separately above.
