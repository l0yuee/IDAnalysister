# Measuring review work across releases

[简体中文](review_study.zh-CN.md) · [Engine benchmarks](../benchmarks/README.md)

## Compare 2.0.1 and 3.0.0

Pass `--project` to `init` to use version labels `2.0.1` and `3.0.0`. Use the same labels with `time` or `record`. Keep this study separate from older files. Even reviewer-plus-task pairs start with 2.0.1. Odd pairs start with 3.0.0. The proposed first trial uses four reviewers and twelve independent tasks. Record errors and skipped tasks alongside time. No human measurements are included with this release.

## Original 1.0 and 2.0 protocol

**Human results are pending.** This checkout contains an offline recorder, a paired protocol and synthetic scoring tests. No human timings, accuracy estimates or speedup claims have been published here. Engine latency alone cannot tell us how long an analyst takes to verify a claim.

## Design the comparison before recording

1. Freeze one batch of held-out tasks on inputs your team controls. Choose workflows available to both versions and assign a stable number to each task. Ask one checkable question per task, such as whether all feasible routes to a particular call support one stated argument value. Include conflicting values and cases where the available evidence cannot decide the question.
2. Have independent adjudicators agree on the reference decision and what qualifies as the first useful evidence before timing. For example, accept a relevant definition or a specific conflicting predecessor. Merely selecting an item or seeing the target address does not qualify. Resolve disputes in advance and keep answers hidden from participants.
3. Use the same reviewer for both runs of a task. Assign anonymous reviewer and task numbers starting at 1. Use even counts when practical. When the sum of those two numbers is even, run 1.0 first. When it is odd, run 2.0 first. The recorder enforces this order per pair. Randomize assignment of numbers before testing to avoid grouping harder tasks under one order.
4. Give equal practice with separate examples. Use the same hardware, IDA version, initial analysis state, available inputs, instructions and time limit. Start each trial from a fresh copy of the same prepared state. Allow each release's normal review features. Keep the observer console separate from the analyst's screen.
5. Run the first attempt of every pair before its second attempt. Shuffle task order between sessions and set a break in advance to reduce recall. Clear saved notes, views and history between attempts. Give no feedback until both sessions finish. Report the gap, order balance, exclusions and any residual learning effects.

### Use the same event definitions

| Observation | Recording rule |
| --- | --- |
| Start | Reveal the question once the prepared workspace is ready. Include navigation and analysis initiated by the reviewer. |
| First evidence | Record the first time the reviewer points to an item satisfying the agreed evidence rule. Leave it absent if none qualifies. |
| Repeat | Count each avoidable repetition once, such as reopening the same evidence after losing the selection or rerunning an unchanged query. Exclude a planned verification pass, a different path and any action using new information. |
| End | Stop when the reviewer submits one final decision, explicitly skips the task or reaches the time limit. Record the full elapsed time including repeats. |
| Decision | `confirm` (C) supports the claim, `reject` (R) contradicts it, `uncertain` (U) says the evidence cannot decide. `missed` means the reviewer skipped or timed out without an answer. |

An uncertain answer is a submitted decision and is correct only for a U task. A guess without locating evidence can be recorded with no first event. An interrupted session with no recorded outcome stays unpaired or unstarted. Do not mark a planned task as missed before attempting it.

## Run the local recorder

Run Python 3.13 or newer from the checkout root. The recorder uses the standard library. It never connects to IDA, scans a database or collects file paths, free text, screenshots, names or addresses. Only the chosen study file is needed. Keep this file outside source control, under the observer's control. It contains the answer key in clear text. The initialization command may also remain in shell history. Use a single writer.

For an example design with two anonymous reviewers and four questions, the following commands create an **empty** study. Replace `CRUC` with one answer letter per question before a real study. The default limit per attempt is 300,000 ms. The recorder accepts 1–64 reviewers, 1–128 tasks and a limit from 1 to 86,400,000 ms. Initialization refuses to replace an existing file.

```console
python -m benchmarks.review_study init review.json --reviewers 2 --key CRUC --limit-ms 300000
python -m benchmarks.review_study summary review.json
```

For reviewer 1 and task 1, start the observer's stopwatch for 1.0. In the second session repeat the command with `--version 2.0`. For reviewer 1 and task 2 the order is reversed.

```console
python -m benchmarks.review_study time review.json --reviewer 1 --task 1 --version 1.0
```

Press Enter at the start, then type each event followed by Enter. Use `e` for first evidence and `+` for each repeat. End with `c`, `r`, `u` or `m` for the four decisions in the table. The first `e` is retained. A monotonic clock measures elapsed milliseconds. **The observer must enforce the cutoff.** The console waits for input. An event entered after the limit saves a miss at the limit and discards the late event.

Alternatively, use `record` for a trial timed externally. Replace each placeholder with the observed value. Use `none` for an absent first event. Total time is a positive integer in milliseconds up to the limit. First evidence may be from 0 through the total. Repeats must be an integer from 0 to 1,000,000. Each reviewer, task and version accepts just one record.

```text
python -m benchmarks.review_study record review.json --reviewer 1 --task 1 --version 1.0 --first-ms <ms-or-none> --total-ms <ms> --repeats <count> --decision <confirm|reject|uncertain|missed>
```

## Read the comparison

```console
python -m benchmarks.review_study summary review.json
python -m benchmarks.review_study summary review.json --json
```

Only a reviewer and task with **both versions recorded** contribute to comparisons. A recorded miss counts as an attempt. Coverage lists planned pairs, complete pairs, one-sided pairs and unstarted pairs. The JSON field `recorded` includes all attempts per release. Other outcome counts are restricted to complete pairs, including the number that used each release first.

| Measure | Shared sample |
| --- | --- |
| `first_evidence_ms` | Both runs located evidence, including a later miss. Inspect each release's `evidence_located` count. |
| `completion_ms` | Both runs submitted a decision. Incorrect submissions count. |
| `elapsed_ms` | All pairs including skips and timeouts. JSON totals give the time spent on this matched workload. |
| `repeats` | All pairs including skips and timeouts. |
| `missed_rate` | Missed tasks divided by complete pairs for each release. |
| `wrong_per_submission` | Submitted decisions disagreeing with the reference divided by submissions for each release. |

For times and repeats the table reports sample sizes and medians. Compute each pair's change as **2.0 minus 1.0**, then take the median of those changes. A negative value means a shorter time or fewer repeats in that sample. JSON includes totals, counts and rates without the answer key or individual trials. Missing measurements and rates with zero denominators are `null`. An empty study yields no comparison.

Report the task mix, number of reviewers, order balance and missing trials together with time, repeats, missed and wrong counts. Check for fewer evidence locations or more errors before interpreting shorter times. The summary is descriptive. Repeated observations of the same reviewer or task are correlated, and a small study does not establish a general performance gain.

To verify the scoring and timer using synthetic events only, run `python -m pytest -q tests/unit/test_review_study.py`.
