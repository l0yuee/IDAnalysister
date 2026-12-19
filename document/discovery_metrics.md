# Measuring call target discovery

[简体中文](discovery_metrics.zh-CN.md) · [Discovery API](discovery.md)

Run both commands at the repository root with the project's Python environment.

```shell
python -m benchmarks.discovery
python -m pytest -q tests/unit/test_discovery_metrics.py
```

The first command prints deterministic JSON with the library version, per-case counts and totals. The second checks the recorded baseline and inserts deliberately incorrect reports to test the scoring code. Both use self-authored 32-bit x86 instructions and a fresh `FakeIdaPort` per case. They require no IDA installation or input binary. The numbers describe these fixtures only. They measure neither compiler coverage nor reliability on arbitrary programs.

## Measured results

All **11/11** reference sites were found. There were no extra sites or scan failures. The tool returned **9 correct edges, 0 incorrect and 3 missed**, giving precision 9/9 and recall 9/12 (75%). **Four sites** had unresolved targets, including one partially enumerated site. Of 12 expected target and argument combinations, 9 were recovered, 0 incorrect and 3 missed. One discovered target had no available signature.

| Case | Correct edges / expected | Correct tuples / expected | Observation |
| --- | ---: | ---: | --- |
| `direct` | 1/1 | 1/1 | Direct call |
| `register_copy` | 1/1 | 1/1 | Target copied through two registers |
| `thunk` | 1/1 | 1/1 | Transparent jump to the final entry |
| `readonly_index` | 1/1 | 1/1 | Known index selects the second pointer |
| `split_targets` | 2/2 | 2/2 | Two paths choose different targets and signatures |
| `shared_target` | 1/1 | 2/2 | One target receives two distinct input tuples |
| `writable` | 0/1 | 0/1 | Mutable bytes leave the transfer unresolved |
| `rewritten` | 0/1 | 0/1 | A preceding store invalidates the initial pointer |
| `unbound_import` | 0/0 | 0/0 | The import name survives without an address |
| `no_signature` | 1/1 | 0/0 | Target identified, argument analysis unavailable |
| `target_limit` | 1/2 | 1/2 | `max_targets=1` retains one candidate and reports truncation |

## Reading the counts

[The runner](../benchmarks/discovery.py) defines the reference sites, final entries and full integer tuples independently of the decoder and its reports. Each row has a separate address space. A reference site contributes to coverage even when it has no expected static target. An unresolved site is an observed transfer whose target set remains incomplete. A site missing from the scan is counted separately.

One edge is a distinct pair of call address and final function entry. Precision divides correct edges by all returned edges. Recall divides correct edges by all reference edges. A zero denominator yields JSON `null`. In the table, 0/0 means no expected or observed items. The writable case assumes the stored pointer is unchanged in the chosen execution. The rewritten case assumes the modeled store takes effect despite the fixture's initial read-only designation. Both reference edges remain in the denominator. The unbound import contributes no numeric edge. Any invented address there would count as incorrect.

For each edge, a pairing includes the entire ordered integer tuple. The scorer reads each path's evidence and the public result, deduplicates equal claims, and checks that each result belongs to the enclosing site and target. Unknown values produce no concrete claim. For `shared_target`, the permitted tuples are `(4, 5)` and `(7, 8)`. Returning `(4, 8)` counts as incorrect even though each number appears on a valid path. A known target without a signature contributes an argument analysis failure and carries no reference tuple. Omissions caused by missing targets remain visible in `missed_pairs`.

[The regression tests](../tests/unit/test_discovery_metrics.py) compare the independently computed edge counts with `DiscoveryReport.score` and exercise missing and extra calls, stale pointers, crossed inputs, assignment to the wrong target, and empty observations.
