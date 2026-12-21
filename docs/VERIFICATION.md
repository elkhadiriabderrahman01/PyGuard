# PyGuard verification record

## WAF integration · 21 December 2026

All 55 tests passed together under WSL2 on Python 3.14.4 after fixing SQLite
connection cleanup and an invalid trailing space in a demo response header.
The total includes 49 existing tests and six WAF tests.

| Check | Evidence |
| --- | --- |
| Classification | Synthetic query and JSON values for SQL injection, XSS and traversal, malformed encoding and ordinary UTF-8 text |
| Access | Path boundaries, client deadlines, temporary policy backup and stale edit rejection |
| HTTP loopback | Temporary servers returned 200, 403, 405, 413 and 429. The rate response included Retry-After |
| Log rotation | A partial line did not hide a valid event in a rotated file |
| Browser | The protected demo returned 403 on /private. The dashboard showed five allowed requests and one block in that sample |

Run `python -B -m unittest tests.test_waf -v` for the six WAF tests or
`python -B -m unittest discover -v` for the combined suite. Kernel checks
are separate and were not repeated during WAF integration. The benchmark
below excludes HTTP processing. See [WAF limitations](WAF.md).

## Earlier network baseline

Run on 20 December 2026 UTC in Ubuntu 26.04.1 LTS, Linux
6.18.58.1-microsoft-standard-WSL2, Python 3.14.4. This is a local lab result.

| Check | Observed result |
| --- | --- |
| Python discovery | 43 passed, including the decision-to-snapshot workflow |
| Isolated Linux input chain | 4 passed. Port allowance, default drop, cleanup, temporary blocks, interface scope and IPv6 isolation |
| Scapy capture | One synthetic UDP datagram decoded and allowed in a disposable loopback namespace |
| Deployment | Dashboard and maintenance timer active. Local state endpoint returned HTTP 200 |
| Workflow | Six synthetic decisions, five blocks, one incident, status change, CSV totals and snapshot verified |

## Reproduce

From the project root, with the virtual environment active, run

```bash
python -B -m unittest discover
python -B -m tests.nft_isolated
python -B -m benchmarks.benchmark
```

The capture check was separate. Its exact script and outputs are recorded
locally in data/logs/phase4.log. The transcript can contain local paths and should be
kept private. The kernel tests run in disposable namespaces and require Linux.

## Benchmark

| Path | Events per trial | Five rates in events/s | Median events/s |
| --- | ---: | --- | ---: |
| Engine | 20,000 | 147714.5, 153255.2, 150538.4, 151794.7, 148850.9 | 150,538.4 |
| Engine + SQLite | 200 | 4221.6, 3913.5, 3839.5, 3834.2, 3929.8 | 3,913.5 |

A 40-event warmup precedes each workload. Each measured trial uses a fresh
engine and prebuilt synthetic TCP metadata. Two rules allow ports 80 and 443.
The other half of the decisions use the default block. Simulated time spaces
out source activity. The second workload commits one event at a time to a
new temporary database. Both paths verify the decision count.

These short trials measure Python processing on this machine. The workloads
have different sample sizes. They exclude packet capture, kernel enforcement,
browser refresh and network transit. Do not use them to predict link speed,
sustained capacity or packet loss. The measured gap makes persistence a useful
target for profiling with equal-size workloads and varied disk conditions.

## Scope of the network review

Suitable for a local demonstration. The dashboard trusts local users, has
no login and must stay private. The chart includes simulations. Enforcement
is IPv4 input only. No production network test, extended load test, live
provider call or independent security assessment was performed. The tests
exercise recovery with temporary files and do not restore the active database.
No GitHub publication is required.
