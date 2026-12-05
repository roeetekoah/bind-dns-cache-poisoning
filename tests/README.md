# Exercise 2 DNS lab — automated A/B/C validation suite

This is a **test-only** harness for the already-running six-container HUJI Exercise 2 lab. It **does not generate an attack payload**, change the C attack implementation, edit Docker Compose/BIND configuration, recreate containers, or restart BIND. It calls your **existing** `run_standalone_e2e.sh` for full runs; that script already regenerates the standalone programs, compiles them, changes the running attacker-server process, records packet captures, flushes the resolver cache, restarts `victim-client`, and saves its evidence ZIP.

The suite adds three phase modules: `phase_a.py` (repeated E2E), `phase_b.py` (lecture-specific DNS behavior), and `phase_c.py` (C unit tests, static checks, PCAP validation, packaging). `pcap_check.py` reads ordinary Ethernet `.pcap` files using only the Python standard library; no scapy or tshark requirement.

## Installation in the fresh Ubuntu VM

Copy `dns_stress_suite.zip` into `/mnt/hgfs/ex2v2_shared/` on your host, then:

```bash
python3 -m zipfile -e /mnt/hgfs/ex2v2_shared/dns_stress_suite.zip /mnt/hgfs/ex2v2_shared
cd ~/Desktop/lab
```

Check that `/mnt/hgfs/ex2v2_shared/run_standalone_e2e.sh` is **your existing working script** with regeneration and evidence archiving. The suite **does not replace or modify it**, and does **not** contain a sudo password. Its E2E calls may use the credentials you configured in your existing script.

## Run

Quick check (3 normal E2E runs plus B and C):

```bash
python3 /mnt/hgfs/ex2v2_shared/dns_stress_suite/run.py --profile smoke
```

Baseline reliability sample (20 normal E2E runs):

```bash
python3 /mnt/hgfs/ex2v2_shared/dns_stress_suite/run.py --profile full
```

Long sample (80 normal E2E runs):

```bash
python3 /mnt/hgfs/ex2v2_shared/dns_stress_suite/run.py --profile extended
```

Test **only offline unit checks and submission structure** without running the live attack:

```bash
python3 /mnt/hgfs/ex2v2_shared/dns_stress_suite/run.py --phases C
```

Opt in to a separate **background DNS load** run after the clean baseline:

```bash
python3 /mnt/hgfs/ex2v2_shared/dns_stress_suite/run.py --profile full --with-load
```

After producing `ex2.zip`, validate its five-file structure and exact C bytes:

```bash
python3 /mnt/hgfs/ex2v2_shared/dns_stress_suite/run.py --phases C --submission ~/Desktop/lab/submission_build/ex2.zip
```

Use `--runs 6` to override the count, `--stop-on-failure` to stop after the first failed E2E, or `--phases A,C` to select phases. **Default behavior continues collecting results after an E2E FAIL**, but stops on an E2E *setup* error (e.g. compilation or missing capture), to avoid wasting repeated runs on broken prerequisites.

## Coverage and explicit limits

| Case | Automated check | Interpretation |
|---|---|---|
| **A1** | Repeated independent E2E invocations with cache flush, capture, and victim restart | PASS/FAIL for each run and success-rate summary |
| **A2** | Extended 50–100-run sampling (`--profile extended`: 80 runs) | NOT_RUN until long sample completed |
| **A3** | Fresh original VM | **NOT_RUN**; manual on separate untouched VM, never clone/reset automatically |
| **A4** | Silent client, exit 0, under 30 s | Enforced by the existing E2E runner |
| **A5** | Standalone single-source GCC flags | Enforced by the existing E2E runner |
| **B1** | Original `test_prng.c` + randomized `test_extended.c`: 1024 independent states, shuffle reconstruction, state recovery | Offline actual C functions |
| **B2** | Packet-captured RRset observations and disposable query share the same **client** UDP source port | Passive PCAP check; not proof of BIND worker scheduling by itself |
| **B3** | Original synchronizer tolerates 0/1/3/7/MAX_SKIPS additional draws, rejects out-of-window state without modifying tracker | Offline C; optionally additional live load via `--with-load` |
| **B4** | Warm target NS NODATA and check negative NS cache entry | Active normal DNS query; `rndc flush` first |
| **B5** | Cache the genuine target A record, then execute the precompiled standalone client without flushing; verify A and new NS coexist | Only after a successful A run; doesn't wait for A TTL expiry |
| **B6** | Delegation present before verification and target A present afterward; inspect PCAP | Cache/dig are authoritative; the bridge PCAP may omit packets after victim restart |
| **C1** | Existing wire-parser golden/malformed tests and server loopback protocol tests | Offline C tests; not a complete fuzz campaign |
| **C2** | Connected UDP receive timeout bounded with an empty loopback socket | Offline actual `receive_datagram()` |
| **C3** | Out-of-order replies, short UDP frames, and client's actual two-slot stash behavior | Offline C loopback tests |
| **C4** | Unexpected Xoshiro draws, too-large gap and no tracker mutation on not-found | Offline actual `synchronize()` |
| **C5** | UDP checksum nonzero and IPv4 pseudoheader checksum validation for constructed DNS responses | Passive PCAP |
| **C6** | Count attacker-ns responses **during the client attack window**, excluding final verification | Passive PCAP; optional efficiency finding if above two |
| **C7** | Both programs read runtime target variables; alternate target labels tested by compiling actual C functions | Offline dynamic unit tests; full different-zone network test needs separate configured lab |
| **C8** | Flat ZIP, five required files, nonempty text, ID shape, latest C bytes | Only when `--submission` supplied |

**Not automatically covered:** dynamic replacement of the lab's entire victim zone, multi-authoritative-server deployments, other BIND versions, TCP resolver behavior, rare OS memory pressure, and a genuine cache-record TTL expiration (which would require waiting up to 86400 seconds). The lecture discusses some as broader research variants, not mandatory for this six-container assignment.

## Evidence and safety

- Aggregate results are written to `~/Desktop/lab/evidence/stress-suite-*/summary.csv` and `summary.json`, with individual test logs.
- A **summary ZIP** is automatically copied to `/mnt/hgfs/ex2v2_shared/stress-suite-*.zip` for upload. Individual E2E ZIPs are produced by your existing runner; to avoid duplicates, the aggregate ZIP contains only the summary and logs, not all PCAPs again.
- Repeated normal runs each invoke the existing E2E script and therefore each restart `victim-client`, as required by the PDF. Automating 20 runs removes manual repetition; it does not eliminate the restart overhead.
- The suite is **not a guarantee of exploit reliability**. A sample of 20 successes still cannot establish near-100% reliability.
- The suite invokes `rndc flush` for B4 and B5, and `docker exec` for the client and ordinary DNS queries. This changes DNS cache state, as intended; **no `docker compose down/up`** is performed by any suite module.

If a test fails, inspect its named log and the individual E2E ZIP. Do **not** change the live attack code merely because a secondary static heuristic or incomplete passive capture reports a warning.
