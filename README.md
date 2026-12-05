<img src="assets/cover.svg" width="100%" alt="BIND DNS Cache Poisoning — vulnerability exploitation in an isolated network">

I implemented a DNS cache-poisoning exploit in C against a vulnerable BIND 9 resolver. After the exploit, a separate client looking up the target name received an address I controlled.

**[Read the case study](case-study.md)** · [How I verified the result](case-study.md#verification) · [Browse the code](src/)

## The vulnerability

A DNS resolver can return the same records in different orders. In the vulnerable implementation, those permutations revealed information about the resolver’s internal randomness. I used that predictability to reproduce a published attack and change how the resolver answered subsequent queries.

## What I built

- **Exploit implementation in C.** A client and an authoritative server, with DNS message parsing, serialization and raw packet construction. See [`src/`](src/).
- **State recovery.** A mathematical reconstruction of the resolver’s pseudorandom state from observed record orderings, in [`src/prng_analysis.c`](src/prng_analysis.c).
- **Automated validation.** A Python test suite with C fixtures, packet-capture analysis and independent checks of the resolver cache and client response. See [`tests/`](tests/).

## Repository layout

| Path | Contents |
| --- | --- |
| [`src/`](src/) | Modular C implementation: attacker client and authoritative server, DNS wire-format protocol, socket and raw-packet communication, and the PRNG state recovery. |
| [`tests/`](tests/) | The validation harness: repeated end-to-end runs, lab-behaviour checks, and offline C fixtures that compile against the actual modules. |
| [`docs/`](docs/) | The submitted technical explanation and the LLM-use disclosure. |
| [`case-study.md`](case-study.md) | A narrative account of the attack and how I verified it. |

The code targets the isolated six-container course lab; `src/lab_config.h` holds its addresses and parameters. It is not a general-purpose tool and makes no claim about other BIND releases or production deployments.

## How it works

The attacker-controlled authoritative server returns a 24-record address set. BIND randomizes the order of those records, and the ordering leaks the output of its `xoshiro128**` generator. The client reconstructs each 32-bit output from a permutation using the Chinese Remainder Theorem ([`src/prng_analysis.c`](src/prng_analysis.c)), recovers the full generator state, and then predicts the resolver’s next source port and transaction ID. It injects a forged NS referral that delegates the target name to the attacker’s nameserver, so a later lookup resolves to an address the attacker controls.

## Research credit

I implemented this project as cybersecurity coursework at the Hebrew University of Jerusalem. The underlying attack is due to Omer Ben-Simhon and Amit Klein, [*DNS Cache Poisoning Like it’s 2006*](https://www.usenix.org/conference/usenixsecurity26/presentation/ben-simhon), USENIX Security 2026.

I used ChatGPT as a development assistant for implementation suggestions, code review, debugging and test tooling; see [`docs/llm_report.txt`](docs/llm_report.txt). I reviewed, adapted and tested all of it in the isolated lab.
