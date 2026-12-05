<img src="assets/cover.svg" width="100%" alt="BIND DNS Cache Poisoning — vulnerability exploitation in an isolated network">

I implemented a DNS cache-poisoning exploit in C against a vulnerable BIND 9 resolver. After the exploit, a separate client looking up the target name received an address I controlled.

**[Read the case study](case-study.md)** · [How I verified the result](case-study.md#verification)

## The vulnerability

A DNS resolver can return the same records in different orders. In the vulnerable implementation, those permutations revealed information about the resolver’s internal randomness. I used that predictability to reproduce a published attack and change how the resolver answered subsequent queries.

## What I built

- **Exploit implementation in C.** A client and a DNS server, with DNS message parsing, serialization and network communication.
- **State recovery.** A mathematical reconstruction of the resolver’s pseudorandom state from observed record orderings.
- **Automated validation.** A Python test suite with C fixtures, packet capture analysis and independent checks of the resolver cache and client response.

## Research credit

I implemented this project as cybersecurity coursework at the Hebrew University of Jerusalem. The underlying attack is due to Omer Ben-Simhon and Amit Klein, [*DNS Cache Poisoning Like it’s 2006*](https://www.usenix.org/conference/usenixsecurity26/presentation/ben-simhon), USENIX Security 2026.

This repository contains my case study. The executable exploit and course submission remain private.
