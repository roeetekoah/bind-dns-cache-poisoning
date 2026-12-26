[← Project overview](README.md)

# How I verified DNS cache poisoning in BIND 9

A client asks its usual DNS resolver for a name. It receives a valid DNS response from the resolver it trusts, yet the address leads somewhere else. I reproduced that outcome in an isolated course network using a vulnerable BIND 9 resolver.

The key question was whether the resolver had retained the change. A packet capture could show what crossed the network, but I also needed to establish what the resolver stored and what a subsequent client actually received.

## From record order to a security failure

Two DNS answers can contain the same records in different orders and convey the same information to an application. To someone studying the resolver, the ordering carries an additional signal about the software that produced it.

In the published attack, that signal exposes enough information about the pseudorandom generator to undermine the resolver’s ability to distinguish legitimate replies from forged ones. I implemented the [state reconstruction](src/prng_analysis.c) and the [network components](src/) in C: recovering the generator state from the observed orderings, predicting the resolver’s next source port and transaction ID, and forging an NS referral that hands the target name to a server I controlled.

The change affected delegation. A resolver caches information about which server can answer for a domain, as well as individual name-to-address mappings. In my lab demonstration, the resolver came to trust a server I controlled for the target name. A later lookup then returned my chosen address.

## Verification

I checked the result at three levels. Each observation answered a different question.

| Evidence | What it established |
| --- | --- |
| Packet captures | The client, server and resolver exchanged the expected DNS messages. |
| Resolver cache inspection | The resolver retained the unintended delegation. |
| A separate client lookup | The changed delegation affected the answer an ordinary client received. |

## Testing the implementation

I used Python to coordinate repeated lab runs and collect their evidence. C fixtures let me check protocol handling and the mathematical reconstruction separately from network behavior. I also verified the packaged programs in the course environment.

These observations describe the vulnerable lab configuration. They make no claim about other BIND releases or production deployments.

## Scope and attribution

The vulnerability research is [Ben-Simhon and Klein’s](https://www.usenix.org/conference/usenixsecurity26/presentation/ben-simhon). My work was to implement the course variant, exercise it in the isolated network and verify its effects. I used ChatGPT for implementation suggestions, code review, debugging and test tooling.
