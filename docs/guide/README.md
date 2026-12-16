# Architecture guide (software-engineer reading path)

**Status:** Companion to [`../00-architecture.md`](../00-architecture.md).  
**Authority:** If anything here disagrees with `00-architecture.md` (or
[`../01-implementation-stack.md`](../01-implementation-stack.md)), the numbered architecture
docs win. This guide is a reading aid, not a second source of truth.

## Who this is for

Software engineers who need to understand **what we are building**, **how the pieces talk**,
and **what privacy claims are honest at launch** — without treating the full research design
doc as the first read.

## How to read

| Order | Doc | One-line job |
|---|---|---|
| 1 | [01 — What we are building](01-overview.md) | Problem, two layers, deliberate trades |
| 2 | [02 — System map](02-system-map.md) | Boxes, data stores, who calls whom |
| 3 | [03 — Identity and credentials](03-identity-and-auth.md) | Phone verify, device keys, L1 vs L2 auth |
| 4 | [04 — Directory (L1)](04-directory-l1.md) | “Who of my contacts is here?” |
| 5 | [05 — Rendezvous (L2)](05-rendezvous-l2.md) | “Do we both want to connect?” |
| 6 | [06 — Privacy claims and abuse](06-privacy-and-abuse.md) | What is closed, what is not, quotas |
| 7 | [07 — What ships when](07-shipping.md) | Phase map, dependencies, readiness |

Deep protocol parameters, security proofs, and open-question history stay in
[`../00-architecture.md`](../00-architecture.md). Stack and library choices stay in
[`../01-implementation-stack.md`](../01-implementation-stack.md).

## Diagrams

Mermaid diagrams are meant to render on GitHub. They intentionally avoid security jargon in
labels. Every diagram’s claims are restated in prose and pinned to an architecture section.

## Decisions this guide is pinned to

The settled calls a reader is most likely to get wrong. If any of these looks
wrong, check `00-architecture.md` before trusting this guide.

| Topic | Decision |
|---|---|
| Token type | Publicly verifiable blind RSA (`0x0002`) so L2 stays key-free |
| `drop` auth | No Privacy Pass ticket — knowledge of `idx` is enough |
| Issuance cadence | Fixed weekly batch, not request-shaped |
| Residual join | Stronger than “IP only”: L1 stays identified beside first deposits until OHTTP |
| Write-path policy | Co-primary until OHTTP (includes “no deposit in same session as L1 lookup”) |
| Redis persistence | Deposit store: RDB. Spent-token store: AOF. Separate instances |
| Ticket exhaustion | Slow down discovery — never a mid-epoch top-up. Matched pairs spend nothing |
| Matched pairs | Confirm with `ack`, then both `drop`. The rendezvous holds nothing after an introduction |
| Rendezvous TTL | One value, 7 days. No `ttl_class` on the wire |
| Envelope | 256 bytes fixed, one per side, replaced whole on every `sync` |
| Spent tickets | Kept two epochs plus an hour, because the issuer still signs under the previous key |
