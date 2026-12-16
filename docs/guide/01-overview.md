# 01 — What we are building

**Canonical detail:** [`../00-architecture.md`](../00-architecture.md) sections 1–2.

## Product goal

A Nodle user should be able to:

1. See which of their **existing phone contacts** already use Nodle (“N of your contacts are here”).
2. Connect with someone **only when both people want that** — not because one person looked the other up.

## What we refuse to do

Typical messengers upload address books (or simple hashes of numbers). That is easy to build and
weak for privacy:

- The company sees who knows whom.
- An attacker can probe the phone-number space and build a list of “who is registered,” because
  phone numbers are a known, finite set. That has been done at billions-of-accounts scale.

Signal’s answer uses special secure hardware on the server. This design’s answer is cryptography
instead — no special hardware required.

## One sentence

> Find and connect mutual contacts **without the server ever seeing your address book**, and
> **without publishing anything an outsider can scrape offline** to list registered users.

## Two layers, one job each

```mermaid
flowchart LR
  subgraph L1["L1 Directory"]
    A["Which contacts are registered?"]
    B["Also publishes each user's public discovery key"]
  end
  subgraph L2["L2 Rendezvous"]
    C["Do both sides want to connect?"]
    D["Sealed mailboxes only"]
  end
  Phone["User phone"] --> L1
  L1 -->|"public keys for matches"| L2
  Phone --> L2
  L2 --> Connect["Connection e.g. XMTP"]
```

| | L1 Directory | L2 Rendezvous |
|---|---|---|
| Job | “Who’s on Nodle?” | “Do we both want to connect?” |
| Needs the other person to act? | No | Yes |
| Alone enough? | Onboarding only | No — needs L1’s published public keys |

A connection is only ever established through L2. L1 is both the onboarding moment and the place
L2 gets public keys from. There is **no L2-only** variant in this design.

## Two deliberate trades (plain English)

1. **No central “match factory.”** Each phone generates its own discovery keypair. No server holds
   a master secret that can compute “X matched Y.” Cost: L2 depends on L1’s directory being honest
   about published keys.
2. **Mutual connections, not mutual membership secrecy.** Anyone who already knows your number can
   still ask L1 “are they registered?” (online, rate-limited). That is accepted so L2 can stay free
   of a server match secret.

## What “success” looks like for an implementer

- Clients never upload raw address books.
- L1 answers membership via a blind online evaluation + a public downloadable directory.
- L2 only completes when both sides write to the same shared mailbox index.
- Launch privacy claims are published narrowly (see [06 — Privacy claims](06-privacy-and-abuse.md)).

Next: [02 — System map](02-system-map.md).
