# 04 — Directory (L1)

**Canonical detail:** [`../00-architecture.md`](../00-architecture.md) section 4.

## Job

Answer: **which of my contacts are registered?**  
Also: hand out each registered user’s **public discovery key** so L2 can work.

This is one-sided. You do not need those contacts to look you up back.

## Core idea: blind scramble

You do **not** upload phone numbers.

```mermaid
sequenceDiagram
  participant App
  participant L1 as L1 OPRF service
  participant GCS as Public directory

  App->>App: Blind each contact number
  App->>L1: Blinded batch + account JWT
  Note over L1: Server scrambles with secret k<br/>never sees the numbers
  L1-->>App: Scrambled results + proof
  App->>App: Unblind
  App->>GCS: Download filter then key table
  App->>App: Match on device
```

Plain English for the crypto name:

- **OPRF / VOPRF** = the server helps scramble values without seeing the inputs, and the client can
  check the server used the real key.

Why this matters:

- Published directory data is not plain hashes of phones → no offline “try all phone numbers”
  attack against the files alone.
- Enumeration becomes **online + rate-limited** (and attributable to an account on L1).

There are two derived server keys from one seed:

- `k_epoch` — used for the downloadable directory, rotates when the directory rebuilds.
- `k_log` — labels each number in the user table and its enrollment chain (and, later, the
  transparency log), does not rotate.

Day-to-day “OPRF key” usually means `k_epoch`.

## What gets published

| Artifact | Purpose | Rough size |
|---|---|---|
| Membership filter (cuckoo filter) | Compact yes/no for scrambled registered numbers | ~4.4 bytes/user |
| Key table | Each user’s public discovery key, encrypted under a key derived from that user’s scramble output | ~58 bytes/user at 0.9 load (102 measured at 100k users, load 0.51) |

At ~100k users the full download is under ~6 MB. Fetch the **filter first** (onboarding), key table
can follow before the first L2 deposit.

Unused key-table slots look random. Clients trial-decrypt a few slots per matched contact — wrong
slots fail to open, the right one authenticates.

## Client matching loop

1. For each contact: after OPRF, check the filter → “probably registered?”
2. If yes: try key-table slots → get public key + generation.
3. Show “N contacts are here” from filter hits that open a key record.

## Updates

- New users and key rotations ride the **daily build**. Partitions are content-addressed, but
  today's clients download all of them on each refresh.
- Clients re-run OPRF mainly for **new contacts**, not the whole book every time.
- After L1 resolves a contact, **do not deposit to L2 in the same session** (see
  [06 — Privacy](06-privacy-and-abuse.md)). Wait for the next randomised sync window.

## Directory integrity (why L2 cares)

If a builder publishes a **fake public key** for Alice, an attacker can open or forge Alice’s L2
envelopes.

What clients do today:

| Check | Effect |
|---|---|
| **Self-check on every manifest** | Your own published record must still show *your* key. Until it does, the client library refuses L2 deposits. Global swap → stop and warn. |
| Signed manifest + verifiable OPRF | Narrows “different key for one victim” attacks |
| Enrollment signature chain | Makes cheating auditable later (auditors), not fully prevented at publish time for peers |

Clients **cannot** cryptographically prove a *contact’s* published key is honest in phase 1. Wrong
peer key → the match fails, or whoever published that key sits in the middle of the pair and can
read and forge both sides. Phase 2 key transparency is the planned close.

If the filter says registered but no key opens: treat as not discoverable, **do not deposit**,
count fleet-wide (do not scare the user — false positives exist).

## Transport growth path

- Full download now.
- Artifacts partitioned from day one so private partial fetch (PIR) can plug in later when size
  hurts (~hundreds of MB / multi-million users).
- Manifest already carries chain fields so key transparency can retrofit.

Next: [05 — Rendezvous (L2)](05-rendezvous-l2.md).
