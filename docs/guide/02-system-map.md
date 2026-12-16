# 02 — System map

**Canonical detail:** [`../00-architecture.md`](../00-architecture.md) sections 3.1, 9, 11 and
[`../01-implementation-stack.md`](../01-implementation-stack.md) section 6.

## Boxes and arrows

```mermaid
flowchart TB
  App["Mobile app<br/>Kotlin / Swift libs"]

  TR["trust-relay<br/>phone verify + token issuer"]
  Quota["trust-relay Redis<br/>quota counters"]
  L1["L1 Directory service<br/>OPRF evaluate + enroll"]
  Users["Registered user table<br/>Cloud SQL"]
  Key["Directory key k_epoch<br/>Secret Manager"]
  Builder["Directory builder job"]
  GCS["Public GCS<br/>filter + key table + manifest"]
  L2["Rendezvous<br/>whisper-connect v1"]
  Dep["Deposit Redis<br/>envelopes only"]
  Tok["Spent-token Valkey<br/>separate instance"]

  App -->|"phone verify"| TR
  App -->|"L1 token - per-service pseudonym"| L1
  App -->|"download artifacts"| GCS
  App -->|"Privacy Pass sync"| L2
  App -->|"drop idx - no token"| L2

  TR -->|"mint Privacy Pass batch"| App
  TR --> Quota
  L1 -->|"quota consume"| TR
  Key --> L1
  L1 --> Users
  Users --> Builder
  Builder --> GCS
  L2 --> Dep
  L2 --> Tok
```

## Who owns what

| Piece | Role | Phase-1 note |
|---|---|---|
| **trust-relay** | Settles “this phone number is scarce / verified.” Issues L1 JWTs and L2 Privacy Pass batches, and meters L1 lookups per number. | Phone check, per-number quota and enrollment grants need trust-relay `v2.2.0` or later, configured for MCD |
| **trust-relay Redis** | Phone cohorts, blocklist, budgets, and the L1 quota counters | trust-relay's own Memorystore, hourly RDB. Not MCD's |
| **L1 Directory service** | Blind scramble of contact numbers (OPRF), enrollments. Holds directory key `k_epoch`. | One Cloud Run service |
| **Directory builder** | Turns user table into filter + encrypted key table under a versioned manifest. Holds no seed | Cloud Run job, daily → GCS |
| **GCS bucket** | Public download of artifacts, as content-addressed partitions. Today's clients fetch every partition on each refresh | No CDN at launch |
| **Rendezvous** | Shared sealed mailbox (`sync` / `drop`) | whisper-connect's rendezvous at `rendezvous.nodle.com`, `v1` |
| **Deposit Redis** | Envelope blobs keyed by mailbox index | No account ids. Hourly RDB snapshots, TLS and AUTH |
| **Spent-token Valkey** | L2 spent token nonces | Separate instance. AOF, TLS and IAM auth |

## Auth split (important)

```mermaid
flowchart LR
  subgraph identified["Identified path"]
    L1a["L1 OPRF"]
  end
  subgraph unlinkable["Unlinkable path"]
    L2a["L2 sync"]
  end
  Acc["Phone-verified account"] --> L1a
  Acc -->|"weekly fixed batch of tickets"| Tickets["Privacy Pass tickets"]
  Tickets --> L2a
```

- **L1** still knows *which account* is querying (needed for quotas and abuse telemetry). It does
  **not** learn which phone numbers were in the address book (blinding).
- **L2 `sync`** sees a one-time ticket, not an account. It must not learn who deposited at which
  mailbox index.
- **L2 `drop`** needs **no ticket**. Knowing the mailbox index is enough. Drop only shrinks risk,
  so a client that ran out of tickets must still be able to clean up.

## Client / server split

| On the phone | On our servers |
|---|---|
| Canonicalize contact strings | Assert E.164 shape of *registered* numbers only |
| Blind / unblind OPRF | Evaluate OPRF under `k` |
| Match filter + trial-decrypt key table | Build and publish artifacts |
| Derive mailbox index + seal envelopes | Store opaque envelopes, release when both sides wrote |
| Hold discovery private key + enrollment signer | Never hold L2 pair secrets |
| Hold Privacy Pass ticket cache | Issue tickets (trust-relay), mark spent (L2) |

## Engineering shape

Mirror whisper-connect: Rust backend, native Kotlin + Swift client libraries, harness apps, and a
frozen known-answer test corpus so three implementations stay compatible.

Next: [03 — Identity and credentials](03-identity-and-auth.md).
