# 07 — What ships when

**Canonical detail:** [`../00-architecture.md`](../00-architecture.md) sections 6, 9, 10, 11 and
[`../01-implementation-stack.md`](../01-implementation-stack.md).

## Phase sketch

```mermaid
flowchart LR
  P0["Phase 0 / 1<br/>Classic L1 + classic L2"]
  P2a["Phase 2<br/>Key transparency"]
  P2b["Later<br/>OHTTP"]
  P2c["Later<br/>PQ ratchet in clients"]
  P0 --> P2a
  P0 --> P2b
  P0 --> P2c
```

| Shipped in phase 1 (classic) | Designed, build later |
|---|---|
| L1 OPRF + public artifacts + self-check | Key transparency log |
| L2 `sync` / `drop` with Privacy Pass on `sync` | OHTTP for address join |
| Write-path CI / harness rules | Post-quantum ratchet — optional now that matched pairs leave the store |
| Full directory download | PIR when artifacts get huge |
| One L1 service | Optional two-server OPRF split (server-side) |

## External dependencies

Phase 1 depends on:

| Dependency | Provides |
|---|---|
| **trust-relay** | Phone grant, L1 JWT with a per-service pseudonymous subject, Privacy Pass weekly issuance, the phone check on the L1 token, per-number attestation-weighted L1 quota and enrollment grant (`v2.2.0` and later), configured with our values (audience `mcd-directory`, scope `mcd:oprf`, per-tier limits, architecture section 8.1) |
| **whisper-connect** | Rendezvous `v1`: `sync` with whole-side replace, namespace size (256 B) and TTL (7 days), `drop`, a spent-token store, ticket verify on `sync` |

## Format freeze gates

The known-answer corpus ([`../../harness/vectors/`](../../harness/vectors/README.md)) keeps the three
implementations together. It freezes at least:

- Length-prefixed derivation context, byte-order of number pairs, reject identity public keys  
- Deposit payload: suite id, re-assertion epoch, field tag, flags (`ack`), **last-seen manifest
  epoch and hash**, pad plaintext then seal. Byte layout in
  [`../02-wire-formats.md`](../02-wire-formats.md)  
- Rendezvous `v1` wire: 32-byte `idx` as lowercase hex, one 256-byte envelope per side replaced
  whole, one 7-day TTL with no `ttl_class`, the pinned `TokenChallenge` strings, and spent nonces
  kept two epochs plus an hour. Frozen in architecture section 5.2  
- Manifest: epoch, previous hash, reserved log-root field  
- Phone canonicalization fixtures  
- Privacy Pass client preparation using the **deterministic** blind-RSA parameter set the architecture
  pins (not the libraries’ default randomized variant)

Two of those cannot be retrofitted: the manifest’s reserved log-root field and the last-seen
manifest hash inside the deposit payload. Phase 2 key transparency needs both, and a sealed envelope
is the only channel a matched pair has for comparing directory views where the rendezvous can neither
read the comparison, forge it, nor tell it is happening in order to suppress it. The manifest hash
also earns its place today: two peers shown different manifests for one epoch can notice at their
introduction, as long as each received the other's key honestly. A mismatch is a signal to report
rather than proof, because a peer's claim is not signed by the directory. It replaced a last-seen log root, which bought nothing until phase 2.

## Accepted trades

Phase 1 was built on two yeses an engineer should know about:

1. We accept **mutual connect without mutual membership privacy**.  
2. We accept launch claim #3 (L1/L2 correlation residual) until OHTTP.

## Where to go deeper

| Topic | Source |
|---|---|
| Full threat model and open questions | [`../00-architecture.md`](../00-architecture.md) |
| Languages, crates, whisper-connect negotiation | [`../01-implementation-stack.md`](../01-implementation-stack.md) |
| Research notes | [`../references/`](../references/) |

Back to [guide index](README.md).
