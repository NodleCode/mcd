# 06 — Privacy claims and abuse

**Canonical detail:** [`../00-architecture.md`](../00-architecture.md) sections 5.4, 5.5, 7.1, 7.2,
8 and open question 3.

## Honest launch claims (publish these)

1. **The deposit store is unlinkable by cryptography.** A dump does not yield which two numbers an
   `idx` belongs to, and records carry no depositor id.
2. **No account is written beside any `idx` anywhere** — not in a log line, span, store, or L2
   request. Privacy Pass removes the account from `sync`.
3. **Correlation across L1 and L2 is not fully closed yet.** L1 stays identified. A deposit that
   happens right after the L1 lookup that produced the index can still be tied by address and timing.
   Client rule: **never deposit in that same session.** Oblivious HTTP (OHTTP) is what removes the
   address join properly later.

Steady-state re-assertion (no L1 call beside it) is already unlinkable at the account layer.

Not claimed at launch: “full deposit unlinkability” against a network observer who sees both
services, or mutual membership secrecy.

## What Privacy Pass closed vs what it did not

```mermaid
flowchart TB
  subgraph closed["Closed at phase 1"]
    A["account next to idx on sync"]
    B["rendezvous learning per-account match counts"]
  end
  subgraph open["Still open until OHTTP"]
    C["IP / address correlation"]
    D["Timing correlation"]
    E["L1 lookup then L2 deposit adjacency"]
  end
```

## Blast radius cheat sheet

| If this happens | Attacker gets | Still protected |
|---|---|---|
| Public directory files alone | Roughly user *count* | Specific membership of numbers |
| Directory key + artifacts | Offline “who is registered” over the phone space | Address books (blinding hides queries) |
| Deposit Redis dump | Counts / timing at indexes — not phone labels if ops rules hold | Pair labels and payloads (classically) |
| L2 request path alone | Not the match graph from account identity | Envelope payloads, still sealed. The account↔`idx` binding is *absent as a record*, not merely unlogged |
| L1 + L2 logs with tight timing | Possible attribution of *new* deposits to accounts | Steady-state re-asserts much harder |
| Fake keys in directory | Read/forge envelopes for victims | Untampered users; self-check catches your own record |

**Structural musts:** deposit records carry no account id; the spent-token store (Valkey) is a
**separate** instance; deposit store uses RDB; spent-token store uses AOF; never log `idx` or redeemed
ticket nonces next to each other.

## Membership privacy caveat

L1 is permanently a one-sided membership oracle for anyone who already knows a number. The product
delivers **mutual connections**, not mutual membership secrecy. That trade bought “no server match
secret in L2.”

Rule for other APIs: anything keyed by a user identifier must require proof of an established mutual
match, or must not exist. Do not accidentally rebuild a public “is this number registered?” outside
L1’s rate-limited path.

## Abuse controls (engineer view)

Cryptography moved bulk attacks **online**. Quotas are part of the security argument, not optional
polish.

| Control | Where | Notes |
|---|---|---|
| Per-number daily quota | L1 OPRF, metered by trust-relay | Shared by every wallet on the number, limit by attestation tier (strong 2 000/day). Protects the registered-user set |
| Sliding cumulative L1 cap | trust-relay Redis | 10 000 evaluations / 180 UTC days per verified number |
| Fixed weekly ticket batch | L2 `sync` | ~512 tokens/epoch. Buying more write budget means buying more verified phone numbers, not just sending more traffic |
| Attestation | Issuance only | Larger L1 daily (and PP batch), never a gate |
| First `sync` after L1 lookup | Client | Uniform 2–15 minutes later, never in the lookup session; same-session ban kept until OHTTP re-eval |
| Dummy queries / padding | Client + deltas | Hide “how many contacts just added” and growth sharpness |
| Edge / IP limits | Cloud Armor in front of the rendezvous | Availability and bill only — **not** the enumeration control |
| Fleet metrics | Unresolvable L1 lookups, L2 failed opens | Integrity / abuse signals |

### OHTTP re-eval for first-deposit delay

Until OHTTP (or an equivalent oblivious relay) is on rendezvous `sync`, do **not** cut first-due below 2–15 minutes or allow same-session deposit. Full trigger text: [architecture open question 3](../00-architecture.md). Lengthen again if minute-scale L1/L2 adjacency is reconstituting match graphs in practice.

### Ticket allotment trade

Fixed-rate issuance means **issuance volume is not a usage signal**. Outlier detection that used to
imagine “this account deposited too much” does not apply the same way on L2. The residual
enumeration prize is also narrower than it sounds: junk deposits toward numbers *you* control reveal
who has *those* numbers saved — not the whole social graph.

**But the bound is cheaper at launch scale than it sounds.** Sweeping a 100k user base against one
attacker-held number costs roughly a dozen verified accounts at the honest write floor — or a single
account and about a hundred days. Affordable either way, not “years.” The old per-account quota
permitted exactly the same thing, so this is not a regression. It does mean the number worth arguing
about is the **allotment size**, not the unlinkability property.

If tickets run out: degrade by cadence tier, never top-up mid-epoch (see
[03 — Identity](03-identity-and-auth.md)).

### Write-path policy (co-primary until OHTTP)

Implement and CI-test (server) / harness-test (client):

1. `idx` never in URL path  
2. `idx` never in logs / traces / metrics / errors  
3. Prefer RDB on deposit store, AOF on spent-token store  
4. Never log redeemed ticket nonce beside anything index-derived  
5. Store access narrow and audited — no debug dumps to anywhere durable  
6. Never deposit in the same session as the L1 lookup that produced the `idx`  
7. Assert Privacy Pass credential on `sync`, not the account token L1 uses  

Next: [07 — What ships when](07-shipping.md).
