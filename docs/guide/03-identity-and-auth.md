# 03 — Identity and credentials

**Canonical detail:** [`../00-architecture.md`](../00-architecture.md) sections 3, 3.1 and open
question 3.

## Identifier

Everything hangs off a **canonical phone number** (international form, e.g. `+14155551234`).

- Your **own** number arrives from Firebase already clean. The server checks shape and hashes — it
  does not parse messy local formats.
- **Contacts** are parsed only on the device. If the app cannot confidently normalize a contact, it
  **skips** that contact. Skipped looks the same as “not on Nodle.”
- Changing how numbers are normalized is treated like a **key rotation**.

Launch markets should be **concentrated** (hit rate for “N of your contacts are here”), not chosen
on SMS price alone.

## Registration flow

```mermaid
sequenceDiagram
  participant User
  participant App
  participant TR as trust-relay
  participant FB as Firebase phone auth

  User->>App: Sign up
  App->>TR: Wallet sign-in (SIWE)
  App->>FB: Phone auth (SMS or instant)
  FB-->>App: Firebase ID token
  App->>TR: Verify phone with ID token
  TR-->>App: Phone-verified session
  TR-->>App: Weekly Privacy Pass ticket batch
  App->>TR: Second sign-in for the L1 audience
  TR-->>App: L1 credential (pseudonymous subject)
  App->>App: Create device seed and keys
  App->>FB: Refresh ID token
  FB-->>App: New Firebase ID token
  App->>TR: Enrollment grant for the discovery key
  TR-->>App: Single-use grant (number, key digest)
  App->>App: Enroll discovery public key with the grant
```

The app talks to Firebase itself. trust-relay checks the resulting ID token locally and never sends
an SMS. The L1 credential comes from a **separate** sign-in, because a session's audience is fixed
when it is created.

Enrolling the first key (and re-rooting after total loss, or deleting the enrollment) also needs a
trust-relay **enrollment grant** that ties the verified number to the discovery public key (a delete
grant carries no key). Each Firebase ID token buys one
trust-relay operation, so the app refreshes its ID token for the grant. That needs no new SMS while
the phone sign-in is under 5 minutes old. The grant is valid for 5 minutes and is single-use.
Re-roots and deletes are limited to one each a day per number. trust-relay takes the app's word for root vs. re-root,
so the enrollment endpoint checks it.

The L1 credential is only issued once the number is verified, and L1 quota is counted per phone
number, not per device.

Both behaviours come from trust-relay and are off until its configuration switches them on. See
the end of this page.

SMS is for registration and rare re-checks (e.g. number recycling), not every discovery run.

Device attestation (Play Integrity / App Attest) is a **quota boost**, not a hard gate:
unsupported phones still work with a smaller ticket allotment.

## Keys on the device

One seed on the phone yields two keys:

| Key | Job | Leaves the device? |
|---|---|---|
| Discovery private key `x` | Forms shared secrets with contacts for L2 | Private: never. Public half published via L1 |
| Enrollment signer `sk_enroll` | Authorizes *your own* key rotations | Private stays. Signatures are public/auditable |

Hard rule: the discovery key is used for **nothing else** (not wallet, not chat identity).

Key changes:

- Generation 0 / total loss: re-verify the phone number (**re-root**).
- Later generations: signed by the previous enrollment key (a chain auditors can check).
- The signature covers a label derived from the number with a server key, never the number, so the
  published chain can be checked without revealing who is registered.
- The seed is sealed by the phone's secure hardware and moves only by direct transfer to your own
  new device, never through a cloud backup. Losing every device means a re-root.

## What each API accepts

| Surface | Credential | Why |
|---|---|---|
| Registration | Phone verification via trust-relay | Creates the scarce identity |
| Key enrollment / rotation | Phone verify (gen 0 / re-root) or previous enrollment signature | Directory integrity |
| Artifact download | None | Public by design |
| L1 OPRF | trust-relay JWT whose subject is a per-service pseudonym — no wallet address, no phone number | Protects the registered-user set from bulk crawl |
| L2 `sync` | One Privacy Pass ticket per request | Authorize write without naming the account |
| L2 `drop` | None (knowledge of mailbox index) | Cleanup must work even if tickets are exhausted |

## Privacy Pass tickets (L2) — engineer view

Think of tickets as **prepaid, unlinkable write vouchers**:

1. After phone verify (and every **week**), trust-relay gives the app a **fixed-size batch** in one
   round trip (batched issuance).
2. Batch size does **not** depend on how many contacts you have (that would leak usage to the issuer).
   Rough order: sized for a large address book’s daily writes across the week, on the order of
   hundreds of KB of tickets per client per week.
3. Attestation can make the batch larger, never blocks issuance.
4. Tickets are minted so the app can hold them offline — nothing binds a ticket to one particular
   request (the challenge carries an *empty redemption context*), which is what lets a client stock
   up ahead of time. Double-spend protection is therefore the **spent-nonce store** at L2, which
   must be atomic and durable.
5. Each `sync` spends one ticket. Tickets cannot be tied back to the account at redemption.
6. L2 checks the ticket with a **public** verification key (no callback to trust-relay, no private
   issuer key on the rendezvous). The type is RFC 9578’s `0x0002`: *blind* RSA, so the issuer cannot
   recognise a ticket it signed, and *publicly verifiable*, so checking one needs only the published
   key.
7. Spent ticket nonces live in a separate Valkey instance so they cannot be dumped next to deposits.

If the app runs out of tickets mid-week: **do not ask for a top-up** (that would leak activity).
Degrade instead — keep daily writes for unmatched / bootstrapping pairs, defer quiet matched pairs
to the next week. Always allow `drop`.

Tickets are device cache: restore from backup starts empty and refreshes from the existing
trust-relay session (no new SMS).

## trust-relay status

trust-relay provides:

1. Firebase phone-verification grant  
2. L1 audience token whose subject is a per-service pseudonym (not the wallet address)  
3. Privacy Pass issuance (publicly verifiable type, weekly fixed batch)

And, from `v2.2.0`:

- **Phone check on the L1 token.** The L1 credential is refused (`403 phone_unverified` or
  `phone_blocked`) unless the wallet has a live phone verification and its number is not blocked.
- **L1 quota per phone number**, shared by every wallet on the number, with the limit chosen by the
  calling device's attestation level.
- **Enrollment grant** for the first discovery key and for re-roots. The `delete` grant kind
  needs `v2.4.0` or later.

**Configuration.** MCD needs these trust-relay values (architecture section 8.1):

| Setting | Value for MCD |
|---|---|
| `pairwise.audiences`, `pairwise.require_phone` | `mcd-directory`, the L1 audience |
| `auth.default_scopes`, `quota.paid_scopes` | add `mcd:oprf`, the L1 scope. One unit is one phone number evaluated |
| `quota.cohort_limits` for `mcd:oprf` | Per day: unattested 5, basic 10, device 100, strong 2 000. Lower tiers stay steep so discovery fills in over days; `strong` clears a p99 book in one day. Sliding cumulative 10 000 / 180 days caps long-horizon probing |
| `phone_verification.enrollment_grant.enabled` | `true` (audience `mcd-enroll`, 300 s, 1 re-root and 1 delete per number per day) |

One detail changes the numbers above: ticket budgets are per **phone number**, shared by
all of a user's devices (up to 5 wallets per number), not per device.

Next: [04 — Directory (L1)](04-directory-l1.md).
