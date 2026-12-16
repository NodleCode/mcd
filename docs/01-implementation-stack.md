# 01 — Implementation stack

**Status: Draft.** A decision record for language, libraries, and the harness that
has to validate [`00-architecture.md`](00-architecture.md). Same rule as the architecture
doc: open to revision until a review freezes it.

## 1. Decision

**Rust on the backend. Native Kotlin and Swift libraries on the client, following
whisper-connect**: we ship the client libraries plus Android and iOS **test-harness apps**
that exercise the libraries and the protocol on hardware, with no dependency on the Nodle App.

No shared Rust core behind UniFFI. An app team integrating a native library does not want an
NDK toolchain, four ABIs of `curve25519-dalek` in its APK, or crash reports from inside a
foreign runtime — and whisper-connect has already proven the native-libraries-plus-harness
shape works across Android↔Android, iOS↔iOS and Android↔iOS.

That choice has a cost, and §2 is how we pay it.

## 2. Three implementations of a frozen format: the KAT gate

The design freezes wire formats — filter parameters (§4.1), key-table records, envelope and
index derivation (§5.1), the ratchet (§5.6) — and we will now have **three implementations**
of most of them: Rust builder/server, Kotlin client, Swift client. A disagreement between any
two does not fail loudly: it produces lookups that miss, which §4.4 says the client cannot
distinguish from tampering, so it degrades into the one integrity signal we have and buries it
in noise.

The mitigation is not a shared implementation. It is to make the format's correctness
**testable rather than assumed**, and whisper-connect already established the pattern — its
`harness/vectors/crypto-kat.json` with a `CRYPTO-FREEZE.md`, frozen and cross-verified by independent implementations. Copy it
rather than invent something.

- **Designate a normative implementation.** The Rust builder is it: it produces the artifacts,
  so its output *is* the format by definition.
- **Freeze known-answer vectors** covering every derivation and codec: canonicalization,
  OPRF input construction, tag and bucket derivation, filter encode/decode, key-table
  encode/decode and trial decryption, `idx`/`k_lo`/`k_hi`, the ratchet's `idx_pq`, manifest
  parsing.
- **Every implementation passes the whole corpus in CI**, as a merge gate. Three
  implementations that all pass a frozen corpus are safer than one implementation nobody
  tested, which is the honest comparison.
- **Include the cases that break naive code**, not just happy paths: zero tags, full buckets,
  eviction chains, partition boundaries, generation rollover, records that must fail to
  decrypt. The subtleties are listed in
  [`references/cuckoo-filter-fan-2014.md`](references/cuckoo-filter-fan-2014.md) §3–4.
- **And the cases the composition review turned up** (architecture §5.1), which matter more than
  codec bugs because they fail silently in a *security*-relevant direction rather than a
  functional one:
  - the **`lo`/`hi` ordering rule** at inputs where byte-wise and numeric order disagree
    (`+12` before `+9`) — a disagreement here makes both sides pick the same `side` and the pair
    never matches, with no error on any path;
  - **`ctx` encoding** at generation values where a bare concatenation would collide
    (`(1, 23)` against `(12, 3)`);
  - a published key that is the **identity element**, which must be rejected — see §4, where
    the platform libraries disagree;
  - **self-pairing**, i.e. a user's own number in their own address book, which derives
    `side = 0` on both sides and must be skipped rather than deposited;
  - a released envelope that **must fail to open** and be counted rather than raised
    (architecture §5.2);
  - **manifest epoch chaining** — a monotonic `epoch`, a `prev_manifest_hash` that matches, and the
    reserved log-root field parsed and ignored by a phase-0 client. These exist so key transparency
    is a retrofit (architecture §4.2, §4.4), and a corpus that omits them lets an implementation
    quietly drop the fields that make the chain verifiable in retrospect;
  - and, from the parameter-set decision, a bootstrap payload of **each field tag** at the padded
    constant length — the vector that catches an implementation padding outside the AEAD instead of
    inside it, which would leak migration phase through ciphertext length (architecture §5.1);
  - and, from the `v1` wire freeze, the **`ack` flag** set and clear, plus a payload with an unknown
    flag bit, which must be ignored rather than rejected (architecture §5.1). Match then leave
    (architecture §5.2) drives both sides' `drop` from that bit, so two implementations disagreeing
    on it strand an introduction silently. Alongside it, the **re-assertion epoch** as an absolute
    UTC day number, with envelopes 22 days behind and 2 days ahead of the receiver's day that must
    complete no introduction, an equal epoch carrying a same-day `ack` that must be accepted, and a
    lower epoch than one already seen that must be ignored (architecture §5.1).
- **And the Privacy Pass redemption path** (architecture open question 3), which is a third frozen
  format across the same three implementations. Most of it comes free — [RFC 9578](https://www.rfc-editor.org/rfc/rfc9578.html)
  Appendix A ships vectors for token type 0x0002 and [RFC 9474](https://www.rfc-editor.org/rfc/rfc9474.html)
  ships them for the blind-signature steps, so the OPRF precedent in §4 applies: validated against
  the standard rather than against our reading of it. Three cases are ours to add:
  - **The variant.** RFC 9578 prepares the token input with `PrepareIdentity`, so the scheme is
    `RSABSSA-SHA384-PSS-Deterministic` — and **both** client libraries default to the *Randomized*
    variant (§4). A token built with the default must fail verification, and a vector that asserts
    that failure is what stops a plausible-looking client from shipping tokens the origin rejects.
    It fails closed rather than silently, which is why it is a KAT case and not a security finding.
  - **`token_input` construction** — `concat(0x0002, nonce, challenge_digest, token_key_id)`, and the
    canonical `TokenChallenge` with an empty `redemption_context` that lets a client pre-mint offline,
    using the `issuer_name` and `origin_info` constants frozen in architecture §5.2. A token whose
    `challenge_digest` is for any other challenge must be refused by the origin.
    Two implementations disagreeing here produce tokens that verify nowhere, at 100% rather than
    silently.
  - **The batch wrapper**, since it is the one piece with no normative vectors. trust-relay implements
    open question 3's fallback: `POST /v1/privacy-pass/token-request` with
    `{"tokenRequests": [<base64url TokenRequest>, ...]}`. It has no count field and rejects unknown
    fields, and the response carries `tokenResponses`, `issued`, `remaining`, `allotment`, `epoch`
    and `refreshAfter`.

## 3. Backend

| Need | Crate | Notes |
|---|---|---|
| VOPRF (RFC 9497) | `voprf` | `alloc` for batching; `danger` **not** needed in phase 0/1. Note: [`references/oprf-rfc9497-rust-voprf.md`](references/oprf-rfc9497-rust-voprf.md) |
| ristretto255 | `curve25519-dalek` 4 | Transitive via `voprf` |
| AEAD | `chacha20poly1305` | Key-table records use a fixed nonce, deliberately — cuckoo note §4 |
| KDF / hash | `hkdf`, `sha2` | |
| Manifest signature | `ed25519-dalek` 2 | Ed25519 over the L1 manifest, with a suite byte so ML-DSA is a new suite rather than a new format. Clients verify with libsodium and CryptoKit, which they already carry |
| Privacy Pass redemption (L2) | `rsa` (RustCrypto) | **Not** a Privacy Pass crate. Token type 0x0002 is publicly verifiable, so the origin's whole job is `RSASSA-PSS` verify over `token_input` plus an atomic spent-token write — see below |
| Service | `axum` + `tokio` | Same shape as whisper-connect's rendezvous |
| Property tests | `proptest` | Artifact round-trips — the test that protects the frozen format |

**No `phonenumber` crate.** See §5 — the backend never parses a phone number.

**And `trust-auth` for L1 request authorization, plus Privacy Pass verification for L2**, rather
than anything of our own. Architecture §3.1 settles user trust in
trust-relay: L1 consumes its pairwise-`sub` JWTs; L2
consumes Privacy Pass tokens minted there at verification. Both surfaces are ordinary resource
servers — adopt the JWKS-based verification checklist and the `trust-auth` crate where it applies,
and implement no identity verification here. We verify no Firebase ID tokens, run no attestation
checks at redemption, and hold no session state.

**And the verifier's half is much smaller than "implement Privacy Pass" suggests, which is the point
of architecture §3.1 choosing the publicly verifiable token type.** The rendezvous never blinds,
never signs, and holds no key material: it parses the `Authorization: PrivateToken` header (RFC 9577),
rebuilds `token_input` from the token's own fields, checks `challenge_digest` against its own
expected challenge, verifies one `RSASSA-PSS` signature against the issuer's published key, and
writes the nonce with `SET NX EX` (retention and key-acceptance rules in architecture §9.1). That is an `rsa`-crate call and a Redis
call — which is why the crate table above lists no Privacy Pass dependency and why the ask to
whisper-connect (architecture §11 item 8) is a small one. It also means the immaturity of the Rust
`privacypass` crate — 0.1 stable, 0.2 pre-release, against `voprf`'s 0.5 and `ml-kem`'s 3.9M
downloads — sits on the **issuer** side, in trust-relay, and is theirs to weigh rather than a risk we
inherit at redemption.

What that costs is a **blocking dependency**: trust-relay needs a Firebase phone-verification grant,
an audience-scoped **L1** token profile whose `sub` is a pairwise pseudonym rather than a wallet
address, and **Privacy Pass issuance** for L2 (architecture open question 3) — minted at
verification, not presented as account identity at `sync`. L1 also needs a phone check before
trust-relay mints a pairwise token, quota counted per number rather than per wallet, and a grant
authorizing a generation-0 discovery-key enrollment. trust-relay `v2.2.0` and later provide all of
these. They are off by default until configured (architecture section 3, section 3.1 Status; the
values are in architecture section 8.1), and L1 without the phone check and per-number quota would
count a wallet anyone can mint, so a deployment must configure them. What it
buys is one place where user trust is settled and where both the scarce anchor and the unlinkable
deposit tokens originate.

## 4. Client libraries

The client half is small — blind, unblind, verify a DLEQ proof, parse two artifacts, derive
an index, seal an envelope. What makes it safe to write twice is that **RFC 9497 ships
official test vectors**, so the OPRF client is validated against the standard rather than
against our reading of it, and everything else is validated against §2's corpus.

The one genuine gap is the group. Correcting an earlier claim in this doc that there is
"nothing reputable" for ristretto255 outside Rust — that was wrong:

| Platform | ristretto255 | Assessment |
|---|---|---|
| **Swift / iOS** | **libsodium** (`crypto_core_ristretto255_*`, `crypto_scalarmult_ristretto255`) via Swift's native C interop | Low risk. libsodium is as well-audited as anything we could pick |
| **Kotlin / Android** | libsodium via a **small JNI shim** — LazySodium does *not* expose the ristretto255 functions. Alternatives: `ionspin/kotlin-multiplatform-libsodium`, or `cafe.cryptography:curve25519-elisabeth` (pure Java, from the curve25519-dalek lineage) | Bounded but real work. Confirm the maintenance status of both alternatives before choosing |

Neither platform requires implementing ristretto255 itself, which was the thing worth
refusing. Writing a JNI shim over audited C is ordinary work.

**The identity-element check is ours to write, not the library's** — and the libraries actively
disagree, so this is a live divergence between our own implementations rather than a hypothetical
one. libsodium's `crypto_scalarmult_ristretto255` returns an error when the result is the identity
and `crypto_scalarmult_ristretto255_base` returns one when the scalar is zero, so a Swift client
fails closed **by accident**. `curve25519-dalek` produces the identity without complaint, so the
Rust builder and a Kotlin client on `curve25519-elisabeth` do not. And
`crypto_core_ristretto255_is_valid_point` is not the answer either: it checks canonical form only,
and the identity is canonical. Architecture §5.1 says why it matters — an unchecked identity makes
`idx` publicly computable for every pair involving that user — and §2 lists it as a KAT case.

**ML-KEM, for the §5.6 ratchet — resolved, and it decided the parameter set.** This was the open
item; it is now closed on both halves, and the answer to the second half is what forced
architecture open question 12.

| Platform | ML-KEM | Floor | Parameter sets |
|---|---|---|---|
| **Rust** | `ml-kem` (RustCrypto) | — | 512 / 768 / 1024 |
| **Kotlin / Android** | BouncyCastle 1.78+ | — | 512 / 768 / 1024 |
| **Swift / iOS** | **`swift-crypto`**, BoringSSL-backed | **iOS 13** | **768 / 1024 only** |

Two conclusions. **No platform needs a fallback** — `liboqs` is off the table and the iOS OS floor
is not a constraint, since `swift-crypto`'s backend is annotated available from iOS 13 rather than
requiring the iOS 26 CryptoKit APIs. (CryptoKit's `MLKEM768`/`MLKEM1024`, plus their Secure Enclave
counterparts, are a later optimisation, not the dependency.)

**Blind RSA, for the Privacy Pass client (architecture open question 3) — and it is the least
troublesome of the three primitives, which is not the answer this section expected.** The client's
job is RFC 9474's `Blind` and `Finalize` around trust-relay's `BlindSign`, in the
`RSABSSA-SHA384-PSS-Deterministic` variant that RFC 9578 token type 0x0002 requires.

| Platform | RFC 9474 (RSABSSA) | Floor | Assessment |
|---|---|---|---|
| **Rust** | `blind-rsa-signatures`, or `privacypass` for the full token flow | — | Issuer side only, and it lives in trust-relay rather than here (§3) |
| **Swift / iOS** | **`swift-crypto`** — `_RSA.BlindSigning`, BoringSSL-backed, first-party Apple | **iOS 13** | Low risk. `RSABSSA_SHA384_PSS_Deterministic` is a named parameter set in the library. Same package and same floor the ML-KEM decision already takes |
| **Kotlin / Android** | **BouncyCastle** — `RSABlindSignatureClient`, documented as RFC 9474, with `RSABSSA_SHA384_PSS_DETERMINISTIC` | — | Low risk, and **no JNI shim** — unlike ristretto255. Same BouncyCastle dependency ML-KEM already brings |

Three things worth drawing out. **Neither client implements a primitive**, which is the bar this
section sets; both consume a named RFC 9474 variant from a library they already depend on for ML-KEM.
**The awkward platform inverts** — Android is the easy one here, having a first-class API where
ristretto255 needed a shim. And **both libraries default to the *Randomized* variant**, which is the
wrong one: RFC 9578 prepares with `PrepareIdentity`, so the parameter set has to be passed explicitly.
That fails closed at redemption rather than silently, and §2 carries it as a KAT case.

Note also what is *not* needed on the client: no P-384 arithmetic. Had architecture §3.1 taken RFC
9578's privately verifiable type instead, the client would need raw scalar multiplication on P-384,
which neither CryptoKit nor `swift-crypto` exposes publicly and libsodium does not implement at all —
so that branch would have meant a BoringSSL FFI on iOS for the *client*. The publicly verifiable type
is better supported on both ends.

And **ML-KEM-512 does not exist on iOS.** `swift-crypto`'s `MLKEM.swift.gyb` enumerates exactly
`MLKEM768` and `MLKEM1024`; a repository-wide search for `MLKEM512` returns nothing, including in
the vendored BoringSSL, which ships only `MLKEM768_*` and `MLKEM1024_*`. Since §6 previously
proposed 512 to fit whisper-connect's 1032-byte envelope, that route would have meant carrying
`liboqs` in the iOS client for a parameter set neither Apple, BoringSSL nor the TLS ecosystem
deploys. Architecture §5.6 takes **768** instead and pays for it in envelope size.

## 5. Phone-number canonicalization

Three questions, and the first one collapses most of the problem.

**Is it only needed on clients? Yes — and that removes the risk this doc previously called
its weakest dependency.** Firebase Authentication returns the verified number already in
E.164, so the *registered user's own* number arrives canonical. The backend never parses: it
takes the number an enrollment request carries, asserts it is syntactically well-formed E.164,
and evaluates the OPRF on it. It stores no number.
What needs real parsing is **address-book entries**, which are arbitrary local strings and
exist only on the client. So canonicalization is client-side, in each client's native
language, and there is no Rust libphonenumber in the stack at all.

**Should we implement it ourselves? No — and it would be less safe, not safer.**
libphonenumber's difficulty is almost entirely **metadata**, not algorithm: ~250 regions of
national-prefix rules, renumbering history, and validity ranges that change over time.
A homegrown parser does not fail on obscure edge cases in testing; it fails silently in a
country we launch in two years from now, and nobody notices until discovery stops working
there. Mexico's 2019 removal of the mobile "1" prefix and Argentina's mobile "9" are the
canonical examples of behaviour that is metadata, not logic.

**But there is a narrower thing we should own, and it is the part that makes this safe.**
We do not need general-purpose phone-number parsing. We need a **total, frozen function**
from (raw string, default region) to *canonical E.164 or reject* — and unlike a general
library, **we have a free reject option**. A contact we decline to canonicalize is simply not
discoverable, which §4.4 already requires be indistinguishable from "not registered". So we
can afford to be strict where a phone library cannot:

1. **Own the contract, not the parser.** Specify our canonicalization as: parse with the
   platform's libphonenumber at a pinned metadata version, require the result to be a valid
   number of an expected type in a supported region, then format to E.164 — and **reject
   anything else** rather than guessing.
2. **Pin the metadata version and carry it in the manifest** as protocol state, exactly as
   §3 already implies by treating a canonicalization change as a key rotation.
3. **Fixtures from a normative implementation**, which is the approach you suggested and it is
   the right one: generate the corpus from Google's libphonenumber (Java) at the pinned
   version — thousands of raw inputs per launch region, including the messy real-world formats
   and the known-hard jurisdictions — and gate both clients on it in CI.
   - One honest caveat: if the Android client uses that same Java library, its conformance
     test is close to tautological. The corpus earns its keep on **iOS** (`PhoneNumberKit` or
     `libPhoneNumber-iOS`, which consume Google's metadata through a port), and on **catching
     drift** when either platform's library or metadata is upgraded. That is still most of the
     value, but do not mistake a green Android run for evidence.
4. **Prefer launch geographies with stable numbering plans.** This is a second reason to
   concentrate launch markets beyond the discovery-quality argument in §3 — the jurisdictions
   where libphonenumber behaviour has historically churned are exactly the ones where two
   implementations are most likely to disagree.

## 6. Reusing whisper-connect's rendezvous — decided

**Decided: reuse it, on Memorystore, at `rendezvous.nodle.com`.** whisper-connect ships a
production `rendezvous/`
service — Rust on Cloud Run with a Redis/Memorystore store, a live custom domain, an IP-based
limiter, and a coverage-gated CI — and §11 of the architecture doc already said this
infrastructure should be shared. What transfers as-is:

| Their behaviour | Ours needs | Verdict |
|---|---|---|
| `PUT /v0/slot/{tag}` — blind put | Deposit at `idx` | **Compatible** |
| `POST /v0/poll {tags}` — **bare read** | `sync` must be **upsert-and-read, never a bare read** (§5.2) | **Incompatible.** See below |
| No delete — records leave by TTL only | `drop(idx, side)`, which ends every match — both sides leave after confirming — and every deliberate stop (architecture §5.2) | **New verb, load-bearing.** Additive, and needs **no credential** — knowledge of `idx` is the authorization (§5.2), so it costs them no token verification, only edge limiting |
| Multiple envelopes per tag, appended until quota | **One** per `(idx, side)`, replaced whole on every `sync` | **Semantics change**: replace, not append. Their append-until-quota path would let either party squat the other's side (architecture §5.2) |
| Fixed 1032-byte envelope | ~80 B of payload, frozen at **256 B** | **Per-namespace constant**, smaller than theirs. See below |
| IP/slot-based, identity-free limits | A Privacy Pass allotment, which architecture §5.4 calls L2's only throttle | **Aligned on posture** (§6.3), since redemption names nobody. Still needs an **IP-limiter exemption** for `v1/sync` — see below — and token verification on the endpoint (architecture §11 item 8) |
| Redis / Memorystore store, TTL | Store on `idx`, TTL, re-assertion | **Compatible** |

**The bare read is the blocker, and it matters more for us than for them.** Their poll takes
a list of tags and returns whatever mail exists. In our threat model the parties themselves
are the adversaries: X, who holds `x`, can compute `idx(X,Y)` and would be able to poll it to
learn whether Y deposited toward X **without depositing itself** — which is exactly the
collapse of mutuality §5.2 forbids. The fix is additive rather than a change: a new
`POST /v1/sync` endpoint implementing upsert-and-read with the side-differing release rule,
alongside the existing `v0` endpoints, which stay untouched. That satisfies "trivial changes
which would not impact the whisper-connect protocol" in the strict sense — no existing wire
semantics move.

**And `idx` goes in the body, never in the path — which is the one place their shape must not be
copied.** `PUT /v0/slot/{tag}` puts the index in the URL, and Cloud Run logs request paths by
default, so an index in the path is an index written next to whatever else the edge records — the
caller's account while `sync` was account-bound, and its address now. Architecture §7.2 item 1
carries it as policy, and open question 3 explains what remains joinable once the account is gone. `POST /v1/sync` is body-based already; the point is that it must stay that way,
because "tidying" it into a RESTful path later would silently undo the control. Worth mentioning to
their team as an observation about `v0`, though it is their call and their threat model.

**Their IP limiter needs an exemption for `v1/sync`, and we would otherwise inherit it silently.**
This section previously read the limiter mismatch as being only about posture (§6.3) — that we are
stricter than they are. The other half is operational and points the opposite way: their thresholds
are tuned for BLE encounter traffic, and ours looks nothing like it. Every poll is a write
(architecture §5.2), open question 3 forbids batching indices, and mobile clients sit behind CGNAT
where thousands of unrelated users share one egress address — so a threshold that is sane for them
could lock out an entire carrier for us. Architecture §8 explains why IP limiting cannot be our
control in any case, and why an oblivious relay retires the signal altogether. The exemption is
item 6 on architecture section 11's list: `/v1` has its own per-address ceiling,
`V1_RATE_PER_REMOTE_PER_MIN`, independent of `v0`'s, and Cloud Armor enforces the same per-path
ceilings at the load balancer.

**The envelope size is per-namespace, and ours is 256 B.** The fixed size is a *feature*: it is the
deposit padding §8 says we want, already built. This section first argued for **1280 B**: an
ML-KEM-768 public key is 1184 B, the ratchet needed `kem_pub` and `ct` live at one index, so the
deposit went one field per envelope and our namespace took a constant big enough for the larger
field. The `v1` wire freeze (architecture §5.2) removed the premise — matched pairs now confirm and
leave the store, so the ratchet has no record to protect there (architecture §5.6 status) — and with
nothing deployed to stay compatible with, the constant was sized to the payload instead: ~80 B
today inside 228 B of padded plaintext.

What survives from the earlier argument is the shape of the ask. Fixed size is a privacy property
*within* a protocol, and we are already adding a separate endpoint and a separate key namespace, so
**a per-namespace constant preserves it exactly** while leaving their 1032 B alone. A revived
ratchet would need a namespace of its own at ~1280 B.

**The limiter mismatch has been decided rather than left pointing.** Their identity-free posture was
what our open question 3 aspired to, and phase 1 adopts it: an anonymous-credential allotment
rather than a per-account counter. It is more work than an `INCR`, and §6.3 records what the reuse
case gains and what still has to be agreed with their team.

### 6.1 What the decision settles

- **L2's hostname**, at `rendezvous.nodle.com`, served by a global HTTPS load balancer with Cloud
  Armor, with Cloud Run ingress limited to it. L1's directory is reached at its `run.app` URL.
- **Post-quantum TLS, already on.** The load balancer negotiates `X25519MLKEM768` with no SSL
  policy on the proxy, and a classical-only client connects unaffected. Google Front End is doing it by default. We have
  the protection but no control over it, so monitor it and alert on regression (architecture section 7.2).
- **The counter store: Memorystore**, not Firestore. `INCR`/`EXPIRE` is the canonical
  rate-limit primitive and the instance exists.

### 6.2 What the decision obliges us to handle

The rendezvous Terraform in the infrastructure repository
exposes the knobs, and these are ours to get right:

1. **Key namespacing.** Their slots are keyed by a 16-byte tag; ours by `idx`. One Redis, two
   protocols — namespace the key space per protocol so neither can address the other's records.
2. **`SLOT_TTL_SECS` is a single global value, and we need our own.** The `v1` wire freeze
   (architecture §5.2) set **one** value for our namespace, **7 days**, against whisper-connect's
   72 h for theirs, with **no `ttl_class` on the wire**. A separate TTL for `idx_pq` is
   rejected: the rendezvous cannot tell `idx` from `idx_pq`, so a second TTL needs a client-supplied class,
   which is a snapshot-visible migration-phase label, and once matched pairs leave the store every
   record re-asserts daily, so one short TTL serves all of them.
   - **The envelope size needs the same treatment**, so ask for both at once. §6 settles ours at
     256 B against their 1032 B, and a global constant cannot serve both. One change to the
     service — configuration keyed by namespace — covers TTL and size together, which is why
     architecture §11 lists them as adjacent items rather than separate negotiations.
   - **One namespace, one size**, though — do not give bootstrap records their own. A shorter
     constant for steady-state records would let a snapshot dump distinguish mid-migration pairs
     from migrated ones, which architecture §5.6 says should require a *continuous* observer. The
     padding is the property.
3. **`redis_persistence` is optional, and for us it should be on — as RDB, not AOF.** L2 match state
   exists *only* in this store. A flush loses every deposit; recovery is automatic through
   re-assertion but takes up to a sync cadence, so the visible failure is roughly a day of silently
   degraded discovery.
   - **The mode is a privacy decision, not only a durability one.** AOF is a command log, so it
     preserves the ordering and adjacency of every write in the instance — which is how a replay log
     hands over a join that the state itself does not contain. That argument was originally about the
     quota increment landing beside the deposit write; Privacy Pass removes the account from the
     request, so what it now guards is any future co-located identity-bearing write, which is exactly
     the class of change item 5 exists to prevent. An RDB snapshot holds state with no ordering, and
     no timing beyond each key's expiry. An expiry of write time plus the TTL would date every
     deposit, so the rendezvous rounds each `v1` key's expiry up to the next UTC midnight after that
     (`PXAT`).
     Prefer RDB **for the deposit instance**, and note the durability cost is bounded by the
     recovery behaviour above: losing a snapshot window costs up to a sync cadence of degraded
     discovery. Architecture §7.2 carries this as item 4.
   - **The spent-token instance wants the opposite, and that is not a contradiction.** Losing a
     window of spent nonces permits replay of every unexpired token in it, so that instance runs
     **AOF** — it holds no `idx` and no identity, so there is no adjacency to leak. One store needs
     amnesia and the other needs durability, which is a second independent reason they are separate
     instances (architecture §7.1, §9.1).
4. **RAM, not disk.** Redis holds everything in memory, and the envelope is a fixed size rather
   than our ~140 B. At their 1032 B that is ~575 MB at a 100k base and ~52 GB at 1M; at **our
   1280 B** it is ~715 MB and ~64 GB, and the ratchet's bootstrap holds up to two envelopes per
   side rather than one — see the revised architecture §5.4 note. Since the `v1` freeze both terms
   shrink: records are 256 B, and matched pairs leave the store, so these figures are ceilings. Fine now, the dominant cost
   later, and envelope size is the only lever, which is exactly why item 2's constant is worth
   getting right rather than rounding up.
5. **The spent-token set goes in a separate instance**, not merely a separate key space. This started as
   the same concern as item 1 and became sharper when `sync` was still account-bound; Privacy Pass
   closes the account↔`idx` join on the wire, but co-locating spent-token tracking with deposits
   still risks operational adjacency in dumps and AOF — and a nonce beside an `idx` is a joinable
   record even though the nonce names no account. A second instance achieves separation
   **topologically**: the deposit store then contains no identity at all. L1's pairwise-`sub` counters
   may share the spent-token instance — they never touch `idx` — but must still never share an
   instance with the deposit store. As deployed they share neither: they are trust-relay's quota
   counters, in trust-relay's own Redis.
   - **Size it against redemptions rather than users, which is the correction the Privacy Pass
     decision forces.** An `INCR` counter per account is a rounding error; a spent-token set is
     redemptions × retention. Nonces are kept two epochs plus an hour (architecture §9.1), so at
     architecture §8's ~17 requests a day and a 100k base that is up to ~24M keys — order 2 GB, and
     ~10× that at 1M users. Treat it as a ceiling: the ~17 a day assumed matched pairs re-asserting
     weekly, and since the `v1` freeze they leave the store. It is a real instance to provision, and
     the epoch length is the lever (architecture open question 3).
   - **The double-spend write must be atomic.** `SET <nonce> 1 NX EX 1213200` in one round trip — a
     `GET` followed by a `SET` races across service replicas, and a lost race is a free second
     redemption. This is the one place where the reuse gets us nothing, since their `v0` path has no
     equivalent.

### 6.3 Alignment with whisper-connect's limiter posture

**Their limiter is identity-free by design; our L2 throttle is a Privacy Pass allotment.** Their
README states identity-free limits as a privacy property. Phase 1 redeems unlinkable tokens at
`v1/sync` (architecture open question 3), so no named account is on the
deposit path. What remains is operational:
issuance is identified (phone-verified account at trust-relay), redemption is not, and the
spent-token store must stay topologically separate from deposits (§6.2 item 5).

Reusing their service therefore **aligns** with their posture on `v1/sync` rather than running beside
it with a logging-policy workaround. Identity-free limits are no longer a trigger that pulls Privacy
Pass forward; Privacy Pass is already the phase-1 design.

**But do not let the posture alignment stand in for the ask, because they are different
conversations.** Agreeing that identity-free limits are the right principle is not agreeing to verify
RFC 9578 tokens inside their production service, and that ask is now on architecture §11's list as
item 8. Two things make it a small one and both are worth leading with: the origin's half is a
`RSASSA-PSS` verification against a published key plus one `SET NX EX` — no blind signing, no key
material, no issuer state (§3) — and the endpoint is new (`v1/sync`), so nothing about `v0` moves.
What is genuinely theirs to weigh is the second Memorystore instance and its AOF setting (§6.2
item 5), plus the IP-limiter exemption (§6 above, and architecture §11 item 6). Both are in
place: production's spent-token store is its own Memorystore for Valkey instance with AOF, and `/v1`
has its own per-address ceiling.

## 7. Repository shape

Mirror whisper-connect so the layout is familiar to the same reviewers:

```
builder/            # Rust: user table -> artifacts + manifest. Normative for all formats.
directory/          # Rust: VOPRF service
clients/kotlin/     # native Android library
clients/swift/      # native iOS library
harness/vectors/    # crypto-kat.json + CRYPTO-FREEZE.md — the §2 gate
harness/sim/        # N synthetic users, protocol-level end-to-end
harness/android-harness/   # device app: exercises the library, no dependency on the Nodle App
harness/ios-harness/       # ditto
```

## 8. What the prototype must measure

Every one of these is a number the architecture doc asserts, and an unvalidated assertion in
a design doc is a liability:

| Claim | Where |
|---|---|
| ~4.4 B/user filter, ~54 B/user key table | §4.2 |
| FPP ≈ 2^-29.4 empirically | cuckoo note §2.3 |
| Achieved load factor and insertion-failure onset at `b = 3` | cuckoo note §6 |
| Batch OPRF cost for a ~500-contact address book | §4.1 — and measure it **twice**, since key transparency adds a second batched evaluation under the non-rotating `k_log` (§4.1, open question 10). Two round trips rather than two per contact, but it doubles load on the endpoint §8 calls a compute amplifier. **Measured** (`directory/examples/oprf_cost.rs`, M1 Pro, one core): a 500-element request costs ~39 ms of server CPU, element decoding plus batched evaluation and its DLEQ proof, so ~78 µs an element. Phase 2's `k_log` batch makes it ~78 ms. At the §8.1 limits that is ~0.4 ms a day for an unattested caller and ~39 ms for a strong one |
| Trial decryption "sub-millisecond for a whole address book" | §4.1 |
| ~50 µs per contact for envelope derivation | §5.1 |
| **The unresolvable-lookup baseline** | §4.4 — an alert threshold nobody has computed is not a control |
| **That no log, span, metric or error carries `idx` — or the redeemed nonce** | §7.2's write-path policy — not a measurement but a **merge gate**, in the same spirit as §2: exercise `sync` with a Privacy Pass credential and assert neither the test index nor the nonce appears in emitted telemetry in any encoding. Residual address/timing join until OHTTP; account join closed structurally (architecture open question 3) |
| **The spent-token set's real size per epoch** | section 6.2 item 5 — the ~2 GB figure is arithmetic from an assumed 17 requests a day, and the sim (section 7) is what turns it into a measurement. It sizes an instance and it is the number the epoch length trades against |
| **Token batch size and issuance round-trip time** | Architecture open question 3's allotment — ~750 KB per client per epoch at 354 B a token is a projection, and the harness apps are where a weekly refresh either is or is not invisible to a user on mobile data |
| **The L2 failed-open baseline** | §5.2 — same argument, different signal, and after the composition review it is the only aggregate check behind the deposit quota |
| Canonicalization agreement across both clients | §5 — the fixture corpus, as a gate |

## 9. What would change these decisions

- **Moving off ristretto255** to P-256 for HSM custody (§7) would make both client libraries
  markedly easier — CryptoKit and the JVM both cover P-256 natively, and the JNI shim in §4
  disappears. That makes the curve choice partly a client-effort decision, not only a KMS one.
- **Re-introducing an account-bound `sync`**, behind a flag or otherwise. Do not: Privacy Pass
  is what keeps the account off the deposit path (§6.3).
- **Growth past the point where Redis RAM dominates the bill** (§6.2 item 4). The lever is
  envelope size, and shrinking it means breaking the shared fixed size — so this surfaces as a
  negotiation with whisper-connect before it surfaces as a store migration.
- **Shared availability becoming unacceptable.** One service means our deploys can break a live,
  hardware-verified product and theirs can break discovery. Their separable-edge design and
  coverage gates contain it, but the fate is shared and that is a real cost of the decision.
- **The fixture corpus showing platform canonicalization divergence** we cannot narrow away.
  That argues for shrinking the accepted input domain further, not for a different language.
