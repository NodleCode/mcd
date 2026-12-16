# 00 — Architecture

**Status: Phase 1, deployed to production (L1 directory and rendezvous `v1`). What is frozen says
so, chiefly the `v1` wire in section 5.2 and the formats under the KAT gate.**

**Reading path for software engineers:** start with the plain-language companion in
[`guide/`](guide/README.md). That guide must not disagree with this file — if it does, this
file wins.

## 1. Problem statement

Let a user learn which of their existing contacts use a Nodle service — and let two
users connect — **without the service ever seeing anyone's address book**, and without
publishing anything an outsider can mine for registered users.

Contact discovery as deployed by WhatsApp/Telegram uploads the user's contacts (or
trivially reversible hashes of them). The phone-number space is ~10^10, so any
unkeyed published structure (hashed lists, Bloom/cuckoo filters of plain hashes) is
enumerable offline; large-scale crawling of deployed messengers has been repeatedly
demonstrated (Hagen et al. NDSS '21, and a 2025 enumeration of ~3.5B WhatsApp
accounts). Signal's answer is trusted hardware (SGX). Ours is cryptographic.

## 2. Design summary

Two layers sharing one identity foundation. Both are borrowed from peer-reviewed work and
adapted; neither requires trusted hardware or a threshold/DKG setup. **They are not
independent:** L2 takes its per-user public keys from L1's key table (§4.1), so L1 is a
hard dependency rather than an optional onboarding layer.

| Layer | Question it answers | Based on | Exposure model |
|---|---|---|---|
| **L1 Directory** | "Which of my contacts are registered?" (one-sided bootstrap) | Kales et al. '19 / Hetz et al. '23 (unbalanced OPRF-PSI) | Anyone holding your number can learn you are registered — online-only, rate-limited |
| **L2 Rendezvous** | "Do X and Y *both* want to discover each other?" (mutual) | Mutuality semantics of Hoepman '22, over static-static ECDH on client-generated keys | Nothing revealed unless both sides acted toward each other — and no server secret can reveal it either |

A connection is only ever established through L2. L1 does double duty: the onboarding
moment ("N of your contacts are here") *and* key distribution for L2. An **L2-only**
variant would have been the maximally private option — it no longer exists, and the
membership-privacy ceiling that follows is spelled out in §5.5 (open question 2, closed).

Deliberate trust decisions:

- **No key-issuing authority for L2 at all.** Hoepman's master secret `s` lets its holder
  mint identities and probe anyone's mutual relationships; splitting it across two
  services — our own earlier design — only raises the bar to two breaches. Instead every
  client generates its own discovery keypair and publishes the public half through L1, so
  **no party anywhere can compute a pair's envelope key** without one of the two private
  keys (§5.1). The cost is that L2 now depends on L1 for key distribution (§5.5).
- **One service per layer in phase 1; no threshold cryptography or DKG, ever.** Since L2
  holds no secret at all, the only key worth splitting is L1's OPRF key, and phase 1 ships
  it in a single service. Chaining it across two later is a **server-side** change
  invisible to clients (§6) — a deployment upgrade, not a protocol migration and not a
  DKG.

## 3. Identity and registration

- Identifier: phone number, canonicalized to **E.164 with a pinned libphonenumber
  version** before any hashing, everywhere. A canonicalization change is a breaking
  event equivalent to a key rotation.
  - **Canonicalization is a client-side concern only.** Firebase returns the verified number
    already in E.164, so a user's *own* number arrives canonical and the server never parses —
    it asserts well-formed E.164 and hashes. What needs real parsing is address-book entries,
    which exist only on the device. Both clients are gated on a shared fixture corpus
    generated from a normative implementation, and **anything we cannot canonicalize
    confidently is rejected rather than guessed** — a rejected contact is simply not
    discoverable, which §4.4 already requires be indistinguishable from not registered.
    Details in [`01-implementation-stack.md`](01-implementation-stack.md) §5.
- Verification: Firebase Authentication phone verification (Blaze). Android instant
  verification avoids the SMS entirely when possible; SMS region policy restricted to
  launch geographies. Verification is **brokered by trust-relay**, which provides a Firebase
  phone-verification grant for this purpose (§3.1) so that user trust is settled in one place for the
  whole backend. The client runs Firebase phone auth itself and presents the resulting ID token to
  trust-relay. trust-relay never sends an SMS. Play Integrity / App Attest is a **quota multiplier,
  not a gate** (§8). SMS is needed **only at registration** and slow-cadence re-verification (number
  recycling), never per discovery run.
  - **The launch-geography restriction is a discovery-quality requirement, not just cost control.**
    L1's whole payoff is the "N of your contacts are here" moment, and N scales with the fraction of
    a given address book that is registered — so it falls with the user count. At 1M users spread
    over a large population that is ~50 matched contacts each; at 100k spread the same way it is
    ~5, and the onboarding moment largely stops existing. Concentration is the lever: 100k users
    inside one metro behaves like a far larger base for hit-rate purposes, while 100k scattered
    globally behaves like almost nothing. Pick launch markets on that basis rather than on SMS
    pricing alone.
  - **The L1 quota spreads that moment over days for most users.** At the §8.1 limits only a
    device calling with a live `strong` attestation (an attested iOS device, or Android at strong
    integrity) evaluates a typical address book on day one; an unattested one takes about a month.
    The client therefore discovers progressively and should spend its first days on the contacts
    most likely to match.
- **There is no separately enrolled device key.** Its only job would be signing the enrollment
  record, and it would not earn its keep. Because §5.4
  requires one key per *number* shared across a user's devices rather than per-device keys, an
  account-level key is exportable for exactly the same reason `x` is, so a stolen phone yields both
  and the thief can rotate. It would buy the *appearance* of theft resistance without the property.
  Leaving it out also removes §7's
  longest-lead-time item, since there is no per-account key to re-enroll across the fleet
  for the post-quantum signature migration.
- Each account instead generates **one seed on device**, yielding two keys by domain-separated
  derivation ([`03-l1-artifact-formats.md`](03-l1-artifact-formats.md) section 8, one pair per key
  index, so a rotation moves to the next index of the same seed):
  - **`x`** — a ristretto255 scalar with `X_pub = x·B`, the **discovery key**, whose public half is
    published in the directory's key table (§4.1) and whose private half never leaves the device.
  - **`sk_enroll`** — a signing key, used for nothing but authorizing this account's own key changes.
    Deriving rather than reusing `x` keeps one secret to back up while avoiding a scalar that is both
    a Diffie–Hellman key and a signing key — the same one-secret-two-keys shape as `k_epoch`/`k_log`
    in §4.1.
- **Key changes are a chain, rooted in phone verification.** Generation 0's enrollment is authorized
  by the Firebase phone verification trust-relay brokers (§3.1); generation N is **signed by
  generation N−1's `sk_enroll`**. So substituting a key requires forging a signature by the previous
  generation, not merely lying at build time — and, unlike an infrastructure assertion, that is
  something a **third-party auditor can check** (§4.4 tier 1, open question 10).
  - **What is signed.** Each generation's signature covers a 32-octet label derived from the number
    under `k_log`, never the number itself, together with the generation, the hash of the record it
    extends, the new discovery key and the new `sk_enroll` public key. The layout is in
    [`03-l1-artifact-formats.md`](03-l1-artifact-formats.md) section 7. Signing the raw number
    would leave the published chain unverifiable to an auditor who does not hold it, and an unkeyed
    hash of it can be inverted by trying every number.
  - **The generation-0 authorization is trust-relay's enrollment grant.** The enrollment endpoint
    needs a statement from trust-relay that *this E.164 was verified just now by whoever is enrolling
    this public key*. `pv` cannot serve: it is presence-only, and its `number_hash` is keyed with
    trust-relay's pepper, so it cannot address `PRF_k(E164)` here. trust-relay therefore issues a
    single-use **enrollment grant** (`POST /v1/verify/phone/enrollment-grant`, enabled in
    production; section 3.1 Status). It carries the E.164, a digest committing to the keys being enrolled, and whether this is a
    root or a re-root, and it carries no wallet or subject. trust-relay cannot know whether a number
    already has a key, so `kind` is the client's claim and **the enrollment endpoint enforces it**.
    The endpoint also verifies the grant as trust-relay's TOKEN-SPEC §11 prescribes: JWKS signature,
    `typ == "mcd-enroll+jwt"`, `aud == "mcd-enroll"`, `pk` equal to the commitment to the keys being
    enrolled, `exp` with **no** clock-skew leeway, and `jti` recorded as spent until `exp`. The
    commitment covers the new `sk_enroll` public key as well as the discovery key
    ([`03-l1-artifact-formats.md`](03-l1-artifact-formats.md) section 7.3), so the grant authorizes
    the next signer too. A `pk` over the discovery key alone
    would let whoever writes the record pair a granted key with a signer of their own.
  - **Total key loss re-roots rather than rotates.** A user who loses the seed cannot sign the next
    generation, so they re-verify the number and re-root the chain — a mechanism §3 already needs for
    number recycling. Re-roots must be recorded as *distinguishable, auditable* events in the
    transparency log, because an operator can always claim one happened; that is where an attacker
    aims, and it is the price of dropping the separate key.
  - The signing key must not be a wallet key or a
    trust-relay session identity, for a reason that is
    permanent rather than incidental: enrollment signatures are fetchable by any matched contact
    (§4.1) and published by the transparency log, so a wallet signer would publish a signed binding
    from a phone number's label to an **on-chain address**, readable by everyone you match with.
- **The discovery key is used for nothing else, ever.** Not XMTP, not a wallet key, and not the
  enrollment signer above. It sits in a published artifact as a stable per-user pseudonym, so any
  reuse elsewhere turns it into a cross-context correlator.
  - Rotatable per user, carrying a generation counter. Losing `x` without a backup
    resets that user's discovery state.

### 3.1 What each surface authenticates, and what it is for

The requirement on every request-bearing surface is **countable, unforgeable authorization — not
identification where it would join to `idx`**, and keeping those separate is what Privacy Pass
(open question 3) delivers for L2 without weakening abuse control. Stating it once here because it
spans both layers and the two halves get conflated constantly.

| Surface | Credential | What it is protecting |
|---|---|---|
| Registration / number verification | Firebase phone verification, brokered by trust-relay (§3) | Establishing the **scarce** identity everything else counts against; **also the minting event** for L2's unlinkable deposit tokens (open question 3) |
| Discovery-key enrollment | Previous generation's `sk_enroll` signs the number's `k_log` label, the new key and generation, and the previous record's hash ([`03`](03-l1-artifact-formats.md) section 7); generation 0 and re-roots are phone-verified (§3) | Directory integrity (§4.4) — a permanent cryptographic binding, not a session |
| Artifact + delta download | **none** | Nothing. Public by construction (§4.2), and correctly unauthenticated |
| L1 OPRF evaluation | trust-relay token, pairwise `sub`, quota-bearing | **The registered-user set**, not the caller — attributable so §8's outlier detection stays possible |
| L2 `sync` | **Privacy Pass** token, **type 0x0002** — blind RSA 2048, the *publicly* verifiable variant (RFC 9578) — one per request, unlinkable across presentations | Mutuality and store capacity (§5.4) — authorization **without** naming the account next to `idx`, and without L2 holding any key |
| L2 `drop` | **none.** Knowledge of `idx` *is* the authorization, for the reason §5.2 already gives | Nothing. `drop` only ever shrinks exposure, so charging a token for it is backwards (open question 3) |

**On L1, authentication does not protect the caller — it protects everyone else.** This inverts the
usual intuition, so it is worth being explicit. Address-book privacy is already unconditional:
blinding is information-theoretic (§7.2), so the server learns nothing about which numbers a client
queries whether that client authenticates or not. What the quota protects is the population, because
§4.1's whole argument is that only the server can scramble and therefore enumeration collapses to
online, rate-limited queries. Remove the counter and the ~10^10 space is enumerable at wire speed —
§1's attack, run against us. §8 rules out edge and IP limiting as a substitute.

**The credential must be scarce, and authenticity is not scarcity.** This is the trap §8 describes,
and it survives being dressed as a signed token: a quota keyed on a freely-mintable identity counts
nothing. Two scarce anchors exist in this design — SMS-verified numbers, and attested devices — and a
wallet address is neither.

**Decided: one authorization authority for the whole backend, and it is
trust-relay.** L1 and L2 consume its tokens as ordinary
resource servers and implement no identity verification of their own. That is a **blocking dependency
on trust-relay** rather than a preference, taken deliberately: standing up a second place where user
trust is settled is worse than waiting for the first one to grow the grant we need, and a temporary
divergence in the auth story tends not to be temporary.

Two changes were required on that side for L1, and a third for L2 — two of them breaking. **trust-relay
provides all three**, with the differences set out under **Status** at the end of this list:

1. **A Firebase phone-verification grant** alongside the SIWE one. This is the scarce anchor and the
   entire point — quotas keyed on a freely-mintable identity count nothing.
2. **An audience-scoped token profile** for **L1** whose `sub` is a **pairwise pseudonymous
   identifier** derived from the phone-verified account, carrying **no wallet address and no E.164**.
   Their spec currently makes `sub` "always the wallet address", so this is a `ver` bump by their own
   versioning rule rather than an additive claim — worth stating plainly. A wallet address in these
   tokens would let the L1 request path link an *on-chain identity* to a quota identity, which is a
   weaker join than L2's account↔`idx` but still worth refusing. Pairwise subjects are a standard
   OIDC pattern, and choosing them per audience also keeps our L1 activity unjoinable to other Nodle
   services' — which is worth having independently of this design. L1 **keeps** the named subject:
   attributability is load-bearing there (§8), and blinding already hides the queried numbers.
3. **Privacy Pass issuance for L2**, as a second token type on the same authority (open question 3).
   At phone verification — and on a fixed weekly refresh against the same scarce account —
   trust-relay mints a **fixed-size batch of unlinkable tokens**. Redemption at `sync` carries no
   account identity. This is what removes the account↔`idx` join from phase 1 rather than
   deferring it; the pairwise `sub` of item 2 is **not** presented to L2 at all.
   - **The publicly verifiable type, and that is load-bearing rather than a detail.** RFC 9578's
     other type is *privately* verifiable, meaning the verifier needs the issuer's private key — so
     L2 would either hold a trust-relay signing key or call trust-relay on every `sync`, and §9.1
     rejects the callback outright. Note what the shared-key route would and would not cost: such a
     key cannot compute any pair's `idx`, so §5.3's "no server holds a secret that reveals a pair"
     survives it, and the residual would only be that L2 could mint its own tokens — a Sybil-bound
     bypass by an insider, not a privacy loss. It is still the worse branch, because type 0x0002
     keeps L2 **key-free**: verification is an ordinary RSASSA-PSS check against a published key, so
     there is no key to distribute to a service another team operates (§11), and no rotation to
     coordinate across two trust domains. It is also the better-supported half on all three
     platforms ([`01-implementation-stack.md`](01-implementation-stack.md) §4).
   - **Batch issuance is one round trip, not one per token.** RFC 9578 carries a single blinded
     message per request, so the batch rides `draft-ietf-privacypass-batched-tokens` §6 (generic
     token batch issuance) — an **active** WG document at revision 08, unlike the dead ARC draft
     open question 3 rejects. If it stalls, the fallback is a vector of RFC 9578 `TokenRequest`s in
     one POST, which is the same wire shape: for a publicly verifiable type every element is
     independent, so batching is concatenation rather than new cryptography. **trust-relay implements
     the fallback**: `POST /v1/privacy-pass/token-request` with `{"tokenRequests": [...]}`, with
     no count field.

**Status.** What trust-relay provides differs from the asks above in ways this design has to
absorb. Its phone check (A), per-number quota (B) and enrollment grant (C) close the gaps for L1,
and they are **configured in production** (see below):

| | As asked above | As provided | Consequence here |
|---|---|---|---|
| Scarce unit | "the phone-verified account" | A **cohort of up to 5 wallets per number** (`number_hash`), since a wallet there is a per-device installation key | Privacy Pass allotment is drawn **per number per epoch**, shared by all of a user's devices, not per client |
| Phone check on the L1 token | Implied by item 2 | **A:** audiences listed in `pairwise.require_phone` mint and refresh only for a wallet with a live phone record whose number is not blocked (`403 phone_unverified` / `phone_blocked`), checked before the SIWE nonce is spent | L1's quota counts a phone number, once its audience is listed |
| Pairwise `sub` | Derived from the phone-verified account | `{ver}:HMAC(K, ver ‖ aud ‖ 0x00 ‖ wallet)`, so **per wallet** | One person is still up to 5 L1 subjects. Quota no longer depends on it (next row), so this matters only for linkability, not abuse |
| L1 quota | Per account, weighted by `att.level` (§8) | **B:** for a phone-gated audience, one counter per `number_hash` shared by the cohort, with its limit chosen by the calling wallet's `att.level` (`quota.cohort_limits.{unattested,basic,device,strong}`). `att` and `pv` are still omitted from the token, and the weighting happens inside trust-relay | Matches §8. **The tier limits are ours to supply, and §8.1 now supplies them** (scope `mcd:oprf`): trust-relay's defaults give every tier the unattested limit, i.e. no weighting |
| Batch wire format | Draft §6, vector fallback | The vector fallback | The client format freeze pins this shape ([`01-implementation-stack.md`](01-implementation-stack.md) §2) |
| Sessions | — | Audience fixed at session creation and kept on refresh. Phone verification and Privacy Pass issuance accept only the default wallet-profile token | The client holds **two** SIWE refresh families: wallet profile for verify, issuance and enrollment grants, pairwise for L1 |
| Enrollment authorization | Not asked | **C:** the enrollment grant (§3). It has a distinct `typ`, a 300 s TTL, and each Firebase ID token buys one operation (verify, revoke or grant), so the client presents a force-refreshed ID token for it. No second SMS is needed while the phone sign-in's `auth_time` is under 5 minutes old. Re-roots are limited per number (default 1 a day) | Generation 0 and re-roots have an authorization path. `kind` is ours to enforce |

**Deployment configuration.** A, B and C are **off by default** in trust-relay, so production sets
each explicitly. The values are ours, normative in §8.1:

1. `pairwise.audiences` and `pairwise.require_phone` both list **`mcd-directory`**, the L1
   audience. trust-relay refuses to start if phone verification is disabled while `require_phone`
   is non-empty.
2. `auth.default_scopes` and `quota.paid_scopes` gain **`mcd:oprf`**, and
   `quota.cohort_limits.{unattested,basic,device,strong}` carry its limits.
3. `phone_verification.enrollment_grant.enabled = true`, with trust-relay's defaults: `audience =
   "mcd-enroll"`, `ttl_secs = 300`, `reroots_per_number_per_day = 1`.

Production has its own pairwise key.

L2 runs on the same authority. Production trust-relay issues Privacy Pass tokens, and the production
rendezvous (whisper-connect's) serves `v1` with Privacy Pass verification and a separate spent-token
store.

**What made the single trust point possible is dropping the attestation *gate*** (§8). An earlier
version of this section anchored L1/L2 on Firebase directly, because trust-relay's token spec
normatively forbids resource servers from penalizing attestation *absence* while §8 gated on exactly
that. The conflict dissolves once attestation is a **quota multiplier** rather than a gate — which is
what their spec recommends anyway — and it dissolves because **attestation is not necessary for any
property this design claims**:

- **On L2, Sybil accounts are useless by construction.** `idx(M,V)` only tells M whether V acted
  toward M, and nobody has a fabricated identity in their address book, so a thousand fake accounts
  return an empty set. Reaching a *real* person's edges needs their `x`, i.e. device compromise
  (§5.4). The mutuality is protected by the cryptography, not the quota. The one exception —
  registering a **recycled number** strangers still have saved — is inherent to phone-number
  discovery, and attestation does not touch it, since the attacker legitimately controls the number.
- **On L1 the exposure is already conceded.** §5.5 makes one-sided membership probing a permanent
  property of the service. What §7.2 says is worth preserving is that probing stays "online,
  rate-limited, attributable", and a quota anchored on a phone-verified account delivers all three —
  attributability included, which is what makes §8's outlier detection possible at all.
- **The honest counter-argument**, recorded because it is not weak: §1's evidence is that
  SMS-verified accounts did *not* prevent large-scale crawling of deployed messengers, and at a tight
  quota a metro-scale number range still falls to roughly a thousand accounts over a few weeks —
  affordable. Attestation raises that by one to two orders of magnitude. But what failed in those
  deployments was the rate limit rather than account scarcity, and weighting the quota by
  `att.level` recovers most of the economics without excluding anyone: an attacker farming
  unattested accounts gets the small allotment, while legitimate unsupported hardware and
  alt-store installs keep working.

**Privacy Pass is phase-1 for L2, on the same grant** (open question 3) rather than a later
migration. trust-relay is already structurally an issuer — OAuth2-shaped, holding the signing key,
JWKS, revocation and per-caller quota state in one place — so L2's credential is a new token type on
an authority that already has the scarce anchor. Issuance is identified (against the phone-verified
account); redemption is not. The pairwise `sub` remains on **L1 only**.

## 4. L1 — Directory (one-sided bootstrap)

### 4.1 Construction

1. **Blind scrambling (OPRF).** A single server-side secret `k` keys a pseudorandom
   function — splittable into a chain later without touching the client (§6). Clients
   obtain `PRF_k(number)` for each contact via a blind
   evaluation — the server never sees the number, clients never learn `k`. Use the
   standardized **RFC 9497** primitive via the `voprf` Rust crate, not research code;
   see [`references/oprf-rfc9497-rust-voprf.md`](references/oprf-rfc9497-rust-voprf.md).
   Because only the server can scramble, there is **no offline dictionary attack
   against the published directory**; brute force collapses to online queries against
   a rate-limited endpoint.
   Use the **verifiable** mode (VOPRF), not base OPRF: verifiability lets a client
   confirm the server evaluated under the same key the published directory was built
   with, defeating a **key-partitioning/tagging attack** where a malicious server
   serves one targeted client a distinct key — which is also the delivery vehicle for the
   directory-integrity attack in §4.4, so this matters more now than it did. Batch
   evaluation gives one constant-size proof for a whole address book. With phase 1's
   single key this is ordinary RFC 9497; verifiability does **not** compose across a
   two-key chain for free, which is deferred along with the split (§6, open question 8).
   **Verifiability is only as good as the client's copy of `k·B`**, and that is the part
   easiest to assume away. A DLEQ proof is self-consistent under whatever public key the
   verifier holds, so an attacker serving one targeted client both a distinct `k` *and* the
   matching `k·B` passes verification and the property buys nothing. The verification key has
   to arrive through a channel that same attacker does not control: **pin the manifest signing
   key in the client build, and carry `k·B` in the signed manifest.** That keeps OPRF rotation
   a server-side event — pinning `k·B` itself would force a client release on every rotation
   (§7) — and reduces key-partitioning to an attacker who holds the signing key. Signing
   proves authorship, not uniqueness, so the residue belongs to key transparency
   (open question 10).
   **Two keys are derived from the one seed, and only one of them rotates.** `k_epoch` keys the
   artifact and rotates with it (§7). `k_log` keys the transparency log's labels and **never
   rotates**, because a rotation would relabel every entry and restart the log's append-only
   history — a documented discontinuity is exactly where an attacker would aim (open question 10).
   Both come from the same seed by RFC 9497 `DeriveKeyPair`, so this is one secret and two derived
   keys rather than a second thing to custody. The cost is a second **batched** evaluation per
   sync — two round trips, not two per contact — and it lands on the endpoint §8 calls a compute
   amplifier, so it belongs in the load model rather than being waved through.
   On naming: **`k` unqualified means `k_epoch` everywhere else in this document**, including
   `PRF_k`, §6's `k1`/`k2` chain and §7.1's blast-radius table. `k_log` is named explicitly wherever
   it is meant, and it is not part of the chain — splitting it would buy nothing, since it protects a
   log of public keys rather than anything secret.
2. **Directory encoding.** All registered users' scrambled values are packed into a
   cuckoo filter with the Hetz/DISCO parameters, frozen now for forward
   compatibility: bucket size b = 3, tag size v = 32 bit (96-bit records), two-choice
   placement, FPP ≤ 2^-29.
3. **Key table.** A second artifact holds every registered user's discovery public key,
   **encrypted under a key derived from that user's own OPRF output**, in a two-choice
   cuckoo hash table:

   ```
   slot  = H1(PRF_k(number)) mod m       # alternate slot from H2, two-choice placement
   entry = AEAD(KDF(PRF_k(number), "record"), pubkey || generation)
   ```

   **No tag is stored.** Position supplies the addressing and the AEAD tag supplies the
   verification, so the truncated-tag field a hash table would normally carry is
   redundant — which is why encrypting the payload costs about +19% rather than nearly
   +40% (§4.2). Unused slots are filled with random bytes, so the artifact is uniformly
   random-looking throughout and its structure reveals nothing beyond its size.

   Same keying as the filter, so the same security model: a client can only read a record
   it can address, and addressing one requires an online, rate-limited OPRF evaluation.
   Encryption adds one property the filter has no need for — the artifact no longer
   discloses the **set of all discovery public keys** to everyone who downloads it. This is
   what lets two clients agree an envelope key with **no server-held secret anywhere**
   (§5.1), and it is why L2 now depends on L1.

   The **enrollment signature stays server-side**, not in the artifact: a client has no
   trusted path to a *peer's* enrollment chain, so it could never verify one, and 64 B per
   record would more than double the artifact to broadcast something only an auditor can
   check. It belongs in the enrollment record, is fetchable on demand for a matched
   contact, and is the material the phase-2 transparency log publishes (§4.4).
4. **Client matching.** The client computes each scrambled contact's two candidate filter
   buckets, obtains them, and compares tags locally. For each contact that matched, it
   computes that contact's two key-table slots and **trial-decrypts every entry in both**.
   The entry that authenticates is the record; a wrong entry simply fails to open. That is
   at most `2b` AEAD opens per contact. Measured on an M1 Pro, a 500-contact book takes ~0.4 ms when 50 contacts are members and
   ~3.3 ms when all 500 are. A member costs ~6.5 µs: ~1.8 µs to derive the record key, ~0.25 µs per
   failed open, and ~4 µs for the ristretto255 validation that §5.1 rule 3 requires. The opens
   themselves are cheap ([`03-l1-artifact-formats.md`](03-l1-artifact-formats.md)).

   So a slot collision is **not an event to detect or handle**: two users sharing a slot is
   ordinary hash-table occupancy, resolved by two-choice placement at build time and by
   trial decryption at read time. What does need defined behaviour is the anomaly where the
   filter says registered and *nothing* in either slot opens (§4.4).

### 4.2 Transport: full download now, PIR-ready forever

Two artifacts under one versioned manifest, with very different sizes:

| Artifact | Per user | 1M users | Purpose |
|---|---|---|---|
| Cuckoo filter | ~4.4 B (32-bit tag at ~0.9 load) | ~5 MB | Membership — the "N of your contacts are here" moment |
| Key table | ~58 B (52 B AEAD record at ~0.9 load, no stored tag) | ~58 MB | L2 envelope key agreement |

Phase 0: clients download both in full from a public GCS bucket — **no CDN, which is a load
balancer in disguise and not worth one at launch scale (§9.1)** — plus small daily deltas, and
match entirely on-device, so the server does not even learn bucket-access patterns. **Fetch the
filter first**, so onboarding never waits on the key table, which can arrive in the background at
any point before the first L2 deposit.

Those figures assume a 0.9 load, and the record is 52 B, because the generation is a `u32` (spec section 3). Both artifacts have a power-of-two
bucket count (the key table's is aligned to the filter's, below), so the load runs from ~0.45 to
0.9 over a doubling cycle, and the per-user figures are a floor rather than an average. **Measured
at 100k users**, just past the 2^15-bucket boundary at load 0.51: filter 786 KB (7.9 B/user), key
table 10.2 MB (102 B/user), so the full download is ~11 MB. That is still small enough that the transport question is settled for a long while.

The key table costs roughly **12× the filter**. That is the price of removing L2's
server-held secret (§5.3), and it moves the PIR trigger down with it.

**On tag length**, since it is a natural parameter to want to tune: there is nothing left
to tune. Addressing is positional and verification is the AEAD tag (§4.1). Had the record
carried a truncated tag, each additional byte would have cut collision probability
256-fold — expected colliding pairs are `N²/2^(k+1)` for a `k`-bit tag, so 8 bytes gives
~3e-8 at 1M users and ~0.13 even at 2^31, and 12 bytes another 2^32 on top for +4 B/user:

| Stored tag | B/user | Colliding pairs at 1M | at 2^31 |
|---|---|---|---|
| 8 B | 45.6 | 2.7e-8 | 0.125 |
| 12 B | 50.0 | 6.3e-18 | 2.9e-11 |
| 16 B | 54.4 | 1.5e-27 | 6.8e-21 |

That insurance was never worth buying. Tag length governs *addressing*, never secrecy —
security rests on `k` and the rate limit — and AEAD makes a collision **correct** rather
than merely rare, which is strictly better than making it rarer. Note also that collisions
scale with the number of *records*, so the ~10^10 query space never enters the figure.

Lever if ~54 MB ever matters: truncating the AEAD tag to 64 bits saves 8 B/user and returns
the artifact to the cleartext design's ~46 MB. Defensible here — the artifact is static and
offline, and an attacker cannot iterate forgery attempts against keys it cannot compute —
but it departs from the 128-bit default, so decide it deliberately rather than by drift.

Scale plan, designed so growth is configuration rather than migration:

- The directory artifact is **partitioned from day one** (numbered segments; phase-0
  clients simply fetch all of them). Partitions are the unit the phase-2 PIR
  operates on.
- The API carries a **transport negotiation**: client advertises supported
  transports, server advertises available and recommended ones. Adding two-server
  offline-online PIR (Kogan/Corrigan-Gibbs, as optimized in Hetz '23 "DISCO") later
  is an ordinary client update behind the same negotiation — old clients keep
  full-downloading until deprecated.
- Client library isolates `getBuckets(indices) → buckets` behind a transport
  interface. Matching logic never changes.
- Cuckoo filters size by capacity, not occupancy — do **not** pre-size for future
  scale. Crossing a capacity boundary means rebuild + full re-download, a rare
  scheduled event that doubles as the `k_epoch`-rotation window (§7). Directory manifest
  carries a version; clients re-download on bump.
- **Capacity is also the dial that discloses `N`, and the bullet above settles it on rebuild
  cost alone.** §7.1's first row concedes the registered-user count to anyone who downloads.
  Sizing to occupancy concedes it *precisely*, at every archived manifest version, so the growth
  curve rides along with it. **The filter's size does not hide it.** Partial-key cuckoo hashing
  forces `m` to a power of two
  ([`references/cuckoo-filter-fan-2014.md`](references/cuckoo-filter-fan-2014.md) §2.1), but an
  empty filter slot is a zero tag and every user inserts exactly one non-zero tag
  ([`03-l1-artifact-formats.md`](03-l1-artifact-formats.md) section 2), so counting non-zero
  tags gives `N` exactly, at every archived version. The filter's *size* names `N` only to within a
  factor of two; its contents name it exactly. The **key table**, ~92% of the bytes, has an independent `H2` rather than the XOR
  trick, so it carries no power-of-two constraint of its own and, sized to occupancy, would leak
  `N` a second way.

  The cheap move is therefore to **align the key table's `m` to the filter's power-of-two
  capacity**, not to pre-size either one for future scale. Unused slots are already random bytes
  and already indistinguishable from real records (§4.1), so the padding costs bytes and nothing
  else — no fabricated data, no second mechanism. Price: at most a doubling of the key table,
  ~1.4× averaged over a doubling cycle. What it buys is that the key table discloses nothing the
  filter does not, and that both artifacts cross their capacity boundary on the same event, keeping
  the rebuild + rotation window above a single scheduled thing rather than two. It does **not**
  hide `N`, because the filter's zero slots already give it away. Hiding it would also take filler:
  random non-zero tags in the filter's empty slots, which no OPRF output targets and an enumerator
  cannot tell from real ones, at the cost of raising the false-positive rate towards its
  full-occupancy bound of about `2b / 2^32`. That is a builder change rather than a format change, since readers already
  treat every non-zero tag alike, and it is open. Whether the count is worth it is a product call
  — it protects a business metric, not a user.
- **Padding capacity is the only version of this that works**, and the version that does not is
  worth naming because it is the one people reach for. Filling the directory with *fabricated
  registrations* — decoy numbers against random keys, to dilute what an enumerator recovers —
  fails three ways. Decoys must be complete across **both** artifacts, since a filter hit whose
  key-table slots open nothing is separable for free. They must be drawn from the **assigned**
  number space, since a validity filter costs the enumerator microseconds. And anything that
  would let an honest client avoid depositing to a phantom lets an enumerator drop the decoy by
  that same test, because the two hold the same information — so the cost cannot be engineered
  off the product. What is left is false "your contact is here" prompts, burned tickets (§8),
  and one-sided deposits — which §5.6 cannot migrate and §7.1 therefore leaves labellable.
  Capacity padding, together with filler tags in the filter, would buy the *count*, and only the
  count. It is not membership deniability and must not be sold as it.
- **The manifest is append-only-friendly from day one**, which is what makes key transparency a
  retrofit rather than a format break (§4.4 tier 3, open question 10). Concretely it carries a
  **monotonic `epoch`**, the **`prev_manifest_hash`** of the epoch before it, and a **reserved field
  for a log root and its proofs**. The first two cost a few bytes and mean the chain exists
  *retroactively* — a log built in phase 2 can attest to history published in phase 0, which it
  cannot do if the manifests were never linked. The manifest is in the KAT corpus
  ([`01-implementation-stack.md`](01-implementation-stack.md) §2), so these have to land before it
  freezes. Note what needs **no** change: the key-table record, because clients derive log labels
  from a second OPRF evaluation rather than reading them out of a record (§4.1).
- Trigger for PIR work: artifacts > ~500 MB — with the key table included that lands
  near **9M users** rather than ~50M — or mobile bandwidth telemetry says full download
  hurts. Steady state is unaffected either way: deltas carry only new and rotated
  records.
- **PIR buys sublinearity in the number of records, never in their size.** An offline-online
  hint is one parity per set and a parity is one record wide, so per-client hint volume scales
  as `record_length · √(N · N_Part)`. The trigger above is therefore a statement about *this*
  record size: a design that fattened the key-table record would not be rescued by bringing PIR
  forward, it would drag the hints along with it (§7.2). Pulling PIR forward is not free in
  privacy terms either — full download means the server learns nothing about which records a
  client reads, and PIR replaces that unconditional property with a non-collusion assumption.
- **Partition by target size, not by a fixed count.** 256 partitions of a 440 KB filter — where
  100k users puts us — is 1.7 KB per object, which is all overhead and no benefit. Aim for
  partitions of roughly 1–4 MB and let the count grow with the population. Count changes ride the
  rebuild-and-re-download event already scheduled for capacity boundaries, so nothing is given up.
  Note the pleasant asymmetry: rebuild cost scales as roughly N² (N clients fetching an N-sized
  artifact), so the frequent boundary crossings of an early growth curve are the cheap ones.
- Fetching only the partitions you need is *available* but **not privacy-neutral**, and it gets
  worse as the population shrinks. At 256 partitions and 1M users, one partition narrows a contact
  to ~3,900 candidates — tolerable in isolation, but the server sees the same client's partition
  set repeatedly over months, and the intersection is what leaks. **At 100k users the same setting
  narrows to ~390**, which is not tolerable in isolation. Treat it as a knob for constrained
  devices, never a default — and size partitions by the rule above rather than by a count that
  happens to be over-fine at launch scale.

### 4.3 Updates

New registrations are published as daily delta objects merged into the main
directory on a schedule (Hetz's "additional update database" strategy — the
cheapest of their evaluated options, <3 MiB/day even at 2^31 users; negligible at
our scale). Clients re-run the OPRF **only for newly added contacts**.

Key-table deltas carry two kinds of record: new registrations, and **discovery-key
rotations** by existing users. The delta cadence therefore sets how long a peer keeps
depositing under a stale generation after someone rotates, which is what the grace window
in §5.1 covers.

### 4.4 Directory integrity — the price of publishing keys

Once the directory carries public keys, L2's security rests on **nobody being able to lie
in it**, rather than on any key staying secret. A directory builder that publishes
`A_pub' = a'·B` for a key it controls can derive the envelope key for every pair involving
A (§5.1), read what others deposited toward A, and inject forged envelopes. Substitute
every record and it is a universal MITM holding the whole graph.

The failure mode is nonetheless better than a server-held master secret: the attack must
be **active**, and it is **detectable by the victim**. Three tiers, in shipping order:

1. **Chained enrollment — non-repudiation, not prevention.** Each enrollment record carries a
   signature over the number's `k_log` label, the new key and generation, and the previous record's
   hash ([`03`](03-l1-artifact-formats.md) section 7) by the **previous generation's** `sk_enroll`, with
   generation 0 and any re-root authorized by phone verification (§3). What this tier does not
   do: since §4.1 deliberately keeps that signature
   *out* of the artifact and no client ever verifies a peer's, it does **not** stop a builder
   substituting a key at build time. What it does is make the substitution **non-repudiable once
   anyone looks** — the honest chain exists and contradicts the artifact — which is what gives tiers
   2 and 3 something to compare against. Prevention is tier 2's job.
   - **Why a chain rather than an infrastructure assertion.** A signature by the user's previous
     generation is something the operator cannot manufacture; a statement that "our identity service
     says this account owns this key" is. That distinction is the whole value here, and it is what
     lets a **third-party auditor verify user authorization** rather than merely operator
     authorization — the strongest of the deployment modes open question 10 lists. Without it, an
     operator-inserted key is indistinguishable from a legitimate rotation to everyone except the
     victim, so a dormant victim's substitution would go undetected indefinitely.
   - The seam is the **re-root**, since an operator can always claim a user re-verified. Re-roots
     must therefore appear in the log as their own event type, rate-limited and visible, rather than
     as an ordinary generation bump. A **deletion** followed by a new root is the same seam by
     another route, since it replaces the number's key without a re-root
     ([`03`](03-l1-artifact-formats.md) section 7.4). Deletions are therefore logged as their own
     event too, and trust-relay budgets them like re-roots.
   - **Roots and re-roots rest on the directory's word until the log exists.** The directory
     verifies the enrollment grant and then drops it, because the grant carries the number and the
     user table must not ([`03`](03-l1-artifact-formats.md) section 7.4). A stored root
     or re-root therefore shows that the directory says it checked a grant, not that trust-relay
     issued one. Rotations are unaffected: the previous generation's signature is still the
     evidence. Tier 3 makes the directory's assertion public and append-only by logging each
     grant-authorized event when it is accepted, but its proofs still show only that the directory
     asserted it. Evidence that trust-relay authorized the event needs a trust-relay attestation
     that carries no number, such as a signature over the label and the key commitment. That is not
     specified yet.
2. **Mandatory self-record verification — phase 0, non-optional client behaviour.** A
   client knows `PRF_k` of its *own* number after one OPRF evaluation on itself, so on
   every sync it checks that the published record for itself carries its own key and
   generation. This is the tier that actually prevents: a *globally* published doctored
   record trips the victim's own check, so substitution against a specific user's peers
   requires serving **that user** a different artifact from everyone else. That is the
   key-partitioning attack, which the signed versioned manifest and the VOPRF **narrow but
   do not close** — a signature proves authorship, not uniqueness, so an attacker holding the
   signing key can serve one client a different validly-signed manifest indefinitely.
   Narrowing the attack to "holds the signing key" is the real achievement here, and it is
   why tier 3 is not optional. The cheap half available today is the pinning note in §4.1.
   - **The client libraries enforce it, not the app.** Both libraries'
     `Directory.checkSelf` takes
     the own number's `k_epoch` output, since the artifacts are built under `k_epoch` and nothing in
     them under `k_log` ([`03`](03-l1-artifact-formats.md) section 1), and the discovery key and
     generation the device enrolled. It returns one of four typed results: **match**; **missing**,
     the own number not in the filter or no record opening; **stale generation**, a record below the
     device's generation; and **substituted**, another key at the device's generation or later.
     `Directory.lookup` refuses every contact until the check has matched for that manifest, so no
     peer key, and so no pair or introduction, comes from a directory epoch that fails it. Peer keys
     cached from earlier lookups are covered at L2: only `Directory.ownView` (Kotlin) or
     `Directory.deposit` (Swift) makes the directory view every envelope carries, and it refuses
     until the check matched for that manifest. The next check on that `Directory` revokes every
     view it issued, so one kept from before a failing check cannot `sync`. An introduction step without one runs only the
     token-free work, a pending `drop` or the 90-day cap's, and refuses to `sync`, so a client still
     leaves under a manifest that fails the check. The view lives in memory with its `Directory`,
     so a new process deposits nothing until the check runs again. Missing
     is expected until the first build after an enrollment, and stale generation until the first
     build after a rotation. Either one persisting, and any substituted result, is the signal this
     tier exists for: report it. Until tier 3 exists, what the app tells the user is its call.
3. **Key transparency — phase 2, and specified against IETF KEYTRANS.** Append-only log of
   `(scrambled number, pubkey, generation)` with inclusion proofs (CONIKS lineage; both
   WhatsApp and iMessage ship this today, and the IETF
   [KEYTRANS](https://datatracker.ietf.org/doc/draft-ietf-keytrans-architecture/) working group
   is standardizing it). Design in open question 10; three things about it belong here because
   they change what tiers 1 and 2 are worth.
   - **The log is labelled by scrambled numbers, and that is not a detail.** A transparency log
     of `E164 → pubkey` bindings is precisely the offline-enumerable structure §1 forbids — it
     would hand over the registered-user set for free and retire L1's entire argument. KEYTRANS
     obscures labels with a VRF for its own privacy reasons, and **`PRF_k` with its DLEQ proof
     already is one** (§4.1), so the log is labelled by the same values the artifact is.
   - **What it closes is the seam tier 2 leaves.** Tier 2 forces the attack down to
     key-partitioning, and a signature proves authorship rather than uniqueness, so a party
     holding the manifest signing key can serve one client a different validly-signed view
     indefinitely. Detecting *that* needs a second observer, which is what the log's monitoring
     and gossip provide and what nothing cheaper does.
   - **Keep the manifest append-only-friendly from day one** so this is a retrofit, exactly the
     way day-one partitioning makes PIR a retrofit — concretely, the monotonic `epoch` and
     `prev_manifest_hash` in §4.2.

**When a lookup does not resolve.** If the filter reports a contact as registered but no
entry in either key-table slot decrypts, the client cannot tell why. Ranked by likelihood:

1. **Cuckoo filter false positive** — the contact is not registered at all. At FPP 2^-29
   this is the expected benign cause, and it must be indistinguishable from "not
   registered" in the UI.
2. **Artifact skew** — filter and key table built from different snapshots. Prevented
   rather than handled: both must come from one snapshot under one manifest version (§4.2).
   This is a **correctness requirement, not tidiness** — skew is indistinguishable from
   tampering at the client, so a builder that publishes the two artifacts independently
   raises the unresolvable-lookup rate and buries the only tamper signal we have in noise.
3. **Build defect** — truncation, placement, or key-derivation bug.
4. **Tampering** — a record removed or replaced, i.e. this section's threat.

Client behaviour: treat the contact as not discoverable, **do not deposit**, retry on the
next manifest version, and report the event. A client cannot distinguish 1 from 4, so it
must not warn the user — but the **fleet-wide rate of unresolvable lookups is a genuine
integrity signal**, and until key transparency lands it is the only cheap one we have. The
baseline is calculable in advance from the filter's FPP and each user's address-book size,
so a departure from it means a build defect or an attack. Alert on it.

L2 has its own instance of exactly this pattern — a released envelope that fails to open
(§5.2) — with the same rule and the same reason: never user-visible, always counted. Its
baseline is not calculable the way this one is, because the benign causes differ, but the
composition review leaves it as the only aggregate check standing behind the deposit quota
(§5.4).

**When transparency lands, the "must not warn" rule stops applying uniformly** — and it is worth
being precise about why, because the rule above is otherwise easy to over-apply. It rests on
ambiguity: a client cannot tell a filter false positive from tampering, so a warning would be noise.
A **self-record** mismatch has no such ambiguity — the client knows its own public key — so it is
the first signal in the design with a false-positive rate low enough to show someone. Three failures,
three responses:

| Failure | Response |
|---|---|
| **Own record** disagrees with the log, or with the key the client holds | **Stop depositing and tell the user.** They are the party under attack, and unlike every other signal here this one is unambiguous. Report it too |
| **A peer's** record disagrees with the log | **Quarantine that peer silently** — do not deposit toward them, leave the rest of the app alone. One bad record must not break discovery |
| **Log inconsistency** — a consistency proof fails, or two directory-signed manifests conflict for one epoch. A peer's gossip alone is an unsigned claim, counted as a signal (§5.1) | **Hard-fail forward**: stay on the last consistent epoch, refuse to advance, report. The log is the trust anchor, so an inconsistent one verifies nothing |

Note what the middle row is not: a warning. A client has no trusted path to a peer's enrollment
chain (§4.1), so it cannot distinguish a substituted peer record from a build defect any better than it
can for an unresolvable lookup — the difference in the top row comes entirely from the client
knowing its *own* key.

The narrower variant — publishing a *real* key under the *wrong* number — is closed
outright by the KDF binding in §5.1: both canonical E.164 numbers enter the envelope
context, so the two sides derive different indices and the attack fails silently instead
of succeeding as an unknown-key-share.

## 5. L2 — Mutual rendezvous (envelopes)

Mutual semantics (Hoepman's): X discovers Y **iff** X acted toward Y *and* Y acted
toward X. One deposit alone reveals nothing and matches nothing — this removes
one-sided harvesting and the "an ex learns you joined" leak by construction.

The rendezvous holds **no secret of its own**. Every value it stores is derived from a
Diffie–Hellman shared secret between two clients, so there is no key — held by it, by us,
or by anyone — whose theft reveals which pair an entry belongs to.

### 5.1 Envelope key agreement (client-side static-static ECDH)

Each client generates a discovery keypair on device (§3) and publishes the public half in
the directory's key table (§4.1). Two mutual contacts each already have the other's number
in their address book and learn the other's public key from L1, so both compute the same
shared secret with one scalar multiplication and no server involvement at all:

```
S = x·Y_pub = y·X_pub = xy·B                     # ristretto255, ~50 µs per contact
```

From `S` both sides derive a rendezvous index and two directional envelope keys. Let
`lo, hi` be the pair's two canonical E.164 numbers in lexicographic order, with
`lo_pub, hi_pub, gen_lo, gen_hi` the corresponding published records:

```
ctx  = "nodle/mcd/l2/v1" || lp(lo) || lp(hi) || lo_pub || hi_pub || u32(gen_lo) || u32(gen_hi)
                                                 # lp = u8 length prefix — see below
idx  = KDF(S, "nodle/mcd/l2/v1/idx"  || ctx)     # the only value the rendezvous ever indexes
k_lo = KDF(S, "nodle/mcd/l2/v1/env0" || ctx)     # lo → hi envelope
k_hi = KDF(S, "nodle/mcd/l2/v1/env1" || ctx)     # hi → lo envelope
side = 0 if self == lo else 1
```

The byte layout, salt and validation rules are normative in
[`02-wire-formats.md`](02-wire-formats.md). The labels follow L1's `nodle/mcd/l1/v1/...` scheme.

A deposit is `(idx, side, nonce, AEAD(k_side, nonce, ad = idx || side, payload))`. The
payload carries the XMTP address and nothing that identifies the depositor to anyone who
cannot already derive `S`.

**`KDF` is HKDF-SHA-256, and `idx` is its untruncated 32-byte output** — decided in the `v1` wire
freeze (§5.2). Every index in our namespace has that one width, `idx_pq` included if it ever ships,
because the rendezvous must not be able to tell index kinds apart and a variable width is a free
classifier. On the wire it is 64 lowercase hex characters, and the rendezvous rejects any other
spelling rather than normalising it: two clients that disagreed on case would otherwise write two
keys and never match, with no error anywhere. The salt (empty) and the exact `info` layout are in
[`02-wire-formats.md`](02-wire-formats.md) section 4.

The payload also carries a **suite identifier**, and the deposit format must not freeze without
it: it is what lets a later key-agreement suite (§5.6) roll out as a payload change rather than a
protocol migration, and what lets a mixed population degrade to the oldest suite both sides
support. It belongs **inside** the AEAD, so the rendezvous never learns which clients support
what. No suite field is needed in `ctx` — the per-derivation labels already separate domains.

**And it carries a re-assertion epoch**, which must land before the format freezes for the same
reason. Nothing else in a deposit is fresh: `idx`, `side` and both envelope keys are stable for
the life of the pair, so "still in my list" (§5.4) is asserted only by the *fact* of a write —
and the rendezvous holds the ciphertext, so it can re-write an old one indefinitely and forge
continued interest that the peer has no way to question. An epoch inside the AEAD makes the
assertion **verifiable by the peer** rather than merely enforced by the store. Day granularity
is enough, and the epoch is an **absolute day number** — whole days since 1970-01-01 UTC by the
sender's clock — so the receiver can judge an envelope's age on first receipt. Two checks follow. On
a later envelope from the same peer the epoch must **not go backwards**, which needs no clock
agreement. An equal epoch is accepted, because a peer that syncs twice in one day — the second time
to set `ack` (§5.2) — legitimately repeats it; it simply does not count as renewed interest, since
the age check below is what decides freshness. A lower epoch than one already seen is a rollback and
is ignored. On the
**first** envelope at an index there is no earlier epoch to compare against, so the receiver
compares it with its own clock: an epoch more than 21 days behind today, or more than one day
ahead, completes no introduction. That needs the two devices' clocks to agree within about a day,
which network time gives every phone. Only the advance check needs no clock agreement. Without the
age check, a months-old replay would have nothing to be rejected against. Granularity folds into open question 4 with the TTL numbers.

**And the last-seen directory view, `(manifest_epoch, manifest_hash)`**, which is the cheapest field
here and the one with the most leverage. KEYTRANS detects a forked log by having clients compare roots
"via anonymous channel, or some form of direct peer-to-peer communication" — the channel CT never got,
and **we already have it**: an envelope is sealed under `k_side`, so the rendezvous can neither read
a value a client reports nor forge one, and cannot tell the comparison is happening in order to
suppress it selectively. Carrying it in the payload turns every matched pair into a gossip partner for
free (§4.4 tier 3, open question 10). Two limits, stated: it protects only users with at least one
matched pair, and a peer at a different epoch has to keep the hash and compare when it catches up, so
detection lags by up to a sync cadence. It leaks nothing new — the epoch field above already tells the
peer your sync recency. **Narrowed by the `v1` wire freeze:** matched pairs now confirm and leave the
store (§5.2), so views are compared once per introduction and re-match rather than every cadence,
and continuous comparison needs a channel of its own (open question 10). The field stays, because
the introduction comparison is still worth having and adding it later would be a migration.
- **A manifest hash, not a log root.** KEYTRANS peers do not compare one root: they exchange the root
  values at recent distinguished log entries and check that one list is a prefix or suffix of the
  other, so a one-root field would have frozen a guess about phase 2. `SHA-256` of the manifest body
  — the value §4.2 already chains as `prev_manifest_hash` — signals a per-victim manifest, and so a
  doctored key table, from phase 0, and commits to the manifest's reserved log-root field once phase 2
  fills it. The KEYTRANS root list goes in the payload's extension area when the log exists
  ([`02-wire-formats.md`](02-wire-formats.md) section 6).
- **What a mismatch proves, stated because it is easy to overclaim.** Two limits. The envelope keeps
  the *rendezvous* out of the comparison, not a directory that substituted the peer's key: it holds
  that pair's envelope keys and can echo whatever hash the victim expects, so a split is caught only
  through contacts whose keys reached the victim honestly. And the hash is the peer's unsigned
  claim, so a mismatch is a signal to count and report, never on its own the fork that §4.4's
  hard-fail-forward row acts on. Otherwise one malicious contact could freeze another's directory.
  A fork is proven only by two directory-signed manifests for one epoch.

**And a field tag, once a side can hold more than one envelope** (§5.2, §5.6). With `kem_pub` and
`ct` in separate records under the same `(idx, side)`, the reader has to know which is which, and
ML-KEM keys and ciphertexts are not self-identifying — so one byte inside the AEAD says what the
record holds. Two consequences worth stating rather than leaving to an implementer. **Pad the
plaintext to a constant** before sealing, not just the envelope at the store: an ML-KEM-768 key is
1184 B and a ciphertext 1088 B, so unpadded ciphertext lengths would differ and reveal which record
is which — and that is migration phase, exactly what §5.4 says a fixed size exists to hide. And the
tag belongs **inside** the AEAD for the same reason the suite identifier does. So the payload is a
typed, constant-length record: suite, epoch, field tag, flags, value, padding. The `v1` freeze (§5.2)
holds a side to **one** envelope, so the field tag has a single value at launch and is reserved for
whatever a later suite needs; it stays because adding it later would be a migration.

**And a flags byte, carrying `ack`**, added by the `v1` wire freeze because matched pairs now leave
the store (§5.2). Bit 0 means "I have opened your envelope at this index". The other bits must be
zero on send and ignored on receive, so a later flag is a payload change rather than a migration. It
belongs **inside** the AEAD so the rendezvous can neither strip nor forge it: a forged `ack` would
make a peer leave before the other side had its envelope.

Four details are load-bearing:

- **`idx` and the envelope keys are independent derivations.** The rendezvous holds `idx`,
  so anything it could re-derive from `idx` it could decrypt.
- **Both E.164 numbers enter `ctx`.** One extra hash input closes unknown-key-share: if
  the directory publishes X's real key under Z's number, Y derives `idx` with `E164(Z)` in
  context while X derives it with `E164(X)`, the indices differ, and the attack fails
  silently instead of succeeding (§4.4).
- **Directional keys.** Each side can only decrypt the other's envelope, each ciphertext
  is bound to its direction, and there is no "which of these two ciphertexts is mine"
  ambiguity.
- **`side` is derived, not asserted.** It gives the rendezvous a match discriminator with
  no identity attached, which is what keeps fully anonymous deposits reachable later
  (open question 3).

**Three further things are normative encoding and validation rules, not implementation
detail.** All three are findings of the composition review (open question 1), and all three
fail *silently* rather than loudly — which with three independent implementations of the
format ([`01-implementation-stack.md`](01-implementation-stack.md) §2) is the expensive kind
of failure.

1. **`ctx` is length-prefixed, never bare concatenation.** `lo` and `hi` are variable-length
   and the generation counters have no natural width, so concatenating them is ambiguous: as
   decimal strings, `(gen_lo, gen_hi) = (1, 23)` and `(12, 3)` produce identical bytes, and
   both are ordinary rotation states. That particular collision happens to be unreachable
   today only because `lo_pub` and `hi_pub` also change on rotation — an accidental save, not
   a designed one. Fix the encoding instead: fixed-width big-endian generations, and a length
   prefix on each E.164 field. Note also that `lo || hi` is unambiguous today only because
   canonical E.164 keeps the leading `+` as a de facto delimiter, so an implementation that
   stores bare digits reintroduces the problem — `1234 || 5678901` and `12345 || 678901` are
   the same bytes.
2. **The `lo`/`hi` order is byte-wise lexicographic over the canonical E.164 string including
   the leading `+`** — not numeric, since `+12` sorts before `+9` and the two orders disagree.
   This rule is the single point of failure for the whole derivation, because it feeds `ctx`,
   `side` and both envelope keys at once. Get it wrong in one client and the two sides derive
   the *same* `side`, both write to `(idx, 0)`, the differing-side release rule never fires,
   and the pair simply never matches — with no error anywhere in that path. Normative, and in
   the KAT corpus.
3. **Both public keys are validated before use: canonical ristretto255 decoding, and not the
   identity element.** If a published `X_pub` is the identity — which is a *canonical*
   encoding, the all-zero string — then `S = y·identity = identity` for every peer of X. `S`
   becomes a public constant, every other input to `ctx` is public, and `idx` and both
   envelope keys become **publicly computable for every pair involving X**: the §5.3 failure,
   reached through a missing input check rather than an algebraic one. It needs no malicious
   builder either — a client that generates `x = 0` does it to itself — so validate at
   enrollment as well as on read, and reject the zero scalar.
   - The platform libraries **disagree here**, which is exactly why it has to be specified
     rather than inherited. libsodium's `crypto_scalarmult_ristretto255` returns an error when
     the result is the identity, and `crypto_scalarmult_ristretto255_base` returns one when the
     scalar is zero, so the Swift client fails closed by accident. `curve25519-dalek` produces
     the identity without complaint, so the Rust builder and a Kotlin client on
     `curve25519-elisabeth` do not. And `crypto_core_ristretto255_is_valid_point` does not
     help: it checks canonical form only, and the identity is canonical.

Generations appear in `ctx` because rotation is now **per user**: rotating `x` invalidates
only that user's edges rather than every deposit in the system. Peers learn a new
generation on the next directory delta (§4.3), so a rotating client deposits and syncs
under both its previous and current generation for a grace window.

### 5.2 The rendezvous: two operations, pull only

```
sync(idx, side, envelopes) → the peer's envelopes, if a record with a differing side exists
drop(idx, side)            → discard your own record, no response
```

**Plural on the wire, one envelope at launch.** The signature takes a list because a later suite may
need more than one field live at one index — the ratchet's `kem_pub` and `ct` (§5.6) were the first
case — and raising a per-side limit later breaks no deployed client, while changing the request shape
would. The `v1` freeze sets that limit to **one** (table below): matched pairs now leave the store,
so the ratchet has no record to protect and nothing at launch needs a second field. An earlier
version of this paragraph made two envelopes per side load-bearing for the ratchet's bootstrap.

Upsert-and-read, and **never a bare read**. If presence at an index were readable without
a matching deposit, any client could enumerate inbound interest without ever declaring its
own and mutuality would collapse — the rendezvous would become exactly the bypass §5.5
warns about, from the inside.

Note the adversary here is a **party to the pair**, which is why the rule cannot be relaxed on
the grounds that `idx` is unguessable. Only X and Y can compute `idx(X,Y)`, and X is precisely
who must not be able to check it without depositing. This is the one place where
whisper-connect's rendezvous is not reusable as-is — its `poll` is a bare read, safe in its own
model and not in ours ([`01-implementation-stack.md`](01-implementation-stack.md) §6).

Two properties of the upsert are load-bearing, and both follow from one observation: `side` is a
**parameter the rendezvous cannot verify**. That costs nothing against outsiders, because knowing
`idx` already implies being a party to the pair or having compromised one — but it does mean
either party can write the other's slot.

- **The upsert overwrites, and must never reject-if-occupied.** A store that refused a write to
  an occupied `(idx, side)` would let X squat Y's side with junk and block the match
  permanently. Overwriting makes the squat self-healing: Y's own deposit simply replaces it.
  The unit of overwrite is the **whole side**: a `sync` carries every envelope for `(idx, side)` and
  the rendezvous swaps them in atomically, reading the peer side in the same step. It cannot be a
  field, because the field tag is sealed inside the AEAD (§5.1) and a blind store cannot key on a
  byte it cannot read — the original ask to whisper-connect said `(idx, side, field_tag)` and was
  corrected for exactly that reason. And the list **must not be empty**: under whole-side replace,
  `sync(idx, side, [])` deletes your side and reads the peer's, which is the bare read the paragraph
  above forbids. Removing your own record is what `drop` is for.
- **A released envelope that fails to open is an ordinary outcome, not an error.** Independent
  pairs can collide on `idx`, and a party can deposit a well-formed junk payload it knows will
  not open (§5.4). Either way the client treats the index as unmatched, shows the user nothing,
  and **counts the event** — for exactly the reason §4.4 gives about unresolvable lookups. The same
  count takes an envelope that authenticates but completes no introduction: an unknown field tag,
  or a day outside the window or below one already accepted. A per-client failure is
  uninformative; the fleet-wide rate is a signal, and section 5.4 says why it is not the bound.

**`drop` is how every match ends, and how every deliberate stop ends.** It was introduced for the
ratchet (§5.6), whose bootstrap records had to die on migration rather than one TTL later — exposure
`D + TTL_idx` collapsing back to `D`. The `v1` freeze made it load-bearing for every pair: a matched
pair confirms and leaves (below), and a client that stops asserting an index for any reason — the
user removed the contact, the 90-day unrequited cutoff (open question 4), or an old generation after
a rotation grace window (§5.1) — drops it rather than waiting out the TTL.

It is safe for the same reason `sync` is: only a party to the pair can compute `idx`, so nobody
else can drop a record. And it tells the rendezvous nothing the TTL would not have told it a week
later — an index was abandoned. What it must **not** do is leave a tombstone (§7.1): the record has
to actually go.

**So `drop` carries no credential at all** — knowledge of `idx` is the authorization, exactly as the
paragraph above argues, and a pair member can already overwrite the peer's slot under the upsert
rule. Spending a Privacy Pass token on it would be backwards: `drop` is the operation that *shrinks*
the labellable window from `D + TTL_idx` to `D`, so a client that has exhausted its allotment must
never be the client that cannot clean up after itself (open question 3). The one thing this leaves
open is request volume, which is an availability concern and belongs at the edge (§8) rather than in
the token budget — and since every match ends in two `drop`s, the `/v1` edge ceiling has to budget
for them beside `sync`.

There is **no push**. TTL re-assertion is already required to express "still in my list",
so the re-assertion loop *is* the polling loop and pull costs no extra surface. It also
removes a re-identification channel: a push notification requires knowing which two
devices matched, which would block anonymous deposits outright.

Consequence: **match latency equals sync cadence** — app foreground plus a daily
background sync, so worst case around a day.

**And a second consequence, less obvious and more expensive: because there is no bare read, the
re-assertion cadence *is* the poll cadence.** They are not two knobs. A client cannot check whether
a peer has deposited without writing its own record, and with the epoch inside the AEAD (§5.1)
every such write is a fresh ciphertext. So polling N contacts daily costs N writes per day as a
*baseline*. The `v1` freeze contains it by taking matched pairs out of the loop entirely: unmatched
and mid-introduction pairs poll daily, because match latency rides on it, and a matched pair leaves
the store and costs nothing until the peer's generation changes. That replaced open question 4's
two-tier cadence, which kept matched pairs re-asserting weekly for ever — a 7× cut on matched traffic
where this is a cut to zero — and §8 explains why the baseline matters so much to the quota.

**Matched pairs confirm and leave** — the `v1` freeze's answer to "why re-assert after a match at
all". Once both phones have opened each other's envelope, each holds the other's XMTP address and
the relationship lives there. What re-assertion still bought was a removal signal (§5.4), a channel
for directory-view gossip (§5.1, open question 10), and a record for the ratchet to protect (§5.6). None of
the three was worth a labellable record in the store and a token per matched contact per week, so
the pair leaves:

1. Each side sets `ack` (§5.1) in its envelope once it has opened the peer's envelope at this index.
   Because `sync` writes before it reads, the first envelope that can carry `ack` is the one in the
   `sync` *after* the one that delivered the peer's envelope.
2. **Only the peer's `ack` lets a side leave.** It is the one authenticated statement that the peer
   holds your envelope. A side calls `drop` once it holds the peer's envelope, has seen the peer's
   `ack`, and either
   - its own `ack` was already stored before the `sync` that **first** showed it the peer's `ack`.
     The `sync` before that one saw no peer `ack`, so the peer wrote this envelope after the side's
     own `ack` was stored, and the rendezvous handed the peer that `ack` in the same step. Only the
     first sighting carries that inference. Applied to any later `sync`, the rule lets a side leave
     before the peer has read its `ack` whenever the two phones' daily sync order flips between two
     days, with no day missed: the protocol simulation
     ([`harness/sim`](../harness/sim/README.md)) stranded 164 of 583
     matched pairs under that reading and none under this one. At least one side of every
     introduction can leave this way, since each side writing its `ack` after the other's is
     impossible. Or
   - having seen the peer's `ack` earlier, it now finds the peer side empty. The peer has left, and
     since it acked, it holds your envelope.
3. **An empty peer side alone is never a reason to leave.** It can mean the peer left, but also that
   the peer's record was flushed (§5.4) or expired before the peer ever read yours, and leaving then
   would strand the peer with no way back at this generation. A side that holds the peer's envelope
   but has never seen the peer's `ack` keeps re-asserting daily, with `ack` set, under the 90-day
   unrequited cap (open question 4). If the peer reappears in that window it finds your envelope,
   and the introduction completes. Leaving on an empty peer side after sending its own `ack` would be
   exactly that stranding case.
4. An envelope whose epoch fails §5.1's age check completes no introduction: more than 21 days behind
   the receiver's clock, more than a day ahead, or lower than an epoch already seen from that peer
   at this index. An equal epoch is fine: it is how a same-day `ack` arrives. The epoch is
   still what stops the rendezvous replaying a months-old ciphertext to manufacture an introduction.
5. A matched contact costs no further writes until the directory shows it at a new generation. That
   is a new `idx` (§5.1), so the pair introduces itself again and leaves again.

It completes about three sync cadences after the second deposit, and every step that lets a side
leave rests on an envelope only the peer could have sealed. One cost remains, and it is liveness, not
safety. Both leave branches can strand the peer: one side leaves, and the other holds the envelope
but never sees the leaver's `ack`, so it re-asserts daily under the 90-day cap instead of leaving.

- **The first branch** assumes the peer received the side's `ack` in the `sync` that wrote its own.
  That fails if the side's record was gone when the peer wrote, because it expired after a whole
  `V1_TTL_SECS` (7 days) without a `sync` or was flushed (section 5.4), or if the peer's response
  was lost after its write committed.
- **The second branch** reads an empty peer side, after the peer's `ack`, as "the peer left". A
  peer record that was flushed or expired looks the same. The side leaves, and the peer, which has
  not yet seen the side's `ack`, never will.

A lost response can also leave **both** sides stuck. If a side's `ack` write commits but the
response is lost, the side does not know its `ack` is stored, so its first sighting of the peer's
`ack` cannot use the first branch. If the peer is in the same state, each has seen the other's `ack`
on a `sync` it could not leave on, neither ever finds the other side empty, and both re-assert until
the cap. A client that assumed its write had landed would avoid this, but that guess is unsafe when
the request never reached the server. So the client **retries once, about 2 s after a lost
response**: a fresh envelope and another token, whose answer confirms the `ack` is stored. It is a
liveness mitigation, not a guarantee: the peer can still sync between the lost write and the retry's
answer, and then the case above remains. The window shrinks from a day to the wait plus the retry's
round trip. The retry changes no leave rule and costs nothing on a healthy pair.

The wait (2 s plus a uniform 0 to 500 ms of jitter, in both clients) exists because a lost write
usually still commits, and behind the Google external load balancer it can commit **after** its own
retry. Two requests from one client, about 100 ms apart on separate connections, arrived in the
wrong order 13 to 15% of the time in a test deployment behind that load balancer, and the slowest
delivery seen was 970 ms.
With 0.6 s or more between them, none of 120 reordered. The wait is not a guarantee either: Cloud
Run's pending queue can hold a request for about 10 s. The residual cost is liveness only. A late
write carries the same day, `ack` and view as its retry, so it changes nothing a leave rule reads,
except when it lands after the leaving step's `drop`: then the leaver's side comes back until the
record expires, at most `V1_TTL_SECS` (7 days) plus the rounding to a UTC midnight in section 7.2
item 4, and a peer waiting for an empty side re-asserts
until then and leaves by the second branch.

Each of these needs an expiry, a flush or a lost response at the wrong moment, not a skipped day.
The fault-injecting simulation
([`harness/sim`](../harness/sim/README.md), 583
matched pairs, seed 1) stranded none with no faults or with half of all days skipped. Three flushes
during introductions stranded 317 pairs, 23 through the first branch and 294 through the second.
5% lost responses stranded 7 and left 18 stuck. A stranded side re-asserts about 87 times before the
cap, one Privacy Pass token each, and a stuck pair costs twice that. This is why section 5.4 makes
persistence the default. Over ten seeds, the
retry took 1% lost responses from 32 stranded and 36 stuck pairs to none, and 5% from 106 and 162
to 5 and 5, while spending 1.5% and 4.6% fewer tokens in all. In every case the stranded side still holds the peer's envelope, so safety is
unaffected and the connection material is never lost.

What the rule gives up is recorded where each claim lives: no removal
signal after the introduction (§5.4), directory-view comparison only at each introduction (open
question 10), recovery from device loss by rotation (§5.4), and the ratchet's store argument (§5.6), which
leaving now satisfies without it.

```mermaid
sequenceDiagram
    participant X as X's device
    participant D as L1 directory
    participant R as Rendezvous
    participant Y as Y's device
    X->>D: OPRF on Y's number, then read Y's key-table record
    Note over X: S = x·Y_pub — offline, no server involvement
    X->>R: sync(idx, side 0, envelope for Y)
    R-->>X: nothing yet
    Y->>D: OPRF on X's number, then read X's key-table record
    Note over Y: S = y·X_pub — the same value
    Y->>R: sync(idx, side 1, envelope for X)
    R-->>Y: X's envelope
    X->>R: next scheduled sync
    R-->>X: Y's envelope
    Y->>R: next sync, envelope now carries ack
    R-->>Y: X's envelope, no ack yet
    X->>R: next sync, envelope now carries ack
    R-->>X: Y's envelope with ack
    Note over X: X's ack was not stored before this sync, so X waits for Y to leave
    Y->>R: next sync, still with ack
    R-->>Y: X's envelope with ack
    Note over Y: first sight of X's ack, and Y's own ack was stored before it, so Y leaves
    Y->>R: drop(idx, side 1)
    X->>R: next sync
    R-->>X: nothing, Y has left
    Note over X: already saw Y's ack, so X leaves
    X->>R: drop(idx, side 0)
    Note over R: nothing left for this pair
```

**The `v1` wire, frozen.**
whisper-connect's `rendezvous/` and trust-relay's verification vectors copy these values, so they
change only here:

| Item | Value | Why |
|---|---|---|
| `POST /v1/sync` body | `{"idx": "<64 lowercase hex>", "side": 0 or 1, "envelopes": ["<512 lowercase hex>"]}`, unknown fields rejected | Body only, never the path ([`01-implementation-stack.md`](01-implementation-stack.md) §6). No `ttl_class` |
| `POST /v1/drop` body | `{"idx": "<64 lowercase hex>", "side": 0 or 1}`, no token | This section |
| `V1_IDX_BYTES` | **32**, HKDF-SHA-256, non-canonical spellings rejected | §5.1 |
| `V1_ENVELOPE_BYTES` | **256**: at ChaCha20-Poly1305's 12 B nonce and 16 B tag, 228 B of padded plaintext. Exact layout in [`02-wire-formats.md`](02-wire-formats.md) | ~80 B of payload today, ~2.8× headroom. Fixed per namespace, so changing it means a new namespace — cheap here, because the store only ever holds transient records |
| `V1_SLOT_QUOTA` | **1** envelope per side, and at least 1 per `sync` | Whole-side replace. Raising it later breaks no client |
| `V1_TTL_SECS` | **604800** (7 days), one value for every `v1` record | Every record is unmatched or mid-introduction and re-asserts daily, so expiry only delays a match. Runtime configuration. The store rounds each expiry up to the next UTC midnight (section 7.2 item 4) |
| `ttl_class` | **Not on the wire** | The rendezvous cannot tell index kinds apart, so a client-supplied class would be a migration-phase label legible in any snapshot. With one TTL nothing needs it, and it can return later as an optional field |
| `TokenChallenge` | type `0x0002`, `issuer_name` = trust-relay's bare public host, empty `redemption_context`, `origin_info` = the rendezvous's bare host. Production: `trust-relay.nodle.com` and `rendezvous.nodle.com` | Open question 3 |
| Challenge check | The origin compares `challenge_digest` against a configured **set** of accepted digests | The issuer signs blind, so only the origin can bind a token to itself. A set lets the constants change with a two-epoch overlap |
| Spent nonce | `SET <nonce> 1 NX EX 1213200`: two issuer epochs plus one hour | §9.1 |
| Key acceptance | A key is accepted only while it is in the last-fetched issuer directory **and** `now < not-before + 2·604800` | Ages keys out by time, so a failed directory fetch cannot keep a key alive past its nonces (§9.1) |

### 5.3 Why not a server-issued pair token

Two earlier designs were rejected on analysis. Recorded because the reasoning is easy to
lose and expensive to rediscover.

**Chained blind DH with session-pinned identity** — `T = g^(k1·k2·h(X)·h(Y))`, where
service 1 injects `h(X)` from the authenticated session — is **broken by exponent
cancellation.** The pinning factor is multiplicative in the *same* exponent as the
client-supplied element, and the client knows that element's discrete log, so it can
divide the pinning out: submitting `g^(h(A)·h(B)·h(X)⁻¹)` returns `g^(k1·k2·h(A)·h(B))`,
the token for an **arbitrary** pair. One request, any pair — so any registered account
could probe whether A acted toward B, and could forge deposits. No patch preserves this
shape, because symmetry requires the exponents to commute and commuting exponents are
exactly what the client can cancel.

**SOK / Hoepman pairing tokens with a split issuer** — certificates `k1·k2·H(A)` issued
two-hop, tokens by pairing — is sound (BDH, Hoepman Thm 4.6) and does fix the cancellation
flaw, but it keeps a master key `k1·k2` whose joint compromise yields every pair. It also
needs a pairing-friendly curve, and note that Hoepman's stated *symmetric* pairing has no
efficient safe instantiation at 128-bit security, so on BLS12-381 it requires two
certificates per user plus a canonical pair ordering.

Client-generated keys beat both on the property that matters: **no party holds a secret
that can compute another pair's index**, so this exposure cannot be lost to an operational
failure the way a non-collusion assumption can. The trade is real and recorded in §4.4 —
security moves from key secrecy to directory integrity, and L2 stops being shippable
without L1.

A third family — replacing the Diffie–Hellman with a post-quantum primitive — is recorded in
§7.2 rather than here, because those options turn on quantum-specific trades. Note in passing
that one of them fails for exactly the reason the first design above does: it makes the
rendezvous index publicly computable, and a publicly computable index lets any account probe
any pair.

### 5.4 Properties and residual risks

- **No pair exposure in any stored artifact.** An adversary holding the complete
  number→pubkey mapping — the entire directory in the clear, plus the OPRF key — still
  faces Computational Diffie–Hellman for each individual pair. There is no offline
  dictionary attack over pairs, and no way to test a candidate pair against a stored index.
  - **Scoped deliberately to *stored* artifacts for the classical CDH claim. On the request path the
    account join is closed structurally — but co-timing with L1 is not, and that is the honest
    residual.** "No server-side pair exposure, at all" would not hold if `sync` were
    account-authenticated: every request would put `(account, idx)` in one place, and two accounts
    writing one index would be a matched pair. Open question 3 closes that at phase 1 — redemption presents a Privacy Pass token that names nothing, so no single log line,
    span, or store dump carries the binding, and steady-state re-assertion traffic is genuinely
    unlinkable.
    - **What Privacy Pass alone does not close is the L1 adjacency.** L1's OPRF call stays
      identified by deliberate choice (§3.1), and §5.2's own flow has a client look a contact up on
      L1 and then deposit at the resulting `idx`. Both services are ours and log into one project, so
      an observer of *both* paths never has to guess which account an address belongs to — the
      adjacent L1 request names it. That makes the residual stronger than "IP, bounded by the
      anonymity set": at first address-book scan it is one identified L1 batch followed by every
      deposit that client will make for those pairs. §7.2 item 7 therefore requires the deposit to be
      decoupled from the lookup, and OHTTP is what closes it properly.

    The honest reading is: store unlinkable by cryptography; account↔`idx` absent from any single
    record or request, and from steady-state traffic entirely; **new-pair formation** still
    correlatable across L1 and L2 by address and timing until the relay lands.
  - Stated precisely, because a reviewer will ask: the assumption is **CDH in the
    random-oracle model** — equivalently hash-DH. *Computing* `idx` from `X_pub` and `Y_pub`
    is CDH, but *testing* a candidate pair against a stored `idx` is a decisional problem,
    and it reduces to CDH only because the KDF is modelled as a random oracle. That is the
    same footing X3DH-style derivations stand on, so this is precision rather than a caveat.
- **`idx` unpredictability is a classical assumption**, and the bullet above is exactly that — a
  CDH argument. A quantum adversary recovers every `x` from the published keys and can then label
  a stored `idx` with its pair: cheaply per *target* (every edge at one user is ~10⁶ scalar
  multiplications), expensively but feasibly for the whole graph. What bounds this today is that
  the rendezvous store is the one artifact in the design that is **not** public (§7.2).
- **Blast radius is linear in compromised devices.** Stealing X's seed lets the
  holder compute `S(X, ·)` against every published key and learn X's edges. It reveals
  nothing about any pair not containing X.
  - **Recovery is a re-root, not a rotation.** X's next rotation does not end it. The thief holds the same seed, hence the same
    `sk_enroll`, so they can sign a new generation exactly as X can; rotation is a race X has no
    advantage in. What X does have is the **number**, so X re-verifies and re-roots the chain (§3),
    which cuts the thief out. The honest statement of the bound is therefore that a stolen seed
    yields X's edges until X re-roots, and that an attacker who controls X's *number* as well as
    the device is indistinguishable from X — true under every variant, since the number is the
    root of trust.
- **What replaced it is directory integrity** (§4.4), which is now L2's dominant risk. The
  attack is active and victim-detectable rather than passive and silent, which is the
  better failure mode — but it is a real risk and it needs key transparency to close
  (open question 10).
- **We inherit only *weak* mutual discovery** (Hoepman's term): a malicious peer can
  simply not deposit and stay undiscoverable. Strong mutuality would require the
  rendezvous to verify every deposit is well-formed without learning its contents —
  ZK proofs, prohibitively expensive, open research. Acceptable, arguably desirable,
  but should be stated rather than implied.
- **The second mover discloses last, and can defect.** Whoever deposits second receives
  the first mover's envelope in the same response, and could have deposited a well-formed
  junk payload to harvest without reciprocating. Release-only-when-both-present makes the
  rendezvous a fair-exchange third party for the *ciphertexts*, but it cannot inspect a
  payload it cannot decrypt. Same weak-mutuality limit as above, landing on the first
  mover.
- **The `sync` throttle is now a token allotment — and it is less well-supported than a named
  quota looked.** Removing the per-contact token endpoint removed an independent rate limit: index
  computation is free and offline, so nothing but the deposit budget stops someone depositing toward
  the whole registered population to enumerate who added them. Volume still bounds it — 1M deposits
  at 1,000/day is years. **What does not bound it is loudness**, which this section previously
  claimed. A deposit only declares your interest if the payload *opens*, and an enumerator has
  no reason to send one that does: depositing junk toward everyone and polling — each poll being
  an allowed upsert — yields identical enumeration while leaving the enumerator undiscoverable,
  because no victim ever receives a usable envelope. The weak-mutuality bullets above cover
  defection between two interested parties; this is the same primitive turned into a harvesting
  tool, and it lands on the *first* mover rather than the second. Privacy Pass moves the bar from
  volume-per-named-account to **Sybil-bounded allotments** (open question 3): an enumerator cannot
  out-write an honest user without holding more phone-verified accounts. Size the fixed batch for
  legitimate address books (§8), and count failed opens (§5.2) so the behaviour is at least visible
  in aggregate.
  - **The token allotment is the real bound. The failed-open count is a signal, not a bound.**
    An enumerator is a member of
    every pair it probes, so it holds `k_side` and can seal an envelope that authenticates. Counting
    only envelopes that fail to authenticate or parse would let an authenticated
    envelope with an unknown field tag, or with a day outside the window, escape the count. So both
    clients keep **one persistent counter** of every peer envelope that completes no
    introduction: a failure to open, a field tag no shipped suite uses (counted until a suite that
    uses it ships), a day more than 21 behind or 1 ahead, or a rollback. What is left to the
    enumerator is a deposit that opens, in window, under `0x01`, and that is an introduction the
    victim's client completes. So every probe either introduces the attacker's number or is
    counted. That still bounds nothing: the count stops no deposit, honest clock skew and `idx`
    collisions feed it too, and an enumerator that accepts being introduced is not counted at all.
    Size the allotment as if the count did not exist.
  - **How the count reaches the operator without becoming an identifier is open, and the clients
    leave it to the app.** The library keeps the count per introduction, on the device, and
    `reportFailedOpens` hands the app's `FailedOpenReporter` the sum since the last report, then
    clears it. It sends nothing itself. Whatever channel is chosen, a report carries a delta, never
    a running total (a large total is itself a fingerprint), no account, device or installation
    identifier, and travels apart from the identified L1 path and at a randomised time, like `sync`.
    The options:

    | Option | Linkability | Cost | Signal |
    |---|---|---|---|
    | A bucketed weekly delta (0, 1, 2 to 5, more) sent with a Privacy Pass token, like `sync` | Unlinkable to the account. Address and timing as for `sync` (OHTTP closes both) | One token per report from the allotment, and a new rendezvous endpoint | Exact per bucket |
    | Randomised response on one bit ("any failed open this week") through ordinary app telemetry | Deniable per report, so safe on an identified channel | No new endpoint | Noisy, needs a large fleet |
    | A two-server aggregator (DAP or Prio) | Only the aggregate is ever learned | New infrastructure and a non-colluding second operator | Exact aggregate |
    | No report in phase 1: the count stays on the device for support and the harnesses | None | None | None: the allotment alone stands |
  - **Bound the prize, because it is narrower than "enumeration" suggests and it decides how much
    the lost per-account signal was worth (§8).** What the attack yields is, for each number the
    attacker controls, *which registered users have that number saved* — inbound interest toward the
    attacker's own identities. It does not yield anyone else's edges: `idx(X,Y)` needs one of the two
    private keys, so an attacker learns nothing about pairs it is not a member of. So the yield
    scales with attacker-controlled **numbers**, not with the population, and the shape of the threat
    is targeted ("is this burner in anyone's address book") rather than a graph harvest.
  - **And the "years" figure is a 1M figure, which makes it the wrong one to plan against.**
    Against a 100k launch base, 1,000 deposits a day covers the whole population in **~100 days** —
    months of sustained attested traffic rather than years. Worse, §5.2's poll-is-a-write coupling
    means a legitimate user already consumes one write per matched contact per cadence, so the
    allotment cannot be set far below a few hundred a day without hurting real users. The enumerator
    sits maybe an order of magnitude above baseline, not three. Taking matched pairs out of the
    loop (§5.2, match then leave) is largely a response to this: cutting the honest baseline is
    what makes the allotment discriminating.
- **Anonymity vs Hoepman — account join closed at phase 1; address and timing joins deferred.** With
  no per-contact server call, the only L2 interaction is `sync` itself. Privacy Pass (open question 3)
  means that interaction no longer names an account: redemption is unlinkable across presentations, so
  the rendezvous cannot read matched-contact counts per account at all, and an observer of the L2
  path alone cannot reconstruct the match graph from identity. What it does not close is correlation
  by **address or tight timing** — including the L1 adjacency above, which is the stronger half of
  that residual because L1 supplies the name rather than requiring it be guessed. That needs OHTTP,
  deferred past Privacy Pass by dependency. Until then the residual claim is: no account beside any
  `idx` in any record or request, and correlation across the two layers bounded by §7.2's write-path
  policy, the randomised sync window, and the L1/L2 decoupling rule.
  - **The token allotment carries a transport cost, which is what makes ARC the right shape** (open
    question 3). One token per request means one unlinkable credential per write, and every poll is a
    write (§5.2). At open question 3's weekly epoch and its allotment that is ~750 KB of tokens per
    client per epoch, fetched in one round trip — tolerable on a client that already syncs daily, and
    the reason the epoch is a week rather than a quarter. It is not avoidable by amortising one token
    across a session: requests sharing a credential are linkable to each other, and a linkable
    cluster of one client's writes is that client's contact-graph shape without the name.
- Revocation: **until the introduction completes**, deposits carry a TTL and are re-asserted by
  clients while interest holds ("still in my list" semantics); removing a contact stops
  re-assertion and the client drops the record (§5.2). Pruning already-matched contacts still
  requires the monthly L1 re-check (open question 4). The **re-assertion epoch** in the payload
  (§5.1) is what makes the assertion verifiable by the peer rather than merely enforced by the
  store — without it the rendezvous could replay an old ciphertext and manufacture an introduction
  from interest that has since been withdrawn. An expired deposit means "interest not currently
  asserted", **never** "relationship destroyed", so a false expiry costs a delayed introduction.
  - **After the introduction there is no revocation through the rendezvous at all.** Matched pairs
    confirm and leave (§5.2), so there is nothing left to stop asserting. **Decided: removing a contact after a match is nobody's
    job, and it stays local.** It changes only the remover's address book. Nothing is sent to the
    peer, through L2 or XMTP, and the XMTP connection lasts until either person blocks it by hand,
    as with deleting a phone contact today. The alternative, having the app also block or leave the
    XMTP conversation, was not taken. So no layer here (L2, the client libraries, the harness apps)
    implements a removal. Two things follow: a removal never reaches the removed person through
    L2, and the TTL no longer stands between a dormant phone and a broken connection, because the
    connection is not held here. The rendezvous's own retention is unchanged: a matched pair leaves
    at once, and anything else expires at the first UTC midnight at least 7 days after its last `sync`
(section 5.2, section 7.2 item 4).
- **Key loss and multi-device.** Reinstalling without the account seed (§3) yields a new
  keypair and orphans every inbound envelope until peers pick up the new generation. **Decided:
  the seed is stored encrypted under a non-exportable hardware key (Secure Enclave,
  Android Keystore with StrongBox or TEE) and moves between a user's own devices only by a direct
  device-to-device transfer, never through a cloud backup.** The client's other records (its state,
  peers' cards, held tokens) are sealed in software under a data key that only ever leaves memory
  wrapped by such a hardware key, so a save does not stream the whole record through secure
  hardware; the bound is the same. That keeps them out of backups and
  forensic images, though not away from malware on an unlocked device, and a user who loses every
  device re-roots through phone verification. Plain Keystore/Keychain storage is not enough, because
  on iOS it can mean iCloud Keychain sync, a cloud copy. Keep the seed rather
  than `x` alone: the seed also yields `sk_enroll`, which signs every rotation (§3). Share the **seed** across a
  user's own devices rather than issuing per-device keys, which would break the
  one-key-per-number model — and note this is precisely why §3 has no separate device key: anything
  shared this way is exportable, so it cannot be the thing that resists device theft. Per-device
  discovery keys were reconsidered and rejected again: they would publish each user's
  device count in the key table, multiply rendezvous indexes and Privacy Pass spend by the device
  count of both sides, force re-introductions on every new device, and need P-256 in place of the
  frozen ristretto255 formats, all for no reachability gain, since XMTP already delivers to every
  installation of an inbox. Note that the ratchet in §5.6 changes this, though less than it
  first appeared: it adds per-pair state that cannot be recomputed from `x`, and §5.6's
  requirement 4 keeps that state **device-only**, so the portable blob stays the single seed
  while losing the device costs a return to the bootstrap rather than nothing. That split is
  deliberate — a cloud copy of the ratchet secrets would reinstate exactly the exposure the
  ratchet exists to remove.
  - **Match then leave makes restoring the seed alone insufficient, and the recovery is rotation.**
    After an introduction, the peer's connection material lives only on the device, and the peer
    has left the index (§5.2). A reinstall or new device that restores the seed derives the same
    `idx`, finds nobody there, and has no way back at that generation; a second device sharing the
    seed is in the same position for every match made before it joined. So a device that has the
    seed but not the introduction state **rotates** its discovery key, signing the new generation
    with the current `sk_enroll` the seed also yields (§3): a new generation is a new `idx` with every
    contact, so each contact re-introduces itself after its next directory delta, at the cost of one
    introduction per contact. Rotation is already this design's recovery mechanism for lost ratchet
    state (§5.6), and it needs nothing new from any server. A device that somehow holds `x` without
    the seed cannot sign a rotation; it **re-roots** through phone verification and trust-relay's
    enrollment grant with `kind: reroot`, which is §3's total-key-loss path, and the result is the
    same fresh `idx` with every contact.
  - **The introduction state may move device to device, never through a cloud backup.** A direct
    transfer from the user's old device (or another device sharing the seed) can carry it and skip
    the rotation. A cloud backup should not: the seed lets its holder compute indexes, but after
    match then leave it no longer reveals which contacts matched or their connection material, and a
    backup of the introduction state would hand exactly that to a process that never touches the
    device — the same reasoning as requirement 4 for the ratchet.
- **Storage scales with users × *matched* contacts, not users × address book.** Clients
  deposit only for contacts L1 confirmed are registered. At 1M users with ~10% of an
  address book registered (~50 matched contacts each) that is ~5·10⁷ deposits at ~140 B —
  single-digit GB, an order of magnitude below the previous estimate. Shard on `idx`, the
  only lookup key.
  - **Superseded by the `v1` freeze (§5.2): every figure in this bullet is now a ceiling.** Matched
    pairs leave the store, so it holds only unmatched deposits (at most 90 days each, open question
    4) and pairs mid-introduction, at a fixed **256 B** rather than the 1032 B or 1280 B the next two
    sub-bullets price. Both terms shrink: the record count stops scaling with matched contacts, and
    each record is 5× smaller than 1280 B. The arithmetic below is kept because it is what the
    earlier decisions were made against.
  - **Two corrections now that the store is decided (§9.1).** It is **Redis, so it is RAM**,
    which is 10–100× the cost per byte of disk-backed storage — and the envelope is a **fixed
    size**, not our ~140 B, because fixed size is one of whisper-connect's privacy properties
    (and is the deposit padding §8 wants anyway). At their 1032 B that is ~575 MB at a 100k base,
    a rounding error, against ~**52 GB of RAM** at 1M, which would be the largest line item in
    the design. The lever is envelope size, and shrinking it means breaking the shared fixed
    size — so this is a scale trigger to record, not a launch problem.
  - **Our namespace's fixed size is 1280 B, not 1032 B**, to fit an ML-KEM-768 bootstrap envelope
    (§5.6, open question 12). That is +24% on every figure above: ~715 MB at 100k and ~**64 GB**
    at 1M. Two riders. The bootstrap holds up to **two** envelopes per side rather than one, so
    during the launch period — when §5.6's corrected fraction says most pairs are bootstrapping —
    plan for roughly double that again. And the size is fixed *for us* and not merely inherited:
    a variable record length would let even a snapshot dump distinguish bootstrap records from
    migrated ones, which is the migration signal §5.6 says should require a continuous observer.
    Padding everything to one constant is what keeps that true.
  - **In-flight match state lives only here, so persistence is the default.** A Redis flush
    without persistence loses every deposit. Unmatched pairs recover within one sync cadence (about
    a day), as both sides re-assert. Introductions in progress do not all recover (section 5.2).
    A side that has seen its peer's `ack` reads the flushed peer side as "the peer left" and
    leaves. A side whose `ack` was flushed before the peer read it can still leave on the peer's
    `ack`, and the peer, which never received that `ack`, is left waiting. Either way the remaining
    side is stranded and re-asserts daily until its 90-day cap. In the fault simulation
    ([`harness/sim`](../harness/sim/README.md))
    three flushes during introductions stranded 317 of 583 matched pairs and wasted 27,420 tokens,
    about 87 per stranded pair, by far the most expensive fault it measured. So run the deposit
    store with RDB persistence, which section 7.2 item 4 prefers over AOF for privacy. Production
    does, with hourly snapshots. A restore
    then loses only the writes since the last snapshot, which is a partial flush: an `ack` written
    in that window and not yet read can still strand a peer. Without persistence, each flush
    strands some share of the introductions in progress at that moment, and each newly stranded
    pair costs up to its remaining cap in daily tokens, on top of a day of degraded discovery.
    Completed matches are unaffected: since the `v1` freeze they have already left the store.

### 5.5 Membership must not leak through some other API

A lesson from Hoepman §4.4 that is easy to miss and expensive to retrofit: mutual
discovery is worthless if **any other endpoint** answers "is this number
registered?". In messengers the usual culprit is the public-key directory — the app
UI hides it, the API does not. For us the candidates are profile lookup, the
rendezvous itself, XMTP address resolution, and any wallet-address mapping.

Rule: **every endpoint keyed by a user identifier must require a proof of an
established mutual match** (an access token minted at match time), or must not exist.

Note the sharpest instance of this rule: **our own L1 directory is exactly such a
bypass**, and as of §5.1 it is a permanent one. A one-sided membership lookup, however
well rate-limited, undercuts precisely the membership privacy L2 provides, so the service
delivers mutual *connections* but not mutual *membership privacy*. Because L2 now takes
its key distribution from L1, the L2-only variant that would have recovered membership
privacy no longer exists (open question 2, closed). That is a deliberate trade: it buys
the removal of every server-held secret from L2.

The second-sharpest instance is internal — `sync` must never degrade into a readable
index (§5.2).

### 5.6 Post-quantum envelope ratchet

**Status: specified, not phase-0 work — and since the `v1` wire freeze, no longer needed for the
store threat.** Matched pairs now confirm and leave the store (§5.2), which covers this section's
main row — a store dump plus a quantum computer, matched pairs — without any post-quantum exchange,
and leaves the same rows uncovered as before: pairs mid-introduction and one-sided deposits. The
ratchet stays specified as an option for a future suite, for example if a matched pair ever needs a
long-lived channel through the rendezvous again. Reviving it needs a namespace of its own, because the
frozen 256 B envelope cannot carry an ML-KEM-768 key; the 1280 B figures below are what that
namespace would need. The rest of this section is the design as specified.

§7.2 establishes the exposure — a rendezvous store dump
plus a future quantum computer yields the matched graph retroactively — and rules out every option
that derives a post-quantum secret non-interactively from published keys. This is the one that
works, and it works by not trying: **use the DH-derived index once to open a pair-blind channel,
exchange ML-KEM ciphertexts inside it, re-index under a secret derived from both, and let the
bootstrap records expire.**

Each client generates an **ML-KEM-768** keypair on device alongside its discovery keypair (§3),
and **does not publish it**. That is the whole point: nothing post-quantum enters either directory
artifact, so the key-table record stays at 52 B and §4.2's transport plan is untouched.

**Why 768, decided against 512 and 1024** (open question 12). Two inputs settled it, and the first
is not a cryptographic argument at all: **iOS does not offer ML-KEM-512.** `swift-crypto` generates
only `MLKEM768` and `MLKEM1024`, its vendored BoringSSL exposes only those two, and CryptoKit
mirrors them — so 512 would mean carrying `liboqs` in the iOS client for a parameter set neither
Apple, BoringSSL nor the TLS ecosystem ships. The same finding closes an open item favourably:
`swift-crypto`'s backend is available from **iOS 13**, so 768 needs no OS-floor concession and no
`liboqs`, with CryptoKit's iOS 26 Secure Enclave variants available on top later
([`01-implementation-stack.md`](01-implementation-stack.md) §4). 1024 remains margin that nothing in
§7.2 asks for, at +61% storage rather than +24%.

The second input is size, and the previous reading of it skipped a step. An ML-KEM-768 public key
is 1184 B and a ciphertext 1088 B, so **neither fits whisper-connect's 1032 B envelope, and the
protocol needs both live at one index at once** — the diagram below has X read `Y_kem_pub` *and*
`ct` from Y's single record. So the deposit decomposes **one field per envelope** (§5.2's plural
signature), and our namespace takes a fixed size of **1280 B**. That is the ask on the
whisper-connect side: a per-namespace envelope size, which is the same shape of change as the
per-namespace TTL that section already needs, leaving their own 1032 B envelopes untouched. The
alternative — splitting a single field across two independently-expiring records — would add a
silent partial-arrival failure to a state machine that, per the implicit-rejection note below,
already diverges without an error.

The bootstrap is §5.1 unchanged. `idx` and the envelope keys are as before, and the payload gains
two fields as the exchange proceeds — `kem_pub`, then `ct`:

```
(ct_lo, ss_lo) = Encap(hi_kem_pub)  by lo    # and ss_lo = Decap(hi_kem_sk, ct_lo) by hi
(ct_hi, ss_hi) = Encap(lo_kem_pub)  by hi    # and ss_hi = Decap(lo_kem_sk, ct_hi) by lo

ctx_pq  = ctx || "mlkem768" || lo_kem_pub || hi_kem_pub   # §5.1's encoding rule applies here too
idx_pq  = KDF(S || ss_lo || ss_hi, "idx-pq"  || ctx_pq)
k_pq_lo = KDF(S || ss_lo || ss_hi, "env-pq0" || ctx_pq)
k_pq_hi = KDF(S || ss_lo || ss_hi, "env-pq1" || ctx_pq)
```

Each side holds one `ss` because it encapsulated it and the other because it decapsulated the
peer's `ct`, so both arrive at the same two values and order them canonically by `lo`/`hi` exactly
as the envelope keys already are.

Because `sync` upserts and reads in one operation, a client's deposit is always one step behind
what it learns — so each side must **follow up in the session where it learns the peer's key**.
Do that and the exchange completes **two sync cadences after the match**, and the record at `idx`
goes one cadence after that (below); skip it and each step waits for the next scheduled sync
instead.

```mermaid
sequenceDiagram
    participant X as X's device
    participant R as Rendezvous
    participant Y as Y's device
    X->>R: sync(idx, side 0, envelope carrying X_kem_pub)
    R-->>X: nothing yet
    Y->>R: sync(idx, side 1, envelope carrying Y_kem_pub)
    R-->>Y: X's envelope — the match completes here, latency unchanged
    Note over Y: has X_kem_pub, encapsulates, follows up in the same session
    Y->>R: sync(idx, side 1, upsert adding ct toward X)
    X->>R: next scheduled sync
    R-->>X: Y_kem_pub and ct toward X
    Note over X: encapsulates and decapsulates — X holds both secrets
    X->>R: sync(idx, side 0, upsert adding ct toward Y)
    Y->>R: next scheduled sync
    R-->>Y: ct toward Y
    Note over Y: decapsulates — Y holds both secrets
    X->>R: sync(idx_pq, side 0, envelope)
    R-->>X: nothing yet, so X keeps its record and ct at idx
    Y->>R: sync(idx_pq, side 1, envelope)
    R-->>Y: X's envelope, opened under k_pq — X has arrived
    Y->>R: drop(idx, side 1)
    X->>R: next sync at idx_pq
    R-->>X: Y's envelope, opened under k_pq — Y has arrived
    X->>R: drop(idx, side 0)
    Note over R: idx is gone once both have arrived, not one TTL later
```

**A side drops `idx` only after the peer's envelope opens at `idx_pq`.** Holding both `ss` does
not show that the peer has read this side's `ct`. In the order above, X holds both secrets before Y
has fetched the `ct` toward Y. Dropping `idx` at that point would delete that `ct` and strand Y with no way to derive `idx_pq`. An envelope that opens
under `k_pq` at `idx_pq` is the one authenticated statement that the peer derived both secrets, so
it is what licenses the drop. The side that derives last finds its peer already there and drops at
once, and the other drops on its next sync at `idx_pq`, one cadence later. Until then each side
keeps re-asserting its record at `idx`, `ct` included.

What this preserves, and why each one survives:

- **Pair-blindness, classically.** Both `idx` and `idx_pq` require `S`. No regression on §5.4's
  headline property.
- **No server secret.** Nothing here gives the rendezvous or the directory anything to hold.
- **No probing attack.** `idx` stays DH-derived, so the §5.3 failure — any account probing any
  pair — never appears. This is what every rejected option in §7.2 gives up.
- **Match latency.** The match still completes on the first `idx` exchange, at one sync cadence.
  The ratchet is a *post-match* upgrade, so §5.2's latency claim is unchanged.
- **Directory cost: zero.** KEM keys travel in the envelope, never in an artifact. The cost lands
  on the *store* instead, as a wider fixed envelope — §5.4 prices it — which is the right place
  for it: the store is private and rebuilt continuously, while the artifacts are public, archived
  by anyone who wants them, and the thing §7.2 says we can never take back.
- **The KEM key needs no separate signature.** It arrives inside an envelope sealed under
  `k_side`, so it inherits the bootstrap channel's authentication — only the holder of `x` or `y`
  could have put it there.
- **Nothing is ever worse than today.** During the ratchet the pair sits at `idx`, which *is*
  today's design. The window adds exposure only relative to the finished state, never relative
  to the status quo.

Four requirements, not notes — each is a way to build this and get nothing:

1. **Neither the encapsulation coins nor the KEM keypair seed may derive from `x`.**
   Derandomizing from the discovery secret is the obvious way to keep everything recomputable,
   and it destroys the scheme: a quantum adversary recovers `x` by discrete log on the published
   `X_pub`, recomputes the coins, and recovers both secrets. The **keypair seed** is the more
   tempting of the two — deriving `kem_sk`
   from `x` keeps the backed-up secret to a single scalar, exactly as §5.4 wishes it could, and
   it is equally fatal: recover `x`, recompute `kem_sk`, decapsulate both `ct`, done. Use fresh
   randomness for both, and **store the KEM secret key and the two `ss` values**. Client state
   is required here regardless, because `ct` is deleted and cannot be re-derived.
2. **`idx` must genuinely go away, and on migration rather than on the TTL.** Keeping a dummy
   record alive at `idx` for reachability would hand a future adversary exactly the edge the
   ratchet exists to hide. So would letting it idle out: merely stopping re-assertion leaves the
   record labellable for the whole TTL, which is why §5.2 has `drop` and why open question 4 sets
   `TTL_idx` short as a backstop for the clients that never call it. Deletion is what makes the
   deletion argument true. "On migration" means once the peer's envelope has opened at `idx_pq`
   (above), not as soon as this side holds both secrets: dropping earlier can delete this side's
   `ct` before the peer has read it.
3. **Suite degradation must be silent.** A peer whose envelope carries no `kem_pub` does not
   support the ratchet, and the pair stays at `idx` indefinitely with no user-visible difference.
4. **The ratchet's state is device-only.** `kem_sk` and the two `ss` per pair must not sync to
   iCloud Keychain, Android's Block Store, or any other off-device backup. A cloud copy —
   however well escrowed — reinstates precisely the exposure deletion exists to remove, because
   it is reachable by a process that never touches the device, and that is the *same* adversary
   the bottom rows of the table below are about. `x` is a separate decision and §5.4's backup
   advice stands: keeping `x` while losing the ratchet state costs a **rotation** rather than the
   relationship — about a day, per the recovery note below — which is what makes device-only
   ratchet state affordable.

**ML-KEM's implicit rejection makes a failed migration silent**, which is worth stating because it
looks like an error path and is not one. A corrupted `ct` does not fail — decapsulation returns a
well-formed but *different* secret — so the two sides derive different `idx_pq`, neither finds the
other, and the pair is stranded. There is no signal at either client and none at the rendezvous.
Note the bound on it, though: `ct`
travels **inside** the AEAD envelope, so a corrupted envelope fails to open before Decap ever sees
its contents. Reaching implicit rejection therefore takes a *bug* — a codec or field-tag error —
not a transmission fault. Worth documenting precisely because a bug here is invisible, but it is
not an operational failure mode, and that changes what recovery has to be for.

**Recovery is discovery-key rotation, and nothing else** (open question 4). The case that actually
happens is not per-pair divergence but **total state loss**: requirement 4 keeps the ratchet state
off cloud backup, so every device replacement loses `kem_sk` and every `ss` while `x` restores from
Keychain/Keystore. Rotating `x` publishes a new `X_pub` and generation, which changes `ctx`, which
gives every pair a fresh `idx` — so **every peer returns to the bootstrap on the next directory
delta**, in about a day. Per-user scope is not a blunt instrument here, it is exactly the scope of
the loss.

That dominates **staggered re-key windows**, the alternative, on every count they would serve:

| Purpose | Re-key window | Rotation |
|---|---|---|
| Recovery from state loss | up to one cycle `C` | ~1 directory delta plus one sync cadence |
| Refresh of the KEM secrets | per cycle | per rotation, and §5.4 already credits rotation with ending device-compromise exposure |
| Exposure | `(W + D)/C` of edges permanently at a labellable `idx` | event-driven, so only while someone is actually recovering |

So the periodic cycle is dropped: it bought a slower version of what rotation already does, and
charged a standing exposure term for it. What remains is the exposure that has nothing to do with
cadence — **a newly matched pair is at `idx` for its first `D`**, so at launch, when most pairs are
new, the fraction sits near 100%, the same proportional-to-the-base reasoning §7.2 applies to wire
recording. And a pair whose peer has gone dormant stays at `idx` until the TTL, which `drop` (§5.2)
cannot help with because the peer never got far enough to migrate.

**The one-sided case is not covered at all, and it is worth being blunt about.** A deposit that is
never reciprocated has nowhere to migrate to, so it sits at a labellable `idx` for as long as
interest holds. The table below says a point-in-time dump is covered because the pair has left
`idx` — true for *matched* pairs, false for unrequited ones. And unrequited interest is
arguably the more sensitive datum: "X wanted to reach Y and Y never reciprocated." The only lever is
cadence, so open question 4 bounds it — **re-assert an unrequited deposit for 90 days, then stop**,
and retry on the monthly re-check. That turns a permanent exposure into a bounded one and costs a
delay rather than a missed match.

**What this does not cover.** Stated precisely, because it is narrower than "post-quantum L2":

| Adversary | Covered |
|---|---|
| Archived directory artifacts + a quantum computer | **Yes** — no post-quantum material is ever published, and `S` alone does not reach `idx_pq` |
| Point-in-time store dump + a quantum computer, **matched pairs** | **Yes** — the record at the classical `idx` is gone, and `drop` (§5.2) means gone on migration rather than one TTL later. What remains at `idx_pq` needs both `ss`, and the KEM keeps those from anyone without a `kem_sk`, which never leaves the device. This holds for a dump taken after migration. One taken before it still shows the pair at `idx` (the mid-bootstrap row), though the `ct` values in it reveal no `ss`, for the reason the migration-observer paragraph below gives |
| The same dump, **one-sided deposits** | **No** — nothing to migrate to, so an unrequited deposit is labellable for as long as it is asserted. Bounded to 90 days by open question 4, not by cryptography |
| Pairs mid-bootstrap | **No** — the pair's first `D`, so near 100% at launch when most pairs are new, plus a tail until the TTL wherever a peer went dormant mid-bootstrap |
| Clients recovering from ratchet-state loss | **No** — one directory delta plus one cadence per rotation, event-driven rather than a standing fraction |
| An observer present **across** a pair's migration | **No** — see below. Not ciphertext capture: correlation |
| Malicious directory builder (§4.4) | **No, and unchanged** — substituting `X_pub` owns the bootstrap channel and therefore everything negotiated inside it |

**The migration-observer row deserves precision, because the obvious reading of it is wrong.**
Capturing `ct` in flight does *not* help: ML-KEM is IND-CCA secure and the KEM secret keys never
leave the device, so a ciphertext without its secret key yields nothing, quantum computer or not.
Recording every write buys an adversary no `ss` at all.

What does break is **correlation across the migration**. An observer who sees the same client
deposit at `idx` and later at `idx_pq` — by account, connection, or tight timing — can label
`idx` with its pair post-quantum (it holds every `x`, hence every `S`) and then carry that label
forward to `idx_pq` by observation rather than by cryptography. The deletion argument protects
against an adversary who arrives *after* a migration, never one that watched it happen.

Note which of those three routes was the cheap one: **"by account" was free while `sync` named an
account**, and it did not even need the quantum computer — §5.4 and §7.1 record that an observer of
an account-bound request path reads the match graph classically. Privacy Pass (open question 3)
closes that route at phase 1. What remains for a migration observer is correlation by **address or
tight timing** across the `idx` → `idx_pq` handoff — the same residual the deferred OHTTP half of open
question 3 addresses — plus whatever continuity §7.2's write-path hygiene fails to deny an insider.
Note this row is *better* off than §5.4's new-pair case: a migration is not adjacent to an L1
lookup, so there is no identified request beside it to supply the name.

Two consequences. The requirement on the adversary is **continuity of observation**, which is much
stronger than a single capture or a single dump — so the practical bar is an insider or a persistent
tap, not an opportunistic breach. And **dropping the periodic re-key cycle helps here too**, which
is worth noting because the earlier reasoning had this backwards. That version claimed a shorter
cycle would bound dump exposure while widening the correlation surface, as though the two traded off.
They do not: exposure was `(W + D)/C`, so a shorter cycle raised *both*. With recovery moved to
rotation, migrations stop being scheduled at all — each one is now an event driven by a real device
replacement, so a persistent observer gets the fewest correlation opportunities the design can offer
while no standing fraction of the graph sits at a labellable `idx`. The remaining tension is not a
cadence at all: it is that a client which never rotates never refreshes its `ss`, and §5.4 already
treats rotation as the answer to device compromise.

The bottom row still matters most: none of this touches directory integrity, which stays L2's
dominant risk with key transparency (open question 10) as its answer.

Costs, all bounded: two extra sync cadences per pair after the match, and another bootstrap per
rotation rather than per scheduled cycle; bootstrap payloads of ~1.2 KB (an ML-KEM-768 public key is 1184 B, a ciphertext 1088 B) against
~140 B in steady state, carried as up to two envelopes per side rather than one; a fixed envelope
of 1280 B rather than 1032 B for our whole namespace, which §5.4 prices at +24% store RAM; and a
KEM secret key plus two 32 B secrets per matched contact in device-local state, which requirement 4
keeps off any cloud backup. The storage note needs the corrected fraction rather than the 1% first
written here: at ~3% of pairs bootstrapping the §5.4 estimate moves little, but **at launch, when
most pairs are new, most pairs are paying the bootstrap size** — which is a transient the store has
to be sized for even though it does not survive into steady state.

## 6. Two-server split — deferred, and server-side when it comes

Phase 1 ships **one service per layer**: a single directory/OPRF service holding a single
`k`, and a single rendezvous holding no key material. Not two GCP projects, not two
containers, not two logical services inside one project — one of each.

That is affordable because of where the secrets now live:

| Layer | Secret in phase 1 | What splitting it would buy |
|---|---|---|
| L1 directory | one OPRF key `k` | Two breaches instead of one before the registered-number list is exposed (§7.1) |
| L2 rendezvous | **none** (§5.1) | Nothing — there is no secret to split |

**The split, when it comes, is invisible to clients.** Service 1 calls service 2 and
returns the composed result itself, so the client sees one endpoint and one round trip
whether the evaluation is chained or not. That makes it a deployment change rather than a
protocol change: no client release is needed to enable it, and no client release is
stranded by it. Service 2 sitting behind service 1 also sees strictly *less* than the
client-facing hop — no client identity, no IP.

Upgrading trust therefore means handing service 2 (its key and its operations) to an
independent operator — foundation, partner, ISRG-style arrangement, or a Nodle node
operator, an ordinary key rather than a DKG — with zero client, protocol, or data changes.
Optional later hardening: run either service in a TEE to strengthen the non-collusion
assumption (per Hetz §4.2 discussion).

One thing the deferral buys immediately: with a single key, VOPRF verifiability is
ordinary RFC 9497 against one published public key. The DLEQ-composition problem does not
arise until the split does (open question 8).

## 7. Key management

- **L1**: one OPRF seed, in the directory service's KMS/Secret Manager, yielding two derived keys.
  Derive them deterministically (RFC 9497 `DeriveKeyPair`) so rotation is reproducible and we store
  one secret, not N. **GCP caveat:** Cloud KMS cannot do
  ristretto255 scalar multiplication, so the evaluation itself cannot be delegated to
  KMS — the key is held in service memory from Secret Manager. If HSM custody becomes a
  hard requirement, that argues for a NIST-curve ciphersuite; decide before committing.
  When the chain arrives (§6), `k1` and `k2` live in separate KMS/projects and rotate
  **as a pair** — only their product is meaningful.
  - **`k_epoch`** keys the artifact and rotates with it.
  - **`k_log`** keys the transparency log's labels and **never rotates** (§4.1, open question 10).
    A rotation would relabel every log entry and restart its append-only history, and the whole
    point of the log is that the history has no seams. It is the same seed, so this costs no extra
    custody — but it does mean a `k_log` compromise cannot be repaired by rotation the way an
    artifact-key compromise can. What that buys an attacker is bounded: `k_log` labels the log, so
    leaking it exposes the log to offline enumeration exactly as leaking `k_epoch` exposes the
    artifact (§7.1's third row) — and no more, since the log carries public keys, not secrets.
- **Directory key rotation**: rebuild + full re-download, scheduled with capacity
  resizes — `k_epoch` only. Consequences of compromise are in §7.1.
- **L2 holds no server key.** What rotates instead is each client's discovery keypair,
  independently and per user, carrying a generation counter in its directory record
  (§5.1). A rotation invalidates only that user's edges rather than every deposit in the
  system — a strictly smaller blast radius than the global epoch it replaced. Peers pick
  up the new generation on the next directory delta, so the rotating client deposits and
  syncs under both generations for a grace window.
- No SMS re-verification is triggered by an ordinary rotation, which the previous generation's
  `sk_enroll` authorizes on its own. A **re-root** after total seed loss is the exception and does
  require it (§3) — which is the one place this design deliberately falls back on the number.
- **Signature suite**, on its own clock. `sk_enroll` (§3), the directory manifest, and the
  phase-2 transparency log all sign rather than encrypt, so none of them is harvestable (§7.2) and
  none is on the harvest-now schedule. Migrating them to **ML-DSA** (FIPS 204) is cheap in the
  artifact — §4.1 keeps enrollment signatures server-side, so the 2420 B signature never enters
  the key table — and, since §3 dropped the separately enrolled device key, **cheap in coordination
  too**. There is no per-account key to re-enroll across the fleet: `sk_enroll` is derived from the
  seed a client already holds, so a suite change rides the ordinary per-user generation bump that
  §5.4 performs routinely, so the migration has no long pole. Carry a suite identifier in the enrollment record from the start, exactly as the deposit
  payload does (§5.1), so it stays a generation bump rather than a format break.

### 7.1 Blast radius of a compromise

Stated explicitly because it is the property most often misread. In both layers the
published/stored artifact and the key material are **independently useless** — an
attacker needs both.

| Compromised | What the attacker learns | What stays protected |
|---|---|---|
| Published directory artifact alone | Nothing beyond the registered-user *count*. Tags are keyed pseudorandom values. | Everything. |
| Directory key alone (the single phase-1 `k`, or both halves once split) | Nothing about the population — only the *ability* to scramble a number, hence to test membership once an artifact is also obtained. | Everything until an artifact leaks. |
| Directory key **and** artifact | The set of E.164 numbers registered on Nodle, by offline enumeration of the ~10^10 number space against the filter (≈19 false positives at FPP 2^-29). **No other attribute**, and no link to any account, device, wallet or XMTP address. | Every user's address book — protected by *blinding*, and **information-theoretically** so, hence against an adversary of any power including a quantum one (§7.2). And who knows whom. |
| Retained daily deltas **and** the key | All of the above, **plus an approximate registration date per number** — a second attribute the bare directory does not carry. Retain deltas only until they are merged into the main artifact, or accept this. | — |
| **The L1 user table** — a backup, a point-in-time clone, an export, a SQL session | The registered-user count, and per user the `k_log` label, the enrollment chain and the discovery key in the clear: server-side data the artifacts never carry, or carry only sealed. The full `k_epoch` outputs for the stored key epochs, from which each build's record key derives, so **that user's key-table record can be found, opened and linked across every build under those key epochs, the three ahead included, without the seed**. **No numbers**: the table stores none, and the grant, which carries one, is dropped once verified ([`03`](03-l1-artifact-formats.md) section 7.4) | Every number, up to online guessing through the rate-limited OPRF service, one number at a time, until the seed is also compromised |
| L1 user table **and** the seed | The registered set, by evaluating every number in a region and matching labels: about a CPU-week per 10^10 numbers at 50 µs an evaluation. The running directory holds both, so this row is the operator's standing ability, which no storage choice removes | Address books and who knows whom, as in the key-and-artifact row |
| Rendezvous store (deposited envelopes) | Deposit count, per-index cardinality (1 = one-sided interest, 2 = an introduction in progress — completed matches have left the store since the `v1` freeze, §5.2), and timing. **Not which two numbers any index belongs to**, and **not which account** — deposit records carry no depositor identity, and L2 authorization is Privacy Pass (open question 3), so there is no account key beside the store to join. Subject also to the spent-token separation below. | Every pairing and every envelope payload. |
| **The rendezvous request path** — logs, traces, a tap on the service hop | **Not the match graph from account identity** — each `sync` redeems an unlinkable Privacy Pass token, so two redemptions at one `idx` do not name two accounts. Residual: address and timing correlation, **strongest against a `sync` co-timed with the identified L1 lookup that produced the `idx`** (§5.4, OHTTP deferred), and any logging that re-introduces identity against policy (§7.2). | Envelope payloads, which stay sealed under `k_side`. The account↔`idx` binding *as a record* — Privacy Pass removes it structurally rather than by policy, so no single line, span or dump carries it |
| Ability to publish a chosen pubkey for a number (malicious or coerced directory builder) | Envelope keys for every pair involving that number, hence the ability to read and forge its envelopes. Substituting every record yields the whole graph. **This is L2's dominant attack**, and unlike a key leak it is active and victim-detectable (§4.4). | Users whose records were not tampered with. |

Every row above is a **classical** statement. Against a future quantum adversary the *directory
key and artifact* row stops requiring two compromises — `k` follows from a published value by one
discrete log, so an archived artifact alone suffices — and the rendezvous row grows to include
which two numbers each index belongs to. Full treatment in §7.2, and §5.2 narrows it: matched pairs
leave the store after the introduction (the `v1` freeze — the ratchet in §5.6 was the earlier way to
take them out of that row), leaving pairs mid-introduction and **one-sided deposits**, which are
labellable for as long as they are asserted. Open question 4 bounds that at
90 days by cadence rather than by cryptography, which is the honest description of it.

**L2's graph exposure is partial by construction, and this is deliberate.** Clients
deposit only for contacts that L1 has already told them are registered — never for
their whole address book. So even a hypothetical full break of L2 covers only edges
*inside the registered population where at least one side acted*. It is never the
address-book graph, and it is never the edges of unregistered numbers. This is the one
thing L1's one-sided lookup buys back for the cost it imposes (§5.3): it bounds both
L2's storage and L2's worst case.

**On "historical" numbers.** The directory is rebuilt from the current user table, so a
leak exposes who is registered *now* — unless deletions are not honoured on rebuild, or
superseded artifact versions stay reachable in the bucket/CDN. Both are retention
policy, not cryptography, and both must be closed there. **Deletions are honoured on rebuild:** a
user deletes with a phone-verified `delete` grant, the directory removes every row under the
number's label, and the next build leaves them out ([`03`](03-l1-artifact-formats.md) section
7.4). What remains is retention: superseded artifacts and the caches in front of them
([`04`](04-deployment.md) section 6), and backups of the user table, which hold the deleted
user's label, chain and outputs, though not the number, until they expire.

**On the rendezvous store, which is the opposite case.** The directory is public by construction,
so retention policy is the only lever there and a weak one. The store is the one artifact nobody
outside the service ever sees, which makes retention genuinely load-bearing: TTL expiry is already
the design (§5.4), but it only buys anything if expired records are actually deleted rather than
tombstoned, and if nothing upstream — request logs, write-ahead logs, backups, a debug dump —
keeps a copy the TTL never reaches. That is what turns "requires a non-public dump" into a real
constraint rather than a hope, and §7.2 explains why it is worth more here than anywhere else.

**And one structural requirement, because it is what keeps the table's rendezvous row true under
operations.** "Not which two numbers" and "not which account" hold only if the deposit record
carries **no depositor identity** and nothing beside it re-introduces one. Privacy Pass already
removes the account from the request; what must not undo that is co-locating the **spent-token set**
(or any L1 pairwise-`sub` quota counters) with deposits in a way that an implementer can accidentally
join through shared transactions, adjacent AOF entries, or a combined dump that also retained
issuance-side identity. Spent tokens themselves name nothing — the risk is operational glue, not the
token format.

**Decided: the spent-token set stays in its own Memorystore instance**, separate from the
deposits (§9.1). Separate key spaces inside one instance would be defence in depth.
A second instance makes the separation **topological**. L1's pairwise-`sub` counters, if co-hosted
with the spent-token set, never touch `idx`; they must still never share an instance with the
deposit store. As deployed they are co-hosted with neither: trust-relay keeps them in its own Redis
(section 9).

**And the second instance is not a rounding error.** "Tens of dollars a month at the smallest tier"
is true of L1 `INCR`/`EXPIRE` counters,
which scale with *users*. A spent-token set scales with **redemptions × retention**: at §8's ~17
requests a day and a 100k base that is ~1.7M nonces a day, and nonces are kept two issuer epochs
plus an hour (§9.1), so the set holds up to ~24M entries — order 2 GB. Treat that as a ceiling: the
~17 a day assumes matched pairs re-asserting weekly, and under the `v1` wire they leave the store
and stop spending tokens (§5.2). Two
consequences worth recording rather than discovering. The epoch length is what bounds this, which is
one of three things it bounds at once (open question 3). And the two instances want **opposite
persistence modes**: the deposit store prefers RDB because AOF preserves adjacency (§7.2 item 4),
while the spent-token store wants **AOF**, because losing a window of spent nonces permits replay of
every unexpired token in it. That is a second, independent argument for the split — one store needs
durability and the other needs amnesia, and one instance cannot have both.

### 7.2 Post-quantum posture

Both layers rest on a discrete-log-hard group — ristretto255, for the OPRF and for L2's envelope
key agreement — so the question is not whether a cryptographically relevant quantum computer
breaks them (it does) but **what an adversary can record today and open later**. That splits the
design cleanly, because confidentiality is harvestable and authenticity is not.

| Harvested now | What a quantum computer turns it into | Cost of harvesting |
|---|---|---|
| VOPRF public key `k·B` | `k`, by one discrete log. No transcript needed. | **Free** — it is published so clients can verify (§4.1) |
| Directory artifacts (filter + key table) | With `k`: the registered-number set by offline enumeration of the ~10^10 space, and — decrypting every key-table record — the full number→pubkey map | **Free** — publicly distributed by design, archivable at every manifest version |
| Any published `X_pub` | `x`, by one discrete log | Free — it sits inside the key table above |
| Rendezvous store | With every `x` and the map: recompute `S`, `idx` and both envelope keys, hence the matched graph and every payload, retroactively | **Requires a non-public dump** — breach, insider, or legal process |

The last row is the one §5.6 closes, and the only one any of this can close — the rest follow
from publishing an artifact at all. Since the `v1` freeze it is closed for matched pairs by their
absence rather than by the ratchet: a completed match leaves no record to dump (§5.2), so the row
now reaches only pairs mid-introduction and one-sided deposits.

Two things follow that are easy to get backwards.

**The exposure ranking and the urgency ranking are different.** L2 holds by far the more sensitive
material, but harvesting it is gated on someone dumping a private store. L1's artifacts are
published deliberately, so that harvest is free, universal, and already available to anyone who
has been archiving. Neither is defensible with today's primitives — but retention policy bites on
exactly one of them, the rendezvous store, because it is the only artifact in the design that is
not public by construction.

**Two properties survive unchanged**, and both are easy to assume away:

- **OPRF blinding is information-theoretic.** `M = r·H(x)` with `r` uniform is uniform over the
  group whatever `x` is, so *no* adversary learns a queried number from a recorded transcript
  regardless of computational power. Address-book privacy — what §7.1 credits to blinding rather
  than key secrecy — needs no migration at all. It is the strongest guarantee in the design and
  quantum does not touch it.
- **Signatures are not harvestable.** Forging an enrollment-chain signature (§4.4 tier 1), a
  manifest signature, or a transparency-log entry requires the machine to exist *at attack time*,
  not a recording made now. Migrating these to ML-DSA (FIPS 204) therefore rides an ordinary
  "before such a machine exists" schedule, and it is cheap precisely because §4.1 keeps enrollment
  signatures server-side instead of in the artifact.

**What a post-quantum L2 would take.** The primitives are not the obstacle. ML-KEM (FIPS 203) is
standardized and deployed at scale — TLS `X25519MLKEM768`, Signal's PQXDH, iMessage PQ3. The
obstacle is shape: §5.1 needs a **non-interactive key exchange**, where both sides derive the
*same* secret from static published keys with no interaction, because `idx` has to exist before
there is any channel to interact over. ML-KEM is a KEM — encapsulation yields a fresh secret
chosen by the encapsulator, and `Encap(Y_pub) ≠ Encap(X_pub)` — so it cannot fill that hole.

This is not an implementation gap. **Mutual, pair-blind discovery with no server-held secret *is* a
NIKE**, and no well-established post-quantum one exists. The choice is two of three:

| Post-quantum | No server secret | Mutual + pair-blind | Instantiation |
|---|---|---|---|
| — | ✓ | ✓ | Today's design (§5.1) |
| ✓ | — | ✓ | Server-held pair secret — option 4 below |
| ✓ | ✓ | — | Publicly computable pair index — option 2 below |

Options considered, and where each fails:

1. **A post-quantum NIKE.** [SWOOSH](https://eprint.iacr.org/2023/271) (USENIX Sec '24) is a real
   lattice NIKE on standard M-LWE, so this is narrower than "impossible" — but ~220 KB public keys
   put the key table near **220 GB per million users**, it costs ~12M cycles per shared secret, and
   its authors present it as first evidence of practicality rather than a deployable scheme. CSIDH
   has the opposite profile: the smallest keys in post-quantum cryptography, but contested quantum
   security levels and poor CPU/battery, and SIKE's 2022 collapse did lasting damage to confidence
   in the family. Neither is a primitive to found a directory on.
2. **Two-pass ML-KEM with a publicly computable pass-1 index.** With no shared secret there is
   nothing high-entropy to index the first pass by, so the index is a function of `lo`, `hi` and the
   published records — data the directory builder already holds. That reproduces the §5.3 failure
   exactly: any registered account can probe whether A acted toward B by depositing junk at their
   index. It also turns a store dump into the edge list in the clear, retiring §5.4's headline
   property. It does not patch — gating deposits on proof of key ownership still requires naming
   the index, and the index names the pair.
3. **Post-quantum for the payload only.** Theatre here. The sensitive value in L2 is `idx`, not the
   payload: an adversary who can label an index already knows both identities, and the payload only
   adds an XMTP address to a pair it has already named.
4. **A server-held pair secret** — `idx` from a symmetric PRF over the ordered pair, evaluated
   obliviously through a garbled-circuit OPRF (Kales et al.'s GC-LowMC line, post-quantum given
   post-quantum base OTs) and split across two operators using §6's machinery. Sound, fully
   post-quantum, and it has one property worth recording: **MPC input-pinning has no exponent to
   cancel**, so it structurally closes the §5.3 flaw — that failure was an artifact of algebraic
   blinding, not of the pinning idea. Rejected anyway, because it reinstates Hoepman's `s`: a holder
   can offline-enumerate every pair against a store dump, and splitting buys two breaches instead of
   one, permanently and classically. Trading "a quantum computer **and** a store dump" for "two
   operators compromised" is the wrong direction.

**The leading candidate is none of these**, and it works by dropping the requirement that the
post-quantum secret come non-interactively from published keys: use the existing DH-derived index
once to open a pair-blind channel, exchange ML-KEM ciphertexts inside it, re-index under a secret
derived from both, and let the bootstrap records expire. That preserves §5.1's index secrecy, needs
no server secret, adds nothing to either directory artifact, and leaves match latency at one sync
cadence — at the cost of per-pair client state, a defined recovery path, and a threat model that
covers point-in-time store compromise but **not** continuous surveillance of the write path. It is
specified in §5.6.

Note what none of these change: a malicious directory builder who substitutes `X_pub` (§4.4) also
owns whatever is negotiated inside the resulting channel. **Directory integrity stays L2's dominant
risk**, and key transparency (open question 10) stays the top residual item, post-quantum or not.

**What to do now**, none of which waits on the ratchet:

- **Hybrid TLS on the client-facing endpoints — available on GCP, and deliberately deferred.**
  Cloud Load Balancing supports `X25519MLKEM768` through the `post-quantum-key-exchange` setting
  in an [SSL policy](https://docs.cloud.google.com/load-balancing/docs/post-quantum-tls), opt-in
  until October 2026 and default-on after. But Cloud Run's default `run.app` URL accepts no SSL
  policy, so having it at all means putting the services behind a load balancer, which phase 0 does
  not otherwise need (§9). The deferral rests on a specific claim: **what a wire recording exposes
  is proportional to the user base at the time of recording.** Post-quantum, a recorded session
  yields the account↔`idx` binding for whoever was active in that window — permanent for those
  users, but never retroactively larger. Recording our traffic at 20k users buys 20k users' worth
  of edges forever, and the value of protecting the wire grows with the base, by which point the
  balancer exists for its own reasons. Three riders on that reasoning:
  - **Early adopters of a privacy tool are not an average sample.** Proportionality bounds the
    count, not the per-user sensitivity, and this cuts against deferring further than necessary.
  - **Measured, and we already have it.** `run.app` terminates TLS at Google Front End, the same
    infrastructure that negotiates `X25519MLKEM768` for Google's own properties — and it does so
    for Cloud Run too. Verified against whisper-connect's live rendezvous on **both** its
    `run.app` URL and its Cloud Run domain mapping: each negotiates `X25519MLKEM768`, while a
    classical-only client connects unaffected. Reproduce with
    `openssl s_client -groups X25519MLKEM768 -tls1_3 -brief` (OpenSSL 3.5+; LibreSSL has no
    MLKEM group and fails misleadingly).
    So the deferral costs nothing on this axis. What we lack is not the protection but
    **control over it**: with no SSL policy there is nothing to pin, and Google could change a
    default we never selected. Treat it as a **monitored property** — check it on a schedule and
    alert on regression — rather than as a reason to build a balancer.
  - **Google's support is frontend-only** whenever it does arrive: client→balancer is covered,
    balancer→Cloud Run is not.
  - **As deployed,** the rendezvous sits behind a load balancer for Cloud Armor (section
    9.1), with no SSL policy of its own, and `rendezvous.nodle.com`, the directory's `run.app` URL
    and `trust-relay.nodle.com` each negotiate `X25519MLKEM768`. Nothing pins it yet, and no
    scheduled check watches for a regression.
- **Treat the rendezvous write path as the asset it now is.** §5.6 narrows L2's harvest surface to
  an observer present across a pair's migration, and TLS of any flavour only closes the *network*
  variant of that. The variant it never touches is a tap inside our own infrastructure — the
  balancer→service hop, request-body logging, the KV store's write log — and that is the variant
  §5.6 identifies as the practical one, because the attack needs continuity rather than a single
  capture. **Those controls are the mitigation, and they do not depend on the balancer** — which is
  the other reason deferring hybrid TLS is tolerable.
  - **No longer the *only* control, and still not a supporting one — it is co-primary until OHTTP.**
    An account-bound `sync` would put `(account, idx)` in
    one request and make this list stand in for cryptography outright. Privacy Pass closes that: the
    account is gone from redemption, so the match graph is not available from identity on the wire.
    What this list carries now is everything that could *re-introduce* the join — path logging of
    `idx`, AOF adjacency with an identity-bearing write, debug dumps — **plus the address/timing
    residual, which §5.4 shows is stronger than it looks** because an identified L1 lookup sits
    beside the first deposit for every new pair. Demoting the list would be a mistake for exactly
    that reason. It stays **enumerated and testable rather than intended**, and the enumeration is
    below.

**The rendezvous write-path policy, phase 1.** Every item exists because it closes one place where
identity-bearing or index-derived material could be observed together, or where operational glue
could undo Privacy Pass. Treat additions to this list as security changes.

1. **`idx` never appears in a URL.** Cloud Run logs request paths by default, and access logs are
   effectively unavoidable — so an index in the path is an index written next to whatever the edge
   still knows (today: IP; never again: account). `POST /v1/sync` with `idx` in the body, never
   `PUT /v1/slot/{idx}`. Note that whisper-connect's existing `v0` endpoint *does* put its tag in the
   path ([`01-implementation-stack.md`](01-implementation-stack.md) §6), so this is a place where
   copying their shape would be a mistake rather than a convenience. Production also keeps `/v1/`
   requests out of the Cloud Run request log and the load balancer log by an exclusion, which this
   item does not rely on.
2. **`idx` never appears in any log line, at any level**, including error and debug paths. Splitting
   it into a separate log from the access log is **not sufficient** — timestamps rejoin them. The
   access log is effectively unavoidable, so the index is what has to be absent.
3. **Nor in traces, spans, metric labels, or error reports.** A panic that serialises the request,
   or a span attribute carrying the body, defeats items 1 and 2 without touching them.
4. **Prefer RDB snapshots over AOF for the deposit store's persistence.** This is a privacy decision
   and not only a durability one: AOF is a command log, so it preserves ordering and adjacency with
   any concurrent write in a co-located pipeline. An RDB snapshot keeps no ordering, but it does keep
   each key's absolute expiry, and with a per-write TTL that expiry is the write time plus a
   constant, which rejoins request logs by timestamp. So the rendezvous sets
   each deposit's expiry with `PXAT`, rounded up to the next UTC midnight after
   `now + V1_TTL_SECS`:
   every write in one UTC day carries the same expiry, and a record still lives at least
   `V1_TTL_SECS`. The durability cost is the lost snapshot window, and section 5.4 sizes it: a day of
   degraded discovery for unmatched pairs, but an unread `ack` lost in the window can strand a peer
   until its 90-day cap. A shorter snapshot interval narrows that window. **The spent-token instance is the exception and wants the opposite**, for
   the replay reason in §7.1 — which is only coherent because the two stores are separate instances.
5. **Store access narrow and audited**, and no debug dumps to anywhere durable.
6. **Never log the redeemed token, its nonce, or its `token_key_id` beside anything index-derived.**
   The nonce is a unique per-request value, so a log line carrying both it and `idx` re-creates a
   joinable record even though the token names no account — and the spent-token store already holds
   the nonce, which is what turns two logs into one join. The `key_id` additionally identifies the
   issuance epoch, so logging it narrows the anonymity set from "all active clients" to "all clients
   refreshed in that epoch" (open question 3).
7. **Never deposit in the same session as the L1 lookup that produced the `idx`.** This is the item
   §5.4's L1-adjacency residual demands, and it is a *client* rule with a server-side consequence:
   after a contact resolves on L1, the deposit waits for a **later session** and a first-due time
   drawn uniformly from **2–15 minutes** after the lookup (plus separate connection pools), rather
   than riding the same connection and the same request sequence. That is an intentional launch UX
   trade against the older 1–2 day gap: timing correlation across L1 and L2 is **stronger** until
   OHTTP. Same-session ban and separate pools remain mandatory. Sub-minute or same-session deposit
   waits on the OHTTP re-eval trigger below (open question 3). First address-book scan is still the
   case that matters most.
8. **Gate it in CI rather than in a runbook.** Exercise `sync` against the service and assert that no
   emitted log line, span, metric or error contains the test index **or the redeemed nonce** in any
   encoding, and that the request carries a Privacy Pass credential rather than a pairwise `sub`.
   That is the same move as the KAT corpus
   ([`01-implementation-stack.md`](01-implementation-stack.md) §2): make the property testable
   instead of assumed. Item 7 is the one item here that CI cannot see, since it is client behaviour —
   so it belongs in the client harness instead, asserted against the emitted request sequence.
- **Plan the signature-suite migration** (§7) — **not a long-lead-time item.** There is no device key enrolled
  per account to re-enroll across the fleet (§3): `sk_enroll` derives from the seed a
  client already holds, so a suite change rides the per-user generation bump §5.4 already performs.
  Still not urgent for the reasons above — forging needs the machine at attack time — and not
  structurally awkward either.

**Non-goals**, recorded so they are not rediscovered:

- **A post-quantum L1 OPRF.** The path exists on well-established primitives — Kales et al.'s
  GC-LowMC OPRF is symmetric-key throughout, post-quantum given post-quantum base OTs — but it
  costs orders of magnitude more communication per contact, which is why Hetz chose the ECC OPRF in
  the first place. And under the candidate above, L1's quantum weakness no longer *enables* anything
  in L2. What it yields is the registered-number set, which §5.5 already concedes is permanently
  exposed to one-sided probing; post-quantum that degrades from "online, rate-limited, attributable"
  to "offline, free, retroactive". A real worsening of a leak already accepted qualitatively, and
  not worth an order of magnitude of client bandwidth.
- **Withholding `k·B`.** Verifiability requires publishing it (§4.1), and hiding it would buy
  nothing: a single recorded evaluation transcript yields `k` by discrete log just the same.
- **Retention policy on the directory artifacts.** They are public by construction, so there is
  nothing to retain or not retain. The rendezvous store is the opposite case, and is where
  retention actually buys something.

## 8. Abuse controls

The cryptography moves all attacks online; these controls are therefore not
optional hardening but part of the security argument (Hagen et al., Hetz §4.2):

- Per-account quotas + rate limits on the L1 OPRF endpoint, and a **fixed Privacy Pass allotment**
  for rendezvous `sync` — sized for legitimate address books and matched-contact counts, telemetry on
  outliers where identity still exists (L1). `drop` is outside the budget for the §5.2 reason, so
  edge limiting is all it gets — and since every match ends in two `drop`s, the edge ceiling has to
  be sized for them. Note that the token budget is now L2's
  **only** throttle (§5.4), so it carries more weight than the old two-endpoint arrangement did.
  If the ratchet is ever revived (§5.6 status), size it against the ratchet's traffic too: two extra cadences per pair after the match, plus
  a fresh bootstrap for all of a user's pairs whenever that user rotates, and note that the
  ratchet's follow-up deposits arrive in the *same session* as a match — a burst pattern the
  allotment must not mistake for abuse. All of it is predictable per matched contact, so it stays a
  clean baseline — but note **where** it can now be alerted on, because this is the thing the
  Privacy Pass decision changes and it is easy to state incorrectly. Issuance is fixed-rate by
  construction, so issuance volume carries *no* signal about usage: every account draws the same
  batch whatever it does with it. The surviving signals are enumerated two bullets down.
  - **The baseline is much larger than it looks, and that is the real sizing problem.** Because
    there is no bare read, every poll is a write (§5.2), so an honest client spends one write per
    contact per cadence before it does anything unusual. Match then leave (§5.2) — daily while
    unmatched or mid-introduction, nothing once matched — exists largely to shrink that baseline,
    because the allotment can only discriminate to the extent the honest floor is low. It replaced
    open question 4's two-tier cadence, which kept matched pairs re-asserting weekly.
    A rotation is the one legitimate burst that looks like abuse: every pair re-bootstraps at once,
    so the batch needs headroom for it rather than a rule against it.
  - **Privacy Pass is what fixes the argument rather than the number** (open question 3). With a
    fixed token allotment per verified account per period, minted at verification and on a fixed
    refresh schedule, an enumerator cannot out-*write* an honest user at all — it has to hold more
    verified accounts. That moves the bar from **volume-bounded** to **Sybil-bounded**, which is
    where it should have been all along, because volume was never what constrained the
    deployed-messenger crawlers in §1. Attestation weights the **issuance** batch (larger allotment
    for higher `att.level`), not each `sync`, which matters because the attested path is no longer a
    per-request call into Google or Apple.
  - **What it costs is per-account attribution at L2, and the trade is worth taking — but only
    because of what the detector could actually see.** Record it plainly rather than as an
    implication, because it is a real reduction in what the service knows about its callers:

    | | Before | Phase 1 |
    |---|---|---|
    | Per-account deposit volume at L2 | visible | **gone** |
    | Response to a specific abuser | ban or throttle the account, immediately | refuse the *next* batch — so **one epoch of latency**, and no recall of tokens already minted |
    | Sybil cost | one verified account, then volume | one verified account **per allotment**, unchanged in kind but now the only lever |
    | Aggregate signals | failed-open rate, global volume | unchanged — plus singleton-index growth and global redemption count |
    | Identity-side signals | account age, `att.level`, verification velocity | unchanged, and now the *only* place identity exists |

    The reason to accept it is that the deleted detector was already established as ineffective
    **against this specific attack**, two sections up: §5.4 withdrew the loudness argument, because an
    enumerator sends junk that never opens and polls with allowed upserts, leaving it distinguishable
    only by volume — and §5.4 also concedes the enumerator "sits maybe an order of magnitude above
    baseline, not three" against an honest floor that spikes legitimately on every rotation. A
    campaign that matters therefore runs *at or below* the per-account allotment across several
    accounts, which is precisely the campaign a per-account volume threshold cannot fire on. It is
    also the shape §1's deployed-messenger crawlers had. So what is being given up is the detection
    that does not work here, and what is bought is a join removed structurally.
  - **Two honest riders on that, because "Sybil-bounded" can be read as stronger than it is.** The
    bound is only as good as the allotment: at §5.4's floor of a few hundred writes a day, sweeping a
    100k base against one attacker-held number costs roughly a dozen verified accounts, which is
    affordable. That is not a *regression* — the old per-account quota permitted exactly the same
    thing — but it means the allotment size, not the anonymity property, is the number to argue about,
    and §5.4 bounds the prize to inbound interest toward numbers the attacker already controls.
    Second, the response latency above is the reason **the epoch is a week rather than a quarter**
    (open question 3): the epoch length simultaneously bounds revocation latency, the spent-token
    store (§7.1), and the client's token download (§5.4), and all three want it short while only the
    anonymity set wants it long — and the anonymity set barely suffers, because every active client
    refreshes on the same fixed schedule, so a cohort is "everyone active this week" rather than a
    small crowd.
  - **What would recover attribution without giving the account back** is an anonymous credential
    carrying a private metadata bit, or ARC's presentation cap — the issuer marks a credential
    suspect, the origin reads the mark, the client cannot. That is the mechanism that genuinely has
    both, and it is not available on well-established standards today: ARC is a dead WG document
    (open question 3) and private-metadata-bit tokens are research rather than an RFC. Revisit if
    either matures; do not design phase 1 around it.
- Play Integrity / App Attest as a **quota multiplier, not a gate** on registration, the OPRF endpoint
  or `sync`. Attested devices get a larger allotment, unattested ones a smaller one, and nobody is refused. Three
  reasons, in increasing order of how much they matter:
  - It is what trust-relay's token spec asks consumers to do — weight on the positive `att.level`
    signal, never penalize absence — so it is what makes the single authorization authority in §3.1
    possible rather than a conflict to negotiate.
  - **Legitimate devices fail attestation routinely**: unsupported hardware, alt-store installs,
    Google outages. Gating excludes real users to raise a cost, and weighting raises the cost
    without excluding anyone — an attacker farming unattested accounts gets the small allotment.
  - **Attestation is not load-bearing for any property this design claims.** §3.1 sets out why: on
    L2 fabricated identities have no inbound interest so Sybils return nothing, and on L1 the
    exposure is already conceded permanently by §5.5. What is load-bearing is the quota itself and
    the scarcity of the identity it counts against.
  - The two Sybil costs are therefore **not interchangeable, and not both required.** SMS
    verification is scarce but linkable; attestation is unlinkable but legitimately absent. The
    phone-verified account is what a quota is counted *against*; attestation is what can *raise* it.
- Incremental client behavior (new contacts only) keeps honest traffic near zero,
  making crawlers stand out.
- Deposit-count padding / batching to blunt address-book-size fingerprinting.
- **Dummy queries and dummy insertions** — Hetz et al.'s own remedy for the fact
  that re-running the online phase for new contacts tells the server *how many*
  contacts a client just added, and that update-database size reveals the service's
  growth rate. Cheap at our scale; add from the start. **These matter more at launch scale, not
  less**: at 100k users and ~100 registrations a day, delta size is a precise growth signal and the
  crowd hiding "how many contacts did this client just add" is an order of magnitude smaller.

**Edge rate limiting is not one of these controls, and should not be counted as one.** Network-level
throttling — Cloud Armor or anything like it — keys on IP, XFF, geography or a header. Every one
of those is orthogonal to the threat: large-scale enumeration comes from many accounts across many
addresses, which is exactly the deployed-messenger crawling model in §1. What the edge protects is
availability and cost, and that is worth having on its own terms, because the OPRF endpoint performs
a scalar multiplication per request and is therefore a compute amplifier — though a cheap one,
since **attestation is not a per-request call.** Weighting the quota
by `att.level` reads a claim already inside a locally-verified token (§3.1, and the bullet above), so
the round trip to Google or Apple happens once per attestation window in trust-relay rather than once
per evaluation here. Not gating on attestation makes the endpoint cheaper as well as more inclusive.
But the edge does not raise the enumeration bar, and section 9.1 explains why the directory ships
without it (the rendezvous has one, for availability).

**Nor can IP limiting be delegated to trust-relay the way identity was** (§3.1), and the reason is
structural rather than a preference. trust-relay is off the data path by design: it sees session
establishment once per token lifetime, and its quota API would see calls whose source address is the
*resource server's*, not the client's. Limiting there would bound how many tokens an address can
obtain, not how many requests it can make — an attacker takes one token and spends it freely. IP
control has to happen where the request lands, so it belongs at our edge or nowhere. And note the
generalisation does not hold either way round: centralising **identity** is worth a dependency because
there should be one place user trust is settled, while IP throttling protects our own availability and
bill, and adding a dependency to defend against load is backwards.

**Two things make IP limiting weaker for us than the usual intuition suggests**, and both argue for
keeping the quota as the only real control:

- **Mobile carriers are behind CGNAT**, so thousands of unrelated users share one egress address. Any
  threshold is therefore either high enough to be useless or low enough to lock out an entire
  carrier — and open questions 3 and 4 together mean a legitimate client makes ~17 unbatchable
  requests a day, one index per request, so the honest traffic is not as thin as it looks.
- **An oblivious relay retires the signal completely.** Once open question 3's OHTTP lands, every
  request arrives from the relay's addresses, so IP-keyed limits see the whole user base as one or a
  few clients. IP limiting and deposit unlinkability are not merely in tension — they are
  incompatible, which is one more reason the token quota has to be the control rather than a
  supplement to it.

The per-account quota is the control on **L1**, and it has to be **enforced after authorization**.
On **L2** the control is the Privacy Pass allotment (open question 3), enforced at redemption by
spent-token tracking — there is no account header to key on, which is the point. Note the trap on
either surface, because it looks like a shortcut: edge rate limiters can key on an arbitrary request
header, so a client-supplied account identifier appears to give per-account limits at the edge for
free. The header is unauthenticated at that point and an attacker simply varies it. Anything that
keys on identity has to run where identity has been verified — for L2, that place is **issuance**,
not redemption.

### 8.1 L1 quota parameters (normative)

These are the values trust-relay is configured with (§3.1 Status) and the rules the
directory service follows when it spends them.

| Parameter | Value | trust-relay setting | Can it change later? |
|---|---|---|---|
| L1 audience | `mcd-directory` | `pairwise.audiences`, `pairwise.require_phone` | **No.** It is an input to every pairwise `sub` and clients hardcode it in `POST /v1/auth/session` |
| L1 scope | `mcd:oprf` | `auth.default_scopes`, `quota.paid_scopes`, TOKEN-SPEC scope registry | Server-side only, but refresh families keep the scopes they were created with, so a rename leaves two buckets live per number until old families end |
| Quota unit | **one per evaluated element** | `amount` on `POST /v1/auth/quota/consume` | Yes, with the limits rescaled in the same deploy |
| Daily limit, unattested | **5** | `quota.cohort_limits.unattested."mcd:oprf"` | Yes, config only |
| Daily limit, basic | **10** | `quota.cohort_limits.basic."mcd:oprf"` | Yes |
| Daily limit, device | **100** | `quota.cohort_limits.device."mcd:oprf"` | Yes |
| Daily limit, strong | **2 000** | `quota.cohort_limits.strong."mcd:oprf"` | Yes, config only |
| Cumulative cap (sliding) | **10 000 / 180 UTC days** per `number_hash` | `quota.cumulative_limits."mcd:oprf"`, `quota.cumulative_window_days` | Yes, config only; break-glass ops reset per number |
| Enrollment grant | on, `aud` `mcd-enroll`, 300 s, 1 re-root per number per day | `phone_verification.enrollment_grant.*` | Yes, changed in trust-relay and the enrollment endpoint together |

**Per element, because the element is what an enumerator buys.** The limit is then the number of phone
numbers one verified number can test per day, readable in one place. Counting requests instead would
make the real ceiling `limit × maximum batch size`, split across two repositories, with slack that only
an attacker uses.

**The directory's rules for spending it:**

1. Verify the token with `trust-auth`, requiring `aud == "mcd-directory"` and the `mcd:oprf` scope.
   The audience check is load-bearing: trust-relay grants one scope list to every token, so
   `nodle-backend` wallet tokens carry `mcd:oprf` too.
2. Reject an empty batch with `400`. Do not rely on trust-relay turning `amount: 0` into 1.
3. Enforce a maximum batch size of the directory's own. It bounds the CPU of one request and is not
   an abuse control.
4. Call `quota/consume` with `amount` equal to the batch length **before** evaluating, and charge the
   whole batch, invalid elements included. Consume is all-or-nothing, so on `429` return the
   `remaining` count, and the client retries a smaller chunk or waits for the next window.

**What the limits mean.** Windows are fixed UTC days shared by every paid scope (`quota.window_secs`),
not sliding, so a caller can spend up to twice a limit across midnight. The counter is per phone
number, shared by up to 5 wallets, so a second device on the same day draws from the same budget.
Measured address books are thin evidence — a mean of about 250 to 310 entries, an estimated median
near 155 and p99 near 1,500 to 1,850 — and the harness should measure the real tail (stack doc §8).

| Tier | Limit | Typical book (~155) | p99 book (~1,500) | 50 numbers held by an attacker test |
|---|---|---|---|---|
| unattested | 5 | ~31 days | ~300 days | 250 a day |
| basic | 10 | ~16 days | ~150 days | 500 a day |
| device | 100 | 2 days | 15 days | 5,000 a day |
| strong (live `strong` attestation, e.g. attested iOS) | 2 000 | day one | day one | 100 000 a day until the cumulative cap |

- **This is a deliberate abuse-first posture for unattested and mid tiers.** The weighting is
  1 : 2 : 20 : 400, steeper than the Privacy Pass allotment's 1 : 1 : 1.2 : 1.5, because the L1 quota
  *is* the enumeration control and attestation is what an attacker finds hardest to farm (§3.1).
  Strong is sized so a p99 address book clears in one day; the **10 000 / 180-day sliding cumulative**
  is what stops a strong device from turning that daily burst into a permanent open hose. Against a
  ~10¹⁰ E.164-scale space the cumulative rate is on the order of 5×10⁵ years per verified number.
  Revisit in config against production and harness telemetry.
- **Discovery is progressive for lower tiers.** The client chunks to its remaining quota across days,
  evaluating its own number first (the self-check, §4.4) and then the contacts most likely to match.
  A live `strong` attestation can finish the book on day one.
- **A `k_epoch` rotation costs every client its whole book again**, because cached PRF outputs die
  with the old key. At unattested limits that is weeks, so rotation stays rare and the new artifact
  is published ahead of the switch. The monthly matched-contact re-check (open question 4) costs
  nothing while `k_epoch` is unchanged. Cumulative headroom must leave room for a rare full re-eval.
- **Phase 2 doubles the per-contact cost** when key transparency adds the `k_log` evaluation (§4.1).
  Raise the daily and cumulative limits with it.

## 9. Component map (GCP)

| Component | Phase 1 realization |
|---|---|
| Registration & verification | Firebase Auth (phone), **brokered by trust-relay** so trust is settled in one place (§3.1). Play Integrity / App Attest weights the **issuance** allotment rather than gating it (§8) |
| Request authorization (L1 OPRF) | trust-relay tokens with an **audience-scoped pairwise `sub`** — no wallet address, no E.164. Attributable quotas. L1 is an ordinary resource server and verifies nothing of its own. trust-relay's phone check and per-number, attestation-weighted quota are configured in production (section 3.1 Status, values in section 8.1) |
| Request authorization (L2 `sync`) | **Privacy Pass** tokens, type **0x0002** (blind RSA 2048, publicly verifiable — RFC 9578), issued by trust-relay at phone verification and on a **weekly** refresh against the same scarce account; redemption carries **no** account identity and L2 holds **no key** — verification is a PSS check against the published issuer key. Spent-token set in the separate Memorystore instance (§9.1). Depends on trust-relay issuance, taken deliberately (§3.1, open question 3). OHTTP for the residual address/timing join is still deferred |
| Request authorization (L2 `drop`) | **None** — knowledge of `idx` is the authorization (§5.2). Edge rate limiting only, for availability |
| Client-facing TLS termination | **L1: the directory's default `run.app` URL**, Google Front End, with no load balancer — see the deferral note below. **L2: a global external Application Load Balancer with Cloud Armor** in front of the rendezvous, the only ingress Cloud Run accepts |
| Quota state (L1) | **trust-relay's own Redis**, beside its other quota counters, with hourly RDB snapshots. The quota is trust-relay's: the directory spends it through `quota/consume` (section 8.1) and keeps no counter of its own |
| Spent-token set (L2) | **Memorystore for Valkey, in its own instance** — `SET NX EX` nonce membership. Separating this from the deposit store keeps section 7.1's separation topological, and lets this instance run **AOF** while the deposit store runs RDB (section 9.1). Sized by redemptions × epoch, not by users — order 2 GB at a 100k base, as a ceiling (section 7.1) |
| Directory / OPRF service (L1) | One Cloud Run service, one key — splittable server-side later (§6) |
| Directory builder | Cloud Run job: user table → partitioned cuckoo filter + key table → GCS |
| Directory distribution | **Public GCS bucket, no CDN in phase 0** — sited to match the launch geography (§3), one versioned manifest over both artifacts + daily deltas. The manifest also advertises the API endpoint (§9.1). Cloud CDN arrives with the load balancer, since it *is* a backend bucket behind one |
| Rendezvous | **Decided: whisper-connect's production service**, Rust on Cloud Run + Memorystore at `rendezvous.nodle.com`, extended with `sync` as a new endpoint beside its existing put/poll ([`01-implementation-stack.md`](01-implementation-stack.md) §6). Holds **no key material** — upsert-and-read, side-differing match, TTL. The §5.6 ratchet's *state machine* is entirely client-side and `idx_pq` is just another opaque index, but it is **not free of service changes**: it needs a per-namespace fixed envelope size of 1280 B and multiple envelopes per `(idx, side)`, alongside the per-namespace TTL §6.2 of the implementation doc already wanted |
| Match notification | None. Pull only, delivered in the `sync` response (§5.2) |
| Client libraries | **Native Kotlin and Swift**, following whisper-connect — plus Android/iOS harness apps that exercise the libraries on hardware with no dependency on the Nodle App. RFC 9497 client, artifact codecs, canonicalization, discovery keypair and envelope derivation. Three implementations of the frozen formats are gated on a frozen KAT corpus, not on a shared codebase ([`01-implementation-stack.md`](01-implementation-stack.md) §2) |

<a id="91-the-load-balancer-and-why-it-is-deferred"></a>

### 9.1 The load balancer: deferred for L1, in place for the rendezvous

An external Application Load Balancer would buy three things: an SSL policy and therefore hybrid
TLS (section 7.2), Cloud Armor at the edge, and a stable custom hostname. Phase 0 took none of them, and
the directory (L1) still takes none; the rendezvous has since moved behind one for Cloud Armor (end
of this section). The reasoning is worth recording: two of the three arguments for it are weaker
than they look.

- **Cloud CDN does not justify it at launch scale — and Cloud CDN goes with it.** These are one
  decision, not two: Cloud CDN over a GCS bucket *is* a backend bucket behind an external
  Application Load Balancer, so there is no CDN without the balancer. At 1M users — a ~59 MB
  artifact, tens of TB of egress — the CDN pays for the balancer several times over and the
  balancer is effectively free. At 100k the artifact is ~5.8 MB, whole-base distribution is
  ~580 GB, and the CDN's egress saving lands roughly an order of magnitude *below* the balancer's
  base cost. Break-even is near 300k users. So phase 0 serves the artifacts **straight from a
  public GCS bucket**, and the CDN arrives with the balancer on the trigger below.
  - Two things make that cheaper than it sounds. The bucket URL is **stable and Google-managed**,
    which is exactly the well-known bootstrap location the movable API endpoint needs — so
    dropping the CDN supplies what makes dropping the balancer safe. And the latency argument for
    an edge cache is weakest precisely when the base is concentrated: **site the bucket to match the
    launch geography** (§3) and a regional or well-chosen multi-region bucket recovers most of what
    the CDN would have bought. Range requests work, so partitioned fetch is unaffected.
- **Hostname stability is not yet load-bearing**, provided the endpoint stays movable. Clients do
  not pin certificates, but every client hardcodes *some* base URL, and a `run.app` URL encodes
  service, region and a project hash. The fix is cheap and fits the pattern §4.2 already uses for
  transports: **advertise the API endpoint in the signed manifest**, fetched from a stable GCS
  object, so the host is configuration rather than a client release. Do that and the balancer can
  arrive whenever it earns its place.
- **Edge throttling is not the abuse control** (§8), so its absence does not weaken the security
  argument. What it does protect is availability and the bill.

**The one real cost of deferring**, and the reason this needs a trigger rather than an intention:
once the balancer exists you either keep `run.app` reachable — leaving a route around Cloud Armor
for as long as legacy clients matter — or restrict Cloud Run ingress to the balancer and break
them. That migration is trivial with a small early base and expensive later, so the trigger is
**whichever comes first of the CDN crossover (~300k users) or the point where the client base stops
being easy to move**. If that lands after October 2026, hybrid TLS arrives with it by default.

**On the quota store.** "Shard on `idx`" (§5.4) reads like a Bigtable hint, and at these sizes it
must not be: the rendezvous store is ~70 MB at 100k users and ~7 GB at 1M, against a Bigtable
production floor of hundreds of dollars a month. Bigtable is a 10M+ answer. Firestore or
Datastore-mode holds both the deposits and the quota counters, each account's counter being its own
document so there is no hotspot, and batched flushes keep write volume trivial. The overshoot
batching permits is bounded and irrelevant against a threat measured in millions of queries.

**Both of the above are superseded for L2. Decided: reuse whisper-connect's rendezvous**
(§11, [`01-implementation-stack.md`](01-implementation-stack.md) §6), which already runs on
Cloud Run with Memorystore behind `rendezvous.nodle.com`. Consequences:

- **Spent-token store is Memorystore, not Firestore** — but a **second instance**, not the
  one holding deposits. L2's spent-token set lives here, as `SET <nonce> 1 NX EX 1213200` — the
  double-spend check has to be a single atomic operation, because a check-then-write races between
  replicas and a race is a free second redemption. The reason for the separate instance is §7.1: a
  dump of the deposit store must contain no identity-bearing material and no accidental adjacency to
  issuance-side state. One instance with careful namespacing achieves the same thing by discipline;
  two achieve it by topology. The Firestore recommendation above applies only if we ever stand up a
  rendezvous of our own. L1's per-number counters ended up in neither store: the quota is
  trust-relay's, so it counts them in its own Redis (section 8.1).
  - **Retention is two issuer epochs plus an hour, and the origin ages keys out by time** — set
    in the `v1` freeze (§5.2). trust-relay
    publishes the previous epoch's key beside the current one and still signs under it, so a token
    minted at the start of epoch `e` verifies until the start of `e+2`; a one-epoch entry expires
    while its token still verifies, which is a replay. Retention alone is not enough, because a
    token is valid wherever its key is accepted: the origin accepts a key only while it is in the
    last-fetched issuer directory **and** `now < not-before + 2·604800`, so a failed directory fetch
    cannot keep a key alive past its nonces. The hour covers skew between the origin's clock and
    Redis's. Two couplings follow. The origin's epoch length must equal trust-relay's `epoch_secs`.
    And a pinned issuer key (trust-relay's `key_pem`, whose `not-before` moves forward every epoch)
    never ages out, so it defeats any time-bounded spent set: acceptable in a local or test environment
    if stated, never in production.
  - **Size it against redemptions, not users, and give it durable persistence** (§7.1). At ~17 requests a day (§8) and a 100k base, two-epoch retention holds up to ~24M
    nonces, order 2 GB — a ceiling, since matched pairs stop spending tokens (§5.2) — so this is
    not a smallest-tier instance. And
    unlike the deposit store it wants **AOF**: a lost window of spent nonces permits replay of every
    unexpired token in it, whereas a lost window of deposits costs one sync cadence of degraded
    discovery. Opposite requirements, which is the second independent reason the instances are split.
  - **Issuance quotas stay in trust-relay; redemption tracking stays ours.** trust-relay already
    holds per-caller state for the phone-verified account when it mints the Privacy Pass batch.
    Putting a synchronous callback to their quota API on every `sync` would be wrong twice: L2 must
    not learn the account, and their design note wants no callback on the hot path. Spent-token
    membership at redemption is local to the rendezvous edge.
- **L2's hostname is settled** at `rendezvous.nodle.com`.
- **L1 has no custom hostname.** Production serves the directory on its `run.app` URL, which the
  signed manifest advertises (above), so a hostname or a balancer can arrive later without a client
  release.

What remained as a reason to build a balancer was therefore narrower than when this section was
written: not the CDN, not post-quantum TLS, and not L2's hostname — only Cloud Armor, and only
if edge throttling became worth its own component.

**For the rendezvous it did.** `rendezvous.nodle.com` moved behind a global external Application
Load Balancer with Cloud Armor. Cloud Armor
holds per-address ceilings for `v0` and for `/v1`, shared across instances; the balancer overwrites
`X-Forwarded-For`, so the service keys its own limiter on the real client with one trusted hop; and
Cloud Run ingress accepts only the balancer, so there is no route around Cloud Armor. The
directory still has neither balancer nor Cloud Armor.

## 10. Open questions

1. **Security review** of the L2 envelope construction (§5.1). The primitive is
   ordinary static-static ECDH with no published-proof gap, so review scope narrows to
   the composition: KDF context binding, the `side` discriminator, `sync`'s
   release-only-when-both-present rule, and the directory-integrity assumptions in §4.4.
   Mandatory before shipping. (The rejected constructions in §5.3, and Hoepman's own
   v1–v3 proof erratum, are why.) When the ratchet (§5.6) ships, its scope is the
   **transcript-deletion argument** — that expiring the bootstrap records really does put
   `idx_pq` beyond an adversary holding every `x` — plus the independence of the coins from
   `x`, and whether `drop` plus rotation really bounds the labellable window the way open
   question 4 claims. The `v1` freeze adds one surface that ships at launch: the **match-then-leave
   termination rule** (§5.2) — that no envelope the rendezvous can replay or withhold makes a side
   leave before the other side holds its envelope, and that a stale-epoch envelope never completes
   an introduction.

   **An in-house adversarial pass has run** over those four surfaces plus the ratchet's three.
   Findings are recorded where the claims live rather than collected in a list: the normative
   encoding and validation rules and the re-assertion epoch in §5.1, the upsert and failed-open
   rules in §5.2, the corrected quota argument and hardness assumption in §5.4, the corrected
   tier-1 claim in §4.4 with the verification-key pinning note in §4.1, the KEM-seed and
   exposure-bound corrections in §5.6, and the store-separation requirement in §7.1. Four were
   live defects rather than imprecision, and they are the ones a reviewer should confirm are
   actually closed: an unvalidated **identity element** makes `idx` publicly computable for
   every pair involving that user; the **KEM keypair seed** was not covered by the
   coin-independence requirement, and is the more tempting shortcut of the two; **dump exposure
   scaled the opposite way** to how the cadence discussion assumed; and the quota's **loudness
   argument was false** against a depositor willing to send junk.

   What that leaves for an external reviewer is narrower, and worth stating so the engagement
   is scoped rather than open-ended: (a) whether `ctx` binding is sufficient against
   unknown-key-share and reflection *once the encoding is fixed*, since the previous argument
   leaned on an accidental property of E.164; (b) the transcript-deletion argument above;
   (c) independence of both the coins and the KEM seed from `x`; (d) the exposure bound under
   the corrected `(W + D)/C`; and (e) whether counting failed opens is an adequate substitute
   for the property §5.4 no longer claims — this is the one where we would most like to be told
   we are wrong, because the answer is "the quota, alone" if it is not.
2. ~~**L2-only vs L1+L2.**~~ **Closed: L1+L2, by construction.** L2 takes its key
   distribution from L1's key table (§4.1), so a deposit-only variant no longer exists.
   The consequence — mutual *connections* but not mutual *membership privacy* — is now a
   permanent property of the service and caps the privacy claim we can make (§5.5). The
   trade bought the removal of every server-held secret from L2.
3. ~~**Deposit unlinkability.**~~ **Decided for phase 1: Privacy Pass at verification; OHTTP still
   deferred.** The stake is the match graph, not merely a count.

   **What an account-bound `sync` cost.** Every request put `(account, idx)` in one place, and two
   accounts writing one index *was* a matched pair. Combined with the account↔E.164 mapping from
   registration, an observer of the request path reconstructed the **match graph classically** — no
   store dump, no discrete log, no quantum computer. That was never only about matched-contact
   counts. Three consequences were recorded where they belong: §5.4's headline property scoped to
   *stored* artifacts, §7.1's request-path row, and §5.6's "by account" migration-correlation route.

   The scope remains L2-only. L1's endpoint stays identified (pairwise `sub`, §3.1): blinding
   protects the queried numbers information-theoretically (§7.2), §5.5 already concedes membership
   privacy, and attributability is what makes §8's outlier detection possible.

   **Phase-1 design — Privacy Pass removes the account join.**

   1. **Issuance at phone verification, and on a fixed weekly refresh.** trust-relay, holding the
      Firebase phone-verification grant (§3.1), mints a **fixed-size batch of unlinkable tokens**
      ([RFC 9576](https://www.rfc-editor.org/rfc/rfc9576.html) architecture,
      [RFC 9577](https://www.rfc-editor.org/rfc/rfc9577.html) HTTP authentication,
      [RFC 9578](https://www.rfc-editor.org/rfc/rfc9578.html) issuance) against the scarce
      phone-verified account. Attestation weights the batch size (`att.level`), never gates
      issuance. The batch size does **not** depend on how many contacts the client claims — a
      request-shaped allotment would leak matched-contact count to the issuer and make the exercise
      circular. That fixed rate is also the deposit-count padding §8 asks for, arriving as a
      property rather than a heuristic.
   2. **Redemption at `sync`.** One token per request; the rendezvous verifies the token and records
      the nonce as spent in the separate Memorystore instance (§9.1). The request carries **no**
      pairwise `sub`, no wallet address, no E.164. Two redemptions at one `idx` no longer name two
      accounts. **`drop` carries no token at all** (§5.2): it only ever shrinks exposure, so an
      exhausted client must still be able to clean up.
   3. **No new identity infrastructure.** trust-relay is already the issuer shape we need; this is a
      second token type on an authority that already holds signing keys, JWKS, revocation, and
      per-caller state. L1 keeps its pairwise-`sub` profile; L2 never sees it. What *is* new is a
      protocol rather than a component, and the parameters below are what make it implementable.

   **The five parameters, settled — because "use Privacy Pass" is not a specification.**

   | Parameter | Decision | Why this one |
   |---|---|---|
   | **Token type** | **0x0002**, blind RSA 2048, *publicly* verifiable | The privately verifiable type needs the issuer's private key at the verifier, so L2 would hold a trust-relay key or call it per request (§9.1 forbids the callback). Public verification keeps L2 key-free and needs no key handed to a service another team runs (§11). Also the better-supported half on all three platforms ([`01-implementation-stack.md`](01-implementation-stack.md) §4) |
   | **Batch mechanics** | `draft-ietf-privacypass-batched-tokens` §6, generic batch issuance | RFC 9578 carries one blinded message per request, so a batch is not in the RFC. This draft is **active** at rev 08 — the maturity note below distinguishes it from ARC. Fallback: a vector of `TokenRequest`s in one POST, identical wire shape, since publicly verifiable elements are independent. **trust-relay implements the fallback** (§3.1) |
   | **Challenge** | `TokenChallenge` with **empty `redemption_context`**, and `issuer_name` and `origin_info` pinned per environment to the bare hosts of trust-relay and the rendezvous (§5.2's table). The origin **must** compare `challenge_digest` against its configured set of accepted digests | Pre-minting requires the client to construct the challenge offline, which an empty redemption context is exactly what permits. The consequence is that tokens are not bound to one challenge, so **double-spend prevention rests entirely on the spent-token set** — hence its atomicity and durability requirements (§9.1). And the issuer signs blind, so it cannot know which origin a token is for: without the digest comparison, any token under trust-relay's keys redeems here and allotments cross origins |
   | **Epoch** | **7 days**: issuance key rotates, clients refresh. A token is valid while its key is accepted — two epochs, because the directory keeps the previous key — so spent nonces are kept two epochs plus an hour (§9.1) | One dial bounds three things at once — revocation latency (§8), spent-set size (§7.1), client download (§5.4) — and all three want it short. The anonymity set barely pays for it, because every active client refreshes on the same fixed schedule, so a cohort is "everyone active this week". It also equals the `v1` TTL (§5.2) |
   | **Allotment** | Fixed per epoch, at §5.4's floor of a few hundred writes a day, weighted up by `att.level` | Sized for the p99 address book plus rotation headroom, because it cannot be request-shaped without leaking. ~750 KB of tokens per client per epoch at 354 B a token, one round trip a week. As trust-relay provides it, the budget is per **number**, shared by up to 5 wallets on it (§3.1 Status), so a multi-device user splits one allotment |

   **Depletion is a specified behaviour, not an error.** A client that exhausts its epoch **must not**
   request a top-up: a supplementary request is shaped by activity, which is the leak this design
   exists to avoid. It degrades instead. Since the `v1` freeze matched pairs spend nothing (§5.2),
   so depletion only ever falls on discovery, and the order is: finish introductions already in
   progress, because a half-finished one leaves a record in the store, then spread the remaining
   unmatched re-assertions over what is left, accepting slower match latency until the next epoch.
   `drop` is unaffected, having no token. And note the failure this avoids: silently stopping is the one
   outcome §4.4 says a client cannot distinguish from "not registered", so depletion must slow
   discovery down, never stop it.

   **Token store lifecycle.** The batch is device-only state, like the ratchet's (§5.6 requirement 4)
   and unlike the seed: it cannot be re-derived, so a restore from backup starts with none. That is a
   refresh against the existing trust-relay session rather than a re-verification, so it costs a round
   trip and not an SMS — but it does mean the token store must be treated as cache, and a client with
   an empty one must fetch before its first `sync` rather than failing.

   **Still deferred: OHTTP** ([RFC 9458](https://www.rfc-editor.org/rfc/rfc9458.html)) removes the
   **address** join outright and narrows the timing one to the relay's own batching, and it **cannot
   come first**: rate limiting through a relay is impossible by IP, so the token *is* the limit.
   Ordering is forced by the dependency, not chosen. Until OHTTP, residual correlation is address and
   tight timing — bounded by the anonymity set, randomised sync windows, §7.2 item 7's L1/L2
   decoupling, and the rest of §7.2's write-path policy, which stays co-primary rather than
   supporting for exactly this reason.

   Three requirements that must survive. **One index per request, never batched** —
   §5.2's signature is already single-index and has to stay that way, because batching re-links
   deposits and, per open question 1's `side` finding, leaks the depositor's lexicographic rank
   through the side distribution across a batch. **Randomise the sync window**, because the
   anonymity set is the concurrent-user count and a fixed nightly sync at a concentrated launch base
   is a small crowd — the same "worse at launch scale" pattern as §4.2's partitions and §8's dummy
   queries. And **never deposit in the session that looked the contact up on L1** (§7.2 item 7),
   which is the requirement that keeps the residual a correlation rather than a naming, and the one
   that matters most at first address-book scan.

   **Honest launch claim**, and it has to be narrower than "the account join is closed" because of
   §5.4's L1 adjacency. Three statements, publishable as they stand:

   - **The store is unlinkable by cryptography** — no dump yields which two numbers an `idx` belongs
     to, and no record carries a depositor.
   - **No account is written beside any `idx`, anywhere** — not in a log line, a span, a trace, a
     store, or a request. This is the structural gain, and it is what makes the insider-and-dump
     threat §5.6 cares about a genuinely different problem than it was.
   - **Correlation across the two layers is not yet closed.** L1 stays identified, and a deposit
     co-timed with the L1 lookup that produced it can be attributed by address and timing. §7.2 item 7
     decouples them, which turns a naming into a correlation; OHTTP is what removes it. Steady-state
     re-assertion traffic is already unlinkable, because no L1 call sits beside it.

   Not "full deposit unlinkability", and not "matched-contact-count privacy against a network
   observer" — though matched-contact counts *are* now genuinely hidden from the rendezvous itself,
   which is the Hoepman comparison in §5.4 and the one claim that improved outright.

   **Trigger for OHTTP**, whichever comes first:
   - the load-balancer trigger (~300k users, §9.1) — because the balancer adds a request hop whose
     logging we do not control;
   - evidence that IP/timing correlation at launch scale is reconstituting the match graph in
     practice;
   - a relay operator whose independence we are willing to treat as a security decision (§5.3's
     non-collusion warning applies).

   **Re-eval trigger for first-deposit delay** (after OHTTP, or if adjacency worsens before it):
   - **Shorten** below the 2–15 minute window, or consider same-session deposit, only once OHTTP (or
     an equivalent oblivious relay) is on the rendezvous `sync` path and the launch claims are
     updated, or the existing OHTTP load-balancer trigger has fired with an oblivious hop.
   - **Lengthen** the window again if evidence shows minute-scale L1/L2 adjacency reconstituting
     match graphs at current scale, even before OHTTP.
   - Community UX preference alone is **not** a trigger for sub-minute or same-session deposit while
     L2 still sees client addresses. Raising L1 strong daily or the cumulative cap does not
     substitute for OHTTP on this residual.

   **On ARC** (Anonymous Rate-Limited Credentials, `draft-ietf-privacypass-arc-protocol`) — exactly
   the right shape: one credential presented many times unlinkably, with the origin enforcing a
   presentation cap plus a double-spend tag, which would remove the N-tokens-for-N-deposits
   overhead — and, per §8, it is also the only mechanism that would give back a per-caller abuse
   signal without giving back the account. But it shows as a **dead WG document** at v01, so it is not
   a path to depend on. Same maturity rule that took RFC 9497 over research code and ML-KEM over
   SWOOSH: RFC 9578 now, revisit if ARC revives.
   - **The batched-issuance draft is not in the same category, and the distinction is the point of
     having a maturity rule rather than a blanket ban on drafts.**
     `draft-ietf-privacypass-batched-tokens` is at **revision 08** with Cloudflare co-authors and
     recent activity, against ARC's abandoned v01. It also fails safe in a way ARC does not: if it
     stalls or changes, the fallback is a bespoke wrapper with the same wire shape, because batching
     publicly verifiable tokens is concatenation rather than cryptography. ARC has no such fallback —
     its whole value *is* the cryptography.

   **One property we lose by taking OHTTP**, recorded because §5.3 is emphatic about it: an
   oblivious relay introduces a **non-collusion assumption** into the one layer that had none.
   Collusion reveals metadata rather than pair contents, so it is weaker than the assumption §5.3
   rejected — but §5.3's argument was that non-collusion "can be lost to an operational failure the
   way key secrecy cannot", and that applies here too. The relay operator's independence is the
   whole value of the mechanism, so choosing one is a security decision, not a procurement decision.
4. ~~**Deposit TTL, re-assertion cadence, pruning, revocation semantics, and the ratchet's
   re-key window.**~~ **Settled**, then **revised by the `v1` wire freeze**, which took matched pairs out of the loop. Current values first, then what changed.

   | Knob | Value | Why |
   |---|---|---|
   | Poll / re-assert — unmatched or mid-introduction | **daily** | match latency equals cadence |
   | Matched pair | **confirm and leave**: `ack`, then `drop` (§5.2). No re-assertion until the peer appears at a new generation | nothing a matched pair still needs from the rendezvous is worth a labellable record and a token a week |
   | Re-assertion epoch | **absolute UTC day number**, 1-day granularity | the peer rejects an epoch lower than one it already saw (equal is fine, for a same-day `ack`), and judges age on first receipt (§5.1) |
   | Stale envelope | epoch more than **21 days** behind the receiver's clock, or more than **1 day** ahead, completes no introduction | stops a replayed old ciphertext manufacturing one; needs device clocks within about a day |
   | Peer never acks, or vanishes before acking | keep re-asserting with `ack` set, under the 90-day cap | an empty peer side is not evidence the peer holds your envelope (§5.2) |
   | Lost `sync` response | **retry once, after about 2 s**, with a fresh envelope | a client that never learns its `ack` is stored cannot use D4's first branch, and two such sides re-assert until the cap. The wait lets the lost write land first behind the load balancer (section 5.2) |
   | TTL, every `v1` record | **7 days**, one value, no `ttl_class` | every record re-asserts daily, so expiry only delays a match; storage backstop for a side that goes silent |
   | Unrequited deposit | re-assert **90 days**, then stop and `drop` | caps an otherwise permanent exposure (§5.6); nobody is watching the index, so dropping tells no one anything; retry on the monthly re-check, so the cost is delay rather than a missed match |
   | Matched-contact L1 re-check | **monthly**, staggered | account deletion is rare, and staggering avoids a fleet-wide spike |

   **What the freeze rejected.** Matched-and-migrated pairs re-asserting weekly, interest lapsing
   after 21 days of epoch staleness, and two TTLs — 7 days at `idx`, 60 at `idx_pq`. Three findings
   rule them out. A launch client never migrates, because the
   ratchet is not phase-0 work, so every matched launch pair would fall between two cadence rows, and
   weekly re-assertion against a 7-day TTL would flap. The rendezvous cannot tell `idx` from
   `idx_pq`, so two TTLs would need a client-supplied `ttl_class`, a migration-phase label legible in any
   snapshot. And asking why a matched pair re-asserts at all turns up three answers — a removal
   signal (§5.4), a gossip channel (open question 10), and a record for the ratchet to protect (§5.6)
   — none worth a labellable record and a token per matched contact per week. Rejected: daily
   re-assertion until migrated (caps the 2,100-token allotment at ~300 contacts), weekly re-assertion
   once matched (needs a TTL of at least 28 days, and keeps every matched pair in the store), and a
   wire-visible `ttl_class`.

   **The epoch still keeps the TTL from carrying revocation**, though there is less left to revoke.
   Before an introduction completes the peer judges freshness from the epoch, and an expired deposit
   means "not currently asserted", never "relationship destroyed" (§5.4). After it, revocation is not
   the rendezvous's job.

   **The ratchet's re-key window is gone, replaced by discovery-key rotation**, and the ratchet itself
   is now optional (§5.6 status). Rotation still matters for another reason: a new generation is a new
   `idx`, so it is what triggers a fresh introduction. `drop` (§5.2) outlived the ratchet it was
   introduced for: it is how every match and every deliberate stop ends.

   What this does **not** settle is the honest baseline problem it exposed: because there is no bare
   read, every poll is a write, so a legitimate client's floor is one write per unmatched contact per
   day. Match then leave removes matched contacts from that floor; it does not remove the floor. See
   §8, and open question 3 for the direction that would.
5. GDPR: DPIA covering pseudonymous deposits and directory entries; retention
   windows; user-initiated deletion path.
6. iOS timeline (background sync constraints differ materially from Android).
7. Whether L1 discovery output should feed whisper-connect's staged disclosure
   (L0→L1→L2) as just another candidate source alongside BLE encounters.
8. **Verifiability across the two-key chain — deferred with the split (§6).** A DLEQ
   proof is relative to one key pair, so VOPRF guarantees would not compose across
   `k1 → k2` for free. Phase 1's single key makes this ordinary RFC 9497, so the question
   only reopens when the split does. Options then: per-hop proofs checked against each
   service's published public key plus a client-side check that the composition matches
   the directory's advertised `k1·k2·P`, or a purpose-built proof.
9. Largely moot for L2 now that there is no key server to distribute, but if we ever
   revisit the shape, **Arke** (Mohnblatt et al.) is the paper to start from — it
   distributes the key server and puts matching on a public bulletin board, with proofs.
   Its bulletin-board treatment is still the closest prior art to our rendezvous.
10. **Key transparency for the directory's published discovery keys** (§4.4). ~~Log design,
    inclusion-proof format, witnessing/gossip, and what a client does on a mismatch.~~
    **Designed against IETF KEYTRANS; still phase-2 to build.** This remains the residual risk that
    replaced key custody as L2's dominant one, so the design is settled now even though the log is
    not.

    **Align with [KEYTRANS](https://datatracker.ietf.org/doc/draft-ietf-keytrans-architecture/)**
    rather than inventing: architecture draft 08 and
    [protocol](https://datatracker.ietf.org/doc/draft-ietf-keytrans-protocol/) draft 05 are active
    and Standards-Track-intended, which is the same maturity test that chose RFC 9497 over research
    code and rejected ARC in open question 3. Its structure is a **combined tree** — an append-only
    log tree of chronological entries plus a prefix trie for label lookup, with each new prefix-tree
    root written into the log tree — so inclusion proofs and consistency proofs come from one
    structure.

    **The load-bearing fit: our VOPRF is the VRF the draft needs.** KEYTRANS obscures labels with a
    VRF so the directory cannot be enumerated, and we need that more acutely than a messenger does —
    a log of `E164 → pubkey` bindings is exactly the offline-enumerable structure §1 forbids, and
    publishing one would retire L1's whole argument. `PRF_k` with its DLEQ proof supplies it. We are
    in fact a **stronger instance than the draft assumes**: in KEYTRANS both operator and client
    compute the VRF over an identifier each knows, whereas here the directory computes each label
    from the number at enrollment and stores only the label, while **clients obtain theirs
    blindly**, so the operator never learns which labels a client looked up.

    **Labels are keyed by `k_log`, which never rotates** (§4.1, §7). Rotating it would relabel every
    entry and restart the append-only history, and a scheduled discontinuity is where an attacker
    would aim. The artifact keeps its rotatable `k_epoch`. The cost is a second batched evaluation per
    sync — two round trips, not two per contact.

    **Split views: monitoring and gossip, not witness co-signing.** That is the working group's
    answer — monotonic timestamps, distinguished log entries at roughly one per monitoring window,
    and clients comparing roots out of band — and it is the right one here because our gossip channel
    already exists. Matched pairs carry `(manifest_epoch, manifest_hash)` inside an envelope sealed under `k_side`
    (§5.1), which the rendezvous can neither read, forge, nor selectively suppress. Limits: it covers
    only users with a matched pair, and detection lags by up to a sync cadence. **Narrowed by the
    `v1` wire freeze:** matched pairs now confirm and leave the store (§5.2), so the envelope carries
    a comparison once per introduction and re-match, not every cadence. Continuous comparison
    needs another channel between the matched pair — an XMTP exchange is the obvious candidate — and
    that is **open**. Until it exists, tier 3 detects a fork only at introductions.

    **Deployment modes, phased against the draft's own three.** *Contact monitoring* is nearly free —
    clients already re-check contacts monthly (open question 4) — so it is the default. *Third-party
    auditing* is the phase-2 addition, and Nodle node operators are a natural auditor pool; note they
    belong here rather than as witnesses, and that a quorum of partly-ours auditors degrades far more
    gracefully than the single relay open question 3 warns about. *Third-party management*, where a
    third party co-signs every modification so the operator cannot insert alone, is the strongest and
    needs the §6 independent-operator conversation.

    **Client behaviour on mismatch is tiered, not one choice** — self-record failures warn the user,
    peer-record failures quarantine that peer silently, log inconsistency hard-fails forward onto the
    last consistent epoch. The table and the reasoning are in §4.4, including why transparency is the
    first signal in the design with a false-positive rate low enough to surface at all.

    **What phase 0 owes it:** the monotonic `epoch`, `prev_manifest_hash` and reserved log-root field
    in the manifest (§4.2), and `(manifest_epoch, manifest_hash)` in the deposit payload (§5.1) — both
    before their formats freeze. §5.1 says why the payload carries a manifest hash rather than a
    log root, and the KEYTRANS root list joins it in the payload's extension area in phase 2. The key-table record needs no change.
11. ~~**Encrypt the key-table payload under the full OPRF output?**~~ **Decided: yes**,
    and dropping the now-redundant stored tag pays back half its cost — see §4.1. Neither
    benefit is load-bearing today (CDH protects every pair regardless, §5.4); it was taken
    as defence in depth against a future mistake, such as the no-reuse rule on discovery
    keys being violated somewhere and a public key becoming checkable against the member
    set.
12. ~~**Post-quantum migration path for L2 key agreement.**~~ **Specified: the ratchet in §5.6**,
    with the exposure it addresses and the options it beat in §7.2. Recovery is **discovery-key
    rotation**, which open question 4 settled after the staggered re-key window it originally chose
    turned out to be dominated on every count; review scope folds into open question 1. **Parameter set now decided: ML-KEM-768**, with the
    reasoning in §5.6. Two things settled it, and neither was the 1.4×-payload trade.

    First, **iOS does not offer ML-KEM-512** — `swift-crypto` generates only `MLKEM768` and
    `MLKEM1024`, its vendored BoringSSL exposes only those two, and CryptoKit mirrors them. The
    512 option would therefore mean `liboqs` in the iOS client for a
    parameter set nobody else deploys. The same finding retires the client-implementation half of
    this question: `swift-crypto` is available from **iOS 13**, Android has BouncyCastle, and Rust
    has `ml-kem` — so no platform needs a fallback
    ([`01-implementation-stack.md`](01-implementation-stack.md) §4).

    Second, the size claim was **incomplete rather than wrong**: 512's key and ciphertext fit
    1032 B individually, but the protocol needs both live at one index at once, which neither set
    satisfies. The resolution is one field per envelope plus a per-namespace fixed size of 1280 B,
    which turns this from a parameter constraint into item 2 of §11's list. And the fixed size
    turns out to be **our** requirement too, not merely inherited — variable record lengths would
    let a snapshot dump spot mid-migration pairs (§5.4).

    The deposit format carries **four payload fields** for this (§5.1) — the suite identifier, the
    re-assertion epoch, the field tag, and the flags byte for `ack` — with the plaintext padded to
    a constant so record length discloses nothing. That keeps a later suite a payload change rather
    than a migration.

    **The 1280 B size above no longer applies.** The `v1` freeze (§5.2) took matched pairs out of the
    store, which removed the ratchet's job there (§5.6 status), and with nothing deployed to stay
    compatible with, it sized the envelope to the payload: 256 B. ML-KEM-768 remains the parameter set
    a revived ratchet would use, in a namespace of its own.

## 11. Relationship to whisper-connect

whisper-connect discovers *people you crossed paths with* (BLE encounter tokens);
this service discovers *people already in your address book*. Both funnel into the
same consent principle — mutual by construction, network-blind, anonymous by
default — and L2 here is architecturally a sibling of whisper-connect's rendezvous
(deposit-and-match of opaque blobs). Long term the rendezvous/matching
infrastructure should be shared.

**Decided: we reuse it** — Memorystore and `rendezvous.nodle.com`, extended with `sync` as a
new endpoint. Assessment and the obligations that come with it are in
[`01-implementation-stack.md`](01-implementation-stack.md) §6. The store, deployment, limiter
scaffolding, hostname and CI transfer as-is; the *matching semantics* do not, because their
`poll` is a bare read and ours must not be (§5.2). The path is additive — a new `sync` endpoint
beside their existing `v0` put/poll, leaving whisper-connect's wire semantics untouched. What to
settle with that team is now a concrete list rather than an open question, with every value frozen
in §5.2's table:

1. **The `v1/sync` endpoint itself** — upsert-and-read with the side-differing release rule,
   replacing the caller's whole side, and refusing an empty envelope list.
2. **A per-namespace fixed envelope size**, ours at **256 B** against their 1032 B. It started as
   1280 B to fit an ML-KEM-768 public key (§5.6); the `v1` freeze removed that need and sized the
   constant to the payload, and a smaller constant is still a different constant, so the ask
   stands. Their envelopes and their privacy posture are untouched — what changes is that the
   constant stops being global.
3. **A per-namespace TTL** — **one** value, 7 days, and **no `ttl_class` on the wire**. Not two (7 days at
   `idx`, 60 at `idx_pq`), because the rendezvous cannot tell the two apart and a client-supplied class is a snapshot-visible phase label. Our value
   still differs from their 72 h, so it is still per-namespace configuration, and it travels with
   item 2.
4. **One envelope per `(idx, side)`, replaced whole** rather than several appended. The request stays list-shaped so the limit can rise later
   without a wire change, and the semantics item is replace-not-append, because their
   append-until-quota path would let either party squat the other's side (§5.2).
5. **A `drop` verb** beside `sync` (§5.2). It was argued as the item we could live without — the
   difference between the ratchet hiding a matched pair after ~2 days and after ~9 — and since the
   `v1` freeze it is **load-bearing**: every match ends with both sides dropping. It still carries no
   credential, and its volume, about two per match, has to fit the `/v1` edge ceiling in item 6.
6. **An exemption for `v1/sync` from their IP-based limiter**, which we would otherwise inherit
   without having specified it. Our request shape is nothing like theirs: every poll is a write
   (§5.2), open question 3 forbids batching indices, and mobile clients sit behind CGNAT — so a
   threshold tuned for BLE encounters could lock out a whole carrier. §8 explains why IP limiting
   cannot be our control anyway, and why an oblivious relay retires the signal entirely. Settled:
   `/v1` has its own per-address ceiling, apart from `v0`'s, and its own Cloud
   Armor rule at the balancer (section 9.1).
7. **A second Memorystore instance** for the spent-token set, separate from the deposit store, for
   the section 7.1 reason — it is what makes the identity separation topological, and the two stores want
   opposite persistence modes (AOF against RDB), which one instance cannot give. L1's counters stay in
   trust-relay's Redis (section 9).
8. **Privacy Pass verification on `v1/sync`**, which is the largest of these asks and the one §6.3's
   posture alignment does *not* cover — agreeing that identity-free limits are right is not the same
   as agreeing to verify RFC 9578 tokens in their service. Note what the ask actually is, because it
   is smaller than "implement Privacy Pass": for a publicly verifiable type the origin's step is an
   **RSASSA-PSS verification against a published key** plus an atomic spent-token write — no blind
   signing, no key material, no issuer state. The blind-signature half lives entirely in trust-relay.
   Their existing IP limiter stays in place for availability (item 6). The `v1` freeze adds three
   verifier rules: compare `challenge_digest` against the configured accepted set, keep spent nonces
   two epochs plus an hour, and age issuer keys out by time rather than only on a directory refetch
   (§5.2's table, §9.1).

All eight are implemented in whisper-connect's `rendezvous/` and, for item 7, in its
infrastructure, and production serves them.

We also adopt their **engineering** shape wholesale: native client libraries plus on-device
harness apps, and a frozen known-answer vector corpus as the merge gate for every
implementation of a wire format.

## 12. References

Local, self-contained notes on the three load-bearing sources live in
[`references/`](references/) — read those first; the links below are provenance.

- [`references/hetz-2023-scaling-mobile-pcd.md`](references/hetz-2023-scaling-mobile-pcd.md) — L1 directory, PIR scale path
- [`references/hoepman-2022-mutual-contact-discovery.md`](references/hoepman-2022-mutual-contact-discovery.md) — L2 mutuality semantics
- [`references/oprf-rfc9497-rust-voprf.md`](references/oprf-rfc9497-rust-voprf.md) — the OPRF we use

### Primary sources

- Kales, Rechberger, Schneider, Senker, Weinert — [Mobile Private Contact Discovery at Scale](https://eprint.iacr.org/2019/517.pdf), USENIX Security '19
- Hetz, Schneider, Weinert — [Scaling Mobile Private Contact Discovery to Billions of Users](https://eprint.iacr.org/2023/758), ESORICS '23 — implementation: [DISCO](https://github.com/contact-discovery/disco) (MIT, research-grade)
- Kogan, Corrigan-Gibbs — [Private Blocklist Lookups with Checklist](https://www.usenix.org/system/files/sec21-kogan.pdf), USENIX Security '21 (offline-online PIR)
- Hoepman — [Mutual Contact Discovery](https://arxiv.org/abs/2209.12003), arXiv 2209.12003 (v4 — note erratum history)
- Meadows — A More Efficient Cryptographic Matchmaking Protocol…, IEEE S&P 1986
- Hagen, Weinert, Sendner, Dmitrienko, Schneider — [All the Numbers are US](https://eprint.iacr.org/2020/1119), NDSS '21 + [TOPS '23 extension](https://dl.acm.org/doi/10.1145/3546191)
- [RFC 9497 — Oblivious Pseudorandom Functions using Prime-Order Groups](https://www.rfc-editor.org/rfc/rfc9497)
- [FIPS 203 — ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) and [FIPS 204 — ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) (§7.2)
- Privacy Pass, for open question 3's deposit unlinkability — [RFC 9576](https://www.rfc-editor.org/rfc/rfc9576.html) (architecture), [RFC 9577](https://www.rfc-editor.org/rfc/rfc9577.html) (HTTP authentication scheme), [RFC 9578](https://www.rfc-editor.org/rfc/rfc9578.html) (issuance protocols, token type **0x0002**). Phase-1 at verification; OHTTP deferred. `draft-ietf-privacypass-arc-protocol` (Anonymous Rate-Limited Credentials) is the better fit and a dead WG document — see open question 3
- [RFC 9474 — RSA Blind Signatures](https://www.rfc-editor.org/rfc/rfc9474.html), the primitive under token type 0x0002. We use the **`RSABSSA-SHA384-PSS-Deterministic`** variant, because RFC 9578 prepares the token input with `PrepareIdentity` — and both client libraries default to the *Randomized* variant, which is why it is a KAT case ([`01-implementation-stack.md`](01-implementation-stack.md) §2)
- [`draft-ietf-privacypass-batched-tokens`](https://datatracker.ietf.org/doc/draft-ietf-privacypass-batched-tokens/) (rev 08, active) — batch issuance, since RFC 9578 carries one token per request. Open question 3 records the fallback if it stalls
- [RFC 9458 — Oblivious HTTP](https://www.rfc-editor.org/rfc/rfc9458.html) (open question 3 — the residual address/timing join, deferred past Privacy Pass by dependency)
- IETF KEYTRANS, for open question 10's transparency log — [architecture](https://datatracker.ietf.org/doc/draft-ietf-keytrans-architecture/) (draft 08, Informational) and [protocol](https://datatracker.ietf.org/doc/draft-ietf-keytrans-protocol/) (draft 05, Standards Track intended). Active, unlike ARC, which is why we align with it
- Gajland, de Kock, Quaresma, Malavolta, Schwabe — [Swoosh: Efficient Lattice-Based Non-Interactive Key Exchange](https://eprint.iacr.org/2023/271), USENIX Security '24 (§7.2)
- Castryck, Lange, Martindale, Panny, Renes — [CSIDH: An Efficient Post-Quantum Commutative Group Action](https://eprint.iacr.org/2018/383), ASIACRYPT '18 — and Castryck–Decru's [SIDH break](https://eprint.iacr.org/2022/975) for why the family is treated cautiously (§7.2)
- Marlinspike — [The Difficulty of Private Contact Discovery](https://signal.org/blog/contact-discovery/), Signal blog 2014
- [Enumeration of ~3.5B WhatsApp accounts](https://arxiv.org/pdf/2511.20252), arXiv 2511.20252 (2025)
