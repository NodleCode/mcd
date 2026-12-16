# OPRF: RFC 9497 and the `voprf` Rust crate

This is a **usage** note, not an implementation description. We *use* a maintained
library rather than build the primitive (`voprf` 0.5 with `alloc`, in `mcd-core` and the
directory), so what matters here is: which mode to pick, which API calls to make, and where
our design needs something the library does not give us out of the box.

*Facts below were verified against crates.io, the repository, and docs.rs — Nodle, phase 0.*

---

## 1. What an OPRF is, in one paragraph

An **oblivious pseudorandom function** is a two-party protocol. The server holds a
secret key `k`; the client holds an input `x`. The client learns `f_k(x)` and
**nothing about `k`**; the server learns **nothing about `x`** (and nothing about the
output). That is exactly the property our design leans on twice:

- **L1 directory** — the server scrambles its user list under `k`; clients scramble
  their contacts through the OPRF and match locally. Because only the server can
  evaluate `f_k`, there is **no offline dictionary attack** on the published
  directory: testing a candidate number requires an online, rate-limitable round
  trip. This is the single fix that makes a published membership structure safe
  despite the ~10¹⁰ phone-number space.
- **L1 key table** — the same output keys each user's published record (architecture §4.1),
  so reading a peer's discovery public key requires the same online, rate-limited round trip
  that testing membership does.

There is no second, independent use. **L2 does not use an OPRF at all**: envelope keys are a
static-static Diffie–Hellman shared secret computed entirely on device (architecture §5.1).
An earlier design did use a chained, identity-pinned blind evaluation for L2 pair tokens;
it was **broken** and is retained here only as a warning — see §6.

## 2. The standard: RFC 9497

[RFC 9497 — *Oblivious Pseudorandom Functions (OPRFs) Using Prime-Order Groups*](https://www.rfc-editor.org/rfc/rfc9497),
IRTF CFRG, December 2023. Three modes:

| Mode | What it adds | Use when |
|---|---|---|
| **OPRF** (base) | Nothing beyond obliviousness | Server is trusted to use the right key |
| **VOPRF** (verifiable) | Server proves (DLEQ) it used the key matching its advertised public key | Client must detect a server using a *different* key |
| **POPRF** (partially oblivious) | Adds a **public** `info` input bound into the evaluation | Domain/epoch separation visible to both sides |

**Pick VOPRF for L1.** Without verifiability a malicious server can run a
**key-partitioning / tagging attack**: give one targeted client a distinct key, so
that client's blinded queries are linkable and its local matching silently fails
against the published directory. Verifiability lets the client confirm the key
matches the public key that the directory artifact was built under — cheap insurance
that also makes "which key built this directory" an auditable fact.

**POPRF is worth evaluating** for carrying the epoch label as public `info` instead
of folding it into the input; it makes rotation explicit in the protocol rather than
by convention.

## 3. The library

[`facebook/voprf`](https://github.com/facebook/voprf) — [crates.io](https://crates.io/crates/voprf)
· [docs.rs](https://docs.rs/voprf)

| | |
|---|---|
| Latest stable | **0.5.0** (2024-03-07) |
| Latest pre-release | **0.6.0-pre.1** (2026-04-06) |
| License | MIT (`Cargo.toml`); README offers MIT **or** Apache-2.0 |
| MSRV | **Rust 1.85**, edition 2021 |
| Downloads | ~547k total, ~160k recent |
| Repo state | Active, not archived; maintained by Kevin Lewi (also the author of `opaque-ke`, which depends on it) |
| Standard | Implements RFC 9497, all three modes |
| `no_std` | Yes — crate is categorized `no-std`; `alloc`/`std` are opt-in features |

Dependencies of note: `curve25519-dalek` 4 (ristretto255), `elliptic-curve` 0.13
with `hash2curve`/`voprf` features (NIST curves), `sha2`, `subtle`, `zeroize`
(zeroize-on-drop via `derive-where`). Constant-time operations and zeroization of
key material are part of the design. Dev-dependencies pull `p256`/`p384`/`p521`, so
those ciphersuites are exercised by the test suite.

**Caveat:** no published third-party security audit that we have found. It is,
however, the OPRF used by `opaque-ke` and is the de-facto reference RFC 9497
implementation in Rust.

### 3.1 Feature flags

```toml
[features]
alloc = []                                        # enables batch evaluation APIs
danger = []                                       # raw group element access (see §6)
default = ["ristretto255-ciphersuite", "dep:serde"]
ristretto255 = ["dep:curve25519-dalek"]
ristretto255-ciphersuite = ["ristretto255", "dep:sha2"]
serde = [...]
std = ["alloc"]
```

Phase 0 and phase 1 need **`alloc` only** (batching — see §5). `danger` is required solely
for the two-key chain, which is deferred (§6), so a phase-0 build that reaches for `danger`
is a sign something has gone wrong.

## 4. The basic flow

Three steps, mirroring the RFC. Types: `OprfClient`/`OprfServer`,
`VoprfClient`/`VoprfServer`, `PoprfClient`/`PoprfServer`, plus `BlindedElement`,
`EvaluationElement`, `Proof`, and the `Ristretto255` ciphersuite.

*Sketch — API names are from docs.rs 0.5.0; not compiled.*

```rust
// Client: blind the input
let blind = VoprfClient::<Ristretto255>::blind(&input, &mut rng)?;
// -> VoprfClientBlindResult { message: BlindedElement, state: VoprfClient }

// Server: evaluate under k, producing a DLEQ proof
let eval = server.blind_evaluate(&mut rng, &blind.message);
// -> VoprfServerEvaluateResult { message: EvaluationElement, proof: Proof }

// Client: verify the proof against the server's public key and unblind
let output = blind.state.finalize(&input, &eval.message, &eval.proof, server_public_key)?;
```

Base mode is the same without the proof:

```rust
let blind  = OprfClient::<Ristretto255>::blind(&input, &mut rng)?;
let eval   = server.blind_evaluate(&blind.message);
let output = blind.state.finalize(&input, &eval)?;
```

**Server key management.** `derive_key` (the RFC's `DeriveKeyPair`) derives a key
deterministically from a seed. That is the shape we want: hold a **seed** in Secret
Manager and derive **per-epoch** keys from `(seed, epoch label)`, so rotation is
deterministic, reproducible, and auditable without storing N keys.

> **GCP caveat:** Cloud KMS cannot perform ristretto255 scalar multiplication, so
> the OPRF evaluation cannot be delegated to KMS — the key must live in the service's
> memory (loaded from Secret Manager, or derived from a seed there). If HSM-backed
> custody turns out to be a requirement, that pushes us toward a NIST-curve
> ciphersuite (`P-256`) and a KMS/HSM that exposes raw EC scalar mult — worth
> checking before committing.

## 5. Batch evaluation — we need this

An address book is hundreds of contacts, i.e. hundreds of evaluations per sync. The
verifiable modes support batching with **one constant-size proof for arbitrarily
many evaluations**:

- `VoprfServer::batch_blind_evaluate_prepare()`
- `VoprfServer::batch_blind_evaluate_finish()`
- `VoprfClient::batch_finalize()`

Requires the `alloc` feature. Without batching, per-contact DLEQ proofs would
dominate both bandwidth and client CPU.

## 6. What the library does **not** give us: the deferred two-key chain

**Scope, first.** The chain is an
**L1-only, server-side, deferred** option: one directory service holding one `k` in phase 1,
optionally chained across two independently operated services later (architecture §6). It is
invisible to clients either way — service 1 calls service 2 and returns the composed result —
so it is a deployment upgrade, not a protocol change. RFC 9497 and this crate model a
**single** server key, so the chain is a composition we would build on top.

> **The identity-pinned variant of this shape is broken. Do not rebuild it.** A tempting
> design uses a chained blind evaluation for *L2 pair tokens*, with service 1 folding in the
> caller's session-verified identity: `T = g^(k₁·k₂·h(X)·h(Y))`. The pinning factor is
> multiplicative in the **same exponent** as the client-supplied element, and the client knows
> that element's discrete log — so it divides the pinning out and obtains the token for an
> **arbitrary** pair in one request. Any registered account could then probe whether A acted
> toward B, and forge deposits. No patch preserves the shape, because symmetry requires the
> exponents to commute and commuting exponents are exactly what the client can cancel. Full
> writeup in architecture §5.3. Note that the flaw is specific to *algebraic* blinding: an
> MPC-evaluated symmetric PRF can pin an input with no exponent to cancel (architecture §7.2),
> which is why that variant is rejected on other grounds rather than on this one.

**Why it works mathematically.** A `BlindedElement` is just a group element `B = r·H(x)`.
Scalar multiplication composes and commutes:

```
service 1:  B₁ = k₁ · B
service 2:  B₂ = k₂ · B₁ = (k₁k₂) · B
client:     r⁻¹ · B₂ = (k₁k₂) · H(x)
```

**How to express it with this crate.** The `danger` feature exposes exactly the raw
accessors needed (verified in the source):

- `BlindedElement::from_value_unchecked(elem)` / `BlindedElement::value()`
- `EvaluationElement::from_value_unchecked(elem)` / `EvaluationElement::value()`
- `OprfClient::deterministic_blind_unchecked(input, blind)` and `get_blind()`
- `common::derive_key`

So service 2 can take service 1's `EvaluationElement`, extract the raw element,
multiply by `k₂`, and re-wrap. As the crate's own docs warn, these bypass validity
checks — **we must validate group membership ourselves** on anything received over
the wire.

**Open problems this creates — deferred along with the chain itself:**

1. **Verifiability does not compose for free.** A DLEQ proof is relative to one
   key/public key pair. Getting VOPRF-grade assurance across a chain needs either
   per-hop proofs verified against each service's published public key (with a
   client-side check that the composition matches the directory's advertised
   `k₁k₂·P`), or a purpose-built proof. Architecture open question 8. With phase 1's
   single key this is ordinary RFC 9497 and the problem does not arise.
2. Rotation must rotate the **pair** `(k₁, k₂)` coherently, since only the product
   is meaningful.
3. **Nothing pins the caller's identity into the evaluation, and nothing should.** The
   evaluated function stays a plain OPRF over the canonicalized number. Rate limiting is
   enforced per authenticated account at the service (architecture §8), not folded into the
   algebra — which is where the broken design above went wrong.

## 7. Domain separation — a cheap thing that is expensive to retrofit

RFC 9497 already binds a context string (mode + ciphersuite ID) into evaluation. We
should add **our own** separation so a value from one layer or epoch can never be
replayed into another. Fold a prefix into the input rather than relying on the
protocol context:

```
L1 input:  "nodle/mcd/l1/v1/" || E164
```

This used to put the epoch in the input as well. The key epoch is already bound by `k_epoch`, and
putting the manifest epoch there would force a full re-evaluation of every address book on every
daily manifest, against architecture §4.3. Normative layout in
[`../03-l1-artifact-formats.md`](../03-l1-artifact-formats.md) section 1.

(Or carry `epoch` as POPRF `info`.) One layer, one input shape — there is no L2 input,
because L2 never calls the OPRF.

Note this puts **E.164 canonicalization** on the critical path of every derivation — a
normalization change silently invalidates every filter entry and every key-table record,
which is why the architecture doc treats it as equivalent to a key rotation. The
implementation consequence is in
[`cuckoo-filter-fan-2014.md`](cuckoo-filter-fan-2014.md) §5: pin the libphonenumber
metadata version, carry it in the manifest, and gate both native clients on one fixture corpus
([`../../harness/vectors/canonicalization.md`](../../harness/vectors/canonicalization.md)).

## 8. Post-quantum status of this primitive

Recorded here because the answer is counter-intuitive in both directions, and the full
treatment is architecture §7.2.

**Address-book privacy needs no migration, ever.** The blinding is
*information-theoretically* hiding: `M = r·H(x)` with `r` uniform is uniform over the group
whatever `x` is, so no adversary of any computational power learns a queried number from a
recorded transcript. This is the strongest guarantee anywhere in the design, and it comes
free with the primitive.

**The key does not survive, and cannot be made to.** VOPRF publishes `k·B` so clients can
verify — one discrete log recovers `k` on a quantum computer. Withholding the public key
would not help, since a single recorded evaluation transcript yields `k` the same way. So a
future adversary with an archived directory artifact can enumerate the registered-number set
offline. That exposure is accepted rather than mitigated: it is the set §5.5 already concedes
is permanently reachable by one-sided probing, and the post-quantum OPRF that would close it
(a garbled-circuit evaluation of a symmetric PRF, from Kales et al.'s GC-LowMC line) costs
orders of magnitude more communication per contact. Documented non-goal.

Nothing here affects L2, which is what makes the exposure tolerable: since L2 derives its
keys on device and ratchets them into post-quantum material (architecture §5.6), breaking
`k` no longer unlocks anything beyond membership.

## 9. Client-side language — the practical gap

The crate is Rust; our clients are **native Kotlin and Swift** (following whisper-connect —
see [`../01-implementation-stack.md`](../01-implementation-stack.md) §1). So the client half
of the OPRF is implemented twice, from the RFC, rather than bound from this crate.

That is safer here than it sounds, for one specific reason: **RFC 9497 ships official test
vectors**. The client half is small — blind, unblind, verify a DLEQ proof — and it is validated
against the standard's own vectors rather than against our reading of the standard. That is a
better assurance story than an unaudited binding around an unaudited crate.

What each platform needs underneath:

- **Swift**: libsodium's ristretto255 API (`crypto_core_ristretto255_*`,
  `crypto_scalarmult_ristretto255`) through Swift's native C interop. `from_hash` is the
  one-way map RFC 9497's `hash_to_ristretto255` needs.
- **Kotlin**: the same libsodium functions, but **LazySodium does not expose them** — so either
  a small JNI shim, `ionspin/kotlin-multiplatform-libsodium`, or the pure-Java
  `cafe.cryptography:curve25519-elisabeth`. Bounded work over audited primitives; not an
  implementation of ristretto255 itself, which is the thing worth refusing.
- For any web/TS surface, [`cloudflare/voprf-ts`](https://github.com/cloudflare/voprf-ts)
  is the RFC 9497 TypeScript implementation.

Everything *not* covered by the RFC's vectors — artifact codecs, envelope derivation — is gated
on our own frozen corpus instead (stack doc §2).

## 10. Summary of decisions this note supports

| Decision | Choice | Rationale |
|---|---|---|
| Standard | RFC 9497 | Standards-track, interoperable, avoids research code |
| Library | `voprf` (facebook) | De-facto Rust reference, active, `no_std`, MIT |
| Mode (L1) | **VOPRF** | Detects key-partitioning/tagging by a malicious server |
| Ciphersuite | ristretto255-SHA512 (default) | Fast, no cofactor pitfalls; revisit if HSM custody is required |
| Batching | Required (`alloc`) | Hundreds of contacts per sync, one proof |
| Layers using it | **L1 only** | L2 computes envelope keys on device (§1) |
| Two-key chain | Deferred, L1-only, server-side | Ordinary RFC 9497 until it lands; `danger` not needed before then |
| Identity pinning | **Never** | Broken by exponent cancellation (§6) |
| Client implementation | Native Kotlin and Swift, from the RFC | Gated on RFC 9497's own test vectors; libsodium supplies ristretto255 on both |
