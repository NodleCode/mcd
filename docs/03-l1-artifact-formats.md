# 03 — L1 artifact formats

**Status: normative for phase 0, frozen with the first L1 corpus** (`harness/vectors/l1-kat.json`).
This is the byte layout behind architecture [section 4.1 and 4.2](00-architecture.md#4-l1--directory-one-sided-bootstrap):
the OPRF input and keys, the partitioned cuckoo filter, the encrypted key table and the signed
manifest. Section 7, the enrollment chain behind architecture
[section 3](00-architecture.md#3-identity-and-registration), is frozen with its own corpus
(`harness/vectors/enroll-kat.json`), and section 8, the device seed derivation, with
`harness/vectors/device-kat.json`. `crates/mcd-core` (modules `l1` and `device`) implements all of
it and the builder produces the artifacts. Where this document and the code disagree, this document wins and
the code is the bug.

All integers are unsigned and big-endian. `||` is concatenation. `u64_be(x[a..b])` reads octets
`a` to `b - 1` of `x` as a big-endian integer. Labels are ASCII with no terminator.

## 1. OPRF keys and input

Suite: RFC 9497 **VOPRF** (mode `0x01`), **ristretto255-SHA512**, via `voprf` 0.5.

| Value | Definition |
|---|---|
| `seed` | 32 octets, the one L1 secret (architecture section 7) |
| `k_epoch` | `DeriveKeyPair(seed, "nodle/mcd/l1/v1/k_epoch" \|\| u32(key_epoch))` |
| `k_log` | `DeriveKeyPair(seed, "nodle/mcd/l1/v1/k_log")`. Never rotates. Keys the enrollment label (section 7), which the phase-2 transparency log reuses. Nothing in the artifacts is built under it |
| `input` | `"nodle/mcd/l1/v1/" \|\| E164`, where `E164` is the canonical number as ASCII including the leading `+` |
| `out` | The 64-octet RFC 9497 `Finalize` output of `input` under `k_epoch` |

`E164` must match `+[1-9][0-9]{0,14}`. The service rejects anything else before evaluating it.

**Deviation from the OPRF note's section 7 sketch, which put an epoch inside `input`.** The key
epoch is already bound by `k_epoch` itself, so repeating it in the input adds nothing. Putting the
*manifest* epoch there would force every client to re-evaluate its whole address book on every daily
manifest, which contradicts architecture section 4.3 ("re-run the OPRF only for newly added
contacts"). So `input` carries the version label and the number only.

## 2. Filter

A partial-key cuckoo filter ([cuckoo note](references/cuckoo-filter-fan-2014.md) sections 2 and 3)
with `b = 3` slots per bucket and `v = 32`-bit tags. The bucket count `m = 2^log2_m` is a power of
two (`0 <= log2_m <= 32`).

```
i1        = u64_be(out[0..8]) mod m
tag       = u32_be(out[8..12]),  replaced by 1 if it is 0
alt(i, t) = i XOR (u64_be(SHA-256("nodle/mcd/l1/v1/alt" || u32(t))[0..8]) mod m)
i2        = alt(i1, tag)
```

- `alt` depends on the tag alone, so the builder can relocate a tag without its item, and
  `alt(alt(i, t), t) = i`. `i1 = i2` is allowed and simply leaves that item one bucket.
- A tag of 0 marks an empty slot. Mapping a zero tag to 1 is what keeps every inserted item
  distinguishable from an empty slot (cuckoo note section 2.2).
- **Bucket encoding:** 3 slots of `u32` each, 12 octets. Occupied tags come first in ascending
  order, then zero padding. Equal tags may repeat. Readers must accept any order, but the builder
  writes this canonical one so that decode followed by encode is byte-identical.
- **Membership:** `out` is a member when `tag` appears in bucket `i1` or bucket `i2`.

## 3. Key table

A two-choice cuckoo hash table of `m` buckets, each holding `b = 3` records of 52 octets (156 octets
per bucket). **`m` equals the filter's `m`**, so the key table's size discloses nothing the filter does
not (architecture section 4.2). The filter itself discloses the registered count exactly, since each
user inserts one non-zero tag and empty slots are zero (section 2).

```
h1         = u64_be(out[16..24]) mod m
h2         = u64_be(out[24..32]) mod m
record_key = HKDF-SHA-256(salt = u64(epoch), ikm = out, info = "nodle/mcd/l1/v1/record", L = 32)
plaintext  = pubkey (32) || u32(generation)
record     = ChaCha20-Poly1305(record_key, nonce = 0^12, ad = "", plaintext)   # 36 + 16 = 52 octets
```

- `epoch` is the manifest `epoch` (section 4) of the build that wrote the record.
- **Why the fixed nonce is safe, and why `epoch` is in the salt.** A key may encrypt exactly one
  plaintext. Keying by `out` alone does not give that, because a user who rotates their discovery
  key within one `key_epoch` gets the same key and nonce over two plaintexts. That reuses the
  ChaCha20 keystream and the one-time Poly1305 key. Salting with the build's `epoch` makes each
  (user, epoch) pair encrypt once, as long as no epoch number is built twice. Two cases build one
  twice: a run that fails after uploading partitions but before its manifest wins leaves them
  readable, and the next run seals a new snapshot under the same `epoch`; and a chain restarted at
  epoch 1 ([`04`](04-deployment.md) section 5) reuses every epoch. A record that changed in
  between is then sealed twice under one key, a known limitation of this format version. The client derives the key with one HKDF per manifest version and no new OPRF. As a side
  effect, unchanged records no longer repeat byte-for-byte across versions.
- `h1 = h2` is allowed.
- **Empty slots** hold 52 CSPRNG octets, indistinguishable from records. Slot order within a bucket
  carries no meaning.
- **Validation.** The builder rejects a `pubkey` that is not a canonical ristretto255 encoding or
  that encodes the identity. A reader that opens a record holding such a key treats the contact as
  unresolved (architecture section 5.1, rule 3).
- **Resolution:** trial-decrypt all 6 records in buckets `h1` and `h2` (3 when `h1 = h2`). The record
  that authenticates is the result. If the filter says member and nothing opens, the lookup is
  **unresolvable** and handled as architecture section 4.4 says. The builder guarantees that no two
  users in one build share a record key, so at most one record opens for an honest artifact.

## 4. Partitions

Each artifact is split into numbered partitions of contiguous buckets, so partitioning slices the
bucket index space and never re-hashes (cuckoo note section 3 item 5). A partition holds `2^p`
buckets, where `p = min(log2_m, P)`:

| Artifact | `P` | Largest partition |
|---|---|---|
| Filter | 18 | 3 MiB |
| Key table | 14 | 2.44 MiB |

Partition `j` holds buckets `j * 2^p` to `(j + 1) * 2^p - 1`, concatenated with no header. A bucket
`i` lives in partition `i >> p` at offset `(i mod 2^p) * bucket_len`. Readers take `p` from the
manifest and accept any `p <= log2_m`. The `P` values above are the builder's defaults, so
changing the target size is a manifest value rather than a format change.

## 5. Manifest

A binary body followed by a signature. Strings are UTF-8 with a `u16` length prefix, and `bytes16`
is raw octets with a `u16` length prefix.

| Field | Encoding | Notes |
|---|---|---|
| `magic` | `"MCDM"` | |
| `format_version` | `u8` = 1 | |
| `sig_suite` | `u8` = 1 | 1 = Ed25519. ML-DSA (architecture section 7) is a new suite value, not a new format |
| `epoch` | `u64` | Strictly increases across published manifests |
| `prev_manifest_hash` | 32 octets | `SHA-256(body)` of the previous manifest. All zeros for the first |
| `key_epoch` | `u32` | Selects `k_epoch` (section 1) |
| `oprf_public_key` | 32 octets | `k_epoch * B`, compressed ristretto255. VOPRF proofs verify against this |
| `log_public_key` | 32 octets | `k_log * B`. Reserved for key transparency |
| `log_root` | `bytes16` | **Reserved.** Empty in phase 0. A phase-0 reader parses and ignores it |
| `api_endpoint` | string | The L1 service URL (architecture section 9.1) |
| `phone_metadata_version` | string | Pinned libphonenumber metadata version (stack doc section 5) |
| `filter` | artifact block | See below, with `slot_len = 4` |
| `key_table` | artifact block | See below, with `slot_len = 52` |

Artifact block: `log2_m: u8`, `b: u8` (= 3), `slot_len: u16`, `log2_partition_buckets: u8`,
`partition_count: u32` (= `2^(log2_m - p)`), then `partition_count` SHA-256 hashes of the
partitions in order.

```
manifest  = body || signature
signature = Ed25519-Sign(sk_manifest, "nodle/mcd/l1/v1/manifest" || body)     # 64 octets for suite 1
```

- The signature length comes from `sig_suite`, and nothing may follow it.
- `prev_manifest_hash` covers the **body only**, so re-signing history under a new suite keeps the
  chain intact.
- **Reader rules:** reject an unknown `magic`, `format_version` or `sig_suite`, a signature that does
  not verify against the pinned key, `b != 3`, a `slot_len` other than the above, a
  `partition_count` inconsistent with `log2_m`, and any trailing octets. Reject a partition whose
  SHA-256 differs from the manifest, and both artifacts if their `log2_m` differ. When the client
  holds an earlier manifest, it also rejects an `epoch` that does not increase and a
  `prev_manifest_hash` that does not match, unless it is deliberately resyncing across a gap.
- **Phone metadata rules.** A `phone_metadata_version` that differs from the client's own pinned
  release means the build and the client may canonicalize some numbers differently, so those
  lookups miss silently.
  - *Client rule:* on a mismatch the client still runs lookups and reports the mismatch (Swift
    `Manifest.phoneMetadataMatches`, Kotlin `Manifest.phoneMetadataMatches`). Misses stay confined
    to numbers whose metadata changed, and the fleet-wide mismatch rate is visible.
  - *Operational rule:* a manifest's `phone_metadata_version` moves only after both clients have
    shipped that metadata release. The builder refuses an empty version, and production builds use
    the canonicalization corpus's release (`9.0.43`, `harness/vectors/canonicalization.json`).

## 6. What the corpus pins

`harness/vectors/l1-kat.json`, generated from `mcd-core`: OPRF outputs for fixed `(seed,
key_epoch, E164)` inputs, the slice derivations (including a zero tag), `alt`, bucket
encode/decode, filter and key-table partitions for small fixed user sets (full buckets, an eviction
chain, a partition boundary), record keys and records (including records that must fail to open:
wrong epoch salt, a flipped bit, filler), and manifests (genesis, a chained successor, a non-empty
`log_root`, and one with a bad signature).

## 7. Enrollment chain

Each number's discovery keys form a chain of generations (architecture section 3). Generation 0
and every re-root are authorized by trust-relay's enrollment grant. Every other generation is
signed by the previous generation's `sk_enroll`. The L1 service verifies each link when it accepts
it. Records stay server-side and never enter the artifacts (architecture section 4.1, item 3). A
matched contact can fetch one, and the phase-2 transparency log publishes them, so a third party
can check that each generation was authorized by the one before it (architecture section 4.4,
tier 1).

### 7.1 Label

The signature covers a label derived from the number, never the number itself:

```
out_log = the 64-octet RFC 9497 Finalize output of input (section 1) under k_log
label   = SHA-256("nodle/mcd/l1/v1/log-label" || out_log)                     # 32 octets
```

- **Why a keyed label.** The log publishes what is signed. A raw number would make the signature
  unverifiable to an auditor who does not hold it. An unkeyed hash of the number can be inverted by
  trying every number, since E.164 holds at most about 10^10 values, and would publish the
  registered set that L1 exists to hide. Computing `label` needs `k_log`, so an outsider must ask
  the rate-limited OPRF service, one number at a time.
- **Why `k_log`.** It never rotates (architecture section 7), so a number keeps one label for life
  and the chain never has to be relabelled.
- **Who computes it.** The service evaluates `k_log` directly. A client obtains `out_log` for its
  own number with one VOPRF evaluation under `k_log`, verified against the manifest's
  `log_public_key`, charged to its quota like any other evaluation. A matched contact does the same
  to check a fetched record.
- This 32-octet value is the label the phase-2 log files entries under (architecture open question
  10). Deriving the log's label differently would leave published signatures unverifiable.

### 7.2 Signed message

```
msg  = "nodle/mcd/l1/v1/enroll" || u8(suite) || u8(kind) || label
       || u32(generation) || prev || discovery_key || enroll_key                # 156 octets
sig  = Ed25519-Sign(signer, msg)                                                # 64 octets for suite 1
prev = SHA-256(msg_prev || sig_prev) of the number's current record, or 0^32 for a root
```

| Field | Octets | Value |
|---|---|---|
| label text | 22 | `"nodle/mcd/l1/v1/enroll"`. Separates this signature from every other Ed25519 use |
| `suite` | 1 | `1` = Ed25519 (RFC 8032, pure). A later suite such as ML-DSA is a new value carried by an ordinary generation, not a new format (architecture section 7.2) |
| `kind` | 1 | `1` root, `2` re-root, `3` rotation. Stated, never inferred from the signer, because re-roots are the operator-claimable seam and must be unambiguous in the log |
| `label` | 32 | Section 7.1 |
| `generation` | 4 | `0` for a root, otherwise the current generation plus 1. Re-roots increment too, so peers and L2's `ctx` see a new generation |
| `prev` | 32 | Hash of the record this one extends. A re-root names the record it replaces. Two records naming the same `prev` are a visible fork |
| `discovery_key` | 32 | `X_pub` of this generation, compressed ristretto255 |
| `enroll_key` | 32 | The Ed25519 public key of this generation's `sk_enroll`. Covering it is what stops anyone substituting the signer of the next generation |

### 7.3 Who signs, and when the service accepts

| `kind` | Precondition | `generation` | `prev` | `signer` | Grant |
|---|---|---|---|---|---|
| root | the number has no record | 0 | `0^32` | this generation's `sk_enroll` | required, `kind: root` |
| re-root | the number has a record | current + 1 | hash of the current record | this generation's `sk_enroll` | required, `kind: reroot` |
| rotation | the number has a record | current + 1 | hash of the current record | the **current** record's `sk_enroll` | none |

For a root or re-root the self-signature only proves possession of the new key. The grant is the
authorization, checked as trust-relay's TOKEN-SPEC section 11 lists, and its `phone_number` must
equal the number being enrolled. Its `pk` must equal the key commitment:

```
pk = base64url(SHA-256("nodle/mcd/l1/v1/grant" || u8(suite) || discovery_key || enroll_key))
```

The client sends this digest as `discoveryPubkeySha256`, which trust-relay copies into the grant
unread. It covers **both** public keys, so the grant authorizes the new signer as well as the new
discovery key. Were it to cover the discovery key alone, whoever writes the record could pair the
granted key with an `enroll_key` of their own, self-sign the root, and later move the number to a
key of their choosing as an ordinary rotation, with no second grant and no visible re-root. (TOKEN-SPEC
section 11 describes the field as a key commitment chosen by MCD. trust-relay checks only that it
is 32 octets.)

The service rejects:

- a `discovery_key` that is not a canonical ristretto255 encoding or that encodes the identity
  (section 3, Validation);
- an `enroll_key` that is not a canonical Ed25519 point encoding (it must decompress and
  re-encode to the same 32 octets), or is of small order. This applies to every generation's new
  key, a rotation's included, since that key verifies the next link;
- an unknown `suite` or `kind`, a precondition that does not hold, or a `generation` that would
  overflow `u32`;
- a signature that fails the verification rule below.

**Verification rule (suite 1).** With `sig = R || S` and `A = enroll_key` of the signer, accept if
and only if all of these hold:

1. `S` is canonical: `S < L`, the order of the prime-order subgroup.
2. `A` and `R` are canonical point encodings, and neither is of small order.
3. `k = SHA-512(R || A || msg) mod L`, and the encoding of `[S]B - [k]A` equals `R` octet for
   octet. This is the cofactorless equation with an exact comparison.

No common library implements exactly this rule, so each verifier adds what its library omits:

- `verify_strict` in `ed25519-dalek` checks small order and compares `R` exactly, which also
  rejects a non-canonical `R`. It decodes `A` permissively (ZIP-215 rules), so a non-canonical `A`
  passes. Verifiers add the decompress and re-encode check on `A` from rule 2.
- libsodium's development branch (checked 2026-11) makes `crypto_sign_verify_detached` accept a
  signature whose `R` differs from `[S]B - [k]A` by a small-order point. The 1.0.20 and 1.0.22
  releases compare `R` exactly and reject it, so the behaviour depends on the version a client
  links. The Android client ships 1.0.22.
- BoringSSL, which CryptoKit uses, does not reject small-order `A` or `R`. Neither does OpenSSL 3,
  which accepts the corpus's `small_order_r` record.

Honest signers never produce a signature these differences affect, but a forged record could, and
verifiers that disagree on one record disagree on the whole chain. The corpus pins each case
(section 7.5). Signers produce ordinary RFC 8032 signatures.

The service rebuilds `msg` from the request's fields, `label` computed from the number and `prev`
computed from its stored current record (section 7.4), so the client never sends `msg` itself. A request that
claims a different number yields a different `label`, and its signature fails.

### 7.4 Stored record

**The number is never stored.** Every enrollment request carries it, a rotation's included, and
the service uses it to compute `label` and the `k_epoch` outputs below, then discards it.

Two tables, both keyed by `label` (section 7.1):

| Table | Key | Per row |
|---|---|---|
| Chain | `(label, generation)` | `kind`, `suite`, `prev`, `discovery_key`, `enroll_key`, `sig`. Append-only |
| Outputs | `(label, key_epoch)` | `out`, the 64-octet `k_epoch` output of the number (section 1) for that key epoch |

- **Outputs ahead of the key epoch.** Every accepted root, re-root and rotation writes `out` for
  key epochs `e`, `e + 1`, `e + 2` and `e + 3`, where `e` is the key epoch the service evaluates
  under. A later move of `k_epoch` to any of those epochs needs no number: the builder already
  has the value it publishes. A user whose stored outputs stop before the builder's key epoch is
  left out of that build and counted. The builder never publishes such a user under an older key
  epoch's output, and never fails the build for one. The user reappears after the next accepted
  enrollment, which carries the number again. Key-epoch moves are rare, tied to capacity rebuilds
  (architecture section 4.2), so three epochs ahead covers years.
- **The grant is dropped once verified.** Only its `jti` is kept, in the spent-grant set until
  `exp`, so it cannot be replayed. For a root or re-root the stored record therefore shows only
  that the service says it checked a grant, not that trust-relay issued one. The phase-2
  transparency log makes that claim public and append-only, but its proofs show only that the
  service asserted it. Evidence that trust-relay authorized the event needs an attestation from
  trust-relay that carries no number, which is not specified yet (architecture section 4.4, tier
  1).
- **`prev` is stored** so that accepting the next generation needs only the current record:
  `SHA-256(msg || sig)` of that record, where `msg` uses its stored `prev`. Recomputing `prev`
  instead would replay the whole chain on every enrollment.
- An auditor re-derives every `prev` from the records before it, so the stored value is a cache
  that verification checks, not a value it trusts. The signed message covers `label`, not the
  number (section 7.2), so a stored chain verifies without the number.
- **The builder reads values, never numbers.** For each `label` it reads the highest generation's
  `discovery_key` and `generation`, and the `out` for its own key epoch. It needs no seed: the
  manifest's `oprf_public_key` and `log_public_key` are configuration.
- **Deletion** removes every row of one `label` from both tables. See below.

**Deletion.** A user leaves L1 with a trust-relay enrollment grant of kind `delete` (trust-relay
TOKEN-SPEC section 11). The grant proves control of the number now, the same way a
re-root grant does, and trust-relay limits it per number (default 1 a day). It carries no `pk`,
because a deletion commits to no key. The service:

1. verifies the grant as for an enrollment: signature, `typ`, `iss`, `aud`, and `exp` with no
   leeway;
2. records its `jti` as spent until `exp`;
3. accepts it only if `kind` is exactly `delete` and `pk` is absent (an explicit `null` counts as
   absent, as trust-relay reads it). An enrollment, conversely, accepts only `root` or `reroot`
   with `pk` present, so a grant obtained for one purpose is never
   accepted for the other. A grant sent to the wrong endpoint is still spent by step 2 and
   refused, as an enrollment already does with a mismatched grant;
4. computes `label` from the grant's `phone_number`, and removes that label's chain and outputs
   in one transaction;
5. answers the same way whether or not the number had a record, so the response says nothing
   about the number's state.

**Deletions and appends serialize per `label`.** An append confirms, in the same transaction, that
the label's current record is still exactly the one the request was validated against: same
generation and same signature, not only the same generation. Otherwise a rotation validated
against a chain that is then deleted and re-rooted could land as generation 1 of the new chain,
linked to a record that no longer exists. A rotation that loses this race fails as a conflict, and
the client reads the new head.

The next build leaves the user out. Artifacts published before it stay readable until the
bucket's retention removes them (`docs/04-deployment.md` section 6). The chain is gone, so a later
enrollment of the number is a root at generation 0 again. A delete followed by a root therefore
replaces the number's key just as a re-root does. This is why trust-relay limits deletes as it
limits re-roots: one `delete` grant per number per UTC day, counted separately from the one
`reroot` grant, so a re-root does not use up the day's delete. It is also why the phase-2 log must record a deletion as its own event (architecture
section 4.4, tier 1).

**What this protects, and what it does not.** A copy of the tables alone, such as a backup, a
point-in-time clone, an export or a SQL session, holds no numbers. `label` and `out` are keyed by
the seed, so testing a guessed number against them means asking the OPRF service, which is
rate-limited and charged to a phone-verified account, one number at a time. That bounds guessing.
It does not prevent it.

The copy is still more than the published artifacts:

- **Server-side data.** Labels and enrollment chains never leave the service, and the copy holds
  every discovery key in the clear, where the key table publishes them only sealed.
- **Full outputs.** Each `out` is a whole `k_epoch` output, which the artifacts never carry: a tag
  and two bucket indexes derive from it, and so does each build's record key (section 3). So
  whoever holds the copy can find and open that user's key-table record in every build under a
  stored key epoch, the three ahead included, and link the user's published entries across those
  builds. This needs no seed.

Anyone holding both the seed and the tables can evaluate every number in a region and match
labels, at about 50 µs an evaluation, so roughly a CPU-week per 10^10 numbers. This takes the
number out of storage. It does not stop the operator from enumerating.

### 7.5 What the corpus pins

`harness/vectors/enroll-kat.json`, generated from `mcd-core`:

- `k_log` outputs and labels for fixed `(seed, E164)` inputs;
- `msg`, `sig` and record hash for a root, a rotation and a re-root of one number, with each `prev`;
- grant commitments, including two that differ only in `enroll_key`;
- records that must be rejected, each with its reason: a rotation signed by the new key, a wrong
  `prev`, a `prev` naming an older record, a `generation` that skips, a kind that does not match the
  chain (three cases), a different number's label, a non-canonical `S`, a small-order `R` (the
  identity, with `S = k·a` so the equation holds and only rule 2 rejects it), an `R` that differs
  from `[S]B - [k]A` by a small-order point, a non-canonical `enroll_key` encoding, a small-order
  `enroll_key`, an identity `discovery_key`, an unknown `kind` and an unknown `suite`.

## 8. Device seed and key derivation

Each account keeps **one seed on the device** and derives every key pair it enrolls from it
(architecture section 3). The seed moves between a user's own devices only by direct transfer,
Android to iPhone included, so the derivation is a cross-platform format: two clients that derived
differently from one seed would publish different keys and could not sign each other's rotations.
It is frozen with its own corpus (`harness/vectors/device-kat.json`).

### 8.1 Derivation

```
seed        = 32 octets from a CSPRNG
x_i         = HKDF-SHA-256(salt = "", ikm = seed, info = "nodle/mcd/device/v1/x"      || u32(i), L = 64)
              reduced mod ℓ, the ristretto255 group order, as a little-endian integer
enroll_i    = HKDF-SHA-256(salt = "", ikm = seed, info = "nodle/mcd/device/v1/enroll" || u32(i), L = 32)
X_pub_i     = x_i · B                                   # the discovery key, docs/02 section 1
vk_enroll_i = the RFC 8032 Ed25519 public key of the 32-octet secret key enroll_i
```

- **`i` is a key index local to the seed, not the published generation.** It is 0 for the seed's
  first enrollment, whether a root or a re-root, and increases by one for each rotation after it.
  The generation comes from the chain (section 7.3): 0 for a root, the current one plus 1 for a
  rotation, and for a re-root the value `POST /v1/enroll/head` returns. A re-root after seed loss
  cannot learn that value before it has keys, because the head request needs a re-root grant, and
  the grant already commits to the new keys (section 7.3). So keys indexed by generation could not
  be chosen first.
- **A zero `x_i` is rejected**, as docs/02 section 1 rejects a zero private key. It has probability
  about 2^-252, so no corpus case can reach it. An implementation reports it as an error and never
  substitutes another index silently.
- **The wide reduction** is the bias bound RFC 9497 uses for `HashToScalar`: 64 octets reduced mod
  ℓ leave a bias near 2^-260. libsodium's `crypto_core_ristretto255_scalar_reduce` and
  `curve25519-dalek`'s `Scalar::from_bytes_mod_order_wide` both compute it.
- **The salt is empty**, which RFC 5869 defines as 32 zero octets. The seed is already uniform.
- **The labels are domain-separated** from every L1 and L2 label (`nodle/mcd/l1/v1/...`,
  `nodle/mcd/l2/v1/...`). `u32(i)` is fixed-width, so no two indexes share an `info`.

### 8.2 Recovering the index

A device that receives the seed by direct transfer should receive its current index with it. One
that did not recovers it from its own published discovery key, found in the key table (section 3):
it derives `X_pub_i` for `i = 0, 1, ...` up to a bound and takes the first that matches. Indexes grow
by one per rotation, so a small bound covers any realistic history.

- **No match within the bound is unresolved, not a verdict.** It can mean the index lies beyond the
  bound, so the device first searches further, up to a ceiling it can afford.
- **Re-rooting is a separate decision**, taken only when the device has reason to believe the
  published key is not from this seed, for instance because the seed was never enrolled under this
  number. A re-root replaces the chain head (architecture section 3), so it must never follow from a
  search that was simply too short.

### 8.3 What the corpus pins

`harness/vectors/device-kat.json`, generated from `mcd-core`:

- for several seeds, at indexes 0, 1, 2 and `u32::MAX`: the 64-octet HKDF output, the reduced
  `x_i`, `enroll_i`, `X_pub_i` and `vk_enroll_i`;
- index recovery: a published key found at its index, the same key unresolved when the bound is
  too small, and another seed's key unresolved.

The values for the seed `0x00 0x01 ... 0x1f` at indexes 0 and 1 are the ones the Kotlin and Swift
clients pinned while this section was provisional.
