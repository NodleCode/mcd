# 02 — L2 wire formats

**Status: normative for phase 0, frozen with the first L2 corpus** (`harness/vectors/crypto-kat.json`).
This is the byte layout behind architecture [section 5.1](00-architecture.md#51-envelope-key-agreement-client-side-static-static-ecdh)
and the envelope row of the [section 5.2](00-architecture.md#52-the-rendezvous-two-operations-pull-only)
`v1` wire table: the inputs and their validation, the derivation of `idx`, `k_lo` and `k_hi`, the
deposit payload and the sealed envelope. `crates/mcd-core` (module `l2`) implements it. Where this
document and the code disagree, this document wins and the code is the bug.

The JSON shape of `POST /v1/sync` and `POST /v1/drop`, the TTL, the slot quota and the Privacy
Pass challenge stay where they are frozen, in the architecture section 5.2 table. This document
fixes what a client computes and seals, which the rendezvous never reads.

All integers are unsigned and big-endian. `||` is concatenation. `lp(s)` is `u8(len(s)) || s`.
Labels are ASCII with no terminator.

## 1. Inputs and validation

Every check here is a rule, not advice. Three implementations that skip different ones fail
silently in different directions (architecture section 5.1, rules 1 to 3).

| Input | Encoding | Reject when |
|---|---|---|
| `E164` | ASCII, the canonical number including the leading `+` | It does not match `+[1-9][0-9]{0,14}`, the same rule as L1 ([`03-l1-artifact-formats.md`](03-l1-artifact-formats.md) section 1). So 2 to 16 octets |
| `x`, own private key | 32 octets, a little-endian scalar | It is not canonical (`x >= ℓ`, the ristretto255 group order) or it is zero |
| `X_pub`, a public key | 32 octets, a ristretto255 encoding | It is not a canonical encoding, or it decodes to the identity (the all-zero encoding) |
| `gen`, a generation | `u32`, as read from the key-table record ([`03-l1-artifact-formats.md`](03-l1-artifact-formats.md) section 3) | Never. Every value is valid |

- **Validate both public keys**: your own at enrollment, and the peer's every time it is read from
  the key table. A key that fails is an unresolved contact, exactly as L1 treats it.
- **Skip self-pairing.** When the peer's `E164` equals your own, byte for byte, derive nothing and
  deposit nothing. Your own number in your own address book would otherwise derive `side = 0` on
  "both" sides and write to `(idx, 0)` alone.

## 2. Shared secret

```
S = x · peer_pub      # 32 octets: the canonical ristretto255 encoding of the product
```

Reject `S` if it is the identity. With the checks above that cannot happen, since ristretto255 has
prime order, but libsodium's `crypto_scalarmult_ristretto255` refuses it anyway. Checking it
everywhere keeps the three implementations failing in the same place.

## 3. Pair ordering and `side`

`lo` is the smaller and `hi` the larger of the two `E164` strings under **byte-wise lexicographic
order** over the ASCII octets, leading `+` included. A string that is a prefix of the other sorts
first. Numeric order is wrong: `"+12" < "+9"` byte-wise, but 12 > 9. `lo_pub`, `gen_lo`, `hi_pub`
and `gen_hi` belong to whichever number they were published under.

```
side = 0 if own E164 == lo else 1
```

## 4. Derivations

```
ctx  = "nodle/mcd/l2/v1" || lp(lo) || lp(hi) || lo_pub || hi_pub || u32(gen_lo) || u32(gen_hi)

idx  = HKDF-SHA-256(salt = "", ikm = S, info = "nodle/mcd/l2/v1/idx"  || ctx, L = 32)
k_lo = HKDF-SHA-256(salt = "", ikm = S, info = "nodle/mcd/l2/v1/env0" || ctx, L = 32)
k_hi = HKDF-SHA-256(salt = "", ikm = S, info = "nodle/mcd/l2/v1/env1" || ctx, L = 32)
```

- **`ctx` is unambiguous by construction.** The two numbers are length-prefixed, the keys are a
  fixed 32 octets and the generations a fixed 4. So `(gen_lo, gen_hi) = (1, 23)` and `(12, 3)`
  differ, and the boundary between `lo` and `hi` no longer rests on the leading `+` acting as a
  delimiter (architecture section 5.1, rule 1).
- **The labels follow L1's naming** (`nodle/mcd/l1/v1/...`). A later label that extends one of
  these, such as a future `.../idx-pq`, cannot collide with it either: `ctx` starts with the fixed
  string `nodle/mcd/l2/v1`, so the octet after a label is always `n`.
- **The salt is empty**, which RFC 5869 defines as 32 zero octets. `S` is already uniformly
  distributed over the group, so a salt would add nothing.
- `idx` goes on the wire as 64 lowercase hex characters. The rendezvous rejects any other spelling
  (architecture section 5.2).
- **The side's key:** side 0 seals under `k_lo` and side 1 under `k_hi`. A client opens the peer's
  envelope under the other key.

## 5. Payload

The payload is the plaintext sealed inside an envelope, exactly **228 octets**:

| Offset | Size | Field | Value on send | On receive |
|---|---|---|---|---|
| 0 | 1 | `suite` | `0x01` | Any other value: the envelope **fails to open** (section 7) |
| 1 | 4 | `day` | The re-assertion epoch, `u32`: whole days since 1970-01-01 UTC by the sender's clock, `floor(unix_seconds / 86400)` | Judged by section 8 |
| 5 | 1 | `field_tag` | `0x01` | Any other value: skip this record, and count it as a failed open (section 7) until a suite that uses the tag ships |
| 6 | 1 | `flags` | Bit 0 (`0x01`) is `ack`. The other bits are zero | Read bit 0. **Ignore the other bits** |
| 7 | 8 | `manifest_epoch` | `u64`, the `epoch` of the newest verified L1 manifest the sender holds | Section 6 |
| 15 | 32 | `manifest_hash` | `SHA-256(body)` of that manifest, the value L1 chains as `prev_manifest_hash` | Section 6 |
| 47 | 1 | `value_len` | `u8`, 0 to 180 | Above 180: the envelope **fails to open** |
| 48 | `value_len` | `value` | The connection material, opaque at this layer (for example an XMTP address) | Passed up unparsed |
| `48 + value_len` | the rest | extension area | All zero | **Ignored** |

- **The padding is inside the AEAD.** Every payload is exactly 228 octets before sealing, whatever
  the field tag or value length, so every ciphertext is the same length. Padding the envelope after
  sealing would let a store dump tell record kinds apart by length (architecture section 5.1).
- **The extension area is how a later payload grows without a migration.** A later revision may
  start a block there with a non-zero type octet. A `v1` receiver ignores it, as it ignores unknown
  flag bits. Bytes there are written only by the peer, inside the AEAD, so leniency costs nothing
  against the rendezvous.

### Code points

| Field | Value | Meaning |
|---|---|---|
| `suite` | `0x00` | Invalid |
| | `0x01` | ristretto255 static-static DH, HKDF-SHA-256, ChaCha20-Poly1305. This document |
| | `0x02` | Reserved: the ML-KEM-768 ratchet (architecture section 5.6), which needs a namespace of its own |
| `field_tag` | `0x00` | Invalid |
| | `0x01` | Connection material |
| | `0x02` | Reserved: ratchet `kem_pub` |
| | `0x03` | Reserved: ratchet `ct` |

## 6. Directory-view gossip: `manifest_epoch` and `manifest_hash`

The pair compares which L1 directory each side was shown. Two peers holding the manifest of one
epoch must hold the same body, because each epoch has one signed manifest. A directory that served
one victim a doctored key table had to serve it a different manifest, and the hashes differ. The
rendezvous can neither read the comparison nor forge it, since it is sealed under `k_side`
(architecture section 5.1). The directory can, for a pair whose key it substituted (below).

- **Same epoch:** when `manifest_epoch` is the epoch of a manifest the receiver has verified,
  compare at once.
- **Sender ahead:** when `manifest_epoch` is newer than every manifest the receiver has verified,
  keep `(manifest_epoch, manifest_hash)` and compare when the receiver verifies the manifest of that
  epoch. Keep it after the pair has dropped its records (architecture section 5.2): the
  introduction is the only comparison the pair makes.
- **Sender behind:** compare against the hash the receiver kept for that epoch, if it kept one.
  Otherwise there is nothing to compare.
- **A mismatch is an unverified signal, never proof of a fork.** `manifest_hash` is the sender's
  claim, not a value the directory signed, so any contact can write an arbitrary one. A client
  counts and reports a mismatch, as it counts failed opens (section 7), and the fleet-wide rate is
  the signal. On its own it never triggers architecture section 4.4's hard-fail-forward response,
  which would let one malicious contact freeze another's directory updates. A fork is established
  only by two directory-signed manifest bodies for one epoch. A mismatch never changes the outcome
  of opening the envelope.
- **The key-substituted peer cannot catch it.** A directory that serves the victim a substitute key
  for a contact holds the private half, so it derives that pair's `k_lo` and `k_hi`, can answer as
  the contact, and can echo the victim's own hash. The split is caught through the victim's other
  contacts, whose keys reached it honestly: they hold the honest manifest for that epoch, so any of
  them that introduces with the victim sees a mismatch. Staying hidden means substituting every
  contact the victim compares views with.
- **Why a manifest hash and not a log root.** Architecture section 5.1 used to call this field the
  last-seen `(epoch, log_root)`. KEYTRANS peers do not compare one root: they exchange the list of
  root values at recent distinguished log entries and check that one list is a prefix or suffix of
  the other ([draft-ietf-keytrans-protocol-06](https://www.ietf.org/archive/id/draft-ietf-keytrans-protocol-06.txt)
  section 10.2). A one-root field would have frozen a guess about phase 2. The manifest hash can
  signal a split view from phase 0 onward, through honestly keyed contacts, commits to the manifest's reserved `log_root` once phase 2 fills
  it, and leaves the KEYTRANS list to the extension area.

## 7. Envelope

```
nonce    = 12 octets from a CSPRNG, fresh for every seal
ad       = idx || u8(side)                                   # 33 octets, side of the sender
envelope = nonce || ChaCha20-Poly1305(k_side, nonce, ad, payload)
         = nonce (12) || ciphertext (228) || tag (16)        # exactly 256 octets
```

On the wire an envelope is 512 lowercase hex characters (architecture section 5.2,
`V1_ENVELOPE_BYTES`).

- **The nonce is random, never derived.** `k_side` lasts as long as the pair, and a side re-seals
  daily and sometimes twice in one day, for instance to set `ack`. Any nonce derived from the
  `day` would repeat under one key, which breaks ChaCha20-Poly1305 outright. 96 random bits give a
  collision probability of about 2^-57 even after a million seals under one key, far beyond any pair's
  life.
- **`ad` binds the ciphertext to its index and direction**, so the rendezvous cannot move an
  envelope to another index or replay one side's envelope as the other's.

**Opening.** The receiver opens the peer's envelope with the peer's key and
`ad = idx || u8(peer_side)`. The envelope **fails to open** when it is not exactly 256 octets, when
authentication fails, when `suite` is not `0x01`, or when `value_len` exceeds 180. A failure to open
is an ordinary outcome, not an error: the client treats the index as unmatched, shows nothing,
and **counts** the event (architecture section 5.2). Implementations return it as a value, never
as a raised exception or panic.

The same count takes every envelope that authenticates but completes no introduction: one with a
`field_tag` no shipped suite uses (section 5), and one whose `day` section 8 rejects. A pair member
holds the key and can seal either at will, so leaving them out would let it deposit without ever
being counted (architecture section 5.4). The decoder still tells them apart, and the corpus pins
that distinction, so a later suite can give a tag meaning without a corpus change.

## 8. Re-assertion epoch checks

The receiver judges `day` against its own UTC day `today` and against the highest `day` it has
already accepted from this peer at this `idx`, if any (architecture section 5.1). The envelope
completes no introduction when

- `today - day > 21`, which is more than 21 days behind, or
- `day - today > 1`, which is more than one day ahead, or
- `day` is lower than a `day` already accepted at this index, which is a rollback.

Compute the differences as signed integers. An **equal** `day` is accepted: it is how a peer that
syncs twice in one day delivers a same-day `ack`. So `day = today - 21` and `day = today + 1` pass,
and `today - 22` and `today + 2` do not.

These checks decide whether an opened envelope counts. They are not failures to open, but a rejected
`day` is counted with them (section 7).

## 9. What the corpus pins

`harness/vectors/crypto-kat.json`, generated from `mcd-core`. Every case below is a vector, and the
negative ones state the expected outcome rather than an output:

- **Validation:** E.164 strings that pass and fail the pattern, non-canonical and zero scalars,
  a non-canonical public key, and the identity public key rejected.
- **Ordering:** `+12` against `+9`, a prefix pair (`+1` against `+12`), and the `side` each party
  derives.
- **Derivations:** `S`, `ctx`, `idx` (raw and hex), `k_lo` and `k_hi` for fixed keys and
  generations, from both parties' views, plus the `(1, 23)` against `(12, 3)` generation pair
  producing different `ctx` and `idx`.
- **Self-pair:** own number equal to the peer's, skipped.
- **Payloads:** each `field_tag` (`0x01` and the reserved `0x02` and `0x03`) at the full 228 octets,
  `ack` set and clear, an unknown flag bit ignored, non-zero bytes in the extension area ignored,
  an unknown `suite`, and `value_len = 181`.
- **Envelopes:** sealed envelopes for fixed nonces, and envelopes that must fail to open (a flipped
  bit, the wrong side in `ad`, the wrong key, a wrong length), each with the expected
  outcome "fails to open, counted".
- **Epoch checks:** 21 and 22 days behind, 1 and 2 days ahead, an equal `day` carrying a same-day
  `ack`, and a `day` lower than one already accepted.
