# Fan, Andersen, Kaminsky, Mitzenmacher — *Cuckoo Filter: Practically Better Than Bloom*

**Venue:** CoNEXT 2014 · **PDF:** [cs.cmu.edu/~dga/papers/cuckoo-conext2014.pdf](https://www.cs.cmu.edu/~dga/papers/cuckoo-conext2014.pdf)
· Reference implementation: [efficient/cuckoofilter](https://github.com/efficient/cuckoofilter) (Apache-2.0)

**Why this note exists.** Unlike the OPRF and ML-KEM, this is a structure we
**implement ourselves**, so the note has to be detailed enough to build from. The reason
is not that no library exists — several do, in every language we might use — but that
our filter is a **frozen wire format written by one implementation and read by another**
(§4.1 of the architecture doc freezes `b = 3`, `v = 32`, FPP ≤ 2^-29 explicitly "for
forward compatibility"). A general-purpose crate gives no guarantee about tag derivation,
bucket ordering, byte layout, or partition boundaries, and no two crates agree. The parts
that must match to the bit are all in §3 and §4 below.

*Written from the paper and the reference implementation — Nodle, phase 0.*

---

## 1. What it is

An approximate-membership structure: answers "have I seen `x`?" with false positives but
**no false negatives**, in less space than storing the elements. It competes with Bloom
filters and wins on three axes that matter to us:

- **Better space at low FPP.** Below roughly 3% FPP a cuckoo filter uses less space per
  item than a Bloom filter, and our target is ~2^-29.
- **Deletion.** A Bloom filter cannot remove an item without a counting variant. We honour
  account deletion on rebuild, and Hetz's (rejected) in-place update strategy needs it too.
- **Two memory accesses per lookup**, independent of FPP — a Bloom filter at 2^-29 would
  need ~29 hash probes scattered across the structure.

## 2. The structure

A table of `m` **buckets**, each holding `b` **slots**. A slot holds a **fingerprint** (the
paper's term; the architecture doc calls it a **tag**) of `v` bits — a short hash of the
item, never the item itself.

Insertion is cuckoo hashing: an item has two candidate buckets, goes into a free slot in
either, and if both are full it **evicts** a random incumbent, which is then reinserted into
*its* alternate bucket, recursively, up to a bounded number of kicks.

Lookup reads both candidate buckets and compares all `2b` stored tags against the item's
tag. Deletion is the same, then clears one matching slot.

### 2.1 Partial-key cuckoo hashing — the one idea to understand

Classic cuckoo hashing needs the *item* to compute an alternate bucket. A filter has thrown
the item away — during eviction it holds only a tag. The paper's solution:

```
tag = fingerprint(x)                       # v bits, must be non-zero
i1  = H(x) mod m
i2  = (i1 XOR H(tag)) mod m                # derivable from the tag alone
```

XOR is an involution, so `i1 = i2 XOR H(tag)`: from either bucket plus the tag you recover
the other. That is what lets the builder relocate an incumbent it can no longer identify.

**Two consequences to implement carefully:**

- **`m` must be a power of two.** The XOR trick assumes bucket indices form a closed group
  under XOR. With a non-power-of-two `m`, `(i1 XOR H(tag)) mod m` is not an involution and
  the filter breaks in a way that only shows up as rare, load-dependent lost items. The
  reference implementation rounds capacity up to a power of two for exactly this reason.
- **`H(tag)` must be spread over the full index width**, not just the low bits, or items
  with the same tag cluster into a few bucket pairs.

### 2.2 A tag of zero means "empty"

The reference implementation reserves the all-zero fingerprint as the empty-slot marker. An
item whose tag derivation happens to produce zero must be remapped (the usual fix is to
force it to 1, or to re-derive from a different slice of the hash). Forgetting this is a
silent correctness bug: the item is inserted, and lookups for it succeed by accident while
the slot also reads as free.

### 2.3 Numbers

| Quantity | Value |
|---|---|
| False-positive probability | `ε ≈ 2b / 2^v` |
| Our parameters | `b = 3`, `v = 32` → `ε ≈ 6/2³² ≈ 2^-29.4`, matching §4.1's ≤ 2^-29 |
| Bucket size on the wire | `b · v` = 96 bit = 12 B |
| Bound on eviction chain | 500 kicks in the reference implementation, then declare failure |
| Practical load factor at `b = 3` | Hetz et al. report insertions starting to fail near **α ≈ 0.92**. Measured on our filter and key table (500 kicks, 5 seeds): first failure at 0.93 to 0.95 from 2^12 to 2^17 buckets, falling slowly with size. §4.2 operates at ~0.9 |

Larger `b` reaches higher load (`b = 4` gets to ~0.95) but costs more tag comparisons per
lookup and a wider bucket read. `b = 3` is inherited from Kales et al. via Hetz et al.,
which is reason enough to keep it — cross-checking our artifact against DISCO is worth more
than a marginal load improvement.

## 3. What this means for us — the filter

Our items are **OPRF outputs**, not phone numbers. That changes the hashing story
substantially, and mostly in our favour.

`PRF_k(number)` is already a uniformly distributed pseudorandom value of at least 512 bits
(ristretto255-SHA512). So `H(x)` and `fingerprint(x)` do not need to be hash functions at
all — they can be **disjoint bit slices of the OPRF output**. That is cheaper, and it
removes a whole class of cross-implementation disagreement, since there is no hash
construction to get wrong.

What must be pinned exactly, because these are the bytes two implementations have to agree
on, and none of it is derivable from the paper:

1. **Which slice is the tag, which is the bucket index**, and the byte order of each.
   Disjoint slices, stated as explicit octet offsets, big-endian.
2. **`H(tag)` for the alternate bucket.** The tag is already pseudorandom, but it is only
   32 bits and must be spread across the index width — specify the exact function
   (e.g. a fixed multiply-shift, or a truncated SHA-256 of the tag with a domain string).
   Do not reuse another slice of the OPRF output here: `i2` must be computable from the
   tag alone, which is the entire point.
3. **Zero-tag remapping** rule (§2.2).
4. **Slot ordering within a bucket** and how partially-filled buckets are padded.
5. **Partitioning.** Compute the global bucket index first, then locate its partition —
   partition boundaries slice the bucket index space, they do not re-hash. Follow §4.2's
   rule of a target partition *size* rather than a fixed count.

**One decision the paper does not make for us.** Partial-key hashing exists so that
eviction works without the original item. Our builder rebuilds from the user table and
therefore *does* hold every `PRF_k(number)` in memory, so it could use two independent
slices and do plain cuckoo hashing. **Use partial-key anyway.** It costs nothing (client
lookup is identical either way), it keeps Hetz's in-place-edit update strategy available if
we ever want it, and it keeps us byte-comparable with DISCO. Plain two-slice hashing would
foreclose in-place edits permanently for no gain.

## 4. What this means for us — the key table is a different structure

§4.1's second artifact is **not** a cuckoo filter, and conflating them is the easiest
mistake to make here. It is a **cuckoo hash table** that stores a payload rather than a
fingerprint:

```
slot  = H1(PRF_k(number)) mod m       # alternate slot from H2, two-choice placement
entry = AEAD(KDF(PRF_k(number), "record"), pubkey || generation)
```

The differences that matter for an implementer:

| | Filter | Key table |
|---|---|---|
| Slot contents | 32-bit tag | 52 B AEAD record |
| Alternate slot | partial-key (`i1 XOR H(tag)`) | **independent hash** `H2` — the builder holds the keys, so no XOR trick is needed |
| Power-of-two `m` | **Required** (§2.1) | Not required |
| Read-time check | tag comparison | **trial decryption** — the AEAD tag *is* the verification |
| Empty slots | zero tag | **random bytes**, indistinguishable from real records |

Three subtleties, each of which a reviewer will ask about:

- **No stored tag is not an oversight.** Position supplies addressing and the AEAD tag
  supplies verification, so a truncated tag field would be redundant. This is what makes
  encryption cost ~+19% rather than ~+40% (§4.2), and it is why a slot collision is
  ordinary occupancy rather than an event: at most `2b` AEAD opens per contact, and the
  wrong ones simply fail to open.
- **No stored nonce is also not an oversight**, but only because the key is salted with the
  build's manifest epoch. A key derived from the OPRF output alone is not "used for
  exactly one encryption": a user who rotates their discovery key within one
  `k_epoch` gets the same key over two plaintexts, reusing the ChaCha20 keystream and the
  one-time Poly1305 key. With the epoch in the HKDF salt, each (user, epoch) pair encrypts once,
  so a fixed all-zero nonce is safe as long as no epoch number is built twice. A retried build
  after a failed upload and a chain restarted at epoch 1 both do that
  ([`../03-l1-artifact-formats.md`](../03-l1-artifact-formats.md) section 3). A random
  nonce per record would close those cases, at 12 B/user on a 52 B record and only as a new frozen
  format version. The current format chose the fixed nonce. Do
  state the reasoning in the
  code, because it looks like a bug to anyone who has not read this.
- **Filler must be indistinguishable.** Unused slots carry CSPRNG bytes of exactly the
  record length, so the artifact is uniformly random-looking throughout and its structure
  reveals nothing beyond its size (§4.1). Zero-filling would leak the occupancy map and
  therefore the registered-user count precisely. That is a property of the key table only: the
  filter's empty slots are zero tags, so the filter already discloses the count exactly
  (architecture §4.2).

## 5. Upstream of every byte: canonicalization

Both artifacts are keyed by `PRF_k(E164(number))`, so **E.164 canonicalization sits on the
critical path of every byte in both**. A disagreement between the builder's normalization
and the client's does not degrade gracefully — it produces lookups that miss, which §4.4
cannot distinguish from tampering, and it inflates the unresolvable-lookup rate that is our
only integrity signal until key transparency lands.

The architecture doc treats a canonicalization change as equivalent to a key rotation. The
implementation consequences: canonicalization happens **only on clients** — the server receives
E.164 from Firebase and never parses — the metadata version is **pinned and carried in the
manifest**, and both client implementations are gated on a fixture corpus generated from a
normative implementation. Anything that cannot be canonicalized confidently is **rejected**
rather than guessed, which is safe here precisely because a rejected contact is
indistinguishable from an unregistered one. Full treatment in
[`../01-implementation-stack.md`](../01-implementation-stack.md) §5.

## 6. What to verify in a prototype

The paper's numbers are asymptotic and its FPP is a bound. Ours should be measured, and two
of these feed claims the architecture doc makes:

1. **Achieved load factor and insertion-failure rate at `b = 3`** against Hetz's α ≈ 0.92.
   This sets the capacity headroom, and capacity boundaries are the rebuild trigger (§4.2).
2. **Empirical FPP** against the 2^-29.4 bound, over a realistic number of items.
3. **The unresolvable-lookup baseline.** §4.4 says the fleet-wide rate of "filter says
   registered, nothing decrypts" is a genuine integrity signal and that its baseline is
   calculable in advance from the FPP and address-book sizes. Calculate it, then measure it,
   because an alert threshold nobody has validated is not a control.
4. **Trial-decryption cost per contact** (`2b` AEAD opens), against §4.1's "sub-millisecond
   for a whole address book".
5. **Round-trip property tests** over the encoder and decoder — random user sets in, exact
   membership out, byte-identical re-encode. This is the test that protects the frozen
   format, and it is worth writing before the encoder.

## 7. Related structures we are not using

- **Bloom filters** — Kiss et al. (PETS '17) used one; superseded by the cuckoo filter in
  Kales et al. for the space and deletion reasons in §1.
- **Counting Bloom filters** — recover deletion at roughly 3–4× the space. No.
- **Quotient filters** — comparable space, better cache locality on some workloads, but
  less deployed and not what DISCO uses.
- **XOR / binary fuse filters** (Graf & Lemire) — smaller than cuckoo filters at the same
  FPP and worth knowing about, but they are **immutable once built** and need the full key
  set at construction. That is actually compatible with our rebuild-from-user-table model,
  so this is the one alternative worth revisiting if artifact size ever becomes the binding
  constraint. It would forfeit deletion and in-place edits, and it is a format change, so
  it is a phase-2-or-later question, not a phase-0 one.
