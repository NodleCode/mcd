# References — local copies of the sources this design rests on

These are **self-contained summaries written from the primary sources**, detailed
enough that neither a human nor an AI assistant should need to fetch the papers to
work on this repo. Each note states what the work does, the parts we actually rely
on, its concrete numbers, its limitations, and what it means for us.

| Note | Covers | Why it's here |
|---|---|---|
| [`hetz-2023-scaling-mobile-pcd.md`](hetz-2023-scaling-mobile-pcd.md) | Hetz, Schneider, Weinert (ESORICS '23) + Kales et al. (USENIX Sec '19) it builds on | Source of the **L1 directory** design: OPRF-encoded cuckoo filter, and the PIR path we defer to phase 2 |
| [`hoepman-2022-mutual-contact-discovery.md`](hoepman-2022-mutual-contact-discovery.md) | Hoepman, *Mutual Contact Discovery* (arXiv 2209.12003v4) | Source of the **L2 mutuality semantics**, its formal model, and the trusted-issuer problem we deliberately avoid |
| [`oprf-rfc9497-rust-voprf.md`](oprf-rfc9497-rust-voprf.md) | RFC 9497 + the `voprf` Rust crate | The OPRF we **use** — usage-oriented, not an implementation description |
| [`cuckoo-filter-fan-2014.md`](cuckoo-filter-fan-2014.md) | Fan et al., *Cuckoo Filter* (CoNEXT '14) | The one structure we **implement ourselves**, because both directory artifacts are frozen wire formats — detailed enough to build from |

## What earns a note here

Two kinds of thing, and nothing else:

1. **A source we build from.** If we must implement a construction ourselves, the note has
   to be complete enough to write the code without fetching the paper — including the
   subtleties that libraries normally hide.
2. **A library we depend on**, where the note records which mode/parameters we picked, what
   the library does *not* give us, and what would make us reconsider.

**A well-maintained library used in a standard way does not need a note.** ML-KEM, AEADs,
KDFs, Ed25519 and the ristretto255 group arithmetic are all in this category — the decisions
about them live in [`../01-implementation-stack.md`](../01-implementation-stack.md), which is
a decision record rather than a source summary. The test is whether an implementer would have
to *reconstruct* anything: `curve25519-dalek` gives us ristretto255 with nothing to
reconstruct, while a cuckoo filter crate would give us *a* cuckoo filter and none of the
byte-level agreement our artifact needs.

Conventions for adding to this folder:

- Summarize in our own words; quote sparingly and attribute. Never paste
  substantial verbatim text from a paper.
- Always include a **"What this means for us"** section — a reference note that
  doesn't connect back to our design is not worth maintaining.
- Record concrete numbers (parameters, benchmarks, costs) — they are what make a
  local note better than the abstract.
- Note where a source is **wrong, retracted, or superseded**, and flag claims we
  have not independently verified.
