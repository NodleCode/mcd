# Hetz, Schneider, Weinert — *Scaling Mobile Private Contact Discovery to Billions of Users*

**Venue:** ESORICS 2023, LNCS 14344, pp. 455–476 · **ePrint:** [2023/758](https://eprint.iacr.org/2023/758)
· **PDF mirror:** [encrypto.de/papers/HSW23.pdf](https://encrypto.de/papers/HSW23.pdf)
· **Code:** [contact-discovery/disco](https://github.com/contact-discovery/disco) ("DISCO", MIT, Go/C++/Java incl. an Android client, explicitly *"experimental implementation for testing purposes"* — not production)

Affiliations: ENCRYPTO, TU Darmstadt (Hetz, Schneider) and Royal Holloway (Weinert).
Funded by ERC 850990 PSOTI / DFG CROSSING.

*Summary written from a full read of the paper (all 22 pages) — Nodle, phase 0.*

---

## 1. What problem it solves

Mobile contact discovery = matching a user's address book against a service's user
database. Deployed messengers do this badly: a 2021 survey found 5 of 11 studied
messengers (including WhatsApp and Telegram) upload contacts **in plaintext**, which
also reveals data about *unregistered* people. Hashing phone numbers does not help —
the paper cites reversal of a single hash in **under 0.1 s** on commodity hardware,
because the number space is small and highly structured. Signal instead uses Intel
SGX enclaves, which the authors note is not a trivial trust assumption (they cite
several classes of enclave attacks).

The cryptographic answer is **unbalanced PSI**: the server holds `DB` (billions of
entries), the client holds `X` (hundreds of contacts), `|X| ≪ |DB|`, and only the
client learns the intersection. The problem the paper attacks is that prior
unbalanced PSI does not scale: the state of the art (Kales et al., below) needs
setup communication and client storage **linear in `|DB|`** — about **8 GiB** at
`|DB| = 2³¹`.

## 2. The protocol it builds on: Kales et al., USENIX Security '19

(Described here as the paper presents it; we have not read Kales et al. in full.)

Kales, Rechberger, Schneider, Senker, Weinert — [*Mobile Private Contact Discovery
at Scale*](https://eprint.iacr.org/2019/517.pdf). OPRF-based unbalanced PSI, still
the reference point for mobile:

- Server samples secret key `k` and encrypts its whole database under a PRF:
  `PRF_k(DB[i])` for all `i`. The encrypted set is sent to the client, who stores it.
- Client and server then run an **OPRF** on the client's inputs, so the client
  obliviously obtains `PRF_k(X[i])` and checks locally which are in the stored set.
  The server learns nothing about `X`; the client never learns `k`.
- Two OPRF instantiations: **NR-PRF** (Naor–Reingold, elliptic-curve) and
  **GC-LowMC** (the LowMC block cipher evaluated in a Yao garbled circuit). Both
  offer **malicious client security** when built on maliciously-secure OT, and both
  were already optimized for mobile.
- Encrypted set stored as a **cuckoo filter**; phase split (base / setup / online)
  inherited from Kiss et al. (PETS '17), which had used a Bloom filter.
- Online cost is independent of `|DB|` and linear in `|X|` (< 3 s for `|DB| = 2²⁸`,
  `|X| = 2¹⁰`). The killer is setup: linear in `|DB|`.

**This is the protocol our phase 0 implements** (full directory download), because at our
scale "linear in `|DB|`" is cheap: the filter alone is ~440 KB at a 100k launch base and
~5 MB at 1M. Our design adds a second artifact this paper does not have — a **key table**
of encrypted discovery public keys at ~54 B/user — so the real download is ~5.8 MB and
~59 MB respectively. Still free at launch scale; it is what moves the PIR trigger from
~50M users down to ~9M (§10 point 1).

## 3. Building blocks (as parameterized in the paper)

**OPRF.** Two-party computation where the server inputs key `k`, the client inputs
`x`, and only the client learns `f_k(x)`; neither learns the other's input.

**Cuckoo filter (CF).** Probabilistic membership structure. Each item is stored as a
short **tag**; each item may live in one of **h = 2** possible buckets; each bucket
holds up to **b = 3** tags. Paper's parameters, following Kales et al.:

| Parameter | Value |
|---|---|
| bucket size `b` | 3 tags |
| tag size `v` | 32 bit |
| record length `ℓ` (one bucket) | `v · b` = 96 bit |
| false-positive probability | `ε ≤ 2b/2^v ≈ 2⁻²⁹` |
| buckets at `\|DB\| = 2³¹` | `N_CF = 2³⁰` |

CFs are preferred over Bloom filters here for better performance/storage and because
they support deletion.

**PIR.** Lets a client read record `i` from an `N_PIR`-record public database without
the server learning `i`. Server computation must be linear in `N` (otherwise the
server learns what you did *not* ask for), so **preprocessing** is the only way to
get sublinear online cost. The paper surveys single- and multi-server PIR
(Appendix A, Table 5) and selects a two-server scheme.

## 4. The selected PIR: Kogan & Corrigan-Gibbs offline-online (OO-PIR)

From [*Private Blocklist Lookups with Checklist*](https://www.usenix.org/system/files/sec21-kogan.pdf),
USENIX Security '21. Two **non-colluding** servers: an offline server `S_off` and an
online server `S_on`. Complexities: `O(log N_PIR)` online communication,
`O(√N_PIR)` computation.

- **Offline phase.** `S_off` samples `N_Sets` random sets, each containing
  `√N_PIR` database indices, computes the **parity** of each set, and sends the
  parities to the client as *hints*. `N_Sets = λ·√N_PIR·log 2`, with `λ` the
  statistical security parameter, chosen so that **any index appears in at least one
  set with overwhelming probability**. Sets are transmitted compactly as
  **puncturable PRF keys**, not as index lists — this is what makes communication
  sublinear.
- **Online phase.** To read index `idx`, the client finds a stored set containing
  `idx`, **punctures** it (`Set'ᵢ = Setᵢ \ {idx}`) and sends the punctured set to
  `S_on`, which returns its parity. The record is recovered as
  `y_idx = p_Setᵢ ⊕ p_Set'ᵢ`.
- **No reuse.** Reusing a set leaks information about queries, so the client
  generates a replacement set containing the requested index and obtains its parity
  from `S_off`.

Note for us: the hint sets are sampled **uniformly at random and independently of
the client's contacts** — coverage comes from the redundancy factor `λ`, not from
deliberately including indices of interest. Biasing the sets toward one's contacts
would break both the offline privacy (against `S_off`) and the puncturing
indistinguishability argument (against `S_on`).

Second note for us: a hint is **one parity per set, and a parity is one record wide**, so
per-client hint volume scales as `record_length · λ√(N_PIR)·log 2 · N_Part`. PIR buys
sublinearity in the *number* of records, never in their *size* — the compact part is the set
*description* (puncturable PRF keys), not the parities. A design that fattened the record would
drag the hints along with it, so PIR is not an escape hatch for a large per-user artifact.

## 5. The combined protocol

Four phases (Fig. 1 in the paper). `S_off` holds the CF and answers hint requests;
`S_on` receives only the CF (encrypted, hashed values — never cleartext records).

1. **Base** — input-independent. Server generates `k`; client and `S_off` run OPRF
   precomputation. Cost `O(|X|^pre)`; this budget caps how many contacts can be
   checked online later.
2. **Server setup** — client-independent, run **once**. Encrypt all database records
   under `k`, insert into the CF, partition it, ship to `S_on`.
3. **Per-client setup** — run once **per client**: the OO-PIR offline phase, i.e.
   generate PIR hints `h_p` for each partition `CF_p`. The client stores the hints.
4. **Online** — client runs the OPRF with `S_off` on each contact `xᵢ` to obtain
   `eᵢ = PRF_k(xᵢ)`, derives the **two** candidate CF buckets for each `eᵢ`,
   retrieves both by PIR, and checks locally whether the tag of `eᵢ` is present.

### 5.1 Partitioning and query scheduling

At `N_CF = 2³⁰` buckets, running PIR over the whole CF is infeasible (the OO-PIR
implementation does not even support sets that size). The CF is therefore split into
`N_Part` partitions of `N_PIR = N_CF / N_Part` buckets, and PIR runs per partition.
Fewer partitions ⇒ fewer PIR executions but bigger `N_PIR` (more computation) — a
trade-off tuned empirically; `N_Part = 64` is the choice reported at `|DB| = 2³¹`.

Partitioning creates leakage: querying only the partitions you care about tells the
server *which* partitions hold your contacts. Padding every partition to the
worst case would cost `2|X|·N_Part` queries — **> 73 MiB** online at `|DB| = 2³¹`,
`|X| = 2¹⁰`. Instead the authors model scheduling as a **balls-into-bins** problem
(`n = 2|X|` balls into `β = N_Part` bins), compute via Eq. (1) the maximum number of
queries `k` per partition such that overflow probability is negligible
(`p < 2⁻⁴⁰`), and send exactly `k` queries to every partition. This cuts worst-case
communication by up to **24×**, to **~3 MiB**.

They explicitly reject batch codes for this: PIR batching lower bounds
(Yeo, EUROCRYPT '23) show offline-online PIR and batching are not compatible, and
probabilistic batch codes cost too much client storage.

### 5.2 Complexity

| Phase | Kales et al. '19 | This paper |
|---|---|---|
| Base | `O(\|X\|^pre)` | `O(\|X\|^pre)` |
| Setup | `O(\|DB\|)` | `O(N_Part √N_PIR)` |
| Online | `O(\|X\|)` | `O((\|X\| + √(\|X\| N_Part log N_Part)) · log N_PIR)` |

The win is the setup row: **sublinear in the database size**.

## 6. Security model — read this carefully

- **Semi-honest, two non-colluding servers.** This is the headline assumption.
  Collusion between `S_off` and `S_on` breaks query privacy.
- **Malicious clients** are handled by the OPRF layer (NR-ECC-OPRF and
  GC-LowMC-OPRF are maliciously secure given maliciously-secure OT). PIR assumes a
  public database, so client misbehavior causes no additional leakage — **except**
  that with in-place-edit updates, a known attack (Ma et al., USENIX Sec '22) lets a
  malicious client obtain deleted records. The authors deem this irrelevant in
  their setting (clients can monitor the database anyway) and leave formal malicious
  security with updates as future work.
- **The server must be semi-honest.** A malicious server could sabotage the OPRF or
  PIR by using a different key or input set. Only the client learns the
  intersection, so this "only" affects correctness — but the authors observe that a
  messenger typically *learns the outcome afterwards* (the user starts messaging the
  matched contacts), so a cheating server could infer the presence of unregistered
  numbers in the client's address book by seeding fake entries. Justification for
  semi-honest: providers are bound by legal requirements and face financial and
  reputational risk if caught.
- **Enumeration remains possible.** "Malicious clients can easily test if the
  database includes a certain number by running the PSI protocol." Because phone
  numbers have low entropy, the paper explicitly recommends **rate limiting client
  queries** to restrict large-scale crawling — citing Hagen et al. This is not
  optional hardening; it is part of the security argument.
- **Non-collusion is defended as realistic**, citing ISRG's Divvi Up (Prio, Poplar)
  and non-colluding servers for privacy-preserving COVID analysis, plus financial
  incentives and TEE-attested execution as ways to strengthen it.

## 7. Updates (their §4.3 — directly relevant to us)

Published daily change rates: **Signal ≈ 0.1%**, **Telegram 0.5%**, **WhatsApp
0.05%**. They evaluate at up to 1%/day, "already very high".

Client-side updates are trivial: run the online phase only for **newly added or
updated** numbers; deleted numbers are simply dropped from the client's set.

Server-side, three strategies evaluated:

1. **Waterfall updates** (from the OO-PIR paper): tiered sub-databases of increasing
   size; updates flow into the smallest bucket and overflow upward; clients refetch
   hints for changed buckets. Client-dependent costs grow too fast → **excluded**.
2. **In-place edits** (Ma et al.): the CF has fixed bucket count, so an update only
   changes bucket *contents*; the server sends `(bucket index, Δ)` and clients XOR
   the delta into every hint whose set contains that index. Caveat: a CF insertion
   can trigger a **chain of reinsertions**, each of which is another in-place edit.
   Their simulation at `|DB| = 2³¹`, `N_CF = 2³⁰`, `CR = 0.1%/day`: >80% of
   insertions succeed immediately at first; reinsertions grow polynomially with load
   factor; at **load factor α ≈ 0.92 insertions start to fail**. One bucket edit
   costs bucket size + index length = 128 bit; average **13.52 MiB/day** over 30 d.
3. **Additional update database** (incremental contact discovery, from PIR-PSI and
   Hagen et al.): new records go into a small separate database with its own PSI
   instance; clients query both. **Best option: 2.90 MiB/day** at `CR = 0.1%`,
   `|DB| = 2³¹`, `|X| = 2¹⁰`.

For contrast, PK-based PSI for updates costs **65.60 MiB/day** at the same
parameters — an order of magnitude worse at these growth rates (though better for
small sets and low change rates).

| Strategy | 0.1%/day | 0.5%/day | 1.0%/day |
|---|---|---|---|
| In-place edits (30 d avg) | 13.52 MiB | 107.74 MiB | 486.37 MiB |
| **Additional database** | **2.90 MiB** | **5.63 MiB** | **7.65 MiB** |
| PK-based PSI database | 65.54 MiB | 327.68 MiB | 655.36 MiB |

Privacy note they raise: in-place edits leak the server's change rate to clients;
the size of the update database likewise reveals it; and repeating the online phase
for new contacts leaks to the server *how many* contacts the client added. Their
suggested remedy is **dummy insertions and dummy queries**.

## 8. Evaluation numbers

Setup: client = OnePlus 8T (Snapdragon 865, 12 GiB RAM); servers = two Linux VMs on
2× Xeon Gold 6144 @ 3.50 GHz, 8 logical cores each, 128 GiB. Networks simulated with
tcconfig: **WiFi** 566 Mbit/s, 12.4 ms RTT; **LTE** 30 Mbit/s, 49.3 ms RTT.
Databases `|DB| ∈ {2²⁸, 2³¹}`, client sets `|X| ∈ {1, 2¹⁰}`.

Headline results at `|DB| = 2³¹`, `N_Part = 64`, `|X| = 2¹⁰`:

- **Online runtime < 2 s** over WiFi (multi-threaded, T = 4/8).
- **Total communication 272.68 MiB**, versus ≈ 8 GiB for Kales et al. — a **32×**
  reduction in setup communication at only marginally higher online cost.
- One-time **client setup ~286.8 s**, itself a 2.8× improvement over the stock
  OO-PIR implementation (achieved by precomputing an index→set mapping covering
  99.99% of indices rather than all of them).
- Per-client setup communication **264 MiB** at `N_Part = 64`.
- Multi-threading improves client setup up to **3.8×** and PIR online up to **8.3×**
  over single-threaded.
- vs **PIR-PSI** (Demmler et al., PETS '18): faster online in every compared
  configuration (e.g. at `|DB| = 2²⁸`, `|X| = 2¹⁰`: 0.45 s vs 1.60 s multi-threaded),
  because PIR-PSI's DPF-based PIR is linear in `|DB|` online while OO-PIR is
  sublinear. PIR-PSI also needs inter-server online communication (32 kiB per
  client at `|X| = 2¹⁰`), which is ~8× more expensive financially than computation.
- vs **FHE-based labeled PSI** (Cong et al., CCS '21): 16.5× less online
  communication (4.61 MiB vs 76.2 MiB), and their 4.54 s online / 2487 s offline
  (24 threads, one 2²⁸ partition) is far above this work; no mobile implementation
  exists.

## 9. Stated limitations

The authors' own conclusion: **client-dependent setup and update costs are still the
limiting factors** for real-world large-scale deployment, and PIR with
**client-independent preprocessing** is the crucial direction for future work. (The
per-client 264 MiB / ~5 min setup is the concrete pain.)

## 10. What this means for us

1. **Phase 0 should implement the Kales-style design, not this one.** All the
   machinery in §4–§5.1 exists to avoid a download that is linear in `|DB|`, and at our
   scale that download is small: **~5.8 MB at a 100k launch base, ~59 MB at 1M**. (Note the
   filter is only the smaller half — the architecture doc added a **key table** carrying every
   user's discovery public key, ~54 B/user against the filter's ~4.4 B/user, which is what
   moves the PIR trigger down to ~9M users. Figures quoted from this paper cover the filter
   alone.) We get the same privacy for the L1 layer — arguably better, since with a full local
   copy the server does not even learn bucket access patterns — with none of the PIR
   complexity, and **without needing the non-collusion assumption** for L1.
2. **Freeze the CF parameters now** (`b = 3`, `v = 32`, two-choice placement,
   `ε ≈ 2⁻²⁹`) and build the directory **partitioned** from day one. Then the
   phase-2 PIR retrofit changes only the transport, not the artifact or the client's
   matching logic. One refinement the paper's own choice does not carry over: their
   `N_Part = 64` is tuned for `|DB| = 2³¹`, and a fixed count is wrong at launch scale —
   256 partitions of a 440 KB filter is 1.7 KB per object. Target a partition **size**
   (~1–4 MB) and let the count grow. Note also that partial-partition fetching gets
   *more* identifying as the population shrinks: one partition of 256 narrows a contact to
   ~3,900 candidates at 1M users but ~390 at 100k.
   The construction details we have to implement ourselves — partial-key hashing, the
   zero-tag rule, which bits become the tag — are in
   [`cuckoo-filter-fan-2014.md`](cuckoo-filter-fan-2014.md).
3. **The OPRF is the load-bearing part, and it is scale-invariant.** Use a
   standardized, maintained implementation (see
   [`oprf-rfc9497-rust-voprf.md`](oprf-rfc9497-rust-voprf.md)) rather than the
   paper's NR-PRF/GC-LowMC research code.
4. **Adopt the "additional update database" strategy** for new registrations —
   cheapest by an order of magnitude, and it is the same incremental-discovery idea
   Hagen et al. recommend.
5. **Rate limiting is part of the security argument**, per the authors themselves.
   Our quotas/attestation on the OPRF endpoint are not extra credit.
6. **Dummy queries/insertions** are the paper's own remedy for the leakage of "how
   many contacts did this client just add" — relevant to us even in phase 0.
7. **The trust story is the reason we prefer this line over Hoepman.** The server
   key `k` protects the *server's own user list*; compromising it does not expose
   any client's address book, which is protected by the OPRF blinding. Contrast
   Hoepman's master secret `s` (see the other note), which grants the ability to
   probe other people's relationships.
8. **DISCO is a reference, not a dependency** — research-grade by its authors' own
   disclaimer. Useful for cross-checking our CF encoding and for benchmarking.
9. **When we do reach phase 2**, the non-collusion assumption becomes load-bearing
   and needs an organizational answer (independent operator). The paper's own
   precedent list — ISRG Divvi Up et al. — is the argument to reuse.
