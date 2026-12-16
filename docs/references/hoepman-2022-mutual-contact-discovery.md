# Hoepman — *Mutual Contact Discovery*

**arXiv:** [2209.12003](https://arxiv.org/abs/2209.12003) · **Version read: v4, 5–6 Dec 2023**
· Jaap-Henk Hoepman (Radboud University Nijmegen / Karlstad University / University of Groningen)

> **Erratum — read this first.** v4 carries an author's note that *previous versions
> of the paper overstate the properties of the protocol and contain an erroneous
> proof*. Any claim sourced from v1–v3 is untrustworthy. This note is written from
> **v4 only**. The note does not itemize what changed, so if we ever rely on a
> specific theorem we should re-derive it rather than cite it.

*Summary written from a full read of v4 (protocol, proofs, and discussion) — Nodle, phase 0.*

---

## 1. The problem it names

Traditional contact discovery is **one-sided**: when you join, everyone who happens
to have your number in their address book is notified — a former colleague, a former
patient, an ex you long parted with. Hoepman's position is that privacy-conscious
users expect the opposite default:

> people should only be allowed to discover that someone else is on a messaging
> service when **both of them** have the other's number in their contact list.

He calls this **mutual contact discovery**. The framing that matters: having
someone's number and adding it to your list does **not** grant you permission to
discover them; it is only a *signal that you allow that person to discover you*.

He also notes finer-grained variants worth having in practice (e.g. someone who
saves a harasser's number to recognize their calls should be able to bar that number
from discovering them; someone deleting a contact may not want the deletion
signalled) and leaves them as easy extensions.

## 2. Model and requirements (§3)

A social graph `(V, E)`: vertices are people with unique, **low-entropy, easily
enumerated** identifiers (phone numbers); `contacts_A = {B | (A,B) ∈ E}` is kept
locally. Members `M ⊆ V` are the users of the new service. A **matching server** `X`
sits at the centre of a star topology; members talk only to it, never directly.

Requirements, informally:

| Requirement | Statement |
|---|---|
| **Correctness** | Honest mutual contacts running the protocol concurrently discover each other |
| **Security** | If Bob is not a member, Alice cannot be made to believe he is |
| **Membership privacy** | An adversary who is not a contact of Alice cannot learn whether Alice is a member |
| **Contact privacy** | An adversary cannot tell whether Bob is a contact of Alice (both honest) |

**Weak vs strong mutual discovery.** Each member splits its contacts into
`visible_M` and `hiddenby_M` (contacts it wants to check on but hide from). For
honest members `hiddenby_M = ∅`. **Strong** mutual contact discovery requires
`hiddenby_M = ∅` for *all* members, including malicious ones — i.e. the protocol
must prevent a malicious mutual contact from evading discovery. The mutuality
relation is `A ⋈ B ≜ (A ∈ visible_B) ∧ (B ∈ contacts_A)`.

**System model / assumptions.**
- Members can authenticate the server and set up **sender-anonymous**, secure
  channels to it — *a fresh anonymous channel for each message exchange* (Tor or
  Apple Private Relay are suggested). The server is authenticated; members remain
  anonymous. This assumption is load-bearing.
- The matching server is assumed to run **independently of the messaging server**
  and to have no information about membership. Hoepman concedes in the conclusion
  that this separation is "somewhat artificially" imposed, in order to isolate what
  the matching protocol *alone* leaks — obviously the service provider knows its own
  members.
- **Active adversary**, malicious model. Adversarial members may add arbitrary
  entries to their contact list and hide contacts. The adversary may observe,
  replay, modify, block messages; since channels are secure, the analysis reduces to
  observing and blocking.

**Ideal functionality (Def 3.3)** is notable for one property: the matching server
learns only the *counts* `|S_⋈|` (mutual pairs) and `|S_◁|` (contact pairs) — it does
**not** learn the number of contacts held by any individual member. Hoepman
highlights this as a privacy property not achieved by other contact-discovery
protocols.

## 3. The construction (§4)

Identity-based, resembling Boneh–Franklin IBE.

**Setup(1^σ)** generates prime `q`, groups `G₁, G₂` of order `q`, an admissible
bilinear pairing `e : G₁ × G₁ → G₂`, a generator `P` of `G₁`, a master secret
`s ∈ Z*_q`, public key `P_pub = sP`, and hash functions
`H₁ : V → G₁\{P}` and `H₂ : G₂ × G₁ × G₁ → {0,1}ⁿ`.

- **Identity point:** `P_A = H₁(A)`
- **Certificate:** `C(A) = s·P_A` — issued to member `A`, kept **secret** by them
- **Token:** `T_AB = e(C(A), P_B)`

**Property 4.1 — symmetry:** `T_AB = T_BA`. With `P_A = aP`, `P_B = bP`:
`e(saP, bP) = e(P,P)^{sab} = e(sbP, aP)`. Two mutual contacts therefore derive the
*same* token from their own certificate plus the other's public identifier — and
**nobody else can**, because computing it needs one of the two certificates.

**Order-normalized hash.** With a global order `<` on `G₁`,
`H₂^<(X,Y,Z) = H₂(X,Y,Z)` if `Y < Z`, else `H₂(X,Z,Y)`. Hence
`H₂^<(X,Y,Z) = H₂^<(X,Z,Y)` — symmetric in its last two arguments.

Setup publishes `{q, G₁, G₂, e, P, P_pub, H₁, H₂}`, gives each member `M` its
certificate `C(M) = s·H₁(M)`, initializes the server's store `S = ∅`, and — in the
static model — **erases `s`**.

### 3.1 The two phases (Def 4.2)

The protocol does **not** deposit a single blob. Each member submits an *ordered
pair of augmented tokens*, and this asymmetry is what makes the matching work and
keeps the server honest.

**Submission.** For each contact `A`, member `M` computes `T_MA = e(C(M), P_A)` and
sends the tuple

```
⟨ H₂^<(T_MA, P_M, P_A) ,  H₂^<(T_MA, P_A, P_A) ⟩
```

The server stores it in `S`. The **first** component is symmetric under swapping the
two parties (Observation 4.3: `H₂^<(T_MA,P_M,P_A) = H₂^<(T_AM,P_A,P_M)`) so both
sides of a genuine pair produce the *same* first component. The **second** component
names the *contact* (the other party's point, doubled).

**Query.** `M` sends the same tuple. The server returns every tuple in `S` matching
on the **first** component but **differing** on the second. `M` then computes
`H₂^<(T_MA, P_M, P_M)` — its *own* point doubled — and checks whether any returned
tuple carries it as second component. If yes, `A` is a mutual contact.

Why the second component matters: by forcing the server to produce
`H₂^<(T_MA, P_M, P_M)`, the protocol prevents it from *lying* about a mutual contact
that does not exist. Only `A` or `M` could ever have constructed that value, because
`T_MA` is never revealed in the clear. (A footnote adds that if even an external
observer must not learn whether a query matched, the server should always answer
with exactly one — possibly random — tuple.)

Tokens are hashed before submission specifically so the server cannot fabricate
valid responses.

### 3.2 Security results

- **Def 4.5 (MCDT problem):** given certificates for adversary-chosen identities and
  a challenge pair `A, B` outside that set, compute `T_AB`.
- **Theorem 4.6:** MCDT is hard if **Bilinear Diffie–Hellman (BDH)** is hard, in the
  programmable random oracle model (`H₁, H₂` modelled as random oracles). Proof by
  reduction: a BDH challenge `(sP, aP, bP)` is embedded via the `H₁` oracle so that a
  successful MCDT adversary yields `e(P,P)^{sab}`.
- **Theorem 4.7:** the protocol is a secure mutual contact discovery protocol per
  Def 3.4 — a simulation proof showing the adversary's view (as a participant, and
  separately as the matching server) is indistinguishable from the ideal system.

### 3.3 Denial of service (§4.1.1) — note the tension with authentication

**"Participants are not authenticated (for obvious privacy reasons)"**, and neither
submissions nor queries are limited, so anyone can flood the server. Hoepman's
remedies are all *anonymous*:

- an additional **credential `Z(M)`** over the member's identity, issued at setup
  (e.g. an Idemix-style attribute-based credential), proved **anonymously** to be
  allowed to talk to the matching server — blocks non-members;
- **rate limiting** among members via **proof-of-work** (hashcash / Argon2), or
  **n-times anonymous credentials** (Camenisch et al., CCS '06) capping a member at
  `n` interactions.

### 3.4 Known gaps the paper itself flags

- **Network-based inference (§4.1.2).** The protocol does *not* prevent the server
  from correlating requests that arrive close together and attributing them to one
  user. Declared out of scope of the ideal model, as in UC treatments of mix
  networks and onion routing.
- **Contact-list size** is hidden **only because** members submit and query
  **one contact at a time**.
- **Only weak mutual discovery.** A malicious mutual contact can evade discovery.
  Strong mutuality would need the server to verify each submitted tuple is
  well-formed without learning its contents — "probably ZK proofs, prohibitively
  expensive". Left for further research.
- **Residual leak.** If `B` knows `A` uses the service and `A ∈ contacts_B`, then
  `B` not discovering `A` tells `B` that `A` did not list `B`.

## 4. The dynamic setting (§4.2)

The static one-shot model is replaced by an asynchronous, **query-only** protocol:
`S` starts empty, members query at arbitrary times with the same tuple, and the
server *adds* each new tuple to `S` as it arrives while returning matches.
Consequences:

- If `M` queries for `A` **before** `A` queries for `M`, only `A` learns of the
  match — so members must **re-query new contacts repeatedly** until a match occurs.
- **Deletion** requires an explicit delete message (the same tuple, asking for
  removal), and trusting the server to honour it. To prune stale mutual contacts,
  members must **periodically re-check all contacts**.
- Hoepman argues the privacy properties are not significantly weakened: the server
  only ever sees tuples for contacts that were in `contacts_M` at some time, and the
  tuples are mutually unlinkable, so the extra timing information is "essentially
  useless".

## 5. Where do certificates come from? (§4.3) — the crux for us

The master secret `s` is the protocol's crown jewel. Hoepman's options:

1. **Mobile network operators issue certificates.** They already authenticate
   subscribers via the SIM, so users cannot get certificates for numbers they do not
   own. He concedes it is "debatable" whether MNOs would cooperate.
2. **A separate certificate issuer**, with `s` kept secret and explicitly **not**
   managed by the matching server. Natural home: alongside the *messaging* server,
   which already knows the member set and is assumed not to collude with the
   matching server.
3. **Best approach per the author: implement it in trusted hardware**, to prevent
   `s` from leaking — precisely what he criticized Signal for needing.

Note also that the static model erases `s` after setup, but the dynamic real-world
setting must keep `s` alive to certify new members — so the erasure defence is not
available in practice.

## 6. The bypass problem (§4.4) — an easily-missed production lesson

Mutual contact discovery is worthless if **another API leaks membership**. E2EE
messengers publish a **public key directory**; a malicious user can simply ask the
messaging server for a contact's key and learn they are a member. The app UI
prevents this; the underlying API does not.

Fix proposed: gate the key directory behind an **access token** issued per
discovered mutual contact — reuse `H₂^<(T_AM, P_M, P_M)`, the very value the
matching server returns. If `A` registers that value with the messaging server when
adding `M`, then `M` can fetch `A`'s key only when they are genuinely mutual. This
relies on the matching server and messaging server not colluding.

## 7. Practicality (§5, no implementation)

No prototype and no benchmarks — the author reasons about feasibility instead:

- **Server computation is trivial** — store, look up, answer. "As good as it could
  possibly get."
- **Client computation**: one pairing per contact, computed **once** and cached.
- **Server storage is the real cost**: it scales with *users × average contact list
  size*. His example — 250M users × 1000 contacts — implies **dozens of terabytes**
  (versus dozens of gigabytes for straightforward contact discovery). Mitigations:
  lookups only ever hit the primary key (the first hashed token), so the store can be
  **sharded on that key**; terabyte-scale high-traffic databases are routine.
- **Network traffic** ≈ the same as traditional one-sided discovery.
- **No trusted hardware needed for the matching server.**

## 8. Related work worth knowing

- **Baldwin & Gramlich (IEEE S&P 1985)** — *private matchmaking*: do two known
  parties share the same (low-entropy) secret, via a central matchmaking server.
  Direct ancestor; cannot be turned into mutual contact discovery as-is because it
  assumes the parties can exchange messages directly beforehand.
- **Chaum, Yaksetig, Sherman, de Ruiter — UDM** (*Cryptologia* 46.4, 2022): user
  discovery with minimal information disclosure; mutual, but weaker security and no
  formal analysis. Similar to Hoepman's own public-key-server variant (his
  Appendix C) and shares its limitation: **requests to the key server reveal an
  interest in establishing contact**. Should use authenticated encryption so the
  matching server cannot invent mutual contacts.
- **Mohnblatt et al. — Arke**: improves on UDM by **distributing the key server**
  and implementing the matching server as a **public bulletin board on a distributed
  ledger**, with security proofs. Hoepman calls its claim of user-count-independent
  performance debatable. *This is the reference for the "decentralize the issuer"
  path we chose not to take.*
- **Private handshaking** protocols assume high-entropy inputs, so they do not apply
  to phone numbers directly, but their techniques are useful.
- **Heinrich et al.** studied mutual contact discovery for **AirDrop** — but AirDrop
  is direct and real-time, whereas mutual contact discovery is asynchronous and
  mediated, which is what allows the cheaper construction here.
- **Contact tracing / exposure notification** (e.g. DESIRE) turns out to use
  applicable techniques.

## 9. What this means for us

**What we take:** the *semantics* and the *vocabulary* — mutual-only discovery,
`visible`/`hiddenby`, weak vs strong mutuality, the four requirements, and the ideal
functionality's insistence that the server should not learn contact-list sizes. Also
the two design lessons in §6 and §4.1.1, which are easy to overlook and expensive to
retrofit.

**What we reject, and why:** the **certificate issuer**, and with it any key-issuing
authority whatsoever. `s` lets its holder mint a certificate for any identity and
therefore compute *any* pair's token and probe the matching server for other people's
relationships. Hoepman's own best answer is trusted hardware.

We first tried to keep the shape and merely *split* the secret — a chained two-key blind
evaluation (`k1` at service 1, `k2` at service 2) with the caller's identity pinned from
the authenticated session. **That construction is broken.** The pinning factor is
multiplicative in the same exponent as the element the client submits, and the client
knows that element's discrete log, so it can divide the pinning out and obtain the token
for an arbitrary pair in one request. Splitting a master secret across two services would
in any case only have raised the bar to two breaches.

Our design instead has **no issuer at all**: every client generates its own discovery
keypair on device, publishes the public half through the L1 directory's key table, and the
pair's envelope key is a plain static-static Diffie–Hellman shared secret `S = xy·B`.
Consequences:

- symmetry comes from DH commutativity rather than a pairing, on ristretto255 — about
  50 µs per contact instead of a pairing, and no second curve in the stack;
- unforgeability is inherent rather than enforced: only the holders of `x` or `y` can
  derive `S`, so only the two parties can read or write their own rendezvous index;
- the "probe anybody" power **does not exist for anyone** — not for us, not for a
  colluding pair of services, not for an attacker holding every server secret. An
  adversary with the complete number→pubkey mapping still faces CDH per pair;
- in exchange, security rests on the **integrity of the published key directory** rather
  than the secrecy of any key, and L2 can no longer ship without L1. Hoepman's §6 bypass
  problem therefore becomes permanent for us. Both are recorded in the architecture doc.

**The residual tension, now much smaller.** Hoepman deliberately does **not**
authenticate participants and assumes sender-anonymous channels; that is what buys
membership privacy against the matching server and hides contact-list sizes. Because our
envelope keys are computed entirely on device, there is no per-contact server call left to
link — and Privacy Pass at verification (architecture open question 3, decided for phase 1) means
the deposit no longer names an account either. So the Hoepman-style cost of an account-bound
rendezvous — matched-contact count and churn visible to the matching service — does not apply to
L2 deposits at all: that is the half of his §4.1.1 remedy we take. The half we do not yet take is
the sender-anonymous channel, so correlation by **address or timing** survives, and it is stronger
than it looks because our L1 lookup stays identified and sits beside the first deposit for a new
pair. OHTTP is the remedy for that, still deferred; the architecture doc carries it as the
remaining half of the same open question.

**Other consequences to carry forward:**

1. **We also only achieve weak mutuality.** A malicious peer can decline to submit
   and stay hidden. That is acceptable (arguably desirable), but should be stated,
   not implied.
2. **Our L1 directory *is* the §6 bypass, permanently.** A one-sided membership lookup
   undercuts exactly the membership privacy L2 provides, so we yield mutual
   **connections** but not mutual **membership privacy**. This was the L1-vs-L2-only
   product decision until L2 started taking its key distribution from L1 — which
   settles the decision by making the L2-only variant impossible.
3. **Storage scales with users × *matched* contacts.** Clients deposit only for contacts
   L1 confirmed are registered, not for whole address books. At 1M users and ~50 matched
   contacts each that is ~5·10⁷ deposits; at 256 B envelopes, ~12.8 GB of payload before Redis
   overhead if every one were pending at once. At a 100k launch base the same bound is ~1.3 GB,
   still far from his terabyte figure, which invites over-provisioning. As built, the store is
   whisper-connect's Redis rendezvous (1 GB Memorystore in production), and matched pairs leave
   it after confirming, so steady-state occupancy is the pending introductions and one-sided
   deposits only, well under these bounds
   ([`../01-implementation-stack.md`](../01-implementation-stack.md) section 6.2, item 4).
   Note the other half of his own scaling argument still bites, in reverse: matched contacts
   per user falls with the user count, so ~50 at 1M becomes ~5 at 100k spread over the same
   population. That is a discovery-quality problem rather than a storage one, and launch-geography
   concentration is the lever.
4. **Deposits need re-assertion and explicit deletion**, and pruning requires
   periodically re-checking all contacts — this drives our TTL / re-assertion
   cadence design.
5. **Asynchronous ordering matters:** whoever deposits second learns of the match first.
   We resolve this with pull only — the rendezvous releases both envelopes once both
   sides are present, and the TTL re-assertion loop doubles as the polling loop, so no
   push notification (and no re-identification channel) is needed.
6. **Client cost is one scalar multiplication per contact.** Dropping the pairing for DH
   made this cheap enough that batching it into background sync is a convenience rather
   than a necessity. It is no longer "cached forever", though: the post-quantum ratchet
   (architecture §5.6) adds an ML-KEM encapsulation and decapsulation per pair, plus two
   32 B secrets of per-pair state that cannot be recomputed from `x` and therefore have to
   be backed up. Still negligible compute — but it ends the property that a client could
   rebuild its entire L2 state from one scalar.
7. **His pairing construction would be no better post-quantum, so the exposure is not a
   cost of our choice.** Theorem 4.6 reduces to Bilinear Diffie–Hellman, and BDH falls to a
   quantum computer exactly as CDH does — a certificate `s·H₁(A)` is recoverable by discrete
   log just as `x` is. Any construction in this family, his or ours, is a
   harvest-now-decrypt-later target, and there is no well-established post-quantum
   non-interactive key exchange to swap in (architecture §7.2 surveys the options and the
   trilemma they form). What our shape *does* buy is that the fix is available without an
   issuer: DH bootstraps a KEM exchange and the bootstrap records expire. A design with a
   master secret `s` could not do that, because the holder of `s` can recompute any pair's
   token at any time — deleting a transcript would protect nothing.
8. **Arke** is the citation to read first if we ever revisit distributing key material —
   largely moot for L2 now that there is no key server, but its bulletin-board treatment
   is the closest prior art to our rendezvous.
