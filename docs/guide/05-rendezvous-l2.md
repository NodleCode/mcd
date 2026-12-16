# 05 — Rendezvous (L2)

**Canonical detail:** [`../00-architecture.md`](../00-architecture.md) section 5.

## Job

Complete a connection **only if both sides acted toward each other**.

One deposit alone reveals nothing useful and matches nothing. That blocks “harvest everyone who
might know me” and “my ex learns I joined” by construction.

The rendezvous is a **dumb sealed mailbox**. It holds no master secret that can label who matched
whom.

## How two phones agree without the server

After L1, each side has the other’s public discovery key and already has the other’s number.

```mermaid
flowchart TB
  X["X private key + Y public key"]
  Y["Y private key + X public key"]
  S["Same shared secret S"]
  Idx["Shared mailbox index idx"]
  K["Two directional seal keys"]
  X --> S
  Y --> S
  S --> Idx
  S --> K
```

Both derive:

| Value | Purpose |
|---|---|
| `idx` | Shared mailbox address — the only key the store indexes |
| Directional seal keys | Each side seals a note the other can open |
| `side` | 0 or 1 — which half of the pair am I (from number ordering) |

Deposit shape (conceptually): `(idx, side, sealed envelope)`.

Inside the seal: connection material (e.g. XMTP address), suite id, “still interested” epoch, and
an `ack` flag (“I have opened your envelope”) — padded into a **fixed 256-byte envelope** so size
leaks nothing. `idx` is 32 bytes, sent as 64 lowercase hex characters.

## API: two verbs

```text
sync(idx, side, my envelopes)  → peer envelopes if the other side already wrote
drop(idx, side)                → delete my own record
```

```mermaid
sequenceDiagram
  participant X as X device
  participant R as Rendezvous
  participant Y as Y device

  X->>R: sync idx side 0 with ticket
  R-->>X: empty
  Y->>R: sync idx side 1 with ticket
  R-->>Y: X envelope
  X->>R: next sync
  R-->>X: Y envelope
  Y->>R: next sync with ack
  R-->>Y: X envelope
  X->>R: next sync with ack
  R-->>X: Y envelope with ack
  Y->>R: next sync with ack
  R-->>Y: X envelope with ack
  Y->>R: drop idx side 1
  X->>R: next sync
  R-->>X: empty, Y has left
  X->>R: drop idx side 0
```

Once both phones hold each other’s envelope, the pair **leaves the store**. Each side sets `ack`
on the sync after it opens the other’s envelope. Only the other side’s `ack` lets you leave: drop
if your own `ack` was already stored the **first** time you see theirs, or once the other side is gone
*after* you saw its `ack`. Only the first sighting counts: by a later one, the other phone may not have
read your `ack`, and leaving then strands it. An empty side by itself proves nothing — the other phone’s record may have
expired before it read yours — so without its `ack` you keep re-asserting, up to the 90-day cap.

Leaving can still strand the other phone: it holds your envelope but never sees your `ack`, so it
re-asserts until its cap instead of leaving. Both ways out can do this. The first, when your record
expired or was flushed before the other phone wrote, or its response was lost. The second, when the
other side looks gone because its record expired or was flushed, not because it left. A lost response
can also stall **both** phones: neither knows its own `ack` is stored, so neither can leave by the
first rule. That is why a client **retries once, 2 seconds plus up to 500 ms of random jitter after a lost `sync`
response**.
The answer confirms the `ack` is stored. The pause matters because the lost request usually still
arrives, and through the load balancer it can arrive after a retry sent straight away. Each of these needs an expiry, a flush or a lost response,
never just a skipped day, and the stranded phone still holds the connection, so nothing is lost but
tokens. Running the store with persistence keeps flushes rare.
From then on the connection lives in XMTP, and the rendezvous holds nothing about the pair.

**Restoring a phone.** Because the pair has left, a reinstall that restores only the account seed
finds nobody at the old mailbox. It rotates its key instead — the seed also holds the signing key
that authorizes a rotation — which gives it a new mailbox with every contact and re-introduces it.
Without the seed, the phone re-roots through phone verification, with the same result. A direct transfer from the old phone can carry the introduction state
and skip that. A cloud backup should not carry it.

### Rules that matter in code

1. **No bare read.** You cannot peek at `idx` without depositing. Otherwise X could check “did Y
   show interest?” without showing interest. That is also why a `sync` with an empty envelope
   list is refused.
2. **Overwrite, never “slot taken.”** Either party can write either side’s slot. Rejecting occupied
   slots would let someone squat forever. Each `sync` replaces your whole side with exactly one
   envelope.
3. **Failed open = unmatched, not a user alert.** Count fleet-wide. An envelope that opens but
   carries an unknown field tag or a rejected day counts too.
4. **No push for matches.** Polling = the same re-assertion loop that says “still in my list.”
5. **`sync` costs one Privacy Pass ticket. `drop` costs none.**
6. **One index per request** — never batch several indexes in one call.
7. **Do not `sync` in the same session as the L1 lookup that produced this `idx`.**
8. **Randomise the sync window** — a fixed nightly fleet sync makes correlation easier at small
   launch scale. First deposit after a new lookup is due at a uniform **2–15 minutes**; that
   strengthens pre-OHTTP timing correlation and is an intentional launch UX trade.
9. **Retry a lost `sync` once, 2 seconds plus up to 500 ms later**, with a fresh envelope and ticket. Otherwise a stored
   `ack` the client never learned about can keep both phones re-asserting until the cap.

Match latency ≈ first-due gap (minutes) plus sync cadence (foreground drain of the pending queue,
~daily background while unmatched). Same introduction still steps at most once per UTC day.
Sub-minute / same-session deposit waits on the OHTTP re-eval trigger.

## Cadence (settled numbers)

| Situation | What the client does |
|---|---|
| Still unmatched, or introduction in progress | Re-assert daily |
| Matched (both envelopes opened, both `ack`s seen) | Leave: `drop`, then no more writes until the contact shows up at a new key generation |
| Nobody ever wrote back | Daily for 90 days, then stop and `drop` |
| `sync` response lost | Retry once, 2 s plus 0–500 ms later, with a fresh envelope |
| Re-check a matched contact on L1 | Monthly, staggered |
| “Still interested” stamp inside the envelope | A UTC day number. It may repeat within a day (that is how a same-day `ack` arrives) but must never go backwards |
| Envelope too old to count | Epoch (a UTC day number) more than 21 days behind your clock, or more than a day ahead, completes no introduction |
| TTL on every record | 7 days, one value. The client never sends a TTL choice |

Removing a contact before the introduction completes → stop re-asserting and `drop`. After the
introduction there is nothing left in the store to remove. Telling the other person, or not, is
up to XMTP and the product, not the rendezvous.

This replaced an earlier plan where matched pairs kept re-asserting weekly for ever, with a
separate 60-day TTL for a post-quantum mailbox. Asking why a matched pair should stay in the store
at all found no reason worth a stored record and a ticket a week per contact.

The 90-day stop on unanswered deposits is a privacy bound, not housekeeping. A deposit nobody
reciprocates never gets to leave, so it would otherwise sit at an index a future attacker could
label for as long as interest holds — and “X wanted to reach Y, and Y never wrote back” is the more
sensitive of the two facts. Stopping at 90 days and retrying on the monthly re-check costs a delay,
not a missed match.

## Honest limits of mutuality

- A peer can simply never deposit and stay invisible (**weak mutuality**).
- Second mover can deposit junk, read your envelope, not reciprocate.
- Junk enumeration toward many people is limited by the **ticket allotment**, not by the server
  reading payloads (it cannot).

These are accepted protocol limits, not bugs to “fix in review.”

## Why not a server-minted pair token?

Earlier designs had the server help mint a secret for the pair. Analysis killed them: one shape was
broken, another left a master secret whose theft exposes every pair. Client-generated keys win:
**nobody holds a secret that can compute another pair’s `idx`.** Cost: L2 depends on L1 directory
integrity.

## Post-quantum ratchet (specified, now optional)

The worry it answered: a future quantum computer plus a dumped mailbox could label classical
indexes from published public keys. The ratchet moved matched pairs to a post-quantum mailbox
`idx_pq` and dropped the old one.

Matched pairs now leave the store instead, which removes them from a dump without any post-quantum
exchange. What stays exposed is the same with or without the ratchet: introductions in progress and
unanswered deposits (capped at 90 days). The ratchet stays specified as an option. Reviving it would
need a mailbox namespace of its own, because the 256-byte envelope cannot carry an ML-KEM key.

## whisper-connect reuse

L2 extends the existing rendezvous service rather than standing up a twin. whisper-connect built
its `v1` for us:
`v1/sync` (whole-side replace), per-namespace envelope size (ours 256 B fixed) and TTL (one value,
7 days), `drop` (every match ends with it), a second store for spent tokens, and Privacy Pass
verification on `sync`. It is served at `rendezvous.nodle.com`. All values are frozen in
architecture section 5.2. Details:
[`../01-implementation-stack.md`](../01-implementation-stack.md) section 6 and architecture
section 11.

Next: [06 — Privacy claims and abuse](06-privacy-and-abuse.md).
