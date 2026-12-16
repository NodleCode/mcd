# mcd-sim

Protocol-level end-to-end simulation of N synthetic users.
Every derivation, payload and envelope comes from `mcd-core`, and the directory comes from
`mcd-builder`. The sim implements no cryptography of its own.

```bash
cargo run -p mcd-sim                       # the CI run: 120 users, 100 days
cargo run --release -p mcd-sim -- --users 2000 --contacts 40 --unregistered 30 --days 30
cargo run -p mcd-sim -- --help
cargo run -p mcd-sim -- --tiers 0,0,1,1 --outage 0.03 --flush 6 --lost 0.03   # faults, see below
cargo run -p mcd-sim -- --tiers 0,0,1,1 --lost 0.05 --leave-rule wait --retry   # client variants
```

The exit status is non-zero when a protocol property fails. Equal flags give an equal report.

## What one run does

1. **Population.** Registered users (`+1` numbers) with discovery keys, generations and a trust
   tier. Each user picks `--contacts` others, and each pick lists the picker back with
   probability `--mutual`. Each book also holds `--unregistered` numbers (`+44`) that are not in
   the directory.
2. **L1, in process.** `mcd-builder` builds and signs the directory. Each client opens it with
   `mcd_core::l1::reader`, evaluates its own number first (the self-check) and then its book,
   at most its tier's daily limit per day (architecture section 8.1). It deposits for a contact
   from the day after the lookup.
3. **L2.** Each client syncs every active index once a day, at a random second. It runs against
   `rendezvous::Rendezvous`, an in-memory model of the frozen `v1` wire (architecture section 5.2):
   32-octet `idx` as 64 lowercase hex characters, one 256-octet envelope per side replaced whole,
   no empty `sync`, `drop`, and a 7-day TTL per record. Clients set `ack` after they open the
   peer's envelope, check the envelope's day, leave by D4's two branches, drop after 90 days
   without an answer, and drop a contact the user removed.
4. **Checks**, against ground truth the clients never see:
   - every mutual pair matches, and both sides leave the store,
   - no one-sided contact ever opens an envelope,
   - a pair removed by one side before the peer's first deposit never matches, and the remover's
     record is gone,
   - L1 resolves every registered contact to its record and no unregistered one.

The report gives OPRF elements and days to cover a book per tier, requests per user, Privacy Pass
tokens in the busiest week, a lower bound on the spent-token set (redemptions in the busiest 14
days, before the extra retention hour), and store occupancy over time.

## Fault injection

Faults are off by default, and the CI run injects none.
Each fault type draws from its own stream of the seed, so the population, directory and removals
match a run without faults, and one fault type never shifts another's draws. Sync order and nonces
share the main stream, so they diverge once a client misses a day.

| Flag | Fault |
|---|---|
| `--skip P` | After each day it syncs, a client misses 1 to 5 days (uniform) with probability `P`. Consecutive syncs stay under the 7-day TTL, so nothing expires |
| `--outage P` | After each day it syncs, a client misses `--outage-days` days (default 10) with probability `P`. Its records expire |
| `--flush D,D,...` | `Rendezvous::flush` empties the store at a seeded second of each listed day (architecture section 5.4) |
| `--lost P` | A `sync` commits, so the token is spent and the envelope stored, but the client never sees the response. It learns neither the peer side nor that its own `ack` is stored |

D4's first leave branch (architecture section 5.2) infers that the peer read your `ack` in the
`sync` that wrote its own. A matched pair that does not settle is classified, and each class must
be explained by a fault, or it is a violation:

- **Stranded.** One side left and the other never saw its `ack`. The run looks for an expiry, a
  flush or a lost response at either side between the leaver's first `ack` (written or seen) and
  its `drop`, and charges the pair to the latest one. The stranded side must still hold the
  leaver's envelope, and must drop at the 90-day cap or still be inside it at the end.
- **Stuck.** Both sides saw the other's `ack` on a sync they could not leave on, so both re-assert
  until the cap. Only a lost response does this: the side whose `ack` write was lost does not know
  it is stored, so its first sighting of the peer's `ack` cannot use the first branch. Under
  `--leave-rule wait` both sides seeing the other's `ack` is a step on the way out, not a
  deadlock, so a pair that stops there must still be settling or it is a violation.
- **Missed at the cap.** An introduction ran past a side's 90-day cap. Without faults that needs
  sides ready about 90 days apart. With them, a record must have expired or a response been lost:
  a flush costs a day, but losses can repeat (`--lost 1` misses every pair at the cap).

The report adds a fault table: stranded and stuck pairs per cause, and the tokens they spend for
nothing (a stranded side's syncs after its peer left, both stuck sides' syncs after each saw the
other's `ack`). The days-to-leave line shows how much missed days lengthen the match.

## Client variants

Two opt-in clients answer the question: is waiting before leaving, or retrying a lost response,
worth its cost? Both are off by default, and the default client is unchanged.

**`--leave-rule wait`.** A side leaves only after two of its syncs each show that the peer has read
its `ack` or has gone. A sync counts when:

- **branch 1, restated:** the peer side holds the peer's `ack` in an envelope written *since our
  last sync whose response arrived*, and that sync stored our own `ack`. The peer wrote after our
  `ack` was stored, so it read it in the same step. That is the inference behind D4's first branch.
  The first sighting of the peer's `ack` is only a proxy for "the peer wrote since my last sync",
  and it can hold once, so the second sync uses the inference directly. The client compares the
  peer's envelope with the one its previous answered sync returned; every write has a fresh nonce,
  so equal bytes mean the peer has not written.
- **branch 2:** the peer side is empty after we have seen the peer's `ack`.

Each counting sync re-writes our `ack`, so a peer whose earlier read missed it (flush, expiry, lost
response) reads it again before we drop. A sync that brings no news (the same peer envelope as last
time) neither counts nor resets the count: no later read can undo an earlier one. A sync whose
response is lost tells the client nothing, so it does not count either. Restating branch 1 also
ends the stuck deadlock: a side that missed the first sighting still counts the peer's next write.

**`--retry`.** After a lost response the client sends one more `sync` in the same second, with the
same deposit under a new nonce and another token. The retry can be lost too, and there is only one.
The clock counts whole seconds and a flush due in a second runs before that second's syncs, so no
flush falls between a `sync` and its retry. The clients wait 2 s plus up to 500 ms of jitter before the retry
so the lost write lands
first behind the load balancer (architecture section 5.2). The simulation has no network
reordering, so it keeps the retry in the same second: a 2 s gap only matters against a flush or the
peer's own sync, both rare at a daily cadence.

The report adds the tokens both sides spent at each pair that matched and left, and the number of
retries.

## Modelling choices

- **One `sync` a day per client and no foreground syncs.** Without faults no day is missed, and
  match latency is one cadence per step.
- **The TTL runs per `(idx, side)` from its last write.** An expired peer side reads as empty. The
  deployed rendezvous rounds each expiry up to the next UTC midnight, so its
  records live up to a day longer than the sim's: the sim expires them no later.
- **A removal falls due on its day or the client's first online day after it.** A remover kept
  offline past the peer's first deposit removes too late to hide its envelope, so then only the
  remover must never open.
- **After a lost response the client still counts its deposit** for the 90-day cap and drops on
  removal, since it knows it sent one.
- **No retry after the 90-day cap.** Open question 4 retries an unanswered contact on the monthly
  re-check. The sim does not, so a mutual pair whose sides became ready 90 or more days apart is
  reported as missed at the cap rather than as a violation.
- **The client uses server-side OPRF evaluation** (`mcd_core::l1::oprf::evaluate`), which equals
  blind, evaluate and finalize under the same key. `mcd-core` has no client-side blinding API yet,
  and the quota counts elements either way.
- **`--leave-rule any`** makes clients leave on any sync that shows the peer's `ack` once their
  own is stored. That strands peers, and the run reports it. The default, `first`, applies D4's
  first branch only to the sync that first shows the peer's `ack`.
