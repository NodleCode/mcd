//! The run: build the directory, let every client discover its contacts within its daily quota,
//! then step day by day through L2 against the rendezvous model, and check the outcome against
//! the ground truth.

use std::collections::{BTreeSet, HashMap};

use ed25519_dalek::SigningKey;
use mcd_core::l1::oprf;
use mcd_core::l1::reader::{Directory, Lookup};
use mcd_core::l2::derive::{self, Pair, Party};
use mcd_core::l2::envelope::{self, NONCE_LEN, Opened};
use mcd_core::l2::epoch::{self, DayCheck};
use mcd_core::l2::payload::{FIELD_CONNECTION, Payload};
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::{RngCore, SeedableRng};

use crate::population::{Population, Shape, Tier, User, below, unit};
use crate::rendezvous::{Rendezvous, V1_TTL_SECS};
use crate::report::{Cause, DayStats, FaultStats, Report, TierStats, Violations};

/// The sim's first day, as whole UTC days since 1970 (2026-11-25).
pub const START_DAY: u64 = 20_782;
const DAY_SECS: u64 = 86_400;
/// Unanswered deposits stop and drop after this many days (architecture open question 4).
pub const UNREQUITED_CAP_DAYS: u32 = 90;
/// Days after its second side could first deposit by which a mutual pair must have matched and
/// left: three sync cadences (architecture section 5.2) and a day of slack. Pairs closer than that
/// to the end of a run are reported as pending.
pub const SETTLE_DAYS: u32 = 4;
/// The longest run of days a `--skip` miss lasts. With at most five missed days, consecutive syncs
/// stay under `V1_TTL_SECS` apart whatever their second of the day, so no record expires.
pub const SHORT_MISS_MAX_DAYS: u32 = 5;
/// Days an outage lasts unless configured otherwise: with ten missed days, consecutive syncs are
/// more than `V1_TTL_SECS` apart whatever their second of the day.
pub const DEFAULT_OUTAGE_DAYS: u32 = 10;
/// Syncs that must each show evidence before a [`LeaveRule::Wait`] client leaves.
const WAIT_EVIDENCE: u8 = 2;

/// Which reading of D4's first leave branch clients follow (architecture section 5.2, step 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaveRule {
    /// Leave when the sync that *first* shows the peer's `ack` finds our own `ack` already stored.
    FirstAck,
    /// Leave on any sync that shows the peer's `ack` once our own `ack` is stored. Kept to show
    /// that this reading strands peers whenever two clients' sync order flips between days.
    AnyAck,
    /// Leave only after two syncs that each show the peer read our `ack`, or has gone.
    /// A sync counts when the peer side is empty after its `ack`
    /// (branch 2), or holds the peer's `ack` in an envelope written since our last sync whose
    /// response arrived and stored our own `ack`. That second test is branch 1's inference without
    /// the first-sighting proxy: the peer wrote after our `ack` was stored, so it read it in the
    /// same step. A sync that brings no news, the same peer envelope as last time, neither counts
    /// nor resets.
    Wait,
}

impl LeaveRule {
    /// Days, beyond [`SETTLE_DAYS`], that leaving takes longer under this rule: `Wait` needs one
    /// more sync per side, and the sync order can put each side's extra sync on a day of its own.
    fn extra_settle_days(self) -> u32 {
        if self == LeaveRule::Wait { 2 } else { 0 }
    }
}

/// Seeded fault injection. The default injects nothing. Each fault
/// type draws from its own stream of the seed, so the population, directory and removals match a
/// run without faults, and one fault type's draws never shift another's. Sync order and nonces
/// share the main stream, so they diverge once a client misses a day.
#[derive(Debug, Clone, PartialEq)]
pub struct Faults {
    /// Per client, after each day it syncs: probability that it then misses 1 to
    /// [`SHORT_MISS_MAX_DAYS`] days, uniformly.
    pub skip: f64,
    /// Per client, after each day it syncs: probability that it then misses `outage_days` days.
    /// Drawn before `skip`.
    pub outage: f64,
    pub outage_days: u32,
    /// Days on which the store is flushed, each at a seeded second.
    pub flush_days: BTreeSet<u32>,
    /// Per `sync`: probability that it commits and its response is lost.
    pub lost: f64,
}

impl Default for Faults {
    fn default() -> Self {
        Self {
            skip: 0.0,
            outage: 0.0,
            outage_days: DEFAULT_OUTAGE_DAYS,
            flush_days: BTreeSet::new(),
            lost: 0.0,
        }
    }
}

impl Faults {
    pub fn any(&self) -> bool {
        self.skip > 0.0 || self.outage > 0.0 || !self.flush_days.is_empty() || self.lost > 0.0
    }
}

/// Everything a run depends on. Equal configurations give equal reports.
#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    pub seed: u64,
    pub shape: Shape,
    /// Probability that a mutual pair whose sides become ready at least two days apart is removed
    /// by the earlier side the day after its first deposit, before the peer can deposit.
    pub removal: f64,
    /// Simulated days, counted from the day L1 discovery starts.
    pub days: u32,
    pub leave_rule: LeaveRule,
    /// After a lost response, send one more `sync` in the same second, with another token and a
    /// new nonce. The clock counts whole seconds and a flush due in a second runs before its
    /// syncs, so no flush falls between a `sync` and its retry. The clients wait about 2 s first,
    /// against load balancer reordering, which this simulation does not model.
    pub retry: bool,
    pub faults: Faults,
}

impl Config {
    /// The run CI executes: small, but with every tier, unregistered contacts, one-sided interest,
    /// removals, and long enough for the 90-day cap to fire.
    pub fn ci() -> Self {
        Self {
            seed: 1,
            shape: Shape {
                users: 120,
                contacts: 8,
                mutual: 0.6,
                unregistered: 4,
                tier_weights: [1, 1, 1, 1],
            },
            removal: 0.2,
            days: 100,
            leave_rule: LeaveRule::FirstAck,
            retry: false,
            faults: Faults::default(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SimError {
    #[error(transparent)]
    Build(#[from] mcd_builder::BuildError),
    #[error(transparent)]
    L1(#[from] mcd_core::l1::Error),
    #[error(transparent)]
    L2(#[from] mcd_core::l2::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    Active,
    /// Matched and dropped, on this day.
    Left(u32),
    /// The user removed the contact and dropped, on this day.
    Removed(u32),
    /// Hit the unrequited cap and dropped.
    GaveUp,
}

/// One client's state for one resolved contact.
struct PairState {
    /// Ground truth, for the checks only. The protocol path never reads it.
    peer: usize,
    pair: Pair,
    /// The first day this client may `sync` at this index: the day after the L1 lookup, so the
    /// two never share a session (guide 05, rule 7).
    ready_day: u32,
    remove_on: Option<u32>,
    first_deposit: Option<u32>,
    /// The day this client first opened the peer's envelope.
    opened: Option<u32>,
    own_ack_stored: bool,
    seen_peer_ack: bool,
    highest_peer_day: Option<u32>,
    status: Status,
    /// Where the peer's state for this contact sits in its list, if it lists us back. Ground
    /// truth, read only to count the tokens a stranded side spends after its peer left.
    partner: Option<usize>,
    /// Bookkeeping for fault attribution. None of it feeds a protocol decision.
    last_write: Option<u64>,
    first_ack_write: Option<u64>,
    first_seen_ack: Option<u64>,
    left_at: Option<u64>,
    gave_up_at: Option<u64>,
    /// Which D4 branch let this side leave: 0 for the first sighting of the peer's `ack`, 1 for
    /// an empty peer side after it.
    left_by: usize,
    /// The peer side our last sync with a response returned, for [`LeaveRule::Wait`].
    last_peer: Option<Vec<Vec<u8>>>,
    /// Syncs so far that showed the peer read our `ack` or has gone, for [`LeaveRule::Wait`].
    evidence: u8,
    /// Every `sync` this side sent at this index, retries included.
    syncs: u64,
    /// Expiries of this side's record and lost responses to its syncs, with their time.
    faults: Vec<(u64, Cause)>,
    syncs_after_peer_left: u64,
    syncs_after_ack: u64,
}

/// Counters the run accumulates.
#[derive(Default)]
struct Tally {
    syncs: Vec<u64>,
    drops: Vec<u64>,
    day_syncs: u64,
    day_drops: u64,
    failed_opens: u64,
    skipped: u64,
    rejected_days: u64,
    rejected_requests: u64,
}

/// What one client's L1 discovery produced.
struct Discovery {
    elements: usize,
    days_to_cover: u32,
}

struct World {
    pop: Population,
    states: Vec<Vec<PairState>>,
    manifest_epoch: u64,
    manifest_hash: [u8; 32],
    removed: BTreeSet<(usize, usize)>,
    /// When the store was flushed.
    flushes: Vec<u64>,
    /// Per client: the first day it syncs again, the last day it missed, and the days missed.
    online_from: Vec<u32>,
    last_missed: Vec<Option<u32>>,
    missed: u64,
    lost: u64,
    retries: u64,
}

/// Runs one simulation.
pub fn run(cfg: &Config) -> Result<Report, SimError> {
    let mut rng = ChaCha20Rng::seed_from_u64(cfg.seed);
    let mut v = Violations::default();
    let pop = Population::generate(&cfg.shape, &mut rng);

    let (mut world, discoveries, l1) = discover(pop, &mut rng, &mut v)?;
    select_removals(&mut world, cfg.removal, &mut rng);
    // One stream per fault type, so enabling one never shifts another's draws.
    let stream = |n| {
        let mut r = ChaCha20Rng::seed_from_u64(cfg.seed);
        r.set_stream(n);
        r
    };
    let (mut miss_rng, mut lost_rng, mut flush_rng) = (stream(1), stream(2), stream(3));
    let flush_at: HashMap<u32, u64> = cfg
        .faults
        .flush_days
        .iter()
        .map(|&d| (d, below(&mut flush_rng, DAY_SECS as usize) as u64))
        .collect();

    let n = world.pop.users.len();
    world.online_from = vec![0; n];
    world.last_missed = vec![None; n];
    let mut rdv = Rendezvous::new();
    let mut t = Tally {
        syncs: vec![0; n],
        drops: vec![0; n],
        ..Tally::default()
    };
    let mut days = Vec::with_capacity(cfg.days as usize);
    for d in 0..cfg.days {
        // Each client syncs once a day at its own random second (guide 05, rule 8).
        let mut order: Vec<(u64, usize)> = (0..n)
            .map(|u| (below(&mut rng, DAY_SECS as usize) as u64, u))
            .collect();
        order.sort_unstable();
        let midnight = (START_DAY + u64::from(d)) * DAY_SECS;
        let mut flush = flush_at.get(&d).copied();
        for (offset, u) in order {
            if let Some(f) = flush.filter(|&f| f <= offset) {
                flush_store(&mut world, &mut rdv, midnight + f);
                flush = None;
            }
            if world.online_from[u] > d {
                world.missed += 1;
                world.last_missed[u] = Some(d);
                continue;
            }
            let step = Step {
                u,
                d,
                now: midnight + offset,
                rule: cfg.leave_rule,
                retry: cfg.retry,
                lost: cfg.faults.lost,
            };
            client_day(
                &mut world,
                step,
                &mut rdv,
                &mut rng,
                &mut lost_rng,
                &mut t,
                &mut v,
            )?;
            // Saturating, so an outage past the representable horizon keeps the client offline.
            world.online_from[u] = (d + 1).saturating_add(missed_days(&cfg.faults, &mut miss_rng));
        }
        if let Some(f) = flush {
            flush_store(&mut world, &mut rdv, midnight + f);
        }
        let end = (START_DAY + u64::from(d) + 1) * DAY_SECS;
        rdv.expire(end);
        let o = rdv.occupancy(end);
        days.push(DayStats {
            day: d,
            records: o.records,
            indexes: o.indexes,
            syncs: t.day_syncs,
            drops: t.day_drops,
        });
        t.day_syncs = 0;
        t.day_drops = 0;
    }

    let end = (START_DAY + u64::from(cfg.days)) * DAY_SECS;
    let mut report = check(&world, &rdv, end, (cfg.days, cfg.leave_rule), &mut v);
    report.users = n;
    report.l1 = l1;
    report.tiers = tier_stats(&world.pop, &discoveries);
    report.syncs_per_user = t.syncs;
    report.drops_per_user = t.drops;
    report.days = days;
    report.failed_opens = t.failed_opens;
    report.skipped_envelopes = t.skipped;
    report.rejected_days = t.rejected_days;
    report.rejected_requests = t.rejected_requests;
    report.faults.configured = cfg.faults.any();
    report.faults.missed_days = world.missed;
    report.faults.flushes = world.flushes.len();
    report.faults.lost_responses = world.lost;
    report.faults.retries = world.retries;
    report.violations = v;
    Ok(report)
}

fn flush_store(w: &mut World, rdv: &mut Rendezvous, now: u64) {
    rdv.flush();
    w.flushes.push(now);
}

/// How many days a client misses after a day it synced.
fn missed_days(f: &Faults, frng: &mut ChaCha20Rng) -> u32 {
    let outage = unit(frng) < f.outage;
    let skip = unit(frng) < f.skip;
    let short = 1 + below(frng, SHORT_MISS_MAX_DAYS as usize) as u32;
    if outage {
        f.outage_days
    } else if skip {
        short
    } else {
        0
    }
}

/// Records that `s`'s own record ran out its TTL before `now`, unless a flush took it first.
fn note_expiry(s: &mut PairState, now: u64, flushes: &[u64]) {
    if let Some(at) = expiry(s, now, flushes) {
        s.faults.push((at, Cause::Expiry));
    }
}

fn expiry(s: &PairState, now: u64, flushes: &[u64]) -> Option<u64> {
    let written = s.last_write?;
    let at = written + V1_TTL_SECS;
    let flushed = flushes.iter().any(|&f| f > written && f < at);
    (at <= now && !flushed).then_some(at)
}

/// Builds the directory with `mcd-builder`, then lets each client evaluate its own number and its
/// book in quota-sized daily chunks and resolve them through the `mcd-core` reader.
fn discover(
    pop: Population,
    rng: &mut ChaCha20Rng,
    v: &mut Violations,
) -> Result<(World, Vec<Discovery>, crate::report::L1Stats), SimError> {
    let mut oprf_seed = [0u8; 32];
    rng.fill_bytes(&mut oprf_seed);
    let mut sk = [0u8; 32];
    rng.fill_bytes(&mut sk);
    let signing_key = SigningKey::from_bytes(&sk);

    let table: Vec<mcd_builder::User> = pop
        .users
        .iter()
        .map(|u| mcd_builder::User {
            e164: u.e164.clone(),
            pubkey: u.entry.pubkey,
            generation: u.entry.generation,
        })
        .collect();
    let art = mcd_builder::build(
        &table,
        &oprf_seed,
        &signing_key,
        &mcd_builder::Config::new(1, [0u8; 32], 0),
        rng,
    )?;
    let manifest_epoch = art.manifest_body.epoch;
    let manifest_hash = art.manifest_body.body_hash()?;
    let dir = Directory::open(
        &art.manifest,
        &signing_key.verifying_key(),
        art.filter_partitions,
        art.key_table_partitions,
    )?;
    let server = oprf::epoch_server(&oprf_seed, art.manifest_body.key_epoch)?;

    let mut l1 = crate::report::L1Stats {
        log2_m: dir.log2_m(),
        ..Default::default()
    };
    let mut states: Vec<Vec<PairState>> = Vec::with_capacity(pop.users.len());
    let mut discoveries = Vec::with_capacity(pop.users.len());
    for (u, user) in pop.users.iter().enumerate() {
        let limit = user.tier.daily_limit();
        let mut mine = Vec::new();
        // The self-check goes first (architecture section 8.1).
        for (i, e164) in std::iter::once(&user.e164).chain(&user.book).enumerate() {
            let day = (i / limit) as u32;
            let lookup = dir.lookup(&oprf::evaluate(&server, e164)?);
            let truth = pop.user_of(e164);
            if i == 0 {
                if lookup != Lookup::Resolved(user.entry) {
                    v.push(format!(
                        "user {u}: self-check did not resolve its own record"
                    ));
                }
                continue;
            }
            match (lookup, truth) {
                (Lookup::Resolved(entry), Some(peer)) if entry == pop.users[peer].entry => {
                    l1.resolved += 1;
                    mine.push(pair_state(user, e164, entry, peer, day + 1)?);
                }
                (Lookup::NotMember, None) => l1.not_member += 1,
                (Lookup::Unresolvable, None) => l1.unresolvable += 1,
                _ => v.push(format!(
                    "user {u}: contact {i} resolved against the ground truth wrongly"
                )),
            }
        }
        let elements = user.book.len() + 1;
        discoveries.push(Discovery {
            elements,
            days_to_cover: elements.div_ceil(limit) as u32,
        });
        states.push(mine);
    }
    l1.elements = discoveries.iter().map(|d| d.elements as u64).sum();
    let at = index(&states);
    for (u, mine) in states.iter_mut().enumerate() {
        for s in mine {
            s.partner = at.get(&(s.peer, u)).copied();
        }
    }
    Ok((
        World {
            pop,
            states,
            manifest_epoch,
            manifest_hash,
            removed: BTreeSet::new(),
            flushes: Vec::new(),
            online_from: Vec::new(),
            last_missed: Vec::new(),
            missed: 0,
            lost: 0,
            retries: 0,
        },
        discoveries,
        l1,
    ))
}

fn pair_state(
    user: &User,
    e164: &str,
    entry: mcd_core::l1::key_table::Entry,
    peer: usize,
    ready_day: u32,
) -> Result<PairState, SimError> {
    let own = Party {
        e164: &user.e164,
        record: user.entry,
    };
    let other = Party {
        e164,
        record: entry,
    };
    Ok(PairState {
        peer,
        pair: derive::derive(&user.key, own, other)?,
        ready_day,
        remove_on: None,
        first_deposit: None,
        opened: None,
        own_ack_stored: false,
        seen_peer_ack: false,
        highest_peer_day: None,
        status: Status::Active,
        partner: None,
        last_write: None,
        first_ack_write: None,
        first_seen_ack: None,
        left_at: None,
        gave_up_at: None,
        left_by: 0,
        last_peer: None,
        evidence: 0,
        syncs: 0,
        faults: Vec::new(),
        syncs_after_peer_left: 0,
        syncs_after_ack: 0,
    })
}

/// Where `u`'s state for `peer` sits.
fn index(states: &[Vec<PairState>]) -> HashMap<(usize, usize), usize> {
    states
        .iter()
        .enumerate()
        .flat_map(|(u, s)| s.iter().enumerate().map(move |(k, p)| ((u, p.peer), k)))
        .collect()
}

/// Marks removals. Only pairs whose sides become ready two or more days apart qualify, so the
/// earlier side deposits once and removes the contact before the peer's first deposit.
fn select_removals(w: &mut World, rate: f64, rng: &mut ChaCha20Rng) {
    let at = index(&w.states);
    for u in 0..w.states.len() {
        for k in 0..w.states[u].len() {
            let peer = w.states[u][k].peer;
            let Some(&j) = at.get(&(peer, u)).filter(|_| u < peer) else {
                continue;
            };
            let (ru, rp) = (w.states[u][k].ready_day, w.states[peer][j].ready_day);
            if ru.abs_diff(rp) < 2 || unit(rng) >= rate {
                continue;
            }
            let s = if ru < rp {
                &mut w.states[u][k]
            } else {
                &mut w.states[peer][j]
            };
            s.remove_on = Some(s.ready_day + 1);
            w.removed.insert((u, peer));
        }
    }
}

/// One client's daily sync: who, which day, the exact second, the leave rule, whether it retries
/// a lost response, and the probability that a response is lost.
#[derive(Clone, Copy)]
struct Step {
    u: usize,
    d: u32,
    now: u64,
    rule: LeaveRule,
    retry: bool,
    lost: f64,
}

fn client_day(
    w: &mut World,
    Step {
        u,
        d,
        now,
        rule,
        retry,
        lost,
    }: Step,
    rdv: &mut Rendezvous,
    rng: &mut ChaCha20Rng,
    frng: &mut ChaCha20Rng,
    t: &mut Tally,
    v: &mut Violations,
) -> Result<(), SimError> {
    let World {
        pop,
        states,
        flushes,
        ..
    } = w;
    let user = &pop.users[u];
    for k in 0..states[u].len() {
        let peer_left = {
            let s = &states[u][k];
            s.partner
                .is_some_and(|j| matches!(states[s.peer][j].status, Status::Left(_)))
        };
        let s = &mut states[u][k];
        if s.status != Status::Active || s.ready_day > d {
            continue;
        }
        let side = s.pair.side as u8;
        let idx = s.pair.idx_hex();
        // A removal falls due on its day, or on the first day after it that the client is online.
        let removing = s.remove_on.is_some_and(|r| d >= r);
        if removing
            || s.first_deposit
                .is_some_and(|f| d >= f + UNREQUITED_CAP_DAYS)
        {
            if s.first_deposit.is_some() {
                request(rdv.drop_side(&idx, side), t);
                t.drops[u] += 1;
                t.day_drops += 1;
                note_expiry(s, now, flushes);
                s.last_write = None;
            }
            s.status = if removing {
                Status::Removed(d)
            } else {
                s.gave_up_at = Some(now);
                Status::GaveUp
            };
            continue;
        }

        let ack = s.opened.is_some();
        let ack_was_stored = s.own_ack_stored;
        let mut tries = 1 + u32::from(retry);
        let response = loop {
            let plaintext = Payload {
                day: epoch::day_of(now),
                field_tag: FIELD_CONNECTION,
                ack,
                manifest_epoch: w.manifest_epoch,
                manifest_hash: w.manifest_hash,
                value: user.connection.clone(),
            }
            .encode()?;
            let mut nonce = [0u8; NONCE_LEN];
            rng.fill_bytes(&mut nonce);
            let sealed = envelope::seal(&s.pair, nonce, &plaintext);
            let Some(peer_envelopes) = request(rdv.sync(now, &idx, side, &[&sealed]), t) else {
                break None;
            };
            t.syncs[u] += 1;
            t.day_syncs += 1;
            s.syncs += 1;
            // The client sent a deposit, so it counts the cap from here and drops on removal,
            // whether or not the response arrives.
            s.first_deposit.get_or_insert(d);
            note_expiry(s, now, flushes);
            s.last_write = Some(now);
            if ack {
                s.first_ack_write.get_or_insert(now);
            }
            s.syncs_after_peer_left += u64::from(peer_left);
            s.syncs_after_ack += u64::from(s.seen_peer_ack);
            if unit(frng) >= lost {
                break Some(peer_envelopes);
            }
            // The write committed and the token is spent, but the client learns nothing: not the
            // peer side, and not that its own `ack` is stored.
            s.faults.push((now, Cause::Lost));
            w.lost += 1;
            tries -= 1;
            if tries == 0 {
                break None;
            }
            // `--retry`: the same deposit again, under a new token and nonce.
            w.retries += 1;
        };
        let Some(peer_envelopes) = response else {
            continue;
        };
        let today = epoch::day_of(now);
        s.own_ack_stored = ack;
        // Whether the peer has written since our last sync with a response. Only `Wait` reads it.
        let fresh = s.last_peer.as_ref() != Some(&peer_envelopes);

        let mut leave = None;
        if peer_envelopes.is_empty() && s.seen_peer_ack && s.opened.is_some() {
            // An empty peer side is a reason to leave only after the peer's ack (rule 3).
            leave = Some(1);
        }
        for e in &peer_envelopes {
            match envelope::open(&s.pair, e) {
                Opened::Payload(p) => {
                    if epoch::check_day(p.day, today, s.highest_peer_day) != DayCheck::Accepted {
                        t.rejected_days += 1;
                        continue;
                    }
                    s.highest_peer_day = Some(p.day);
                    s.opened.get_or_insert(d);
                    if p.value != pop.users[s.peer].connection {
                        v.push(format!(
                            "user {u}: opened connection material of the wrong peer"
                        ));
                    }
                    if (p.manifest_epoch, p.manifest_hash) != (w.manifest_epoch, w.manifest_hash) {
                        v.push(format!("user {u}: directory view differs from the peer's"));
                    }
                    if p.ack {
                        // Branch 1 holds only on the sync that *first* shows the peer's ack: the
                        // previous sync saw no ack, so the peer wrote this one after our ack was
                        // stored, and read it in the same step. On a later sync that inference
                        // is gone, and leaving then strands a peer that has not read our ack.
                        // `Wait` asks for the inference itself: an envelope written since our
                        // last sync, which stored our ack.
                        let first = match rule {
                            LeaveRule::FirstAck => !s.seen_peer_ack,
                            LeaveRule::AnyAck => true,
                            LeaveRule::Wait => fresh,
                        };
                        if ack_was_stored && first {
                            leave = Some(0);
                        }
                        if !s.seen_peer_ack {
                            s.first_seen_ack = Some(now);
                        }
                        s.seen_peer_ack = true;
                    }
                }
                Opened::Skipped => t.skipped += 1,
                Opened::FailedToOpen => t.failed_opens += 1,
            }
        }
        if rule == LeaveRule::Wait {
            s.evidence += u8::from(leave.is_some());
            if s.evidence < WAIT_EVIDENCE {
                leave = None;
            }
        }
        s.last_peer = Some(peer_envelopes);
        if let Some(branch) = leave {
            request(rdv.drop_side(&idx, side), t);
            t.drops[u] += 1;
            t.day_drops += 1;
            s.status = Status::Left(d);
            s.left_at = Some(now);
            s.left_by = branch;
            s.last_write = None;
        }
    }
    Ok(())
}

/// A rejected request is a bug in the sim's client, never an expected outcome: count it.
fn request<T>(r: Result<T, crate::rendezvous::Rejected>, t: &mut Tally) -> Option<T> {
    r.map_err(|_| t.rejected_requests += 1).ok()
}

/// Checks the protocol properties and fills the pair counts of the report.
fn check(
    w: &World,
    rdv: &Rendezvous,
    end: u64,
    (days, rule): (u32, LeaveRule),
    v: &mut Violations,
) -> Report {
    let settle = SETTLE_DAYS + rule.extra_settle_days();
    let mut r = Report::default();
    let at = index(&w.states);
    for (u, mine) in w.states.iter().enumerate() {
        for s in mine {
            r.faults.expiries += expiries(s, end, &w.flushes);
            let mutual = w.pop.mutual(u, s.peer);
            if !mutual {
                r.one_sided += 1;
                if s.opened.is_some() {
                    v.push(format!("user {u}: a one-sided contact matched"));
                }
                if s.status == Status::GaveUp {
                    r.gave_up += 1;
                }
                if rdv.holds(end, &s.pair.idx, s.pair.side as u8) {
                    r.unrequited_in_store += 1;
                }
                continue;
            }
            if u > s.peer {
                continue;
            }
            let Some(o) = at.get(&(s.peer, u)).map(|&j| &w.states[s.peer][j]) else {
                v.push(format!(
                    "user {u}: mutual contact has no state on the other side"
                ));
                continue;
            };
            r.mutual_pairs += 1;
            let held = [0u8, 1].map(|side| rdv.holds(end, &s.pair.idx, side));
            if w.removed.contains(&(u, s.peer)) {
                let (remover, other, remover_user) = if s.remove_on.is_some() {
                    (s, o, u)
                } else {
                    (o, s, s.peer)
                };
                let removed_on = match remover.status {
                    Status::Removed(day) => day,
                    // The run ended before the scheduled removal, or the remover was offline from
                    // that day on.
                    _ if remover.remove_on.is_some_and(|day| day >= days)
                        || w.online_from[remover_user] >= days =>
                    {
                        r.pending_pairs += 1;
                        continue;
                    }
                    _ => {
                        v.push(format!(
                            "users {u} and {}: remover still in the store",
                            s.peer
                        ));
                        continue;
                    }
                };
                r.removed_pairs += 1;
                // A remover kept offline past the peer's first deposit removes too late to hide
                // its envelope, so only the remover must never open.
                let late = other.first_deposit.is_some_and(|f| f <= removed_on);
                if remover.opened.is_some() || (other.opened.is_some() && !late) {
                    v.push(format!("users {u} and {}: removed pair matched", s.peer));
                }
                if held[remover.pair.side as usize] {
                    v.push(format!(
                        "users {u} and {}: remover still in the store",
                        s.peer
                    ));
                }
                continue;
            }
            let users = [u, s.peer];
            let second_ready = s.ready_day.max(o.ready_day);
            match (s.status, o.status, s.opened, o.opened) {
                _ if second_ready + settle >= days => r.pending_pairs += 1,
                (Status::Left(a), Status::Left(b), Some(_), Some(_)) if held == [false; 2] => {
                    r.matched_pairs += 1;
                    r.days_to_leave.push(a.max(b) - second_ready);
                    r.match_tokens += s.syncs + o.syncs;
                }
                // The peer read the leaver's ack, so its next sync leaves by the second branch. It
                // has had none only if it was offline from then until the cap or the end.
                (Status::Left(_), _, Some(_), Some(_)) if o.seen_peer_ack => {
                    r.matched_pairs += 1;
                    offline_since_ack(w, [u, s.peer], o, rdv, (end, days), v);
                }
                (_, Status::Left(_), Some(_), Some(_)) if s.seen_peer_ack => {
                    r.matched_pairs += 1;
                    offline_since_ack(w, [s.peer, u], s, rdv, (end, days), v);
                }
                // Leaving is final, so a pair with one side gone is judged however late it is.
                (Status::Left(_), _, Some(_), Some(_)) if !gave_up_first(o, s) => {
                    r.matched_pairs += 1;
                    stranded(w, users, [s, o], rdv, end, days, &mut r.faults, v);
                }
                (_, Status::Left(_), Some(_), Some(_)) if !gave_up_first(s, o) => {
                    r.matched_pairs += 1;
                    stranded(w, [s.peer, u], [o, s], rdv, end, days, &mut r.faults, v);
                }
                // So is each side having seen the other's ack without leaving, except under `Wait`,
                // where that is a step on the way out: a pair that stops there falls through to
                // the checks below.
                (_, _, Some(_), Some(_))
                    if s.seen_peer_ack && o.seen_peer_ack && rule != LeaveRule::Wait =>
                {
                    r.matched_pairs += 1;
                    stuck(w, users, [s, o], end, &mut r.faults, v);
                }
                _ if settle_from(w, users, [s, o], end) + settle >= days => r.pending_pairs += 1,
                // A side reached the 90-day cap before the introduction completed, and dropped.
                // Without faults only sides ready about 90 days apart get there. With them, a
                // record must have expired or a response been lost: a flush costs a day, not 90,
                // but losses can repeat for as long as the rate allows.
                _ if [s, o].iter().any(|x| x.status == Status::GaveUp)
                    && (s.ready_day.abs_diff(o.ready_day) + SETTLE_DAYS >= UNREQUITED_CAP_DAYS
                        || pair_faults(w, end, [s, o])
                            .iter()
                            .any(|&(_, c)| c != Cause::Flush)) =>
                {
                    r.capped_pairs += 1;
                }
                (_, _, Some(_), Some(_)) => {
                    r.matched_pairs += 1;
                    v.push(format!(
                        "users {u} and {}: matched but did not leave",
                        s.peer
                    ));
                }
                // The earlier side hit the unrequited cap before the later side could deposit.
                // Open question 4 retries on the monthly re-check, which the sim does not model.
                _ if s.ready_day.abs_diff(o.ready_day) >= UNREQUITED_CAP_DAYS => {
                    r.capped_pairs += 1;
                }
                _ => v.push(format!(
                    "users {u} and {}: mutual pair did not match",
                    s.peer
                )),
            }
        }
    }
    r.days_to_leave.sort_unstable();
    r
}

/// Expiries of `s`'s record: those seen at a later write or drop, and one still running out at
/// the end of the run.
fn expiries(s: &PairState, end: u64, flushes: &[u64]) -> u64 {
    let seen = s.faults.iter().filter(|(_, c)| *c == Cause::Expiry).count() as u64;
    seen + u64::from(expiry(s, end, flushes).is_some())
}

/// Every fault at either side of a pair, and every flush, with its time.
fn pair_faults(w: &World, end: u64, sides: [&PairState; 2]) -> Vec<(u64, Cause)> {
    let mut all: Vec<(u64, Cause)> = sides
        .iter()
        .flat_map(|s| {
            s.faults
                .iter()
                .copied()
                .chain(expiry(s, end, &w.flushes).map(|t| (t, Cause::Expiry)))
        })
        .chain(w.flushes.iter().map(|&t| (t, Cause::Flush)))
        .collect();
    all.sort_unstable();
    all
}

/// The day from which a pair has had three undisturbed cadences to settle: the later side's first
/// possible deposit, or the day after the last fault that touched it.
fn settle_from(w: &World, users: [usize; 2], sides: [&PairState; 2], end: u64) -> u32 {
    let ready = sides[0].ready_day.max(sides[1].ready_day);
    let day = |t: u64| (t / DAY_SECS - START_DAY) as u32;
    let faults = pair_faults(w, end, sides).into_iter().map(|(t, _)| day(t));
    let missed = users.iter().filter_map(|&u| w.last_missed[u]);
    faults.chain(missed).map(|d| d + 1).fold(ready, u32::max)
}

/// A side that saw its peer's `ack` and still has not left must have been offline ever since: it
/// either dropped at the cap on its return, or is still away at the end.
fn offline_since_ack(
    w: &World,
    [lu, su]: [usize; 2],
    peer: &PairState,
    rdv: &Rendezvous,
    (end, days): (u64, u32),
    v: &mut Violations,
) {
    let dropped =
        peer.status == Status::GaveUp && !rdv.holds(end, &peer.pair.idx, peer.pair.side as u8);
    let away = peer.status == Status::Active && w.online_from[su] >= days;
    if !(dropped || away) {
        v.push(format!("users {lu} and {su}: matched but did not leave"));
    }
}

/// Whether `a` gave up at the cap before `b` left. `b` then read an empty side after `a`'s `ack`
/// and left by D4's second branch: the cap cut the introduction short, not a broken inference.
fn gave_up_first(a: &PairState, b: &PairState) -> bool {
    a.gave_up_at.zip(b.left_at).is_some_and(|(g, l)| g < l)
}

/// The latest fault in `[from, to]`, the cause a pair is charged with.
fn cause_in(faults: &[(u64, Cause)], from: u64, to: u64) -> Option<Cause> {
    faults
        .iter()
        .rev()
        .find(|(t, _)| (from..=to).contains(t))
        .map(|&(_, c)| c)
}

/// When a side started acknowledging: its first `ack` write or first sighting of the peer's.
fn ack_start(s: &PairState) -> u64 {
    match (s.first_ack_write, s.first_seen_ack) {
        (Some(a), Some(b)) => a.min(b),
        (a, b) => a.or(b).unwrap_or(0),
    }
}

/// One side left and the other did not. That is sound only if a fault broke the inference behind
/// the leave, between the leaver's first `ack` and its `drop`. The stranded side must still hold
/// the leaver's envelope, and drop at the 90-day cap.
#[allow(clippy::too_many_arguments)]
fn stranded(
    w: &World,
    [lu, su]: [usize; 2],
    [leaver, peer]: [&PairState; 2],
    rdv: &Rendezvous,
    end: u64,
    days: u32,
    f: &mut FaultStats,
    v: &mut Violations,
) {
    let faults = pair_faults(w, end, [leaver, peer]);
    let left_at = leaver.left_at.unwrap_or(end);
    let Some(cause) = cause_in(&faults, ack_start(leaver), left_at) else {
        v.push(format!("users {lu} and {su}: matched but did not leave"));
        return;
    };
    let i = cause as usize;
    f.stranded[i].pairs += 1;
    f.stranded[i].tokens += peer.syncs_after_peer_left;
    f.stranded_by_branch[leaver.left_by] += 1;
    match peer.status {
        Status::GaveUp if !rdv.holds(end, &peer.pair.idx, peer.pair.side as u8) => {
            f.stranded_gave_up += 1;
        }
        Status::Active
            if peer
                .first_deposit
                .is_some_and(|d| d + UNREQUITED_CAP_DAYS >= days)
                || w.online_from[su] >= days =>
        {
            f.stranded_asserting += 1;
        }
        _ => v.push(format!(
            "users {lu} and {su}: stranded side did not drop at the cap"
        )),
    }
}

/// Both sides opened and neither left: each saw the other's `ack` on a sync it could not leave
/// on. That too needs a fault, between the first `ack` and the later first sighting.
fn stuck(
    w: &World,
    [a, b]: [usize; 2],
    sides: [&PairState; 2],
    end: u64,
    f: &mut FaultStats,
    v: &mut Violations,
) {
    let faults = pair_faults(w, end, sides);
    let from = ack_start(sides[0]).min(ack_start(sides[1]));
    let to = match (sides[0].first_seen_ack, sides[1].first_seen_ack) {
        (Some(x), Some(y)) => x.max(y),
        _ => u64::MAX,
    };
    let Some(cause) = cause_in(&faults, from, to) else {
        v.push(format!("users {a} and {b}: matched but did not leave"));
        return;
    };
    let i = cause as usize;
    f.stuck[i].pairs += 1;
    f.stuck[i].tokens += sides[0].syncs_after_ack + sides[1].syncs_after_ack;
}

fn tier_stats(pop: &Population, discoveries: &[Discovery]) -> Vec<TierStats> {
    Tier::ALL
        .iter()
        .map(|&tier| {
            let ds: Vec<&Discovery> = pop
                .users
                .iter()
                .zip(discoveries)
                .filter(|(u, _)| u.tier == tier)
                .map(|(_, d)| d)
                .collect();
            let n = ds.len().max(1) as f64;
            TierStats {
                tier,
                users: ds.len(),
                mean_elements: ds.iter().map(|d| d.elements as f64).sum::<f64>() / n,
                max_elements: ds.iter().map(|d| d.elements).max().unwrap_or(0),
                mean_days: ds.iter().map(|d| f64::from(d.days_to_cover)).sum::<f64>() / n,
                max_days: ds.iter().map(|d| d.days_to_cover).max().unwrap_or(0),
            }
        })
        .collect()
}
