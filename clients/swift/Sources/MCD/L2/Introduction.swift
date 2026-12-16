import Foundation

/// The device-side state of one pair at one generation pair (one `idx`): what this side has seen,
/// so match then leave (architecture section 5.2) can decide when to `drop`. The app persists it
/// on the device only, never in a cloud backup (architecture section 5.4). It holds the peer's
/// connection material, so it is never printed.
public struct Introduction: Codable, Sendable, Equatable, CustomStringConvertible {
    /// The UTC day of this side's first deposit, for the 90-day unrequited cap.
    public internal(set) var firstDay: UInt32?
    /// The newest payload opened from the peer and accepted by the epoch checks.
    public internal(set) var peer: Payload?
    /// Whether any accepted peer envelope carried `ack`.
    public internal(set) var sawPeerAck = false
    /// Whether a `sync` carrying this side's `ack` got its response, so the `ack` is known stored.
    public internal(set) var ownAckStored = false
    /// Set once this side has decided to leave. A `drop` that did not complete is retried.
    public internal(set) var leaving = false
    public internal(set) var left = false
    /// Envelopes released here that completed no introduction, not yet handed to a
    /// `FailedOpenReporter`: a failure to open, a field tag this version does not use, or a
    /// rejected day. Counted, never shown (docs/02 section 7).
    public internal(set) var failedOpens = 0
    /// The peer's `(manifest_epoch, manifest_hash)` claims not yet compared (docs/02 section 6),
    /// kept after the pair leaves until `resolveViews` settles them.
    public internal(set) var peerViews: [UInt64: [UInt8]] = [:]

    /// At most this many unresolved claims are kept, the oldest epochs dropped first, so a peer
    /// cannot grow this state without bound.
    static let maxPeerViews = 16

    public init() {}

    public var description: String { "Introduction(..)" }

    /// The connection material, once the peer's envelope has been opened.
    public var peerValue: [UInt8]? { peer?.value }

    /// Days after the first deposit when a pair that has not left stops asserting (open question
    /// 4): one that never saw the peer, never saw its `ack`, or is stuck after a lost response.
    public static let unrequitedCapDays: UInt32 = 90
}

/// docs/02 section 6: how the peer's last-seen manifest compares with this side's view. A mismatch
/// is an unverified signal to count and report, never proof of a fork, and never changes the
/// outcome of opening the envelope.
public enum ViewCheck: Sendable, Equatable {
    case match
    case mismatch
    /// The peer is ahead: compare once this side verifies the manifest of `epoch`.
    case pending(epoch: UInt64)
    /// The peer is behind and no hash was kept for its epoch.
    case nothingToCompare
}

extension Introduction {
    /// Settles every peer claim that can be compared now and returns its result, keeping the ones
    /// whose epoch is still ahead of this side. `newestEpoch` is the newest manifest this side
    /// verified, and `keptHash` returns the body hash it kept for an epoch, if any. The caller
    /// persists the state afterwards.
    public mutating func resolveViews(newestEpoch: UInt64, keptHash: (UInt64) -> [UInt8]?) -> [UInt64: ViewCheck] {
        var results = [UInt64: ViewCheck]()
        for (epoch, hash) in peerViews {
            if epoch > newestEpoch {
                results[epoch] = .pending(epoch: epoch)
                continue
            }
            if let kept = keptHash(epoch) {
                results[epoch] = Bytes.equal(kept, hash) ? .match : .mismatch
            } else {
                results[epoch] = .nothingToCompare
            }
            peerViews[epoch] = nil
        }
        return results
    }

    /// Hands `reporter` the failed opens counted across `states` since the last report, then clears
    /// them. Nothing is cleared if `reporter` throws. The caller persists `states` afterwards.
    public static func reportFailedOpens(_ states: inout [Introduction], to reporter: FailedOpenReporter) async throws {
        let count = states.reduce(0) { $0 + $1.failedOpens }
        guard count > 0 else { return }
        try await reporter.report(count: count)
        for i in states.indices { states[i].failedOpens = 0 }
    }

    mutating func record(view p: Payload) {
        peerViews[p.manifestEpoch] = p.manifestHash
        while peerViews.count > Self.maxPeerViews, let oldest = peerViews.keys.min() { peerViews[oldest] = nil }
    }
}

/// How this device's failed-open count reaches the operator. The channel is a product decision still
/// open (architecture section 5.4), so the app supplies it. A report must carry no account, device
/// or installation identifier and no running total, or the count becomes one.
public protocol FailedOpenReporter: Sendable {
    /// `count` failed opens on this device since the last report, summed over its introductions.
    func report(count: Int) async throws
}

/// What one round did.
public enum RoundOutcome: Sendable, Equatable {
    /// Synced, and the pair stays: no peer yet, or not yet allowed to leave.
    case stay
    /// Left through the first branch: own `ack` stored before the first sighting of the peer's.
    case leftAfterFirstAck
    /// Left through the second branch: the peer side empty after the peer's `ack` was seen.
    case leftAfterPeerLeft
    /// 90 days without the peer's `ack`: dropped, and the pair stops asserting.
    case capped
    /// The pair has already left. Nothing was sent.
    case alreadyLeft
    /// Both the `sync` and its one retry lost their responses. Nothing changed.
    case lostResponse
}

/// Runs match then leave for one pair: seal, `sync` with a fresh token, open what comes back, and
/// `drop` when a leave rule allows. One index per call, never batched.
public struct IntroductionRunner: Sendable {
    let rendezvous: RendezvousClient
    let tokens: PrivacyPassTokenProvider
    let waitBeforeRetry: @Sendable () async throws -> Void

    /// The wait before retrying a lost `sync`, plus a uniform jitter of up to
    /// `retryJitterMilliseconds`. The slowest delivery measured through the load balancer was
    /// 970 ms, so the lost write almost always lands first (architecture section 5.2).
    public static let retryWaitMilliseconds: Int64 = 2_000
    public static let retryJitterMilliseconds: Int64 = 500

    /// `waitBeforeRetry` runs before the one retry of a lost `sync`. Tests pass one that does not
    /// sleep.
    public init(rendezvous: RendezvousClient, tokens: PrivacyPassTokenProvider,
                waitBeforeRetry: @escaping @Sendable () async throws -> Void = IntroductionRunner.sleepBeforeRetry) {
        self.rendezvous = rendezvous
        self.tokens = tokens
        self.waitBeforeRetry = waitBeforeRetry
    }

    /// Sleeps `retryWaitMilliseconds` plus a random jitter. Throws if the task is cancelled.
    public static func sleepBeforeRetry() async throws {
        let ms = retryWaitMilliseconds + Int64.random(in: 0...retryJitterMilliseconds)
        try await Task.sleep(nanoseconds: UInt64(ms) * 1_000_000)
    }

    /// What this side deposits: its connection material and the newest verified manifest. Only
    /// `Directory.deposit(value:)` makes one, after the self-record check matched for that manifest
    /// (architecture section 4.4, tier 2), and the next check on that directory revokes it.
    public struct Deposit: Sendable {
        public let value: [UInt8]
        public let manifestEpoch: UInt64
        public let manifestHash: [UInt8]
        let grant: SelfCheckGrant

        init(value: [UInt8], manifestEpoch: UInt64, manifestHash: [UInt8], grant: SelfCheckGrant) {
            self.value = value
            self.manifestEpoch = manifestEpoch
            self.manifestHash = manifestHash
            self.grant = grant
        }

        /// Whether no later self-record check on its directory has revoked this deposit.
        public var isValid: Bool { grant.isValid }

        /// Whether this deposit is for exactly `manifest`, body hash included, not only its epoch.
        public func isFor(_ manifest: Manifest) -> Bool {
            manifestEpoch == manifest.epoch && Bytes.equal(manifestHash, manifest.bodyHash)
        }
    }

    /// Saves the state on the device and returns once it is durable. A round calls it after
    /// processing a `sync` answer and before any `drop`, so a crash after a committed `drop` can
    /// never restore a state that has lost the peer's connection material or resumes syncing.
    public typealias Persist = @Sendable (Introduction) async throws -> Void

    /// One round. The caller persists `state` after it returns, whatever the outcome, and
    /// `persist` covers the moment before a `drop`. Without a `deposit` only the token-free work
    /// runs, a pending `drop` or the 90-day cap's, so a manifest whose self-record check failed
    /// still lets the pair leave. A round that would `sync` without a deposit, or with one a later
    /// check revoked, throws `Directory.Failure.selfCheckRequired`.
    public func round(_ state: inout Introduction, keys: PairKeys, deposit: Deposit?, today: UInt32,
                      persist: Persist) async throws -> RoundOutcome {
        if state.left { return .alreadyLeft }
        if state.leaving {
            try await rendezvous.drop(idx: keys.idx, side: keys.side)
            state.left = true
            return .alreadyLeft
        }
        if let first = state.firstDay, today >= first &+ Introduction.unrequitedCapDays {
            return try await leave(&state, keys: keys, as: .capped, persist: persist)
        }
        guard let deposit, deposit.isValid else { throw Directory.Failure.selfCheckRequired }

        // Write before read: the `ack` this sync carries is stored when its response arrives.
        let ack = state.peer != nil
        let ackStoredBefore = state.ownAckStored
        let released: [[UInt8]]
        do {
            released = try await sync(&state, keys: keys, deposit: deposit, ack: ack, today: today)
        } catch RendezvousError.lostResponse {
            // Retry once, with a fresh envelope and token: its answer confirms whether the `ack`
            // is stored (architecture section 5.2). The wait first lets the lost write land, since
            // two requests close together often arrive out of order.
            try await waitBeforeRetry()
            do {
                released = try await sync(&state, keys: keys, deposit: deposit, ack: ack, today: today)
            } catch RendezvousError.lostResponse {
                return .lostResponse
            }
        }
        if ack { state.ownAckStored = true }

        guard !released.isEmpty else {
            // An empty side is a reason to leave only after the peer's `ack` was seen: the peer
            // acked, so it holds this side's envelope, and has left.
            if state.sawPeerAck, state.peer != nil {
                return try await leave(&state, keys: keys, as: .leftAfterPeerLeft, persist: persist)
            }
            return .stay
        }

        let sawAckBefore = state.sawPeerAck
        for envelope in released {
            switch Envelope.open(envelope, keys: keys) {
            // No suite uses another field tag yet, so a peer that sends one is probing.
            case .failsToOpen, .skippedUnknownFieldTag:
                state.failedOpens += 1
            case let .payload(p):
                guard Epoch.judge(day: p.day, today: today, highestAccepted: state.peer?.day) == .accepted else {
                    state.failedOpens += 1
                    continue
                }
                state.peer = p
                state.record(view: p)
                if p.ack { state.sawPeerAck = true }
            }
        }
        // Only the first sighting of the peer's `ack` supports the first branch: the peer wrote
        // that envelope after this side's `ack` was stored, and was handed it in the same step.
        if !sawAckBefore, state.sawPeerAck, ackStoredBefore {
            return try await leave(&state, keys: keys, as: .leftAfterFirstAck, persist: persist)
        }
        return .stay
    }

    /// Leaves now, at any stage: a deliberate stop such as a deletion (architecture section 5.2).
    /// The decision is persisted before the `drop`, so a failed `drop` is retried by the next
    /// `round` rather than followed by another `sync`. Needs no token.
    public func withdraw(_ state: inout Introduction, keys: PairKeys, persist: Persist) async throws {
        guard !state.left else { return }
        _ = try await leave(&state, keys: keys, as: .alreadyLeft, persist: persist)
    }

    private func sync(_ state: inout Introduction, keys: PairKeys, deposit: Deposit, ack: Bool,
                      today: UInt32) async throws -> [[UInt8]] {
        let payload = Payload(day: today, ack: ack, manifestEpoch: deposit.manifestEpoch,
                              manifestHash: deposit.manifestHash, value: deposit.value)
        let envelope = try Envelope.seal(payload, keys: keys)
        let token = try await tokens.token()
        // The cap counts from the first deposit sent, answered or not: a write whose response is
        // lost may still have committed.
        if state.firstDay == nil { state.firstDay = today }
        return try await rendezvous.sync(idx: keys.idx, side: keys.side, envelope: envelope, token: token)
    }

    private func leave(_ state: inout Introduction, keys: PairKeys, as outcome: RoundOutcome,
                       persist: Persist) async throws -> RoundOutcome {
        state.leaving = true
        try await persist(state)
        try await rendezvous.drop(idx: keys.idx, side: keys.side)
        state.left = true
        return outcome
    }
}
