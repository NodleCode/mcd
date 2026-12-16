import Foundation

/// The current enrollment record, in a form that can be stored.
struct StoredRecord: Codable, Sendable, Equatable {
    var kind: UInt8
    var generation: UInt32
    var prev: [UInt8]
    var discoveryKey: [UInt8]
    var enrollKey: [UInt8]
    var signature: [UInt8]

    init(_ r: Enrollment.Record) {
        kind = r.link.kind.rawValue
        generation = r.link.generation
        prev = r.link.prev
        discoveryKey = r.link.discoveryKey
        enrollKey = r.link.enrollKey
        signature = r.signature
    }
}

/// A `drop` still owed at an index this device no longer derives. Holds an `idx`: never printed.
struct PendingDrop: Codable, Sendable, Equatable, CustomStringConvertible {
    let idx: [UInt8]
    let side: UInt8
    /// After this, the rendezvous's 7-day TTL has removed the record anyway.
    let until: Date
    var description: String { "PendingDrop(..)" }
}

/// One canonical number from the address book. Holds a key and, once introduced, the peer's
/// card: device-only, never printed.
struct NumberState: Codable, Sendable, Equatable, CustomStringConvertible {
    enum Lookup: String, Codable, Sendable {
        case pending, notMember, unresolvable, resolved
    }

    /// Random, kept for the number's life here, never derived from it.
    var matchID: String
    var lookup: Lookup = .pending
    var publicKey: [UInt8]?
    var generation: UInt32?
    /// The manifest epoch of the last lookup: every new manifest is looked up again from the cached
    /// output, so registrations and peer rotations are noticed.
    var lookedUpEpoch: UInt64?
    var introduction: Introduction?
    /// The session whose lookups produced the current key. Never stepped in it (rule 7).
    var createdSession: UUID?
    /// The first moment its introduction may `sync`: one to two days after the lookup. Kept whatever
    /// the timing, so a client that later runs without `TestTiming` still waits.
    var dueAt: Date?
    #if DEBUG
    /// When the lookup produced the current key, for `TestTiming.firstSyncDelay`.
    var lookedUpAt: Date?
    #endif
    /// The UTC day of the last introduction step that could `sync`: one step a day at most.
    var lastStepDay: UInt32?
    #if DEBUG
    /// When that step ran, for `TestTiming`'s per-interval limit.
    var lastStepAt: Date?
    #endif
    /// The user cancelled its introduction. Excluded from automatic introductions.
    var excluded = false
    /// In the latest address-book read.
    var inBook = true
    /// The peer's value opened but is not a contact card: counted as a failed open.
    var cardInvalid = false

    var description: String { "NumberState(\(lookup.rawValue), ..)" }
}

/// Everything an `MCDClient` persists except the seed, sessions and tokens. Device-only and never
/// backed up, as architecture "Key loss and multi-device" requires of introduction state.
struct ClientState: Codable, Sendable, Equatable, CustomStringConvertible {
    var version = 1
    var ownE164: String?
    var keyIndex: UInt32 = 0
    var record: StoredRecord?
    var enrolledAt: Date?
    /// A root was refused because another install enrolled the number: waiting for the user.
    var rerootPending = false
    var plan: EvaluationPlan?
    /// OPRF outputs under `outputsKeyEpoch`. They die with the key (architecture section 8.1).
    var outputs: [String: [UInt8]] = [:]
    var outputsKeyEpoch: UInt32?
    /// The newest verified manifest, kept to chain the next one.
    var manifest: [UInt8]?
    /// Body hashes of recent manifests by epoch, for directory-view comparison. Bounded.
    var manifestHashes: [UInt64: [UInt8]] = [:]
    /// By canonical number.
    var numbers: [String: NumberState] = [:]
    /// The app's contact ids holding each canonical number, from the latest read.
    var contactIDs: [String: [String]] = [:]
    var pendingDrops: [PendingDrop] = []
    /// Counts not yet reported (decision D6: none at launch, so they accumulate, capped).
    var signals = FleetSignals()
    var phoneMetadataMismatch = false
    /// Set once the own record matched in a published directory.
    var ownRecordSeen = false
    var pause: PauseReason?
    var attention: [ActionRequired] = []
    var lastRoundDay: UInt32?
    var nextRoundAt: Date?
    var nextReportAt: Date?

    var description: String { "ClientState(..)" }

    static let maxManifestHashes = 32
    static let signalCap = 100_000

    mutating func keepManifestHash(epoch: UInt64, hash: [UInt8]) {
        manifestHashes[epoch] = hash
        while manifestHashes.count > Self.maxManifestHashes, let oldest = manifestHashes.keys.min() {
            manifestHashes[oldest] = nil
        }
    }

    mutating func flag(_ a: ActionRequired) {
        if !attention.contains(a) { attention.append(a) }
    }

    mutating func clear(_ a: ActionRequired) { attention.removeAll { $0 == a } }

    mutating func count(failedOpens: Int = 0, viewMismatches: Int = 0, unresolvable: Int = 0) {
        signals.failedOpens = min(Self.signalCap, signals.failedOpens + failedOpens)
        signals.viewMismatches = min(Self.signalCap, signals.viewMismatches + viewMismatches)
        signals.unresolvable = min(Self.signalCap, signals.unresolvable + unresolvable)
    }
}
