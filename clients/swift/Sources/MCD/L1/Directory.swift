import Foundation

/// What one matching `Directory.checkSelf` authorizes, until the next check on that directory.
/// A reference, so the deposits already handed out see the revocation.
final class SelfCheckGrant: @unchecked Sendable {
    private let lock = NSLock()
    private var revoked = false

    var isValid: Bool { lock.withLock { !revoked } }

    func revoke() { lock.withLock { revoked = true } }
}

/// The outcome of looking one OPRF output up in a directory (docs/03 sections 2 and 3).
public enum Lookup: Sendable, Equatable {
    case notMember
    /// The filter says member and no record opens: architecture section 4.4's integrity signal.
    case unresolvable
    case resolved(Entry)
}

/// The self-record check (architecture section 4.4, tier 2): what one manifest's key table publishes
/// for the device's own number, against the key and generation the device enrolled. Until key
/// transparency exists it is the only way a client detects a substituted key.
public enum SelfCheck: Sendable, Equatable {
    /// The record carries the device's own key and generation. Lookups are open for this manifest.
    case match
    /// The own number is not in the filter, or no record opens. Expected in builds made before the
    /// enrollment reached the directory. Later, it means the record was removed.
    case missing
    /// The record carries a generation below the device's. Expected in builds made before a rotation
    /// reached the directory. Later, it means the directory publishes a retired key.
    case staleGeneration
    /// The record carries another key at the device's generation or later: the key was substituted.
    case substituted
}

/// A verified manifest with the partitions a lookup needs. Partitions are checked against the
/// manifest's hashes when added, so a lookup reads only authenticated bytes.
public struct Directory: Sendable {
    public let manifest: Manifest
    private var filter: [Int: [UInt8]] = [:]
    private var keyTable: [Int: [UInt8]] = [:]
    /// Set only while the last `checkSelf` matched. Every deposit handed out holds it.
    private var grant: SelfCheckGrant?

    public enum Artifact: Sendable, Hashable { case filter, keyTable }

    public enum Failure: Error, Equatable, Sendable {
        case partitionHashMismatch
        case partitionOutOfRange
        case missingPartition(Artifact, Int)
        /// `lookup` or `deposit`, or a round that must deposit without a `Deposit`, before
        /// `checkSelf` returned `.match` for this manifest.
        case selfCheckRequired
    }

    public init(manifest: Manifest) {
        self.manifest = manifest
    }

    func block(_ a: Artifact) -> Manifest.Block { a == .filter ? manifest.filter : manifest.keyTable }

    static func bucketLength(_ a: Artifact) -> Int { a == .filter ? Filter.bucketLength : KeyTable.bucketLength }

    /// Adds partition `index` of `artifact` after checking its length and SHA-256.
    public mutating func add(_ artifact: Artifact, index: Int, bytes: [UInt8]) throws(Failure) {
        let b = block(artifact)
        guard index >= 0, index < b.partitionCount else { throw .partitionOutOfRange }
        let len = (1 << Int(b.log2PartitionBuckets)) * Directory.bucketLength(artifact)
        guard bytes.count == len, Bytes.equal(Hash.sha256(bytes), b.partitionHashes[index]) else {
            throw .partitionHashMismatch
        }
        if artifact == .filter { filter[index] = bytes } else { keyTable[index] = bytes }
    }

    public func has(_ artifact: Artifact, _ index: Int) -> Bool {
        (artifact == .filter ? filter : keyTable)[index] != nil
    }

    private func bucket(_ a: Artifact, _ i: UInt64) throws(Failure) -> ArraySlice<UInt8> {
        let p = block(a).log2PartitionBuckets
        let part = Int(i >> p)
        guard let bytes = (a == .filter ? filter : keyTable)[part] else { throw .missingPartition(a, part) }
        let len = Directory.bucketLength(a)
        let at = Int(i & ((UInt64(1) << p) - 1)) * len
        return bytes[at..<at + len]
    }

    /// Runs the self-record check for this manifest and opens `lookup` only on `.match`. `own` is
    /// the device's own number evaluated under this manifest's `key_epoch` (the artifacts are built
    /// under `k_epoch`, never `k_log`, docs/03 section 1). `enrolled` is the discovery key and
    /// generation the device holds. Run it after every manifest update, before any lookup.
    public mutating func checkSelf(_ own: [UInt8], enrolled: Entry) throws(Failure) -> SelfCheck {
        let result: SelfCheck
        switch try resolve(own) {
        case .notMember, .unresolvable: result = .missing
        case let .resolved(e) where e == enrolled: result = .match
        case let .resolved(e) where e.generation < enrolled.generation: result = .staleGeneration
        case .resolved: result = .substituted
        }
        // Any check revokes the deposits issued before it, so a failing one stops them from syncing.
        // Copies of this directory share the grant, so a check on a copy revokes theirs too.
        grant?.revoke()
        grant = result == .match ? SelfCheckGrant() : nil
        return result
    }

    /// Looks a contact up. Throws `.selfCheckRequired` until `checkSelf` matched for this manifest,
    /// so no peer key, and therefore no pair or introduction, comes from a directory that publishes
    /// something else for the device itself.
    public func lookup(_ output: [UInt8]) throws(Failure) -> Lookup {
        guard grant != nil else { throw .selfCheckRequired }
        return try resolve(output)
    }

    /// What this side deposits at L2 under this manifest: its connection material `value` and this
    /// manifest's epoch and body hash. Throws `.selfCheckRequired` until `checkSelf` matched for this
    /// manifest, so no `sync` carries a view of a directory that publishes something else for the
    /// device itself, whichever manifest its peer keys came from. The deposit is revoked by the
    /// next `checkSelf` on this directory, whatever its result: take a new one after it.
    public func deposit(value: [UInt8]) throws(Failure) -> IntroductionRunner.Deposit {
        guard let grant else { throw .selfCheckRequired }
        return IntroductionRunner.Deposit(value: value, manifestEpoch: manifest.epoch, manifestHash: manifest.bodyHash,
                                          grant: grant)
    }

    /// The lookup itself, unchecked: for `checkSelf` and the known-answer tests.
    func resolve(_ output: [UInt8]) throws(Failure) -> Lookup {
        let log2m = manifest.filter.log2m
        let tag = Filter.tag(output)
        let i1 = Filter.i1(output, log2m: log2m)
        let i2 = Filter.alt(i1, tag: tag, log2m: log2m)
        let first = try bucket(.filter, i1), second = try bucket(.filter, i2)
        guard Filter.decodeBucket(first).contains(tag) || Filter.decodeBucket(second).contains(tag) else {
            return .notMember
        }

        let key = KeyTable.recordKey(output: output, epoch: manifest.epoch)
        let h1 = Filter.h1(output, log2m: log2m), h2 = Filter.h2(output, log2m: log2m)
        for h in h1 == h2 ? [h1] : [h1, h2] {
            let b = try bucket(.keyTable, h)
            for s in 0..<Filter.slots {
                let at = b.startIndex + s * KeyTable.recordLength
                if let e = KeyTable.open(record: b[at..<at + KeyTable.recordLength], key: key) {
                    return .resolved(e)
                }
            }
        }
        return .unresolvable
    }
}
