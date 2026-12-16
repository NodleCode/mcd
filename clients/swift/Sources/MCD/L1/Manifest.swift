import Foundation

/// The signed L1 manifest (docs/03 section 5).
public struct Manifest: Sendable, Equatable {
    public struct Block: Sendable, Equatable {
        public let log2m: UInt8
        public let log2PartitionBuckets: UInt8
        public let partitionHashes: [[UInt8]]

        public var partitionCount: Int { partitionHashes.count }
    }

    public let epoch: UInt64
    public let prevManifestHash: [UInt8]
    public let keyEpoch: UInt32
    public let oprfPublicKey: [UInt8]
    public let logPublicKey: [UInt8]
    /// Reserved for key transparency. Parsed and ignored in phase 0.
    public let logRoot: [UInt8]
    public let apiEndpoint: String
    public let phoneMetadataVersion: String
    public let filter: Block
    public let keyTable: Block
    /// `SHA-256(body)`: what the next manifest chains as `prev_manifest_hash`, and what L2
    /// payloads carry as `manifest_hash`.
    public let bodyHash: [UInt8]

    public enum Failure: Error, Equatable, Sendable {
        case malformed
        case unsupported
        case badSignature
        case epochNotIncreasing
        case prevHashMismatch
    }

    static let magic = Hash.ascii("MCDM")
    static let signLabel = Hash.ascii("nodle/mcd/l1/v1/manifest")

    /// Parses `bytes` and verifies its signature against the pinned key, applying every reader
    /// rule in docs/03 section 5 except chaining, which `checkSuccessor(of:)` adds.
    public static func verify(_ bytes: [UInt8], pinnedKey: [UInt8]) throws(Failure) -> Manifest {
        var r = Reader(bytes)
        guard try r.take(4) == magic else { throw .unsupported }
        guard try r.u8() == 1, try r.u8() == 1 else { throw .unsupported }
        let epoch = try r.u64()
        let prev = try r.take(32)
        let keyEpoch = try r.u32()
        let oprf = try r.take(32)
        let log = try r.take(32)
        let logRoot = try r.bytes16()
        let api = try r.string()
        let phone = try r.string()
        let filter = try r.block(slotLen: UInt16(Filter.tagLength))
        let keyTable = try r.block(slotLen: UInt16(KeyTable.recordLength))
        let bodyLen = r.at
        let sig = try r.take(Ed25519.signatureLen)
        guard r.at == bytes.count else { throw .malformed }
        let body = Array(bytes[0..<bodyLen])
        guard Ed25519.verify(publicKey: pinnedKey, message: signLabel + body, signature: sig) else {
            throw .badSignature
        }
        guard filter.log2m == keyTable.log2m else { throw .malformed }
        return Manifest(
            epoch: epoch, prevManifestHash: prev, keyEpoch: keyEpoch, oprfPublicKey: oprf,
            logPublicKey: log, logRoot: logRoot, apiEndpoint: api, phoneMetadataVersion: phone,
            filter: filter, keyTable: keyTable, bodyHash: Hash.sha256(body)
        )
    }

    /// `api_endpoint` as a URL, or nil when it is not an absolute https URL with a host. The
    /// signature makes it the directory's claim, not a well-formed one.
    public var apiURL: URL? {
        guard let u = URL(string: apiEndpoint), u.scheme == "https", u.host?.isEmpty == false else { return nil }
        return u
    }

    /// Whether the build pinned the same libphonenumber metadata as this client. A mismatch means
    /// the two may canonicalize some numbers differently, so those lookups miss. The client still
    /// runs lookups and reports the mismatch (docs/03 section 5).
    public var phoneMetadataMatches: Bool { phoneMetadataVersion == Canonicalization.metadataVersion }

    /// The chaining rule against the manifest this client already holds.
    public func checkSuccessor(of prev: Manifest) throws(Failure) {
        guard epoch > prev.epoch else { throw .epochNotIncreasing }
        guard Bytes.equal(prevManifestHash, prev.bodyHash) else { throw .prevHashMismatch }
    }

    private struct Reader {
        let b: [UInt8]
        var at = 0
        init(_ b: [UInt8]) { self.b = b }

        mutating func take(_ n: Int) throws(Failure) -> [UInt8] {
            guard n <= b.count - at else { throw .malformed }
            defer { at += n }
            return Array(b[at..<at + n])
        }

        mutating func u8() throws(Failure) -> UInt8 { try take(1)[0] }
        mutating func u16() throws(Failure) -> UInt16 { UInt16(try u8()) << 8 | UInt16(try u8()) }
        mutating func u32() throws(Failure) -> UInt32 { Bytes.readU32(try take(4)) }
        mutating func u64() throws(Failure) -> UInt64 { Bytes.readU64(try take(8)) }
        mutating func bytes16() throws(Failure) -> [UInt8] { try take(Int(try u16())) }

        mutating func string() throws(Failure) -> String {
            guard let s = String(bytes: try bytes16(), encoding: .utf8) else { throw .malformed }
            return s
        }

        mutating func block(slotLen: UInt16) throws(Failure) -> Block {
            let log2m = try u8()
            guard try u8() == UInt8(Filter.slots), try u16() == slotLen else { throw .malformed }
            let p = try u8()
            let count = try u32()
            guard log2m <= 32, p <= log2m, UInt64(count) == UInt64(1) << (log2m - p) else { throw .malformed }
            var hashes = [[UInt8]]()
            for _ in 0..<count { hashes.append(try take(32)) }
            return Block(log2m: log2m, log2PartitionBuckets: p, partitionHashes: hashes)
        }
    }
}
