/// The account seed: one secret on the device, yielding a sequence of key pairs, each a discovery
/// key `x` and an enrollment signer `sk_enroll`, by domain-separated derivation (architecture
/// section 3). It is stored only sealed under a non-exportable hardware key (`SeedVault`), moves
/// between a user's own devices only by direct transfer, and is never printed.
///
/// The derivation is frozen in docs/03 section 8 and gated on `harness/vectors/device-kat.json`:
///
/// ```
/// x_i         = reduce_mod_l(HKDF-SHA-256(salt = "", ikm = seed, info = "nodle/mcd/device/v1/x" || u32(i), L = 64))
/// enroll_seed = HKDF-SHA-256(salt = "", ikm = seed, info = "nodle/mcd/device/v1/enroll" || u32(i), L = 32)
/// ```
///
/// `i` is a key index local to this seed, not the published generation: 0 for the seed's first
/// enrollment, root or re-root, and one more per rotation. A device that lost its seed re-roots at
/// a generation only `POST /v1/enroll/head` reveals, under a grant that already commits to the new
/// keys, so the keys cannot depend on that generation. Keep the index with the seed;
/// `index(of:upTo:)` recovers it from the published key when only the seed was transferred.
public struct DeviceSeed: Sendable, CustomStringConvertible {
    public static let length = 32
    static let xLabel = Hash.ascii("nodle/mcd/device/v1/x")
    static let enrollLabel = Hash.ascii("nodle/mcd/device/v1/enroll")

    let bytes: [UInt8]

    /// A seed received by direct device-to-device transfer, or opened from a `SeedVault`.
    public init?(bytes: [UInt8]) {
        guard bytes.count == Self.length else { return nil }
        self.bytes = bytes
    }

    public static func generate() -> DeviceSeed {
        DeviceSeed(bytes: Sodium.randomBytes(length))!
    }

    public enum Failure: Error, Equatable, Sendable {
        /// The derived scalar was zero, which has probability 2^-252.
        case zeroScalar
    }

    /// The key pair at `index`.
    public func keys(index: UInt32) throws(Failure) -> GenerationKeys {
        let wide = Hash.hkdf(salt: [], ikm: bytes, info: Self.xLabel + Bytes.u32(index), length: 64)
        guard let x = DiscoveryPrivateKey(bytes: Sodium.reduce(wide)) else { throw .zeroScalar }
        let enroll = Hash.hkdf(salt: [], ikm: bytes, info: Self.enrollLabel + Bytes.u32(index), length: 32)
        // A 32-octet seed always yields an Ed25519 key.
        return GenerationKeys(discovery: x, enrollSeed: enroll)!
    }

    /// The index in `0...maxIndex` whose discovery key is `publicKey`, or nil.
    public func index(of publicKey: DiscoveryPublicKey, upTo maxIndex: UInt32) -> UInt32? {
        (0...maxIndex).first { (try? keys(index: $0))?.discovery.publicKey == publicKey }
    }

    /// The raw seed, for a direct device-to-device transfer only. Never for a cloud backup
    /// (architecture section 5.4).
    public func exportForTransfer() -> [UInt8] { bytes }

    public var description: String { "DeviceSeed(..)" }
}
