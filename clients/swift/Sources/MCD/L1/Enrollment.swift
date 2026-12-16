/// The enrollment chain (docs/03 section 7).
public enum Enrollment {
    public static let suiteEd25519: UInt8 = 1
    static let messageLength = 156
    static let messageLabel = Hash.ascii("nodle/mcd/l1/v1/enroll")
    static let logLabel = Hash.ascii("nodle/mcd/l1/v1/log-label")
    static let grantLabel = Hash.ascii("nodle/mcd/l1/v1/grant")

    public enum Kind: UInt8, Sendable {
        case root = 1
        case reroot = 2
        case rotate = 3

        /// The spelling `POST /v1/enroll` and the grant use.
        public var wireName: String {
            switch self {
            case .root: "root"
            case .reroot: "reroot"
            case .rotate: "rotate"
            }
        }
    }

    /// The signed fields of one generation. Holds keys, never printed.
    public struct Link: Sendable, Equatable, CustomStringConvertible {
        public var suite: UInt8
        public var kind: Kind
        public var generation: UInt32
        public var prev: [UInt8]
        public var discoveryKey: [UInt8]
        public var enrollKey: [UInt8]

        public init(suite: UInt8 = Enrollment.suiteEd25519, kind: Kind, generation: UInt32, prev: [UInt8],
                    discoveryKey: [UInt8], enrollKey: [UInt8]) {
            self.suite = suite
            self.kind = kind
            self.generation = generation
            self.prev = prev
            self.discoveryKey = discoveryKey
            self.enrollKey = enrollKey
        }

        public var description: String { "Link(..)" }
    }

    public struct Record: Sendable, Equatable {
        public let link: Link
        public let signature: [UInt8]
    }

    public enum Failure: Error, Equatable, Sendable {
        case unsupportedSuite
        case unsupportedKind
        case invalidDiscoveryKey
        case invalidEnrollKey
        case kindMismatch
        case wrongGeneration
        case wrongPrev
        case badSignature
    }

    public static func kind(_ byte: UInt8) throws(Failure) -> Kind {
        guard let k = Kind(rawValue: byte) else { throw .unsupportedKind }
        return k
    }

    /// `SHA-256("nodle/mcd/l1/v1/log-label" || out_log)`, where `out_log` is the client's own
    /// number evaluated under `k_log`.
    public static func label(outLog: [UInt8]) -> [UInt8] {
        Hash.sha256(logLabel, outLog)
    }

    static func message(label: [UInt8], link: Link) -> [UInt8] {
        messageLabel + [link.suite, link.kind.rawValue] + label + Bytes.u32(link.generation)
            + link.prev + link.discoveryKey + link.enrollKey
    }

    public static func recordHash(label: [UInt8], record: Record) -> [UInt8] {
        Hash.sha256(message(label: label, link: record.link), record.signature)
    }

    /// The grant's `pk` before base64url (docs/03 section 7.3), sent as `discoveryPubkeySha256`.
    public static func grantCommitment(suite: UInt8, discoveryKey: [UInt8], enrollKey: [UInt8]) -> [UInt8] {
        Hash.sha256(grantLabel, [suite], discoveryKey, enrollKey)
    }

    static func validateEnrollKey(_ k: [UInt8]) -> Bool {
        Ed25519.isCanonicalNotSmallOrder(k)
    }

    /// The rule a link must meet to follow `current` (docs/03 section 7.3, the grant aside), in the
    /// order `mcd-core` applies it, so every implementation names the same reason.
    public static func check(label: [UInt8], current: Record?, link: Link, signature: [UInt8]) throws(Failure) {
        guard link.suite == suiteEd25519 else { throw .unsupportedSuite }
        guard Sodium.isValidElement(link.discoveryKey) else { throw .invalidDiscoveryKey }
        guard validateEnrollKey(link.enrollKey) else { throw .invalidEnrollKey }
        let signer: [UInt8]
        switch (link.kind, current) {
        case (.root, nil), (.reroot, .some): signer = link.enrollKey
        case let (.rotate, .some(c)): signer = c.link.enrollKey
        default: throw .kindMismatch
        }
        let expected: UInt32? = if let c = current {
            c.link.generation == .max ? nil : c.link.generation + 1
        } else {
            0
        }
        guard expected == link.generation else { throw .wrongGeneration }
        let prev = current.map { recordHash(label: label, record: $0) } ?? [UInt8](repeating: 0, count: 32)
        guard link.prev == prev else { throw .wrongPrev }
        guard Ed25519.verify(publicKey: signer, message: message(label: label, link: link), signature: signature) else {
            throw .badSignature
        }
    }

    /// Signs `link` with the Ed25519 seed of `sk_enroll`: this generation's own for a root or
    /// re-root, the current generation's for a rotation.
    static func sign(label: [UInt8], link: Link, signerSeed: [UInt8]) throws -> [UInt8] {
        try Ed25519.sign(seed: signerSeed, message: message(label: label, link: link))
    }
}
