/// A discovery private key `x`: a canonical, non-zero ristretto255 scalar (docs/02 section 1).
/// Never printed: its description is redacted (AGENTS.md "Never log").
public struct DiscoveryPrivateKey: Sendable, CustomStringConvertible {
    let bytes: [UInt8]

    public init?(bytes: [UInt8]) {
        guard Sodium.isCanonicalScalar(bytes), !Sodium.isZero(bytes) else { return nil }
        self.bytes = bytes
    }

    public var publicKey: DiscoveryPublicKey {
        // A canonical non-zero scalar times the base point is never the identity.
        DiscoveryPublicKey(unchecked: Sodium.mulBase(bytes)!)
    }

    public var description: String { "DiscoveryPrivateKey(..)" }
}

/// `X_pub`: a canonical ristretto255 encoding that is not the identity (docs/02 section 1).
public struct DiscoveryPublicKey: Sendable, Equatable, CustomStringConvertible {
    public let bytes: [UInt8]

    public init?(bytes: [UInt8]) {
        guard Sodium.isValidElement(bytes) else { return nil }
        self.bytes = bytes
    }

    init(unchecked bytes: [UInt8]) {
        self.bytes = bytes
    }

    public var description: String { "DiscoveryPublicKey(..)" }
}
