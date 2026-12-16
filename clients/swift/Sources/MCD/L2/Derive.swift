/// One side of a pair as published: its canonical number, discovery key and generation.
public struct Party: Sendable, CustomStringConvertible {
    public let e164: String
    public let publicKey: [UInt8]
    public let generation: UInt32

    public init(e164: String, publicKey: [UInt8], generation: UInt32) {
        self.e164 = e164
        self.publicKey = publicKey
        self.generation = generation
    }

    public var description: String { "Party(..)" }
}

public enum PairError: Error, Equatable, Sendable {
    case invalidE164
    case invalidPublicKey
    case invalidPrivateKey
    /// The peer's number equals your own: derive and deposit nothing (docs/02 section 1).
    case selfPair
}

/// What both parties derive for a pair (docs/02 sections 2 to 4). Holds secrets, never printed.
public struct PairKeys: Sendable, CustomStringConvertible {
    public let idx: [UInt8]
    let kLo: [UInt8]
    let kHi: [UInt8]
    /// 0 when your own number is `lo`, otherwise 1.
    public let side: UInt8
    let sharedSecret: [UInt8]
    let ctx: [UInt8]

    /// The key this side seals under.
    var ownKey: [UInt8] { side == 0 ? kLo : kHi }
    /// The key the peer seals under.
    var peerKey: [UInt8] { side == 0 ? kHi : kLo }
    public var peerSide: UInt8 { 1 - side }

    /// `idx` as the rendezvous requires it: 64 lowercase hex characters.
    public var idxHex: String { Hex.encode(idx) }

    public var description: String { "PairKeys(..)" }
}

public enum L2 {
    static let label = Hash.ascii("nodle/mcd/l2/v1")

    /// Byte-wise lexicographic order over the ASCII octets, so `"+12" < "+9"`.
    static func isLo(_ a: String, before b: String) -> Bool {
        Array(a.utf8).lexicographicallyPrecedes(Array(b.utf8))
    }

    static func lp(_ s: String) -> [UInt8] {
        let u = Array(s.utf8)
        return [UInt8(u.count)] + u
    }

    /// Derives the pair's keys from this device's discovery key, as `DeviceSeed.keys(index:)`
    /// returns it, so the private key never leaves the library as raw octets.
    public static func derive(ownE164: String, ownKey: DiscoveryPrivateKey, ownGeneration: UInt32,
                              peer: Party) throws(PairError) -> PairKeys {
        try derive(ownE164: ownE164, ownPrivateKey: ownKey.bytes, ownPublicKey: ownKey.publicKey.bytes,
                   ownGeneration: ownGeneration, peer: peer)
    }

    /// Derives the pair's index and keys from `own` (with its private key) and `peer`, after every
    /// check docs/02 section 1 requires: both numbers, both public keys, the private key, and
    /// self-pairing.
    public static func derive(
        ownE164: String,
        ownPrivateKey x: [UInt8],
        ownPublicKey: [UInt8],
        ownGeneration: UInt32,
        peer: Party
    ) throws(PairError) -> PairKeys {
        guard E164.isValid(ownE164), E164.isValid(peer.e164) else { throw .invalidE164 }
        guard ownE164 != peer.e164 else { throw .selfPair }
        guard Sodium.isValidElement(ownPublicKey), Sodium.isValidElement(peer.publicKey) else {
            throw .invalidPublicKey
        }
        guard Sodium.isCanonicalScalar(x), !Sodium.isZero(x) else { throw .invalidPrivateKey }
        // libsodium refuses an identity product. Unreachable after the checks above, but failing
        // here keeps every implementation failing in the same place (docs/02 section 2).
        guard let s = Sodium.mul(x, peer.publicKey) else { throw .invalidPublicKey }

        let ownIsLo = isLo(ownE164, before: peer.e164)
        let own = Party(e164: ownE164, publicKey: ownPublicKey, generation: ownGeneration)
        let (lo, hi) = ownIsLo ? (own, peer) : (peer, own)
        let ctx = label + lp(lo.e164) + lp(hi.e164) + lo.publicKey + hi.publicKey
            + Bytes.u32(lo.generation) + Bytes.u32(hi.generation)

        func kdf(_ name: String) -> [UInt8] {
            Hash.hkdf(salt: [], ikm: s, info: Hash.ascii("nodle/mcd/l2/v1/" + name) + ctx, length: 32)
        }
        return PairKeys(
            idx: kdf("idx"),
            kLo: kdf("env0"),
            kHi: kdf("env1"),
            side: ownIsLo ? 0 : 1,
            sharedSecret: s,
            ctx: ctx
        )
    }
}
