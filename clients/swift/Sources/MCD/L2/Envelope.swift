import CryptoKit
import Foundation

/// `nonce || ChaCha20-Poly1305(k_side, nonce, idx || side, payload)`, exactly 256 octets
/// (docs/02 section 7).
public enum Envelope {
    public static let length = 256
    static let nonceLength = 12

    /// Seals `payload` as this side. The nonce is random for every seal. Tests pass a fixed one.
    public static func seal(_ payload: Payload, keys: PairKeys) throws -> [UInt8] {
        try seal(payload, keys: keys, nonce: Sodium.randomBytes(nonceLength))
    }

    static func seal(_ payload: Payload, keys: PairKeys, nonce: [UInt8]) throws -> [UInt8] {
        try seal(plaintext: payload.encode(), key: keys.ownKey, idx: keys.idx, side: keys.side, nonce: nonce)
    }

    static func seal(plaintext: [UInt8], key: [UInt8], idx: [UInt8], side: UInt8, nonce: [UInt8]) throws -> [UInt8] {
        let box = try ChaChaPoly.seal(
            plaintext,
            using: SymmetricKey(data: key),
            nonce: ChaChaPoly.Nonce(data: nonce),
            authenticating: idx + [side]
        )
        return box.combined.bytes
    }

    /// Opens the peer's envelope with the peer's key and `ad = idx || peer_side`.
    public static func open(_ envelope: [UInt8], keys: PairKeys) -> Opened {
        open(envelope, key: keys.peerKey, idx: keys.idx, side: keys.peerSide)
    }

    static func open(_ envelope: [UInt8], key: [UInt8], idx: [UInt8], side: UInt8) -> Opened {
        guard envelope.count == length,
              let box = try? ChaChaPoly.SealedBox(combined: envelope),
              let plain = try? ChaChaPoly.open(box, using: SymmetricKey(data: key), authenticating: idx + [side])
        else { return .failsToOpen }
        return Payload.decode(plain.bytes)
    }
}
