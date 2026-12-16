import Clibsodium
import CryptoKit
import Foundation

/// Ed25519 under docs/03 section 7.3's verification rule, used for enrollment links and the L1
/// manifest. CryptoKit (BoringSSL) checks `S < L` and compares `R` exactly against
/// `[S]B - [k]A`, cofactorless. It does not reject small-order `A` or `R`, nor a non-canonical
/// `A`, so those checks run here first.
enum Ed25519 {
    static let signatureLen = 64

    /// The canonical encodings of the eight small-order points.
    private static let smallOrder: [[UInt8]] = [
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    ].map { Hex.decode($0)! }

    private static let identity = smallOrder[0]

    /// The order of the prime-order subgroup, little-endian.
    private static let order: [UInt8] = Sodium.order

    /// A canonical point encoding (it decodes, and re-encodes to the same octets) that is not of
    /// small order. Adding the identity decodes and re-encodes without a subgroup check, so a
    /// mixed-order point passes, as it does in `ed25519-dalek`.
    static func isCanonicalNotSmallOrder(_ p: [UInt8]) -> Bool {
        Sodium.ensureReady()
        guard p.count == 32 else { return false }
        var r = [UInt8](repeating: 0, count: 32)
        guard crypto_core_ed25519_add(&r, p, identity) == 0, r == p else { return false }
        return !smallOrder.contains(p)
    }

    static func verify(publicKey a: [UInt8], message: [UInt8], signature sig: [UInt8]) -> Bool {
        guard sig.count == signatureLen, isCanonicalNotSmallOrder(a) else { return false }
        let r = Array(sig[0..<32])
        let s = Array(sig[32..<64])
        guard isCanonicalNotSmallOrder(r), Sodium.isCanonicalScalar(s) else { return false }
        guard let key = try? Curve25519.Signing.PublicKey(rawRepresentation: a) else { return false }
        return key.isValidSignature(sig, for: message)
    }

    /// Signs with CryptoKit, which randomizes (hedges) the nonce, so signatures are not
    /// reproducible and the enrollment corpus is checked by verification.
    static func sign(seed: [UInt8], message: [UInt8]) throws -> [UInt8] {
        let key = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
        return try key.signature(for: message).bytes
    }

    static func publicKey(seed: [UInt8]) throws -> [UInt8] {
        try Curve25519.Signing.PrivateKey(rawRepresentation: seed).publicKey.rawRepresentation.bytes
    }
}
