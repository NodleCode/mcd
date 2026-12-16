import Clibsodium

/// libsodium bindings for ristretto255 (stack doc section 4). Every function returns nil where
/// libsodium refuses, so callers treat a refusal as an invalid input, never as a crash.
enum Sodium {
    private static let initialized: Bool = sodium_init() >= 0

    static func ensureReady() {
        // sodium_init only fails when no randomness source exists, which no supported OS lacks.
        precondition(initialized, "libsodium failed to initialize")
    }

    static let pointLen = 32
    static let scalarLen = 32

    /// The ristretto255 group order, little-endian.
    static let order: [UInt8] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
    ]

    /// `s < order`, reading `s` as a little-endian integer. Variable time: callers pass public
    /// values, or reject secret ones whose only leak is that they were invalid.
    static func isCanonicalScalar(_ s: [UInt8]) -> Bool {
        guard s.count == scalarLen else { return false }
        for i in stride(from: scalarLen - 1, through: 0, by: -1) where s[i] != order[i] {
            return s[i] < order[i]
        }
        return false
    }

    static func isZero(_ b: [UInt8]) -> Bool {
        b.reduce(0) { $0 | $1 } == 0
    }

    /// A canonical encoding that is not the identity (docs/02 section 1). libsodium's
    /// `is_valid_point` accepts the all-zero identity, so it is rejected here explicitly.
    static func isValidElement(_ p: [UInt8]) -> Bool {
        ensureReady()
        guard p.count == pointLen, !isZero(p) else { return false }
        return crypto_core_ristretto255_is_valid_point(p) == 1
    }

    /// `s · p`. Fails on an invalid point or an identity result.
    static func mul(_ s: [UInt8], _ p: [UInt8]) -> [UInt8]? {
        ensureReady()
        guard s.count == scalarLen, p.count == pointLen else { return nil }
        var q = [UInt8](repeating: 0, count: pointLen)
        return crypto_scalarmult_ristretto255(&q, s, p) == 0 ? q : nil
    }

    /// `s · B`. Fails when `s` is zero.
    static func mulBase(_ s: [UInt8]) -> [UInt8]? {
        ensureReady()
        guard s.count == scalarLen else { return nil }
        var q = [UInt8](repeating: 0, count: pointLen)
        return crypto_scalarmult_ristretto255_base(&q, s) == 0 ? q : nil
    }

    static func add(_ p: [UInt8], _ q: [UInt8]) -> [UInt8]? {
        ensureReady()
        var r = [UInt8](repeating: 0, count: pointLen)
        return crypto_core_ristretto255_add(&r, p, q) == 0 ? r : nil
    }

    /// The one-way map from 64 uniform octets to the group (RFC 9496 section 4.3.4).
    static func fromHash(_ h: [UInt8]) -> [UInt8] {
        ensureReady()
        precondition(h.count == 64)
        var r = [UInt8](repeating: 0, count: pointLen)
        crypto_core_ristretto255_from_hash(&r, h)
        return r
    }

    /// 64 octets, little-endian, reduced mod the group order.
    static func reduce(_ wide: [UInt8]) -> [UInt8] {
        ensureReady()
        precondition(wide.count == 64)
        var r = [UInt8](repeating: 0, count: scalarLen)
        crypto_core_ristretto255_scalar_reduce(&r, wide)
        return r
    }

    static func invert(_ s: [UInt8]) -> [UInt8]? {
        ensureReady()
        var r = [UInt8](repeating: 0, count: scalarLen)
        return crypto_core_ristretto255_scalar_invert(&r, s) == 0 ? r : nil
    }

    static func scalarMul(_ a: [UInt8], _ b: [UInt8]) -> [UInt8] {
        ensureReady()
        var r = [UInt8](repeating: 0, count: scalarLen)
        crypto_core_ristretto255_scalar_mul(&r, a, b)
        return r
    }

    static func scalarSub(_ a: [UInt8], _ b: [UInt8]) -> [UInt8] {
        ensureReady()
        var r = [UInt8](repeating: 0, count: scalarLen)
        crypto_core_ristretto255_scalar_sub(&r, a, b)
        return r
    }

    /// A uniformly random non-zero scalar.
    static func randomScalar() -> [UInt8] {
        ensureReady()
        var r = [UInt8](repeating: 0, count: scalarLen)
        crypto_core_ristretto255_scalar_random(&r)
        return r
    }

    static func randomBytes(_ n: Int) -> [UInt8] {
        ensureReady()
        var r = [UInt8](repeating: 0, count: n)
        randombytes_buf(&r, n)
        return r
    }

    static func wipe(_ b: inout [UInt8]) {
        ensureReady()
        guard !b.isEmpty else { return }
        sodium_memzero(&b, b.count)
    }
}
