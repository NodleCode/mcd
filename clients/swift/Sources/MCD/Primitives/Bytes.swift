import Clibsodium
import Foundation

/// Octet helpers shared by every codec. All integers are big-endian, as in docs/02 and docs/03.
enum Bytes {
    static func u32(_ v: UInt32) -> [UInt8] {
        withUnsafeBytes(of: v.bigEndian, Array.init)
    }

    static func u64(_ v: UInt64) -> [UInt8] {
        withUnsafeBytes(of: v.bigEndian, Array.init)
    }

    static func u16(_ v: UInt16) -> [UInt8] {
        withUnsafeBytes(of: v.bigEndian, Array.init)
    }

    static func readU32<C: Collection<UInt8>>(_ b: C) -> UInt32 {
        b.prefix(4).reduce(0) { $0 << 8 | UInt32($1) }
    }

    static func readU64<C: Collection<UInt8>>(_ b: C) -> UInt64 {
        b.prefix(8).reduce(0) { $0 << 8 | UInt64($1) }
    }

    /// Constant-time equality, for anything secret or authenticated.
    static func equal(_ a: [UInt8], _ b: [UInt8]) -> Bool {
        guard a.count == b.count else { return false }
        if a.isEmpty { return true }
        Sodium.ensureReady()
        return sodium_memcmp(a, b, a.count) == 0
    }
}

/// Lowercase hex, the only spelling the rendezvous accepts for `idx` and envelopes.
public enum Hex {
    public static func encode<C: Collection<UInt8>>(_ bytes: C) -> String {
        let digits = Array("0123456789abcdef".utf8)
        var out = [UInt8]()
        out.reserveCapacity(bytes.count * 2)
        for b in bytes {
            out.append(digits[Int(b >> 4)])
            out.append(digits[Int(b & 0x0f)])
        }
        return String(decoding: out, as: UTF8.self)
    }

    /// Decodes lowercase or uppercase hex. Returns nil on odd length or a non-hex character.
    public static func decode(_ s: String) -> [UInt8]? {
        let u = Array(s.utf8)
        guard u.count % 2 == 0 else { return nil }
        var out = [UInt8]()
        out.reserveCapacity(u.count / 2)
        var i = 0
        while i < u.count {
            guard let hi = nibble(u[i]), let lo = nibble(u[i + 1]) else { return nil }
            out.append(hi << 4 | lo)
            i += 2
        }
        return out
    }

    private static func nibble(_ c: UInt8) -> UInt8? {
        switch c {
        case 0x30...0x39: return c - 0x30
        case 0x61...0x66: return c - 0x61 + 10
        case 0x41...0x46: return c - 0x41 + 10
        default: return nil
        }
    }
}

extension Data {
    var bytes: [UInt8] { [UInt8](self) }
}
