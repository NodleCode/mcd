import _CryptoExtras
import Crypto
import Foundation

/// The client half of Privacy Pass token type 0x0002 (RFC 9578, publicly verifiable, blind RSA
/// 2048 under `RSABSSA-SHA384-PSS-Deterministic`): build token requests, finalize the issuer's blind
/// signatures, and serialize tokens for `Authorization: PrivateToken`.
public enum PrivacyPass {
    public static let tokenType: UInt16 = 0x0002
    static let nonceLength = 32
    static let authenticatorLength = 256
    public static let tokenLength = 2 + 32 + 32 + 32 + authenticatorLength

    /// The deterministic variant RFC 9578 requires. Both mainstream libraries default to the
    /// randomized one, and a token finalized with it fails at the origin.
    static let parameters = _RSA.BlindSigning.Parameters<SHA384>.RSABSSA_SHA384_PSS_Deterministic

    /// The canonical `TokenChallenge` (RFC 9577) with an empty `redemption_context`, so tokens can
    /// be minted ahead of time (architecture section 5.2's `v1` freeze table).
    public static func challenge(issuerName: String, originInfo: String) -> [UInt8] {
        let issuer = Array(issuerName.utf8), origin = Array(originInfo.utf8)
        return u16(tokenType) + u16(UInt16(issuer.count)) + issuer + [0] + u16(UInt16(origin.count)) + origin
    }

    public static func challengeDigest(issuerName: String, originInfo: String) -> [UInt8] {
        Array(SHA256.hash(data: challenge(issuerName: issuerName, originInfo: originInfo)))
    }

    static func u16(_ v: UInt16) -> [UInt8] { [UInt8(v >> 8), UInt8(v & 0xff)] }

    /// An issuer key from the issuer directory: an RSASSA-PSS SubjectPublicKeyInfo.
    public struct IssuerKey: Sendable {
        public let spki: [UInt8]
        /// `SHA-256(SPKI)`, the full 32 octets.
        public let tokenKeyID: [UInt8]
        public let notBefore: Int64
        let key: _RSA.BlindSigning.PublicKey<SHA384>

        public init(spki: [UInt8], notBefore: Int64) throws {
            let (n, e) = try SPKI.rsaPublicKey(spki)
            self.spki = spki
            self.notBefore = notBefore
            tokenKeyID = Array(SHA256.hash(data: spki))
            key = try _RSA.BlindSigning.PublicKey(n: n, e: e, parameters: PrivacyPass.parameters)
        }

        public var truncatedKeyID: UInt8 { tokenKeyID[31] }
    }

    /// One token in flight: the request sent to the issuer and what finalizing needs. Holds the
    /// nonce and the blinding inverse, so it is never printed.
    public struct Pending: CustomStringConvertible {
        let nonce: [UInt8]
        let tokenInput: [UInt8]
        let prepared: _RSA.BlindSigning.PreparedMessage
        let blinding: _RSA.BlindSigning.BlindingResult
        let issuer: IssuerKey

        /// `TokenRequest`: `token_type || truncated_token_key_id || blinded_msg`.
        public var request: [UInt8] {
            u16(PrivacyPass.tokenType) + [issuer.truncatedKeyID] + Array(blinding.blindedMessage)
        }

        public var description: String { "PrivacyPass.Pending(..)" }
    }

    public enum Failure: Error, Equatable, Sendable {
        case malformedKey
        case malformedResponse
        case invalidSignature
    }

    /// Prepares one token request under `issuer` for the challenge `digest`.
    public static func prepare(issuer: IssuerKey, challengeDigest digest: [UInt8]) throws -> Pending {
        var nonce = [UInt8](repeating: 0, count: nonceLength)
        guard SecRandomCopyBytes(kSecRandomDefault, nonceLength, &nonce) == errSecSuccess else {
            throw Failure.malformedKey
        }
        let input = u16(tokenType) + nonce + digest + issuer.tokenKeyID
        let prepared = issuer.key.prepare(input)
        return Pending(nonce: nonce, tokenInput: input, prepared: prepared,
                       blinding: try issuer.key.blind(prepared), issuer: issuer)
    }

    /// Finalizes the issuer's blind signature into a token:
    /// `token_type || nonce || challenge_digest || token_key_id || authenticator`.
    public static func finalize(_ pending: Pending, blindSignature: [UInt8]) throws -> [UInt8] {
        guard blindSignature.count == authenticatorLength else { throw Failure.malformedResponse }
        let sig: _RSA.Signing.RSASignature
        do {
            sig = try pending.issuer.key.finalize(
                _RSA.BlindSigning.BlindSignature(rawRepresentation: blindSignature),
                for: pending.prepared, blindingInverse: pending.blinding.inverse)
        } catch {
            throw Failure.invalidSignature
        }
        return pending.tokenInput + Array(sig.rawRepresentation)
    }

    /// What an origin checks of the signature (TOKEN-SPEC 12.3 step 6), for tests and diagnostics.
    public static func verifies(_ token: [UInt8], under issuer: IssuerKey) -> Bool {
        guard token.count == tokenLength else { return false }
        let input = Array(token[0..<98]), auth = token[98...]
        return issuer.key.isValidSignature(
            _RSA.Signing.RSASignature(rawRepresentation: auth), for: issuer.key.prepare(input))
    }
}

/// Just enough DER to read the modulus and exponent out of an RSA SubjectPublicKeyInfo, whatever
/// its algorithm identifier says: trust-relay publishes the RSASSA-PSS form (RFC 9578), which
/// generic `rsaEncryption` decoders refuse.
enum SPKI {
    struct Reader {
        let b: [UInt8]
        var at: Int

        mutating func tlv(_ tag: UInt8) throws -> ArraySlice<UInt8> {
            guard at < b.count, b[at] == tag else { throw PrivacyPass.Failure.malformedKey }
            at += 1
            guard at < b.count else { throw PrivacyPass.Failure.malformedKey }
            var len = Int(b[at])
            at += 1
            if len & 0x80 != 0 {
                let n = len & 0x7f
                guard n >= 1, n <= 4, at + n <= b.count else { throw PrivacyPass.Failure.malformedKey }
                len = b[at..<at + n].reduce(0) { $0 << 8 | Int($1) }
                at += n
            }
            guard len <= b.count - at else { throw PrivacyPass.Failure.malformedKey }
            defer { at += len }
            return b[at..<at + len]
        }
    }

    static func rsaPublicKey(_ spki: [UInt8]) throws -> (n: [UInt8], e: [UInt8]) {
        var outer = Reader(b: spki, at: 0)
        let seq = try outer.tlv(0x30)
        guard outer.at == spki.count else { throw PrivacyPass.Failure.malformedKey }
        var r = Reader(b: Array(seq), at: 0)
        _ = try r.tlv(0x30)  // AlgorithmIdentifier
        let bits = try r.tlv(0x03)
        guard bits.first == 0 else { throw PrivacyPass.Failure.malformedKey }
        var k = Reader(b: Array(bits.dropFirst()), at: 0)
        var key = Reader(b: Array(try k.tlv(0x30)), at: 0)
        let n = Array(try key.tlv(0x02).drop { $0 == 0 })
        let e = Array(try key.tlv(0x02).drop { $0 == 0 })
        guard n.count == PrivacyPass.authenticatorLength, !e.isEmpty else { throw PrivacyPass.Failure.malformedKey }
        return (n, e)
    }
}
