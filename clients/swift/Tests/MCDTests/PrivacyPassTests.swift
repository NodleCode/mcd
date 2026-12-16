import _CryptoExtras
import Crypto
import Foundation
import XCTest
@testable import MCD

/// Checked against trust-relay's redemption vectors
/// (`tests/fixtures/privacy_pass/redemption_vectors.json` at NodleCode/trust-relay@7880bb5),
/// minted by its real issuer: what this client builds must be what that issuer's origin accepts.
final class PrivacyPassTests: XCTestCase {
    var v: [String: Any]!

    override func setUpWithError() throws {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "Resources/trust-relay-redemption-vectors",
                                                  withExtension: "json"))
        v = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
    }

    func hex(_ s: Any?) throws -> [UInt8] {
        let str = try XCTUnwrap(s as? String)
        return stride(from: 0, to: str.count, by: 2).map {
            let i = str.index(str.startIndex, offsetBy: $0)
            return UInt8(str[i...str.index(after: i)], radix: 16)!
        }
    }

    func keys() throws -> [String: PrivacyPass.IssuerKey] {
        var out = [String: PrivacyPass.IssuerKey]()
        for k in try XCTUnwrap(v["keys"] as? [[String: Any]]) {
            let key = try PrivacyPass.IssuerKey(spki: hex(k["spki"]), notBefore: Int64(try XCTUnwrap(k["not_before"] as? Int)))
            XCTAssertEqual(key.tokenKeyID, try hex(k["token_key_id"]))
            XCTAssertEqual(Int(key.truncatedKeyID), k["truncated_token_key_id"] as? Int)
            out[try XCTUnwrap(k["label"] as? String)] = key
        }
        return out
    }

    func testChallengeEncodingAndDigest() throws {
        for c in try XCTUnwrap(v["challenges"] as? [[String: Any]]) {
            let issuer = try XCTUnwrap(c["issuer_name"] as? String), origin = try XCTUnwrap(c["origin_info"] as? String)
            XCTAssertEqual(PrivacyPass.challenge(issuerName: issuer, originInfo: origin), try hex(c["token_challenge"]))
            XCTAssertEqual(PrivacyPass.challengeDigest(issuerName: issuer, originInfo: origin), try hex(c["challenge_digest"]))
        }
        XCTAssertEqual(PrivacyPass.challengeDigest(issuerName: "trust-relay.nodle.com", originInfo: "rendezvous.nodle.com"),
                       try hex("38ccd0ea72e1da2e72845678e259d1167ac6e4b6362f0487cf5f8736498a0b47"))
    }

    func testIssuerDirectoryKeysParse() throws {
        let dir = try XCTUnwrap(v["issuer_directory"] as? [String: Any])
        let issuer = URL(string: "https://trust-relay.nodle.com")!
        let parsed = try IssuerDirectory.parse(JSONSerialization.data(withJSONObject: dir), issuer: issuer)
        let byLabel = try keys()
        let previous = byLabel["previous"]!, current = byLabel["current"]!
        XCTAssertEqual(parsed.keys.map(\.tokenKeyID), [previous.tokenKeyID, current.tokenKeyID])
        // Blind under the newest key already in force. trust-relay signs under the key
        // a request names, preferring the current one, so the previous key would only shorten the
        // batch's life and split the anonymity set by platform.
        let inCurrent = Date(timeIntervalSince1970: TimeInterval(current.notBefore + 60))
        XCTAssertEqual(parsed.issuanceKey(at: inCurrent)?.tokenKeyID, current.tokenKeyID)
        let beforeCurrent = Date(timeIntervalSince1970: TimeInterval(current.notBefore - 60))
        XCTAssertEqual(parsed.issuanceKey(at: beforeCurrent)?.tokenKeyID, previous.tokenKeyID,
                       "a key whose not-before has not passed is not used yet")
        XCTAssertNil(parsed.issuanceKey(at: Date(timeIntervalSince1970: TimeInterval(previous.notBefore - 1))))
    }

    /// The wallet bearer goes only to an issuer-request-uri on the issuer's own HTTPS origin.
    func testIssuerRequestURIMustBeOnTheIssuersOrigin() throws {
        var dir = try XCTUnwrap(v["issuer_directory"] as? [String: Any])
        let issuer = URL(string: "https://trust-relay.nodle.com")!
        for uri in ["https://evil.example/v1/privacy-pass/token-request",
                    "http://trust-relay.nodle.com/v1/privacy-pass/token-request",
                    "https://trust-relay.nodle.com:8443/v1/privacy-pass/token-request",
                    "https://trust-relay.nodle.com.evil.example/x"] {
            dir["issuer-request-uri"] = uri
            XCTAssertThrowsError(try IssuerDirectory.parse(JSONSerialization.data(withJSONObject: dir), issuer: issuer), uri)
        }
        dir["issuer-request-uri"] = "https://TRUST-RELAY.nodle.com:443/v1/privacy-pass/token-request"
        XCTAssertNoThrow(try IssuerDirectory.parse(JSONSerialization.data(withJSONObject: dir), issuer: issuer))
    }

    /// The vectors' tokens verify under this client's parsing of the published key with the
    /// deterministic parameters, and the randomized-variant token does not.
    func testSignaturesOfIssuerTokens() throws {
        let k = try keys()
        for c in try XCTUnwrap(v["cases"] as? [[String: Any]]) {
            let name = try XCTUnwrap(c["name"] as? String)
            let token = try hex(c["token"])
            guard token.count == PrivacyPass.tokenLength else { continue }
            let key = k.values.first { $0.tokenKeyID == Array(token[66..<98]) }
            let valid = key.map { PrivacyPass.verifies(token, under: $0) } ?? false
            switch name {
            case "valid", "previous_epoch_key", "previous_epoch_key_last_second", "previous_epoch_key_expired",
                 "foreign_challenge_digest", "replay":
                XCTAssertTrue(valid, name)
            case "randomized_variant", "tampered_nonce", "tampered_authenticator", "unknown_token_key_id", "wrong_token_type":
                XCTAssertFalse(valid, name)
            default:
                XCTFail("unexpected case \(name)")
            }
        }
    }

    /// The whole client path against a local blind signer with a fresh key.
    func testPrepareFinalizeRoundTrip() throws {
        let signer = try _RSA.BlindSigning.PrivateKey(keySize: .bits2048, parameters: PrivacyPass.parameters)
        let issuer = try PrivacyPass.IssuerKey(spki: TestSPKI.pss(signer.publicKey), notBefore: 0)
        let digest = PrivacyPass.challengeDigest(issuerName: "trust-relay.example.test", originInfo: "rv.example.test")
        let pending = try PrivacyPass.prepare(issuer: issuer, challengeDigest: digest)
        XCTAssertEqual(pending.request.count, 3 + 256)
        XCTAssertEqual(Array(pending.request[0..<3]), [0, 2, issuer.truncatedKeyID])
        let blind = try signer.blindSignature(for: pending.request[3...])
        let token = try PrivacyPass.finalize(pending, blindSignature: Array(blind.rawRepresentation))
        XCTAssertEqual(token.count, PrivacyPass.tokenLength)
        XCTAssertEqual(Array(token[34..<66]), digest)
        XCTAssertTrue(PrivacyPass.verifies(token, under: issuer))
        var bad = Array(blind.rawRepresentation)
        bad[10] ^= 1
        XCTAssertThrowsError(try PrivacyPass.finalize(pending, blindSignature: bad))
        XCTAssertThrowsError(try PrivacyPass.finalize(pending, blindSignature: [1, 2]))
        XCTAssertEqual("\(pending)", "PrivacyPass.Pending(..)")
    }

    func testMalformedKeysAreRefused() {
        XCTAssertThrowsError(try PrivacyPass.IssuerKey(spki: [0x30, 0x03, 0x02, 0x01, 0x01], notBefore: 0))
        XCTAssertThrowsError(try PrivacyPass.IssuerKey(spki: [], notBefore: 0))
        XCTAssertThrowsError(try PrivacyPass.IssuerKey(spki: [0x30, 0x84, 0xff, 0xff, 0xff, 0xff], notBefore: 0))
    }
}

/// Wraps a test key's modulus and exponent in an RSASSA-PSS SPKI shaped like trust-relay's.
enum TestSPKI {
    static func der(_ tag: UInt8, _ body: [UInt8]) -> [UInt8] {
        var len: [UInt8]
        if body.count < 0x80 { len = [UInt8(body.count)] } else {
            var n = body.count, bytes = [UInt8]()
            while n > 0 { bytes.insert(UInt8(n & 0xff), at: 0); n >>= 8 }
            len = [0x80 | UInt8(bytes.count)] + bytes
        }
        return [tag] + len + body
    }

    static func integer(_ b: Data) -> [UInt8] {
        var v = Array(b)
        while v.first == 0 { v.removeFirst() }
        if let f = v.first, f & 0x80 != 0 { v.insert(0, at: 0) }
        return der(0x02, v)
    }

    static func pss(_ key: _RSA.BlindSigning.PublicKey<SHA384>) throws -> [UInt8] {
        let p = try key.getKeyPrimitives()
        let rsaKey = der(0x30, integer(p.modulus) + integer(p.publicExponent))
        // id-RSASSA-PSS with empty parameters: enough for the parser, which ignores them.
        let alg = der(0x30, der(0x06, [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a]))
        return der(0x30, alg + der(0x03, [0] + rsaKey))
    }
}
