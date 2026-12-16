import XCTest
@testable import MCD

/// harness/vectors/crypto-kat.json: the L2 derivations, payload and envelope (docs/02).
final class CryptoKATTests: XCTestCase {
    var kat: JSON!

    override func setUpWithError() throws {
        kat = try Corpus.load("crypto-kat.json")
        XCTAssertEqual(try kat.str("corpus"), "mcd-l2")
        XCTAssertEqual(try kat.int("version"), 1)
    }

    struct Side {
        let e164: String, x: [UInt8], pub: [UInt8], generation: UInt32
        init(_ j: JSON) throws {
            e164 = try j.str("e164")
            x = try j.hex("x")
            pub = try j.hex("pub")
            generation = UInt32(try j.int("generation"))
        }
        var party: Party { Party(e164: e164, publicKey: pub, generation: generation) }
        func derive(with peer: Side) throws(PairError) -> PairKeys {
            try L2.derive(ownE164: e164, ownPrivateKey: x, ownPublicKey: pub, ownGeneration: generation, peer: peer.party)
        }
    }

    func testValidation() throws {
        let v = try kat.obj("validation")
        for s in try v.strings("e164_accepted") { XCTAssertTrue(E164.isValid(s), s) }
        for s in try v.strings("e164_rejected") { XCTAssertFalse(E164.isValid(s), s) }
        for s in try v.strings("private_keys_accepted") {
            XCTAssertNotNil(DiscoveryPrivateKey(bytes: try XCTUnwrap(Hex.decode(s))))
        }
        for c in try v.list("private_keys_rejected") {
            XCTAssertNil(DiscoveryPrivateKey(bytes: try c.hex("x")), c.s("why"))
        }
        for c in try v.list("public_keys_rejected") {
            XCTAssertNil(DiscoveryPublicKey(bytes: try c.hex("pub")), c.s("why"))
        }
    }

    func testOrdering() throws {
        for c in try kat.list("ordering") {
            let a = try c.str("a"), b = try c.str("b")
            let lo = L2.isLo(a, before: b) ? a : b
            XCTAssertEqual(lo, try c.str("lo"))
            XCTAssertEqual(lo == a ? b : a, try c.str("hi"))
            XCTAssertEqual(lo == a ? 0 : 1, try c.int("side_a"))
            XCTAssertEqual(lo == b ? 0 : 1, try c.int("side_b"))
        }
    }

    func testPairsFromBothViews() throws {
        for c in try kat.list("pairs") {
            let name = try c.str("name")
            let a = try Side(c.obj("a")), b = try Side(c.obj("b"))
            XCTAssertEqual(DiscoveryPrivateKey(bytes: a.x)?.publicKey.bytes, a.pub, name)
            XCTAssertEqual(DiscoveryPrivateKey(bytes: b.x)?.publicKey.bytes, b.pub, name)
            let ka = try a.derive(with: b), kb = try b.derive(with: a)
            for k in [ka, kb] {
                XCTAssertEqual(k.sharedSecret, try c.hex("shared_secret"), name)
                XCTAssertEqual(k.ctx, try c.hex("ctx"), name)
                XCTAssertEqual(k.idx, try c.hex("idx"), name)
                XCTAssertEqual(k.idxHex, try c.str("idx_hex"), name)
                XCTAssertEqual(k.kLo, try c.hex("k_lo"), name)
                XCTAssertEqual(k.kHi, try c.hex("k_hi"), name)
            }
            XCTAssertEqual(Int(ka.side), try c.int("side_a"), name)
            XCTAssertEqual(Int(kb.side), try c.int("side_b"), name)
            XCTAssertEqual(ka.side == 0 ? a.e164 : b.e164, try c.str("lo"), name)
        }
    }

    func testDeriveFromADiscoveryKeyMatchesTheCorpus() throws {
        for c in try kat.list("pairs") {
            let a = try Side(c.obj("a")), b = try Side(c.obj("b"))
            let key = try XCTUnwrap(DiscoveryPrivateKey(bytes: a.x))
            let k = try L2.derive(ownE164: a.e164, ownKey: key, ownGeneration: a.generation, peer: b.party)
            XCTAssertEqual(k.idx, try c.hex("idx"), c.s("name"))
            XCTAssertEqual(k.kLo, try c.hex("k_lo"), c.s("name"))
        }
    }

    func testRejectedPairs() throws {
        let expected: [String: PairError] = [
            "self_pair_skipped": .selfPair,
            "invalid_public_key": .invalidPublicKey,
            "invalid_e164": .invalidE164,
        ]
        for c in try kat.list("rejected_pairs") {
            let own = try Side(c.obj("own")), peer = try Side(c.obj("peer"))
            let want = try XCTUnwrap(expected[try c.str("expected")])
            XCTAssertThrowsError(try own.derive(with: peer), c.s("why")) {
                XCTAssertEqual($0 as? PairError, want)
            }
        }
    }

    static func payload(_ j: JSON) throws -> Payload {
        Payload(
            day: UInt32(try j.int("day")),
            fieldTag: UInt8(try j.int("field_tag")),
            ack: try XCTUnwrap(j["ack"] as? Bool),
            manifestEpoch: try j.u64("manifest_epoch"),
            manifestHash: try j.hex("manifest_hash"),
            value: try j.hex("value")
        )
    }

    static func outcome(_ j: JSON) throws -> Opened {
        switch try j.str("outcome") {
        case "payload": return .payload(try payload(j.obj("payload")))
        case "skipped_unknown_field_tag": return .skippedUnknownFieldTag
        case "fails_to_open", "fails_to_open_counted": return .failsToOpen
        case let o: throw XCTSkip("unknown outcome \(o)")
        }
    }

    func testPayloadEncode() throws {
        for c in try kat.obj("payloads").list("encode") {
            XCTAssertEqual(try Self.payload(c.obj("payload")).encode(), try c.hex("plaintext"), c.s("name"))
        }
    }

    func testPayloadDecode() throws {
        for c in try kat.obj("payloads").list("decode") {
            XCTAssertEqual(Payload.decode(try c.hex("plaintext")), try Self.outcome(c.obj("expected")), c.s("name"))
        }
    }

    func pair(_ name: String) throws -> (Side, Side) {
        let p = try XCTUnwrap(try kat.list("pairs").first { ($0["name"] as? String) == name })
        return (try Side(p.obj("a")), try Side(p.obj("b")))
    }

    func testSealedEnvelopes() throws {
        let e = try kat.obj("envelopes")
        let (a, b) = try pair(e.str("pair"))
        let ka = try a.derive(with: b), kb = try b.derive(with: a)
        for c in try e.list("sealed") {
            let (sealer, opener) = try c.str("by") == "a" ? (ka, kb) : (kb, ka)
            XCTAssertEqual(Int(sealer.side), try c.int("side"))
            let plaintext = try c.hex("plaintext")
            let env = try Envelope.seal(plaintext: plaintext, key: sealer.ownKey, idx: sealer.idx,
                                        side: sealer.side, nonce: c.hex("nonce"))
            XCTAssertEqual(env, try c.hex("envelope"))
            XCTAssertEqual(Envelope.open(env, keys: opener), Payload.decode(plaintext))
        }
    }

    func testEnvelopesOpenedByB() throws {
        let e = try kat.obj("envelopes")
        let (a, b) = try pair(e.str("pair"))
        let kb = try b.derive(with: a)
        for c in try e.list("opened_by_b") {
            XCTAssertEqual(Envelope.open(try c.hex("envelope"), keys: kb), try Self.outcome(c.obj("expected")),
                           c.s("name"))
        }
    }

    func testEpochs() throws {
        let expected: [String: EpochVerdict] = [
            "accepted": .accepted, "too_old": .tooOld, "too_new": .tooNew, "rollback_ignored": .rollbackIgnored,
        ]
        for c in try kat.obj("epochs").list("cases") {
            let seen = (c["highest_accepted"] as? NSNumber).map { UInt32($0.intValue) }
            XCTAssertEqual(
                Epoch.judge(day: UInt32(try c.int("day")), today: UInt32(try c.int("today")), highestAccepted: seen),
                try XCTUnwrap(expected[try c.str("expected")]),
                c.s("name")
            )
        }
    }

    func testRandomSealRoundTrips() throws {
        let (a, b) = try pair("basic")
        let ka = try a.derive(with: b), kb = try b.derive(with: a)
        let p = Payload(day: 1, ack: true, manifestEpoch: 2, manifestHash: [UInt8](repeating: 7, count: 32), value: [1, 2])
        let e1 = try Envelope.seal(p, keys: ka), e2 = try Envelope.seal(p, keys: ka)
        XCTAssertEqual(e1.count, Envelope.length)
        XCTAssertNotEqual(e1, e2, "nonces must be fresh")
        XCTAssertEqual(Envelope.open(e1, keys: kb), .payload(p))
        XCTAssertEqual(Envelope.open(e1, keys: ka), .failsToOpen, "a side cannot open its own envelope as the peer's")
    }
}
