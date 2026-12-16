import XCTest
@testable import MCD

/// harness/vectors/enroll-kat.json: the enrollment chain (docs/03 section 7). Verify-based, since
/// CryptoKit's Ed25519 signatures are randomized.
final class EnrollKATTests: XCTestCase {
    var kat: JSON!

    override func setUpWithError() throws {
        kat = try Corpus.load("enroll-kat.json")
        XCTAssertEqual(try kat.str("corpus"), "mcd-l1-enroll")
        XCTAssertEqual(try kat.int("version"), 1)
    }

    static func link(_ j: JSON) throws -> Enrollment.Link {
        Enrollment.Link(
            suite: UInt8(try j.int("suite")),
            kind: try Enrollment.kind(UInt8(try j.int("kind"))),
            generation: UInt32(try j.int("generation")),
            prev: try j.hex("prev"),
            discoveryKey: try j.hex("discovery_key"),
            enrollKey: try j.hex("enroll_key")
        )
    }

    func records() throws -> [Enrollment.Record] {
        try kat.obj("chain").list("records").map {
            Enrollment.Record(link: try Self.link($0.obj("link")), signature: try $0.hex("sig"))
        }
    }

    func testLabelsThroughTheClient() throws {
        let log = try TestOPRFServer(seed: kat.hex("seed"), info: Hash.ascii("nodle/mcd/l1/v1/k_log"))
        XCTAssertEqual(log.pk, try kat.hex("log_public_key"))
        for c in try kat.list("labels") {
            let input = try XCTUnwrap(L1.oprfInput(try c.str("e164")))
            let blinded = try VOPRF.blind(input)
            let (d, proof) = try log.blindEvaluate([blinded.element])
            let outLog = try VOPRF.finalize([blinded], evaluated: d, proof: proof, publicKey: log.pk)[0]
            XCTAssertEqual(outLog, try c.hex("out_log"))
            XCTAssertEqual(Enrollment.label(outLog: outLog), try c.hex("label"))
        }
    }

    func testGrantCommitments() throws {
        for c in try kat.list("grant_commitments") {
            XCTAssertEqual(
                Enrollment.grantCommitment(suite: UInt8(try c.int("suite")), discoveryKey: try c.hex("discovery_key"),
                                           enrollKey: try c.hex("enroll_key")),
                try c.hex("pk"))
        }
    }

    func testChain() throws {
        let chain = try kat.obj("chain")
        let label = try chain.hex("label")
        let recs = try records()
        for (i, c) in try chain.list("records").enumerated() {
            let name = try c.str("name")
            let current = i == 0 ? nil : recs[i - 1]
            XCTAssertEqual(Enrollment.message(label: label, link: recs[i].link), try c.hex("msg"), name)
            XCTAssertEqual(Enrollment.recordHash(label: label, record: recs[i]), try c.hex("record_hash"), name)
            XCTAssertNoThrow(try Enrollment.check(label: label, current: current, link: recs[i].link,
                                                  signature: recs[i].signature), name)
            XCTAssertEqual(try Ed25519.publicKey(seed: c.hex("enroll_seed")), recs[i].link.enrollKey, name)
            if let pk = c["grant_pk"] as? String {
                XCTAssertEqual(Hex.encode(Enrollment.grantCommitment(suite: 1, discoveryKey: recs[i].link.discoveryKey,
                                                                     enrollKey: recs[i].link.enrollKey)), pk, name)
            }
            // This client's own signature over the same link verifies too.
            let sig = try Enrollment.sign(label: label, link: recs[i].link, signerSeed: c.hex("signer_seed"))
            XCTAssertNoThrow(try Enrollment.check(label: label, current: current, link: recs[i].link, signature: sig), name)
        }
    }

    func testRejected() throws {
        let expected: [String: Enrollment.Failure] = [
            "bad_signature": .badSignature, "wrong_prev": .wrongPrev, "wrong_generation": .wrongGeneration,
            "kind_mismatch": .kindMismatch, "invalid_enroll_key": .invalidEnrollKey,
            "invalid_discovery_key": .invalidDiscoveryKey, "unsupported_kind": .unsupportedKind,
            "unsupported_suite": .unsupportedSuite,
        ]
        let recs = try records()
        for c in try kat.list("rejected") {
            let name = try c.str("name")
            let want = try XCTUnwrap(expected[try c.str("expected")], name)
            let current = (c["current"] as? NSNumber).map { recs[$0.intValue] }
            do {
                let link = try Self.link(c.obj("link"))
                try Enrollment.check(label: try c.hex("label"), current: current, link: link, signature: try c.hex("sig"))
                XCTFail("\(name) was accepted")
            } catch let e as Enrollment.Failure {
                XCTAssertEqual(e, want, name)
            }
        }
    }
}
