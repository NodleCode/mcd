import XCTest
@testable import MCD

/// RFC 9497 Appendix A.1.2: the standard's own vectors for the client half (stack doc section 4).
final class VOPRFTests: XCTestCase {
    func testRFC9497Vectors() throws {
        let v = try Corpus.resource("rfc9497-ristretto255-voprf.json")
        let server = try TestOPRFServer(seed: v.hex("seed"), info: v.hex("key_info"))
        XCTAssertEqual(server.sk, try v.hex("sk"))
        XCTAssertEqual(server.pk, try v.hex("pk"))
        for t in try v.list("vectors") {
            let inputs = try t.strings("inputs").map { try XCTUnwrap(Hex.decode($0)) }
            let blinds = try t.strings("blinds").map { try XCTUnwrap(Hex.decode($0)) }
            let blinded = try zip(inputs, blinds).map { try VOPRF.blind($0, blind: $1) }
            XCTAssertEqual(blinded.map { Hex.encode($0.element) }, try t.strings("blinded"))
            let evaluated = try t.strings("evaluated").map { try XCTUnwrap(Hex.decode($0)) }
            let (d, proof) = try server.blindEvaluate(blinded.map(\.element), r: t.hex("proof_random_scalar"))
            XCTAssertEqual(d, evaluated)
            XCTAssertEqual(proof, try t.hex("proof"))
            let out = try VOPRF.finalize(blinded, evaluated: evaluated, proof: t.hex("proof"), publicKey: server.pk)
            XCTAssertEqual(out.map { Hex.encode($0) }, try t.strings("outputs"))
        }
    }

    func testBadProofIsRejected() throws {
        let server = try TestOPRFServer(seed: [UInt8](repeating: 3, count: 32), info: [])
        let blinded = try ["+1", "+2"].map { try VOPRF.blind(Array($0.utf8)) }
        let (d, proof) = try server.blindEvaluate(blinded.map(\.element))
        XCTAssertNoThrow(try VOPRF.finalize(blinded, evaluated: d, proof: proof, publicKey: server.pk))

        var flipped = proof
        flipped[0] ^= 1
        XCTAssertThrowsError(try VOPRF.finalize(blinded, evaluated: d, proof: flipped, publicKey: server.pk)) {
            XCTAssertEqual($0 as? VOPRF.Failure, .invalidProof)
        }
        // A proof from another key: the service evaluated under a key the manifest did not sign.
        let other = try TestOPRFServer(seed: [UInt8](repeating: 4, count: 32), info: [])
        let (d2, proof2) = try other.blindEvaluate(blinded.map(\.element))
        XCTAssertThrowsError(try VOPRF.finalize(blinded, evaluated: d2, proof: proof2, publicKey: server.pk))
        // Swapped outputs break the batch proof.
        XCTAssertThrowsError(try VOPRF.finalize(blinded, evaluated: d.reversed(), proof: proof, publicKey: server.pk))
        XCTAssertThrowsError(try VOPRF.finalize(blinded, evaluated: [d[0]], proof: proof, publicKey: server.pk)) {
            XCTAssertEqual($0 as? VOPRF.Failure, .countMismatch)
        }
        XCTAssertThrowsError(try VOPRF.finalize(blinded, evaluated: [d[0], [UInt8](repeating: 0, count: 32)],
                                                proof: proof, publicKey: server.pk)) {
            XCTAssertEqual($0 as? VOPRF.Failure, .invalidElement)
        }
    }
}
