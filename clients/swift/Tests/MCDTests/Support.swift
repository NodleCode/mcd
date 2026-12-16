import Foundation
import XCTest
@testable import MCD

typealias JSON = [String: Any]

/// Reads a frozen corpus from `harness/vectors/`, the canonical file every implementation reads
/// (harness/vectors/README.md, rule 4). Never a copy.
enum Corpus {
    static let vectors = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent() // MCDTests
        .deletingLastPathComponent() // Tests
        .deletingLastPathComponent() // swift
        .deletingLastPathComponent() // clients
        .deletingLastPathComponent() // repository root
        .appendingPathComponent("harness/vectors")

    static func load(_ name: String) throws -> JSON {
        let data = try Data(contentsOf: vectors.appendingPathComponent(name))
        return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? JSON)
    }

    static func resource(_ name: String) throws -> JSON {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "Resources/\(name)", withExtension: nil))
        return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? JSON)
    }
}

extension Dictionary where Key == String, Value == Any {
    func hex(_ k: String, file: StaticString = #filePath, line: UInt = #line) throws -> [UInt8] {
        let s = try XCTUnwrap(self[k] as? String, "missing \(k)", file: file, line: line)
        return try XCTUnwrap(Hex.decode(s), "bad hex in \(k)", file: file, line: line)
    }

    func s(_ k: String) -> String { (self[k] as? String) ?? "?" }
    func str(_ k: String) throws -> String { try XCTUnwrap(self[k] as? String, "missing \(k)") }
    func int(_ k: String) throws -> Int { try XCTUnwrap((self[k] as? NSNumber)?.intValue, "missing \(k)") }
    func u64(_ k: String) throws -> UInt64 {
        if let s = self[k] as? String { return try XCTUnwrap(UInt64(s)) }
        return try XCTUnwrap((self[k] as? NSNumber)?.uint64Value, "missing \(k)")
    }
    func obj(_ k: String) throws -> JSON { try XCTUnwrap(self[k] as? JSON, "missing \(k)") }
    func list(_ k: String) throws -> [JSON] { try XCTUnwrap(self[k] as? [JSON], "missing \(k)") }
    func strings(_ k: String) throws -> [String] { try XCTUnwrap(self[k] as? [String], "missing \(k)") }
}

/// The server half of RFC 9497 VOPRF, for tests only: key derivation, evaluation and proofs, so
/// the corpus's seeded outputs and fake directories can be reproduced.
struct TestOPRFServer {
    let sk: [UInt8]
    let pk: [UInt8]

    init(seed: [UInt8], info: [UInt8]) throws {
        let input = seed + VOPRF.lp2(info)
        let dst = Hash.ascii("DeriveKeyPair") + VOPRF.contextString
        var counter: UInt8 = 0
        var sk = [UInt8](repeating: 0, count: 32)
        while Sodium.isZero(sk) {
            sk = VOPRF.hashToScalar(input + [counter], dst: dst)
            counter += 1
        }
        self.sk = sk
        self.pk = try XCTUnwrap(Sodium.mulBase(sk))
    }

    init(sk: [UInt8]) throws {
        self.sk = sk
        self.pk = try XCTUnwrap(Sodium.mulBase(sk))
    }

    /// The unblinded evaluation `Finalize` would produce, computed directly.
    func evaluate(_ input: [UInt8]) throws -> [UInt8] {
        let n = try XCTUnwrap(Sodium.mul(sk, VOPRF.hashToGroup(input)))
        return Hash.sha512(VOPRF.lp2(input), VOPRF.lp2(n), Hash.ascii("Finalize"))
    }

    func blindEvaluate(_ blinded: [[UInt8]], r: [UInt8] = Sodium.randomScalar()) throws -> (evaluated: [[UInt8]], proof: [UInt8]) {
        let d = try blinded.map { try XCTUnwrap(Sodium.mul(sk, $0)) }
        return (d, try prove(c: blinded, d: d, r: r))
    }

    func prove(c: [[UInt8]], d: [[UInt8]], r: [UInt8]) throws -> [UInt8] {
        let (m, z) = try XCTUnwrap(VOPRF.composites(publicKey: pk, c: c, d: d))
        let t2 = try XCTUnwrap(Sodium.mulBase(r)), t3 = try XCTUnwrap(Sodium.mul(r, m))
        let ch = VOPRF.challenge(pk, m, z, t2, t3)
        return ch + Sodium.scalarSub(r, Sodium.scalarMul(ch, sk))
    }
}
