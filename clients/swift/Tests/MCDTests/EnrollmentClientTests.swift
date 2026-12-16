import XCTest
@testable import MCD

final class EnrollmentClientTests: XCTestCase {
    static func keys(_ n: UInt8) throws -> GenerationKeys {
        let x = try XCTUnwrap(DiscoveryPrivateKey(bytes: [n] + [UInt8](repeating: 0, count: 31)))
        return try XCTUnwrap(GenerationKeys(discovery: x, enrollSeed: [UInt8](repeating: n, count: 32)))
    }

    func testRootRotateAndReroot() async throws {
        let kat = try Corpus.load("l1-kat.json")
        let dir = try kat.obj("artifacts").list("directories")[1]
        let fake = try FakeDirectory()
        try fake.serve(directory: dir)
        let l1 = L1Client(transport: fake, artifactsURL: URL(string: "https://cdn.example.test")!,
                          manifestKey: try dir.hex("verifying_key"), tokens: StaticToken())
        let me = "+14155550100"
        let client = EnrollmentClient(transport: fake, l1: l1, grants: FakeGrants(e164: me))
        let manifest = try await l1.fetchManifest(holding: nil)

        let label = try await client.label(own: me, manifest: manifest)
        XCTAssertEqual(label, try fake.label(me))

        let g0 = try Self.keys(1), g1 = try Self.keys(2), g2 = try Self.keys(3)
        let root = try await client.root(own: me, keys: g0, manifest: manifest)
        XCTAssertEqual(root.link.generation, 0)
        let rotated = try await client.rotate(own: me, current: root, currentKeys: g0, next: g1, manifest: manifest)
        XCTAssertEqual(rotated.link.generation, 1)
        XCTAssertNil(fake.lastEnrollBody?["grant"], "a rotation carries no grant")
        // A device that lost everything re-roots, learning generation and prev from the head.
        let rerooted = try await client.reroot(own: me, keys: g2, manifest: manifest)
        XCTAssertEqual(rerooted.link.generation, 2)
        XCTAssertEqual(rerooted.link.kind, .reroot)
        XCTAssertEqual(fake.records[me]?.count, 3)

        // A second root is refused by the directory with its code.
        do {
            _ = try await client.root(own: me, keys: g0, manifest: manifest)
            XCTFail("accepted a second root")
        } catch let e as EnrollmentError {
            XCTAssertEqual(e, .refused(status: 409, code: "kind_mismatch"))
        }
        // Rotating from keys that are not the current record's.
        do {
            _ = try await client.rotate(own: me, current: rerooted, currentKeys: g0, next: g1, manifest: manifest)
            XCTFail("rotated with the wrong keys")
        } catch let e as EnrollmentError {
            XCTAssertEqual(e, .missingCurrentRecord)
        }
    }

    func testDeleteRemovesTheEnrollmentAndRefusesBadGrants() async throws {
        let kat = try Corpus.load("l1-kat.json")
        let dir = try kat.obj("artifacts").list("directories")[1]
        let fake = try FakeDirectory()
        try fake.serve(directory: dir)
        let l1 = L1Client(transport: fake, artifactsURL: URL(string: "https://cdn.example.test")!,
                          manifestKey: try dir.hex("verifying_key"), tokens: StaticToken())
        let me = "+14155550100"
        let client = EnrollmentClient(transport: fake, l1: l1, grants: FakeGrants(e164: me))
        let manifest = try await l1.fetchManifest(holding: nil)
        _ = try await client.root(own: me, keys: try Self.keys(1), manifest: manifest)
        XCTAssertEqual(fake.records[me]?.count, 1)

        try await client.delete(grant: "grant:delete:\(me)", manifest: manifest)
        XCTAssertNil(fake.records[me], "the chain is gone")
        XCTAssertEqual(fake.lastDeleteBody?.keys.sorted(), ["grant"], "the body is exactly {\"grant\": ...}")
        // The next enrollment is a root at generation 0 again, under new keys.
        let again = try await client.root(own: me, keys: try Self.keys(2), manifest: manifest)
        XCTAssertEqual(again.link.generation, 0)

        let refusals: [(String, EnrollmentError)] = [
            ("grant:delete:\(me)", .refused(status: 409, code: "grant_replayed")),
            ("grant:reroot:\(me):commitment", .refused(status: 403, code: "grant_mismatch")),
            ("not-a-jwt", .refused(status: 401, code: "invalid_grant")),
        ]
        for (grant, want) in refusals {
            do {
                try await client.delete(grant: grant, manifest: manifest)
                XCTFail("accepted \(grant)")
            } catch let e as EnrollmentError {
                XCTAssertEqual(e, want, grant)
            }
        }
        fake.unavailable = true
        do {
            try await client.delete(grant: "grant:delete:+447700900123", manifest: manifest)
            XCTFail()
        } catch let e as EnrollmentError {
            XCTAssertEqual(e, .refused(status: 503, code: "unavailable"))
        }
    }

    func testLabelFailureAndInvalidNumber() async throws {
        let kat = try Corpus.load("l1-kat.json")
        let dir = try kat.obj("artifacts").list("directories")[1]
        let fake = try FakeDirectory()
        try fake.serve(directory: dir)
        let l1 = L1Client(transport: fake, artifactsURL: URL(string: "https://cdn.example.test")!,
                          manifestKey: try dir.hex("verifying_key"), tokens: StaticToken())
        let client = EnrollmentClient(transport: fake, l1: l1, grants: FakeGrants(e164: "+1"))
        let manifest = try await l1.fetchManifest(holding: nil)
        do {
            _ = try await client.label(own: "14155550100", manifest: manifest)
            XCTFail()
        } catch let e as EnrollmentError { XCTAssertEqual(e, .invalidE164) }
        fake.corruptProof = true
        do {
            _ = try await client.label(own: "+14155550100", manifest: manifest)
            XCTFail()
        } catch let e as EnrollmentError { XCTAssertEqual(e, .label(.proof(.invalidProof))) }
        XCTAssertNil(GenerationKeys(discovery: try Self.keys(1).discovery, enrollSeed: [1]))
        XCTAssertFalse("\(try Self.keys(1))".contains("01"))
    }
}
