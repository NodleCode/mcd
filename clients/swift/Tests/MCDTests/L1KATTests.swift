import XCTest
@testable import MCD

/// harness/vectors/l1-kat.json: OPRF outputs, slices, filter, key table and manifests (docs/03).
final class L1KATTests: XCTestCase {
    var kat: JSON!

    override func setUpWithError() throws {
        kat = try Corpus.load("l1-kat.json")
        XCTAssertEqual(try kat.int("version"), 1)
    }

    func testOPRFOutputsThroughTheClient() throws {
        let o = try kat.obj("oprf")
        let seed = try o.hex("seed")
        let log = try TestOPRFServer(seed: seed, info: Hash.ascii("nodle/mcd/l1/v1/k_log"))
        XCTAssertEqual(log.pk, try o.hex("log_public_key"))
        for c in try o.list("cases") {
            let e164 = try c.str("e164")
            let server = try TestOPRFServer(
                seed: seed, info: Hash.ascii("nodle/mcd/l1/v1/k_epoch") + Bytes.u32(UInt32(try c.int("key_epoch"))))
            XCTAssertEqual(server.pk, try c.hex("oprf_public_key"), e164)
            let input = try XCTUnwrap(L1.oprfInput(e164))
            XCTAssertEqual(input, try c.hex("input"), e164)
            // The client's own path: blind, server evaluation with a proof, verify, finalize.
            let blinded = try VOPRF.blind(input)
            let (d, proof) = try server.blindEvaluate([blinded.element])
            let out = try VOPRF.finalize([blinded], evaluated: d, proof: proof, publicKey: server.pk)
            XCTAssertEqual(out, [try c.hex("output")], e164)
        }
        for s in try o.strings("rejected_e164") { XCTAssertNil(L1.oprfInput(s), s) }
    }

    func testSlices() throws {
        for c in try kat.obj("derivations").list("slices") {
            let out = try c.hex("output"), m = UInt8(try c.int("log2_m")), name = try c.str("name")
            let tag = Filter.tag(out), i1 = Filter.i1(out, log2m: m)
            XCTAssertEqual(Int(tag), try c.int("tag"), name)
            XCTAssertEqual(Int(i1), try c.int("i1"), name)
            XCTAssertEqual(Int(Filter.alt(i1, tag: tag, log2m: m)), try c.int("i2"), name)
            XCTAssertEqual(Int(Filter.h1(out, log2m: m)), try c.int("h1"), name)
            XCTAssertEqual(Int(Filter.h2(out, log2m: m)), try c.int("h2"), name)
        }
    }

    func testRecordKeys() throws {
        for c in try kat.obj("derivations").list("record_keys") {
            XCTAssertEqual(KeyTable.recordKey(output: try c.hex("output"), epoch: try c.u64("epoch")), try c.hex("record_key"))
        }
    }

    func testAltAndBuckets() throws {
        let f = try kat.obj("filter")
        for c in try f.list("alt") {
            let m = UInt8(try c.int("log2_m")), t = UInt32(try c.int("tag"))
            let alt = Filter.alt(UInt64(try c.int("i")), tag: t, log2m: m)
            XCTAssertEqual(Int(alt), try c.int("alt"))
            XCTAssertEqual(Int(Filter.alt(alt, tag: t, log2m: m)), try c.int("i"), "alt is an involution")
        }
        for c in try f.list("buckets") {
            let tags = try XCTUnwrap(c["tags"] as? [NSNumber]).map { UInt32($0.intValue) }
            let encoded = try c.hex("encoded")
            XCTAssertEqual(Filter.encodeBucket(tags), encoded)
            XCTAssertEqual(Filter.decodeBucket(encoded[...]).sorted(), tags.sorted())
        }
    }

    func testRecords() throws {
        let r = try kat.obj("records")
        let key = KeyTable.recordKey(output: try r.hex("output"), epoch: try r.u64("epoch"))
        XCTAssertEqual(key, try r.hex("record_key"))
        let entry = try XCTUnwrap(KeyTable.open(record: try r.hex("record")[...], key: key))
        XCTAssertEqual(entry.publicKey.bytes, try r.hex("pubkey"))
        XCTAssertEqual(Int(entry.generation), try r.int("generation"))
        for c in try r.list("must_not_open") {
            XCTAssertNil(KeyTable.open(record: try c.hex("record")[...], key: try c.hex("record_key")), c.s("why"))
        }
    }

    func directory(_ c: JSON) throws -> Directory {
        let manifest = try Manifest.verify(try c.hex("manifest"), pinnedKey: try c.hex("verifying_key"))
        XCTAssertEqual(manifest.bodyHash, try c.hex("manifest_body_hash"))
        var d = Directory(manifest: manifest)
        for (i, p) in try c.strings("filter_partitions").enumerated() {
            try d.add(.filter, index: i, bytes: try XCTUnwrap(Hex.decode(p)))
        }
        for (i, p) in try c.strings("key_table_partitions").enumerated() {
            try d.add(.keyTable, index: i, bytes: try XCTUnwrap(Hex.decode(p)))
        }
        return d
    }

    func testDirectories() throws {
        var previous: Directory?
        for c in try kat.obj("artifacts").list("directories") {
            let name = try c.str("name")
            let d = try directory(c)
            for l in try c.list("lookups") {
                let out = try l.hex("output")
                XCTAssertEqual(try l.str("e164").isEmpty, false)
                let got = try d.resolve(out)
                switch try l.str("expect") {
                case "not_member": XCTAssertEqual(got, .notMember, name)
                case "unresolvable": XCTAssertEqual(got, .unresolvable, name)
                case "resolved":
                    guard case let .resolved(e) = got else { return XCTFail("\(name): \(got)") }
                    XCTAssertEqual(e.publicKey.bytes, try l.hex("pubkey"), name)
                    XCTAssertEqual(Int(e.generation), try l.int("generation"), name)
                case let x: XCTFail("unknown expectation \(x)")
                }
            }
            if name == "chained_successor_with_log_root", let p = previous {
                XCTAssertNoThrow(try d.manifest.checkSuccessor(of: p.manifest))
                XCTAssertFalse(d.manifest.logRoot.isEmpty)
                XCTAssertThrowsError(try p.manifest.checkSuccessor(of: d.manifest))
            }
            previous = d
        }
    }

    /// The own record in `directories[1]` and outputs of the other kinds, for the self-record check.
    func selfCheckFixture() throws -> (directory: Directory, own: [UInt8], enrolled: Entry, other: DiscoveryPublicKey,
                                       notMember: [UInt8], unresolvable: [UInt8]?) {
        let c = try kat.obj("artifacts").list("directories")[1]
        let lookups = try c.list("lookups")
        let resolved = try lookups.filter { try $0.str("expect") == "resolved" }
        let own = resolved[0], peer = resolved[1]
        let enrolled = Entry(publicKey: try XCTUnwrap(DiscoveryPublicKey(bytes: try own.hex("pubkey"))),
                             generation: UInt32(try own.int("generation")))
        let other = try XCTUnwrap(DiscoveryPublicKey(bytes: try peer.hex("pubkey")))
        XCTAssertNotEqual(other, enrolled.publicKey)
        let notMember = try XCTUnwrap(lookups.first { try $0.str("expect") == "not_member" }).hex("output")
        let unresolvable = try lookups.first { try $0.str("expect") == "unresolvable" }?.hex("output")
        return (try directory(c), try own.hex("output"), enrolled, other, notMember, unresolvable)
    }

    func assertLookupsClosed(_ d: Directory, _ out: [UInt8], file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertThrowsError(try d.lookup(out), file: file, line: line) {
            XCTAssertEqual($0 as? Directory.Failure, .selfCheckRequired, file: file, line: line)
        }
    }

    func testSelfCheckMatchOpensLookups() throws {
        var (d, own, enrolled, other, notMember, _) = try selfCheckFixture()
        assertLookupsClosed(d, notMember)
        XCTAssertEqual(try d.checkSelf(own, enrolled: enrolled), .match)
        XCTAssertEqual(try d.lookup(notMember), .notMember)
        // A failing check on the same manifest closes lookups again.
        XCTAssertEqual(try d.checkSelf(own, enrolled: Entry(publicKey: other, generation: enrolled.generation)), .substituted)
        assertLookupsClosed(d, notMember)
    }

    func testDepositNeedsAMatchingSelfCheck() throws {
        var (d, own, enrolled, other, _, _) = try selfCheckFixture()
        func assertRefused(line: UInt = #line) {
            XCTAssertThrowsError(try d.deposit(value: [1]), line: line) {
                XCTAssertEqual($0 as? Directory.Failure, .selfCheckRequired, line: line)
            }
        }
        assertRefused()
        XCTAssertEqual(try d.checkSelf(own, enrolled: enrolled), .match)
        let deposit = try d.deposit(value: [1])
        XCTAssertTrue(deposit.isValid)
        XCTAssertTrue(deposit.isFor(d.manifest))
        XCTAssertFalse(deposit.isFor(try directory(kat.obj("artifacts").list("directories")[0]).manifest))
        XCTAssertEqual(deposit.manifestHash, d.manifest.bodyHash)
        // A failing check on the same manifest refuses new deposits and revokes the one already out.
        XCTAssertEqual(try d.checkSelf(own, enrolled: Entry(publicKey: other, generation: enrolled.generation)), .substituted)
        assertRefused()
        XCTAssertFalse(deposit.isValid)
        XCTAssertEqual(try d.checkSelf(own, enrolled: enrolled), .match)
        XCTAssertTrue(try d.deposit(value: [1]).isValid)
        XCTAssertFalse(deposit.isValid, "a revoked deposit stays revoked")
    }

    func testSelfCheckDetectsASubstitutedKey() throws {
        var (d, own, enrolled, other, notMember, _) = try selfCheckFixture()
        // The directory publishes another key than the device's at the device's own generation.
        XCTAssertEqual(try d.checkSelf(own, enrolled: Entry(publicKey: other, generation: enrolled.generation)), .substituted)
        assertLookupsClosed(d, notMember)
    }

    func testSelfCheckReportsTheOwnNumberMissingAfterEnrollment() throws {
        var (d, _, enrolled, _, notMember, unresolvable) = try selfCheckFixture()
        for out in [notMember] + (unresolvable.map { [$0] } ?? []) {
            XCTAssertEqual(try d.checkSelf(out, enrolled: enrolled), .missing)
            assertLookupsClosed(d, notMember)
        }
    }

    func testSelfCheckReportsAStaleGeneration() throws {
        var (d, own, enrolled, other, notMember, _) = try selfCheckFixture()
        XCTAssertEqual(try d.checkSelf(own, enrolled: Entry(publicKey: other, generation: enrolled.generation + 1)),
                       .staleGeneration)
        assertLookupsClosed(d, notMember)
    }

    func testBadManifestsAreRejected() throws {
        let key = try kat.obj("artifacts").list("directories")[0].hex("verifying_key")
        for c in try kat.obj("artifacts").list("bad_manifests") {
            XCTAssertThrowsError(try Manifest.verify(try c.hex("manifest"), pinnedKey: key), c.s("why"))
        }
    }

    func testManifestSignatureFailureAndTamperedPartition() throws {
        let c = try kat.obj("artifacts").list("directories")[1]
        var key = try c.hex("verifying_key")
        key[0] ^= 1
        XCTAssertThrowsError(try Manifest.verify(try c.hex("manifest"), pinnedKey: key))
        var body = try c.hex("manifest")
        body[12] ^= 1
        XCTAssertThrowsError(try Manifest.verify(body, pinnedKey: try c.hex("verifying_key"))) {
            XCTAssertEqual($0 as? Manifest.Failure, .badSignature)
        }
        var d = Directory(manifest: try Manifest.verify(try c.hex("manifest"), pinnedKey: try c.hex("verifying_key")))
        var part = try XCTUnwrap(Hex.decode(try c.strings("filter_partitions")[0]))
        part[0] ^= 1
        XCTAssertThrowsError(try d.add(.filter, index: 0, bytes: part)) {
            XCTAssertEqual($0 as? Directory.Failure, .partitionHashMismatch)
        }
        XCTAssertThrowsError(try d.add(.filter, index: 99, bytes: part))
        XCTAssertThrowsError(try d.resolve([UInt8](repeating: 1, count: 64))) {
            guard case .missingPartition = $0 as? Directory.Failure else { return XCTFail("\($0)") }
        }
    }
}
