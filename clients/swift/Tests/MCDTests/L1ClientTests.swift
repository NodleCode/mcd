import XCTest
@testable import MCD

final class L1ClientTests: XCTestCase {
    var kat: JSON!
    var fake: FakeDirectory!
    var client: L1Client!

    override func setUpWithError() throws {
        kat = try Corpus.load("l1-kat.json")
        fake = try FakeDirectory()
        try fake.serve(directory: kat.obj("artifacts").list("directories")[1])
        let key = try kat.obj("artifacts").list("directories")[1].hex("verifying_key")
        client = L1Client(transport: fake, artifactsURL: URL(string: "https://cdn.example.test/l1")!,
                          manifestKey: key, tokens: StaticToken())
    }

    var lookups: [JSON] { (try? kat.obj("artifacts").list("directories")[1].list("lookups")) ?? [] }

    func testEndToEndFromNumbersToKeys() async throws {
        let manifest = try await client.fetchManifest(holding: nil)
        XCTAssertFalse(manifest.phoneMetadataMatches, "the corpus pins a placeholder metadata version")
        var plan = EvaluationPlan(day: 100)
        plan.enqueue(try lookups.map { try $0.str("e164") })
        let run = await Evaluator(client: client).run(&plan, today: 100, manifest: manifest)
        XCTAssertNil(run.error)
        let outputs = run.outputs
        XCTAssertTrue(plan.pending.isEmpty)
        var directory = Directory(manifest: manifest)
        try await client.download(.filter, into: &directory)
        try await client.download(.keyTable, into: &directory)
        XCTAssertEqual(fake.fetched.filter { $0.hasPrefix("filter") }.count, manifest.filter.partitionCount)
        XCTAssertEqual(fake.fetched.filter { $0.hasPrefix("key-table") }.count, manifest.keyTable.partitionCount)
        XCTAssertTrue(fake.fetched.firstIndex { $0.hasPrefix("filter") }! < fake.fetched.firstIndex { $0.hasPrefix("key-table") }!,
                      "the filter comes first")
        let fetches = fake.fetched.count
        try await client.download(.filter, into: &directory)
        XCTAssertEqual(fake.fetched.count, fetches, "held partitions are not fetched again")
        let own = try XCTUnwrap(lookups.first { try $0.str("expect") == "resolved" })
        XCTAssertThrowsError(try directory.lookup(try XCTUnwrap(outputs[try own.str("e164")]))) {
            XCTAssertEqual($0 as? Directory.Failure, .selfCheckRequired)
        }
        let enrolled = Entry(publicKey: try XCTUnwrap(DiscoveryPublicKey(bytes: try own.hex("pubkey"))),
                             generation: UInt32(try own.int("generation")))
        XCTAssertEqual(try directory.checkSelf(try XCTUnwrap(outputs[try own.str("e164")]), enrolled: enrolled), .match)
        for l in lookups {
            let result = try directory.lookup(try XCTUnwrap(outputs[try l.str("e164")]))
            switch try l.str("expect") {
            case "resolved":
                guard case let .resolved(e) = result else { return XCTFail("\(result)") }
                XCTAssertEqual(e.publicKey.bytes, try l.hex("pubkey"))
                XCTAssertEqual(Int(e.generation), try l.int("generation"))
            default: XCTAssertEqual(result, .notMember)
            }
        }
        XCTAssertEqual(fake.batches, [5, outputs.count - 5], "first chunk is 5, the rest sized by `remaining`")
    }

    func testPhoneMetadataMismatchIsReportedAndLookupsStillRun() async throws {
        let m = try await client.fetchManifest(holding: nil)
        XCTAssertNotEqual(m.phoneMetadataVersion, Canonicalization.metadataVersion)
        XCTAssertFalse(m.phoneMetadataMatches)
        let resolved = try XCTUnwrap(lookups.first { try $0.str("expect") == "resolved" })
        let e164 = try resolved.str("e164")
        var plan = EvaluationPlan(day: 1)
        plan.enqueue([e164])
        let run = await Evaluator(client: client).run(&plan, today: 1, manifest: m)
        XCTAssertNil(run.error)
        var directory = Directory(manifest: m)
        try await client.download(.filter, into: &directory)
        try await client.download(.keyTable, into: &directory)
        guard case let .resolved(e) = try directory.resolve(try XCTUnwrap(run.outputs[e164])) else {
            return XCTFail("a mismatch must not stop a lookup")
        }
        XCTAssertEqual(e.publicKey.bytes, try resolved.hex("pubkey"))
        let pinned = Manifest(epoch: m.epoch, prevManifestHash: m.prevManifestHash, keyEpoch: m.keyEpoch,
                              oprfPublicKey: m.oprfPublicKey, logPublicKey: m.logPublicKey, logRoot: m.logRoot,
                              apiEndpoint: m.apiEndpoint, phoneMetadataVersion: Canonicalization.metadataVersion,
                              filter: m.filter, keyTable: m.keyTable, bodyHash: m.bodyHash)
        XCTAssertTrue(pinned.phoneMetadataMatches)
    }

    func testChunkingAcrossDays() async throws {
        let manifest = try await client.fetchManifest(holding: nil)
        fake.dailyLimit = 5  // unattested
        var plan = EvaluationPlan(day: 100)
        plan.enqueue(try lookups.prefix(12).map { try $0.str("e164") })
        plan.enqueue([try lookups[20].str("e164")], first: true)
        let own = plan.pending[0]
        let evaluator = Evaluator(client: client)

        var day1 = await evaluator.run(&plan, today: 100, manifest: manifest).outputs
        XCTAssertEqual(day1.count, 5)
        XCTAssertNotNil(day1[own], "the own number goes first")
        XCTAssertEqual(plan.remaining, 0)
        XCTAssertEqual(plan.pending.count, 8)
        // Running again the same day sends nothing.
        day1 = await evaluator.run(&plan, today: 100, manifest: manifest).outputs
        XCTAssertTrue(day1.isEmpty)

        fake.newDay()
        let day2 = await evaluator.run(&plan, today: 101, manifest: manifest).outputs
        fake.newDay()
        let day3 = await evaluator.run(&plan, today: 102, manifest: manifest).outputs
        XCTAssertEqual([day2.count, day3.count], [5, 3])
        XCTAssertTrue(plan.pending.isEmpty)
        XCTAssertEqual(fake.batches, [5, 5, 3])
    }

    func testQuotaExceededRetriesWithRemaining() async throws {
        let manifest = try await client.fetchManifest(holding: nil)
        fake.dailyLimit = 3  // smaller than the first chunk
        var plan = EvaluationPlan(day: 1)
        plan.enqueue(try lookups.prefix(6).map { try $0.str("e164") })
        let out = await Evaluator(client: client).run(&plan, today: 1, manifest: manifest).outputs
        XCTAssertEqual(out.count, 3)
        XCTAssertEqual(fake.batches, [3], "the 429 charged nothing, and its `remaining` sized the retry")
        XCTAssertEqual(plan.pending.count, 3)
        XCTAssertEqual(plan.remaining, 0)
    }

    func testQuotaExceededWithoutRemainingStopsForTheDay() async throws {
        let manifest = try await client.fetchManifest(holding: nil)
        fake.dailyLimit = 3
        fake.omitRemainingOn429 = true
        var plan = EvaluationPlan(day: 1)
        plan.enqueue(try lookups.prefix(6).map { try $0.str("e164") })
        let out = await Evaluator(client: client).run(&plan, today: 1, manifest: manifest).outputs
        XCTAssertTrue(out.isEmpty)
        XCTAssertEqual(plan.pending.count, 6)
        XCTAssertEqual(plan.remaining, 0)
    }

    func testBatchTooLargeShrinksTheChunk() async throws {
        let manifest = try await client.fetchManifest(holding: nil)
        fake.maxBatch = 2
        var plan = EvaluationPlan(day: 1)
        plan.enqueue(try lookups.prefix(5).map { try $0.str("e164") })
        _ = await Evaluator(client: client).run(&plan, today: 1, manifest: manifest)
        XCTAssertEqual(fake.batches, [2, 2, 1])
        XCTAssertEqual(plan.maxBatch, 2)
    }

    func testBadDLEQProofIsRejectedAndNothingIsConsumedFromThePlan() async throws {
        let manifest = try await client.fetchManifest(holding: nil)
        fake.corruptProof = true
        var plan = EvaluationPlan(day: 1)
        plan.enqueue(try lookups.prefix(3).map { try $0.str("e164") })
        let run = await Evaluator(client: client).run(&plan, today: 1, manifest: manifest)
        XCTAssertEqual(run.error as? L1Error, .proof(.invalidProof))
        XCTAssertTrue(run.outputs.isEmpty)
        XCTAssertEqual(plan.pending.count, 3)
    }

    func testResponseForAnotherKeyEpochIsRejected() async throws {
        let manifest = try await client.fetchManifest(holding: nil)
        fake.answerKeyEpoch = 7
        do {
            _ = try await client.evaluate([try XCTUnwrap(L1.oprfInput("+14155550100"))], manifest: manifest)
            XCTFail("accepted")
        } catch let e as L1Error {
            XCTAssertEqual(e, .keyMismatch)
        }
    }

    func testUnauthorized() async throws {
        let manifest = try await client.fetchManifest(holding: nil)
        fake.status401 = true
        do {
            _ = try await client.evaluate([try XCTUnwrap(L1.oprfInput("+14155550100"))], manifest: manifest)
            XCTFail("accepted")
        } catch let e as L1Error {
            XCTAssertEqual(e, .unauthorized)
        }
    }

    func testManifestSignatureFailure() async throws {
        fake.files["manifest.bin"]![20] ^= 1
        do {
            _ = try await client.fetchManifest(holding: nil)
            XCTFail("accepted a forged manifest")
        } catch let e as L1Error {
            XCTAssertEqual(e, .manifest(.badSignature))
        }
    }

    func testManifestChaining() async throws {
        let dirs = try kat.obj("artifacts").list("directories")
        let first = try await client.fetchManifest(holding: nil)
        try fake.serve(directory: dirs[2])
        let second = try await client.fetchManifest(holding: first)
        XCTAssertEqual(second.epoch, 2)
        // The same manifest again is not a successor, and is fine.
        _ = try await client.fetchManifest(holding: second)
        try fake.serve(directory: dirs[1])
        do {
            _ = try await client.fetchManifest(holding: second)
            XCTFail("accepted a rollback")
        } catch let e as L1Error {
            XCTAssertEqual(e, .manifest(.epochNotIncreasing))
        }
        _ = try await client.fetchManifest(holding: second, resync: true)
        // A tampered partition is refused at lookup.
        try fake.serve(directory: dirs[1])
        fake.files[L1Client.partitionName(.filter, 0)]![0] ^= 1
        var d = Directory(manifest: first)
        do {
            try await client.download(.filter, into: &d)
            XCTFail("accepted a tampered partition")
        } catch let e as L1Error {
            XCTAssertEqual(e, .directory(.partitionHashMismatch))
        }
    }

    func testOutputsOfCompletedBatchesSurviveALaterFailure() async throws {
        let manifest = try await client.fetchManifest(holding: nil)
        fake.unauthorizedAfter = 1
        var plan = EvaluationPlan(day: 1)
        plan.enqueue(try lookups.prefix(8).map { try $0.str("e164") })
        let run = await Evaluator(client: client).run(&plan, today: 1, manifest: manifest)
        XCTAssertEqual(run.error as? L1Error, .unauthorized)
        XCTAssertEqual(run.outputs.count, 5, "the first batch's outputs are returned with the error")
        XCTAssertEqual(plan.pending.count, 3)
    }

    func testNonPositiveBatchLimitsAreNormalized() async throws {
        let manifest = try await client.fetchManifest(holding: nil)
        XCTAssertEqual(EvaluationPlan(day: 1, maxBatch: 0).maxBatch, 1)
        var plan = try JSONDecoder().decode(EvaluationPlan.self, from: Data(
            #"{"pending":["+14155550100","+447700900123"],"day":1,"maxBatch":-3}"#.utf8))
        XCTAssertEqual(plan.nextChunk, 1)
        let run = await Evaluator(client: client).run(&plan, today: 1, manifest: manifest)
        XCTAssertNil(run.error)
        XCTAssertEqual(fake.batches, [1, 1])
    }

    func testContradictoryBatchLimitsEndTheRun() async throws {
        let manifest = try await client.fetchManifest(holding: nil)
        for max in [0, 5, 9] {
            fake.forcedBatchMax = max
            var plan = EvaluationPlan(day: 1)
            plan.enqueue(try lookups.prefix(5).map { try $0.str("e164") })
            let run = await Evaluator(client: client).run(&plan, today: 1, manifest: manifest)
            XCTAssertEqual(run.error as? L1Error, .malformedResponse, "max \(max)")
            XCTAssertEqual(plan.pending.count, 5)
        }
    }

    func testInvalidEndpointIsRefused() async throws {
        let m = try await client.fetchManifest(holding: nil)
        XCTAssertNotNil(m.apiURL)
        for endpoint in ["not a url", "http://l1.example.test", "https://", ""] {
            let bad = Manifest(epoch: m.epoch, prevManifestHash: m.prevManifestHash, keyEpoch: m.keyEpoch,
                               oprfPublicKey: m.oprfPublicKey, logPublicKey: m.logPublicKey, logRoot: m.logRoot,
                               apiEndpoint: endpoint, phoneMetadataVersion: m.phoneMetadataVersion,
                               filter: m.filter, keyTable: m.keyTable, bodyHash: m.bodyHash)
            XCTAssertNil(bad.apiURL, endpoint)
            do {
                _ = try await client.evaluate([try XCTUnwrap(L1.oprfInput("+14155550100"))], manifest: bad)
                XCTFail(endpoint)
            } catch let e as L1Error {
                XCTAssertEqual(e, .invalidEndpoint)
            }
            let enroll = EnrollmentClient(transport: fake, l1: client, grants: FakeGrants(e164: "+14155550100"))
            do {
                _ = try await enroll.root(own: "+14155550100", keys: try EnrollmentClientTests.keys(1), manifest: bad)
                XCTFail(endpoint)
            } catch {
                // The label's evaluation refuses first, before any enrollment request.
                XCTAssertEqual(error as? EnrollmentError, .label(.invalidEndpoint))
            }
        }
    }

    func testPublishedLayoutReadsContentAddressedPartitions() async throws {
        let published = FakeDirectory.publishing(fake)
        let key = try kat.obj("artifacts").list("directories")[1].hex("verifying_key")
        let c = L1Client(transport: published, artifactsURL: URL(string: "https://bucket.example.test/l1")!,
                         manifestKey: key, tokens: StaticToken(), layout: .published)
        let manifest = try await c.fetchManifest(holding: nil)
        var d = Directory(manifest: manifest)
        try await c.download(.filter, into: &d)
        try await c.download(.keyTable, into: &d)
        XCTAssertTrue(fake.fetched.allSatisfy { $0 == "manifest.bin" || ($0.count == 68 && $0.hasSuffix(".bin")) },
                      "only manifest.bin and partitions/{sha256}.bin")
        let l = lookups[0]
        guard case .resolved = try d.resolve(try l.hex("output")) else { return XCTFail() }
    }

    func testOnlyAPlainReasonCodeSurvivesFromAnErrorBody() throws {
        func code(_ json: String) throws -> String? { try JSONDecoder().decode(ErrorBody.self, from: Data(json.utf8)).error }
        XCTAssertEqual(try code(#"{"error":"quota_exceeded","remaining":3}"#), "quota_exceeded")
        XCTAssertNil(try code(#"{"error":"+14155550100 over quota"}"#))
        XCTAssertNil(try code(#"{"error":"Bearer eyJhbGciOi"}"#))
        XCTAssertNil(try code(#"{"error":7}"#))
        XCTAssertEqual(try JSONDecoder().decode(ErrorBody.self, from: Data(#"{"error":"x","remaining":3}"#.utf8)).remaining, 3)
    }

    func testPlanSkipsInvalidAndDuplicateNumbers() {
        var plan = EvaluationPlan(day: 1)
        plan.enqueue(["+1", "1415", "+1", "+2"])
        XCTAssertEqual(plan.pending, ["+1", "+2"])
        XCTAssertFalse(plan.description.contains("+1"))
    }
}
