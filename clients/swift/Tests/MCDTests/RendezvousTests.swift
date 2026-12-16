import Foundation
import XCTest
@testable import MCD

/// An in-process rendezvous `v1` (architecture section 5.2): whole-side replace, release of the
/// differing side, `drop` that deletes, request validation, single-spend tokens, and faults.
final class FakeRendezvous: HTTPTransport, @unchecked Sendable {
    private let lock = NSLock()
    private(set) var store: [String: [UInt8]] = [:]
    private(set) var spent: Set<String> = []
    private(set) var syncs = 0
    private(set) var paths: [String] = []
    /// Commit the next N syncs, then lose their responses.
    var loseResponses = 0
    /// Answer syncs with this body instead of the peer side.
    var malformedBody: Data?
    var failDrops = false

    func flush() { lock.withLock { store = [:] } }
    func put(_ idx: [UInt8], _ side: UInt8, _ env: [UInt8]) { lock.withLock { store["\(Hex.encode(idx)):\(side)"] = env } }

    func send(method: String, url: URL, headers: [String: String], body: Data?) async throws -> (status: Int, body: Data) {
        try lock.withLock {
            paths.append(url.path)
            let json = try XCTUnwrap(JSONSerialization.jsonObject(with: body ?? Data()) as? [String: Any])
            let idx = try XCTUnwrap(json["idx"] as? String)
            let side = try XCTUnwrap((json["side"] as? NSNumber)?.intValue)
            XCTAssertEqual(idx.count, 64)
            XCTAssertEqual(idx, idx.lowercased())
            XCTAssertTrue(side == 0 || side == 1)
            switch url.path {
            case "/v1/sync":
                XCTAssertEqual(Set(json.keys), ["idx", "side", "envelopes"])
                let auth = try XCTUnwrap(headers["Authorization"])
                XCTAssertTrue(auth.hasPrefix("PrivateToken token="))
                guard spent.insert(auth).inserted else { return (401, Data()) }
                let envs = try XCTUnwrap(json["envelopes"] as? [String])
                XCTAssertEqual(envs.count, 1)
                XCTAssertEqual(envs[0].count, 512)
                XCTAssertEqual(envs[0], envs[0].lowercased())
                store["\(idx):\(side)"] = Hex.decode(envs[0])
                syncs += 1
                if loseResponses > 0 {
                    loseResponses -= 1
                    throw URLError(.timedOut)
                }
                if let m = malformedBody { return (200, m) }
                let peer = store["\(idx):\(1 - side)"].map { [Hex.encode($0)] } ?? []
                return (200, try JSONSerialization.data(withJSONObject: ["envelopes": peer]))
            case "/v1/drop":
                XCTAssertNil(headers["Authorization"], "drop carries no token")
                if failDrops { throw URLError(.notConnectedToInternet) }
                store["\(idx):\(side)"] = nil
                return (204, Data())
            default:
                return (404, Data())
            }
        }
    }
}

final class CountingTokens: PrivacyPassTokenProvider, @unchecked Sendable {
    private let lock = NSLock()
    private(set) var issued = 0
    func token() async throws -> [UInt8] {
        lock.withLock {
            issued += 1
            return Array("token-\(issued)".utf8)
        }
    }
}

/// Records what a round persisted and what the store held at that moment.
final class Saver: @unchecked Sendable {
    private let lock = NSLock()
    private(set) var saved: [Introduction] = []
    var storeAtSave: [Int] = []
    var fail = false
    weak var fake: FakeRendezvous?

    var persist: IntroductionRunner.Persist {
        { state in
            try self.lock.withLock {
                if self.fail { throw URLError(.cannotWriteToFile) }
                self.saved.append(state)
                self.storeAtSave.append(self.fake?.store.count ?? -1)
            }
        }
    }
}

/// Records each wait before a retry, with the syncs the fake had taken at that moment. Never sleeps.
final class RetryWaits: @unchecked Sendable {
    private let lock = NSLock()
    private(set) var syncsAtWait: [Int] = []
    weak var fake: FakeRendezvous?

    var wait: @Sendable () async throws -> Void {
        { self.lock.withLock { self.syncsAtWait.append(self.fake?.syncs ?? -1) } }
    }
}

final class RendezvousTests: XCTestCase {
    var waits: RetryWaits!
    var saver: Saver!
    var fake: FakeRendezvous!
    var tokens: CountingTokens!
    var runner: IntroductionRunner!
    var x: PairKeys!
    var y: PairKeys!
    let mhash = [UInt8](repeating: 0xab, count: 32)

    override func setUpWithError() throws {
        fake = FakeRendezvous()
        saver = Saver()
        saver.fake = fake
        tokens = CountingTokens()
        waits = RetryWaits()
        waits.fake = fake
        runner = IntroductionRunner(rendezvous: RendezvousClient(transport: fake, baseURL: URL(string: "https://rv.example.test")!),
                                    tokens: tokens, waitBeforeRetry: waits.wait)
        let kx = try XCTUnwrap(DiscoveryPrivateKey(bytes: [3] + [UInt8](repeating: 0, count: 31)))
        let ky = try XCTUnwrap(DiscoveryPrivateKey(bytes: [4] + [UInt8](repeating: 0, count: 31)))
        let ex = "+14155550100", ey = "+447700900123"
        x = try L2.derive(ownE164: ex, ownPrivateKey: kx.bytes, ownPublicKey: kx.publicKey.bytes, ownGeneration: 0,
                          peer: Party(e164: ey, publicKey: ky.publicKey.bytes, generation: 2))
        y = try L2.derive(ownE164: ey, ownPrivateKey: ky.bytes, ownPublicKey: ky.publicKey.bytes, ownGeneration: 2,
                          peer: Party(e164: ex, publicKey: kx.publicKey.bytes, generation: 0))
    }

    func deposit(_ v: String) -> IntroductionRunner.Deposit {
        .init(value: Array(v.utf8), manifestEpoch: 9, manifestHash: mhash, grant: SelfCheckGrant())
    }

    func testMatchThenLeaveBothBranches() async throws {
        var sx = Introduction(), sy = Introduction()
        let dx = deposit("xmtp:x"), dy = deposit("xmtp:y")
        // The sequence in architecture section 5.2's diagram.
        var r = try await runner.round(&sx, keys: x, deposit: dx, today: 1000, persist: saver.persist)
        XCTAssertEqual(r, .stay)
        r = try await runner.round(&sy, keys: y, deposit: dy, today: 1000, persist: saver.persist)
        XCTAssertEqual(r, .stay)
        XCTAssertEqual(sy.peerValue, Array("xmtp:x".utf8))
        r = try await runner.round(&sx, keys: x, deposit: dx, today: 1001, persist: saver.persist)
        XCTAssertEqual(r, .stay)
        XCTAssertEqual(sx.peerValue, Array("xmtp:y".utf8))
        r = try await runner.round(&sy, keys: y, deposit: dy, today: 1001, persist: saver.persist)  // Y's ack, no X ack yet
        XCTAssertEqual(r, .stay)
        r = try await runner.round(&sx, keys: x, deposit: dx, today: 1002, persist: saver.persist)  // X's ack, sees Y's first
        XCTAssertEqual(r, .stay, "X's own ack was not stored before this sync, so X waits")
        XCTAssertTrue(sx.sawPeerAck)
        r = try await runner.round(&sy, keys: y, deposit: dy, today: 1002, persist: saver.persist)
        XCTAssertEqual(r, .leftAfterFirstAck)
        r = try await runner.round(&sx, keys: x, deposit: dx, today: 1003, persist: saver.persist)
        XCTAssertEqual(r, .leftAfterPeerLeft)
        XCTAssertTrue(fake.store.isEmpty, "nothing left for this pair")
        r = try await runner.round(&sx, keys: x, deposit: dx, today: 1004, persist: saver.persist)
        XCTAssertEqual(r, .alreadyLeft)
        XCTAssertEqual(tokens.issued, 7, "one token per sync (7), none per drop")
        XCTAssertFalse(fake.paths.contains { $0.contains(x.idxHex) }, "idx never in the path")
    }

    func testEmptyPeerSideAloneIsNoReasonToLeave() async throws {
        var sx = Introduction(), sy = Introduction()
        _ = try await runner.round(&sx, keys: x, deposit: deposit("x"), today: 10, persist: saver.persist)
        _ = try await runner.round(&sy, keys: y, deposit: deposit("y"), today: 10, persist: saver.persist)
        _ = try await runner.round(&sx, keys: x, deposit: deposit("x"), today: 11, persist: saver.persist)
        XCTAssertNotNil(sx.peer)
        fake.flush()
        let r = try await runner.round(&sx, keys: x, deposit: deposit("x"), today: 12, persist: saver.persist)
        XCTAssertEqual(r, .stay, "a flushed peer looks like a peer that left")
        XCTAssertFalse(sx.left)
    }

    func testLostResponseIsRetriedOnceWithAFreshToken() async throws {
        var sx = Introduction(), sy = Introduction()
        _ = try await runner.round(&sy, keys: y, deposit: deposit("y"), today: 10, persist: saver.persist)
        XCTAssertEqual(waits.syncsAtWait, [], "no wait without a lost response")
        fake.loseResponses = 1
        let r = try await runner.round(&sx, keys: x, deposit: deposit("x"), today: 10, persist: saver.persist)
        XCTAssertEqual(r, .stay)
        XCTAssertEqual(fake.syncs, 3)
        XCTAssertEqual(tokens.issued, 3)
        XCTAssertEqual(waits.syncsAtWait, [2], "one wait, after the lost sync and before its one retry")
        XCTAssertNotNil(sx.peer, "the retry's answer delivered the peer")

        // Both attempts lost: nothing changes, and the ack is not assumed stored.
        fake.loseResponses = 2
        let before = sx
        let lost = try await runner.round(&sx, keys: x, deposit: deposit("x"), today: 11, persist: saver.persist)
        XCTAssertEqual(lost, .lostResponse)
        XCTAssertEqual(waits.syncsAtWait, [2, 4], "both lost: still one wait and one retry, never a second")
        XCTAssertEqual(fake.syncs, 5)
        XCTAssertEqual(sx, before)
        XCTAssertFalse(sx.ownAckStored)
    }

    func testFailedOpenIsCountedAndStaleEnvelopesCompleteNothing() async throws {
        var sx = Introduction()
        fake.put(x.idx, y.side, [UInt8](repeating: 7, count: Envelope.length))
        var r = try await runner.round(&sx, keys: x, deposit: deposit("x"), today: 500, persist: saver.persist)
        XCTAssertEqual(r, .stay)
        XCTAssertEqual(sx.failedOpens, 1)
        XCTAssertNil(sx.peer)

        // A genuine envelope from 22 days ago, carrying ack, completes nothing.
        let old = Payload(day: 478, ack: true, manifestEpoch: 1, manifestHash: mhash, value: [1])
        fake.put(x.idx, y.side, try Envelope.seal(old, keys: y))
        r = try await runner.round(&sx, keys: x, deposit: deposit("x"), today: 500, persist: saver.persist)
        XCTAssertEqual(r, .stay)
        XCTAssertNil(sx.peer)
        XCTAssertFalse(sx.sawPeerAck)
        XCTAssertEqual(sx.failedOpens, 2)

        // Authenticated, but two days ahead or under a field tag no suite uses yet: failed opens too.
        let ahead = Payload(day: 502, ack: true, manifestEpoch: 1, manifestHash: mhash, value: [1])
        let tagged = Payload(day: 500, fieldTag: 0x02, ack: true, manifestEpoch: 1, manifestHash: mhash, value: [1])
        for p in [ahead, tagged] {
            fake.put(x.idx, y.side, try Envelope.seal(p, keys: y))
            r = try await runner.round(&sx, keys: x, deposit: deposit("x"), today: 500, persist: saver.persist)
            XCTAssertEqual(r, .stay)
        }
        XCTAssertNil(sx.peer)
        XCTAssertEqual(sx.failedOpens, 4)

        // A rollback below the highest accepted day is one more.
        let current = Payload(day: 500, ack: false, manifestEpoch: 1, manifestHash: mhash, value: [1])
        let rollback = Payload(day: 499, ack: false, manifestEpoch: 1, manifestHash: mhash, value: [2])
        for p in [current, rollback] {
            fake.put(x.idx, y.side, try Envelope.seal(p, keys: y))
            _ = try await runner.round(&sx, keys: x, deposit: deposit("x"), today: 500, persist: saver.persist)
        }
        XCTAssertEqual(sx.peer?.value, [1])
        XCTAssertEqual(sx.failedOpens, 5)
        let decoded = try JSONDecoder().decode(Introduction.self, from: JSONEncoder().encode(sx))
        XCTAssertEqual(decoded.failedOpens, 5, "the count is part of the persisted state")
    }

    func testFailedOpensAreReportedOnceAndKeptWhenTheReportFails() async throws {
        final class Reporter: FailedOpenReporter, @unchecked Sendable {
            var reports: [Int] = []
            var fail = false
            func report(count: Int) async throws {
                if fail { throw RendezvousError.lostResponse }
                reports.append(count)
            }
        }
        var a = Introduction(), b = Introduction()
        a.failedOpens = 2
        b.failedOpens = 3
        var states = [a, b]
        let reporter = Reporter()
        reporter.fail = true
        do {
            try await Introduction.reportFailedOpens(&states, to: reporter)
            XCTFail("the report threw")
        } catch {}
        XCTAssertEqual(states.map(\.failedOpens), [2, 3])
        reporter.fail = false
        try await Introduction.reportFailedOpens(&states, to: reporter)
        try await Introduction.reportFailedOpens(&states, to: reporter)
        XCTAssertEqual(reporter.reports, [5])
        XCTAssertEqual(states.map(\.failedOpens), [0, 0])
    }

    func testCapClockStartsEvenWhenTheFirstDepositLosesBothResponses() async throws {
        var sx = Introduction()
        fake.loseResponses = 2
        let r = try await runner.round(&sx, keys: x, deposit: deposit("x"), today: 100, persist: saver.persist)
        XCTAssertEqual(r, .lostResponse)
        XCTAssertEqual(sx.firstDay, 100, "both writes may have committed")
        let capped = try await runner.round(&sx, keys: x, deposit: deposit("x"), today: 190, persist: saver.persist)
        XCTAssertEqual(capped, .capped)
    }

    func testStateIsPersistedBeforeEveryDrop() async throws {
        var sx = Introduction(), sy = Introduction()
        for day: UInt32 in 1000...1002 {
            _ = try await runner.round(&sx, keys: x, deposit: deposit("x"), today: day, persist: saver.persist)
            _ = try await runner.round(&sy, keys: y, deposit: deposit("y"), today: day, persist: saver.persist)
        }
        XCTAssertTrue(sy.left)
        let saved = try XCTUnwrap(saver.saved.last)
        XCTAssertTrue(saved.leaving)
        XCTAssertFalse(saved.left)
        XCTAssertEqual(saved.peerValue, Array("x".utf8), "the peer's material is durable before the drop")
        XCTAssertEqual(saver.storeAtSave.last, 2, "persisted while both records were still stored")

        // A failed save stops the drop: the record stays, and the next round retries the leave.
        saver.fail = true
        do {
            _ = try await runner.round(&sx, keys: x, deposit: deposit("x"), today: 1003, persist: saver.persist)
            XCTFail("dropped without persisting")
        } catch {}
        XCTAssertTrue(sx.leaving)
        XCTAssertFalse(sx.left)
        XCTAssertEqual(fake.store.count, 1, "X's record is still there")
        saver.fail = false
        let r = try await runner.round(&sx, keys: x, deposit: deposit("x"), today: 1003, persist: saver.persist)
        XCTAssertEqual(r, .alreadyLeft)
        XCTAssertTrue(fake.store.isEmpty)
    }

    func testWithoutADepositNothingIsSyncedAndDropsStillGo() async throws {
        var sx = Introduction(), sy = Introduction()
        do {
            _ = try await runner.round(&sx, keys: x, deposit: nil, today: 100, persist: saver.persist)
            XCTFail("synced without a deposit")
        } catch {
            XCTAssertEqual(error as? Directory.Failure, .selfCheckRequired)
        }
        // A deposit a later check revoked is refused the same way.
        let revoked = deposit("x")
        revoked.grant.revoke()
        do {
            _ = try await runner.round(&sx, keys: x, deposit: revoked, today: 100, persist: saver.persist)
            XCTFail("synced with a revoked deposit")
        } catch {
            XCTAssertEqual(error as? Directory.Failure, .selfCheckRequired)
        }
        XCTAssertNil(sx.firstDay)
        XCTAssertTrue(fake.store.isEmpty)

        // A leave whose drop did not go is retried without a deposit.
        _ = try await runner.round(&sx, keys: x, deposit: deposit("x"), today: 100, persist: saver.persist)
        _ = try await runner.round(&sy, keys: y, deposit: deposit("y"), today: 100, persist: saver.persist)
        saver.fail = true
        do {
            try await runner.withdraw(&sx, keys: x, persist: saver.persist)
            XCTFail("dropped without persisting")
        } catch {}
        saver.fail = false
        let retried = try await runner.round(&sx, keys: x, deposit: nil, today: 101, persist: saver.persist)
        XCTAssertEqual(retried, .alreadyLeft)
        XCTAssertTrue(sx.left)
        // The 90-day cap's drop needs no deposit either.
        let capped = try await runner.round(&sy, keys: y, deposit: nil, today: 190, persist: saver.persist)
        XCTAssertEqual(capped, .capped)
        XCTAssertTrue(fake.store.isEmpty)
        XCTAssertEqual(tokens.issued, 2)
    }

    func testUnrequitedCap() async throws {
        var sx = Introduction()
        _ = try await runner.round(&sx, keys: x, deposit: deposit("x"), today: 100, persist: saver.persist)
        var r = try await runner.round(&sx, keys: x, deposit: deposit("x"), today: 189, persist: saver.persist)
        XCTAssertEqual(r, .stay)
        r = try await runner.round(&sx, keys: x, deposit: deposit("x"), today: 190, persist: saver.persist)
        XCTAssertEqual(r, .capped)
        XCTAssertTrue(fake.store.isEmpty)
    }

    func testPeerViewsAreKeptUntilResolved() async throws {
        var sx = Introduction(), sy = Introduction()
        let ahead = IntroductionRunner.Deposit(value: Array("y".utf8), manifestEpoch: 11, manifestHash: mhash,
                                               grant: SelfCheckGrant())
        _ = try await runner.round(&sy, keys: y, deposit: deposit("y"), today: 10, persist: saver.persist)  // epoch 9
        _ = try await runner.round(&sx, keys: x, deposit: deposit("x"), today: 10, persist: saver.persist)
        _ = try await runner.round(&sy, keys: y, deposit: ahead, today: 11, persist: saver.persist)          // epoch 11
        _ = try await runner.round(&sx, keys: x, deposit: deposit("x"), today: 11, persist: saver.persist)
        XCTAssertEqual(Set(sx.peerViews.keys), [9, 11], "a newer payload does not overwrite an unresolved claim")

        // This side holds epoch 10: 9 compares now, 11 stays pending.
        var r = sx.resolveViews(newestEpoch: 10) { $0 == 9 ? self.mhash : nil }
        XCTAssertEqual(r, [9: .match, 11: .pending(epoch: 11)])
        XCTAssertEqual(Set(sx.peerViews.keys), [11])
        r = sx.resolveViews(newestEpoch: 11) { _ in [UInt8](repeating: 1, count: 32) }
        XCTAssertEqual(r, [11: .mismatch])
        XCTAssertTrue(sx.peerViews.isEmpty)

        var flood = Introduction()
        for e: UInt64 in 0..<40 {
            flood.record(view: Payload(day: 1, ack: false, manifestEpoch: e, manifestHash: mhash, value: []))
        }
        XCTAssertEqual(flood.peerViews.count, Introduction.maxPeerViews)
        XCTAssertEqual(flood.peerViews.keys.min(), 24, "the oldest epochs go first")
        XCTAssertEqual(flood.resolveViews(newestEpoch: 100) { _ in nil }.values.allSatisfy { $0 == .nothingToCompare }, true)
    }

    func testMalformedSyncAnswerIsNeverAnEmptyPeerSide() async throws {
        var sx = Introduction(), sy = Introduction()
        _ = try await runner.round(&sx, keys: x, deposit: deposit("x"), today: 100, persist: saver.persist)
        _ = try await runner.round(&sy, keys: y, deposit: deposit("y"), today: 100, persist: saver.persist)
        _ = try await runner.round(&sy, keys: y, deposit: deposit("y"), today: 101, persist: saver.persist)  // Y acks
        _ = try await runner.round(&sx, keys: x, deposit: deposit("x"), today: 101, persist: saver.persist)  // X sees Y's ack
        XCTAssertTrue(sx.sawPeerAck)
        // With the peer's ack seen, an empty side would trigger the second branch. A body that
        // does not parse must not count as one.
        for body in ["{}", "{\"envelopes\": null}", "{\"envelopes\": [\"zz\"]}", "not json"] {
            fake.malformedBody = Data(body.utf8)
            let before = sx
            do {
                _ = try await runner.round(&sx, keys: x, deposit: deposit("x"), today: 102, persist: saver.persist)
                XCTFail("\(body) was accepted")
            } catch let e as RendezvousError {
                XCTAssertEqual(e, .malformedResponse)
            }
            XCTAssertEqual(sx, before)
            XCTAssertFalse(sx.leaving)
        }
    }

    func testStuckPairIsCappedToo() async throws {
        var sx = Introduction(), sy = Introduction()
        _ = try await runner.round(&sx, keys: x, deposit: deposit("x"), today: 100, persist: saver.persist)
        _ = try await runner.round(&sy, keys: y, deposit: deposit("y"), today: 100, persist: saver.persist)
        _ = try await runner.round(&sy, keys: y, deposit: deposit("y"), today: 101, persist: saver.persist)  // Y acks
        _ = try await runner.round(&sx, keys: x, deposit: deposit("x"), today: 101, persist: saver.persist)  // X sees Y's ack first, waits
        XCTAssertTrue(sx.sawPeerAck)
        XCTAssertFalse(sx.left)
        let r = try await runner.round(&sx, keys: x, deposit: deposit("x"), today: 190, persist: saver.persist)
        XCTAssertEqual(r, .capped)
    }

    func testFailedDropIsRetriedWithoutSyncing() async throws {
        var sx = Introduction()
        _ = try await runner.round(&sx, keys: x, deposit: deposit("x"), today: 100, persist: saver.persist)
        fake.failDrops = true
        do {
            _ = try await runner.round(&sx, keys: x, deposit: deposit("x"), today: 190, persist: saver.persist)
            XCTFail("drop should have failed")
        } catch let e as RendezvousError {
            XCTAssertEqual(e, .lostResponse)
        }
        XCTAssertTrue(sx.leaving)
        fake.failDrops = false
        let syncs = fake.syncs
        let r = try await runner.round(&sx, keys: x, deposit: deposit("x"), today: 191, persist: saver.persist)
        XCTAssertEqual(r, .alreadyLeft)
        XCTAssertEqual(fake.syncs, syncs, "a pair that is leaving never syncs again")
        XCTAssertTrue(sx.left)
    }

    func testWithdrawPersistsTheDecisionThenDrops() async throws {
        var sx = Introduction(), sy = Introduction()
        _ = try await runner.round(&sx, keys: x, deposit: deposit("x"), today: 10, persist: saver.persist)
        _ = try await runner.round(&sy, keys: y, deposit: deposit("y"), today: 10, persist: saver.persist)
        fake.failDrops = true
        do {
            try await runner.withdraw(&sx, keys: x, persist: saver.persist)
            XCTFail("the drop should have failed")
        } catch {}
        XCTAssertTrue(sx.leaving)
        XCTAssertEqual(saver.saved.last?.leaving, true, "persisted before the drop")
        fake.failDrops = false
        let syncs = fake.syncs
        let r = try await runner.round(&sx, keys: x, deposit: deposit("x"), today: 11, persist: saver.persist)
        XCTAssertEqual(r, .alreadyLeft, "the next round retries the drop, never syncs")
        XCTAssertEqual(fake.syncs, syncs)
        XCTAssertTrue(sx.left)
        try await runner.withdraw(&sx, keys: x, persist: saver.persist)  // already left: nothing sent
        XCTAssertEqual(fake.store.count, 1, "only Y's record remains")
    }

    func testHTTPErrorsAndStateCodable() async throws {
        let client = RendezvousClient(transport: fake, baseURL: URL(string: "https://rv.example.test")!)
        let env = try Envelope.seal(Payload(day: 1, ack: false, manifestEpoch: 1, manifestHash: mhash, value: []), keys: x)
        _ = try await client.sync(idx: x.idx, side: x.side, envelope: env, token: [1])
        do {
            _ = try await client.sync(idx: x.idx, side: x.side, envelope: env, token: [1])
            XCTFail("a spent token was accepted")
        } catch {
            XCTAssertEqual(error, .http(status: 401, code: nil))
        }
        var s = Introduction()
        _ = try await runner.round(&s, keys: x, deposit: deposit("x"), today: 3, persist: saver.persist)
        let decoded = try JSONDecoder().decode(Introduction.self, from: JSONEncoder().encode(s))
        XCTAssertEqual(decoded, s)
        XCTAssertEqual("\(s)", "Introduction(..)")
    }
}
