import Foundation
import XCTest
@testable import MCD

/// One phone: its client and the fakes it talks to.
struct Phone {
    let client: MCDClient
    let storage: MemoryStorage
    let phone: FakePhone
    let contacts: FakeContacts
    let wallet: FakeWallet
}

final class ClientTests: XCTestCase {
    static let a = "+14155550100", b = "+14155550101", c = "+14155550102"
    var directory: FakeDirectory!
    var world: FakeWorld!
    var rendezvous: TwoSidedRendezvous!
    var builder: TestBuilder!
    var clock: TestClock!

    override func setUpWithError() throws {
        directory = try FakeDirectory()
        world = try FakeWorld(directory: directory)
        rendezvous = TwoSidedRendezvous()
        builder = TestBuilder(directory: directory)
        // Noon UTC, so a lookup's 24 to 48 h delay always lands on a later UTC day.
        clock = TestClock(Date(timeIntervalSince1970: 20_000 * 86_400 + 43_200))
        world.keyNotBefore = 20_000 * 86_400
        try builder.publish()
    }

    var config: MCDConfig {
        MCDConfig(trustRelayURL: URL(string: "https://tr.test")!, siweDomain: "tr.test", siweURI: "https://tr.test",
                  siweChainID: 324, artifactsURL: URL(string: "https://dir.test/l1/")!,
                  artifactLayout: .builderDirectory, manifestKey: builder.manifestKeyHex,
                  rendezvousURL: URL(string: "https://rv.test")!, issuerName: "tr.test", originInfo: "rv.test")
    }

    /// For the test-timing cases: the next phones get this `testTiming`, and whether the build is debug.
    var testTiming: TestTiming?
    var debugBuild = false

    func makePhone(_ own: String, wallet: String, book: [MCDContact], storage: MemoryStorage = MemoryStorage(),
                   signals: FleetSignalReporter? = nil, card: ContactCard? = nil) throws -> Phone {
        let phone = FakePhone(own), contacts = FakeContacts(book), w = FakeWallet(address: wallet)
        let providers = MCDProviders(phone: phone, contacts: contacts,
                                     card: FakeCard(card: card ?? ContactCard(wallet: wallet)), wallet: w,
                                     storage: storage, clock: clock, signals: signals, transport: world,
                                     rendezvousTransport: rendezvous)
        var c = config
        c.testTiming = testTiming
        let client = try MCDClient(config: c, providers: providers, tokenBatch: 10, debugBuild: debugBuild,
                                   waitBeforeRetry: {})
        return Phone(client: client, storage: storage, phone: phone, contacts: contacts, wallet: w)
    }

    /// Two opted-in phones with each other in their books, and a directory that publishes both.
    func pair() async throws -> (Phone, Phone) {
        let pa = try makePhone(Self.a, wallet: "0xA", book: [MCDContact(id: "bob", numbers: ["(415) 555-0101"])])
        let pb = try makePhone(Self.b, wallet: "0xB", book: [MCDContact(id: "alice", numbers: [Self.a])])
        try await pa.client.optIn()
        try await pb.client.optIn()
        try builder.publish()
        return (pa, pb)
    }

    func day(_ phones: Phone...) async throws {
        clock.advance(days: 1)
        directory.newDay()
        for p in phones { _ = try await p.client.runDailyRound() }
    }

    func events(_ c: MCDClient) -> AsyncStream<MCDEvent> { c.events }

    // MARK: The whole flow

    func testTwoPhonesIntroduceConnectAndLeave() async throws {
        let (pa, pb) = try await pair()
        let stream = pa.client.events
        let collector = Task {
            var got: [MCDEvent] = []
            for await e in stream { got.append(e) }
            return got
        }
        try await Task.sleep(nanoseconds: 10_000_000)

        _ = try await pa.client.runDailyRound()
        _ = try await pb.client.runDailyRound()
        var s = await pa.client.currentState()
        XCTAssertEqual(s.enrollment, .active(generation: 0))
        let bobMatch = try XCTUnwrap(s.contacts["bob"]?.matches.first)
        XCTAssertEqual(bobMatch.status, .onNodle)
        XCTAssertEqual(rendezvous.syncs, 0, "no sync in the session, nor the day, of the lookup")

        for _ in 0..<6 { try await day(pa, pb) }

        s = await pa.client.currentState()
        XCTAssertEqual(s.contacts["bob"]?.matches.first?.status, .connected(ContactCard(wallet: "0xB"), left: true))
        let t = await pb.client.currentState()
        XCTAssertEqual(t.contacts["alice"]?.matches.first?.status, .connected(ContactCard(wallet: "0xA"), left: true))
        XCTAssertTrue(rendezvous.sides.isEmpty, "both sides dropped after the match")
        XCTAssertEqual(rendezvous.drops, 2)
        XCTAssertEqual(rendezvous.hosts, ["rv.test"], "the rendezvous transport carries only rendezvous traffic")
        XCTAssertFalse(world.paths.contains { $0.contains("sync") || $0.contains("drop") })

        try await Task.sleep(nanoseconds: 10_000_000)
        collector.cancel()
        let got = await collector.value
        XCTAssertTrue(got.contains(.matchesFound([bobMatch.matchID: ["bob"]])))
        XCTAssertTrue(got.contains(.connected(matchID: bobMatch.matchID, contactIDs: ["bob"], card: ContactCard(wallet: "0xB"))))

        // A matched pair costs nothing more.
        let syncs = rendezvous.syncs
        try await day(pa, pb)
        XCTAssertEqual(rendezvous.syncs, syncs)
    }

    // MARK: Test timing

    func status(_ p: Phone, _ id: String) async -> ContactStatus? {
        await p.client.currentState().contacts[id]?.matches.first?.status
    }

    func testTestTimingCompletesAnIntroductionInMinutes() async throws {
        testTiming = TestTiming(testNumbers: [Self.a, Self.b])
        debugBuild = true
        let (pa, pb) = try await pair()
        _ = try await pa.client.runDailyRound()
        _ = try await pb.client.runDailyRound()
        let active = await pa.client.currentState().testTimingActive
        XCTAssertTrue(active)
        XCTAssertEqual(rendezvous.syncs, 0, "the lookup's own session never syncs, even with no delay")
        let start = clock.now()
        for _ in 0..<20 {
            let doneA = await status(pa, "bob") == .connected(ContactCard(wallet: "0xB"), left: true)
            let doneB = await status(pb, "alice") == .connected(ContactCard(wallet: "0xA"), left: true)
            if doneA && doneB { break }
            clock.advance(days: 30.0 / 86_400)
            _ = try await pa.client.runDailyRound()
            _ = try await pb.client.runDailyRound()
            // A second round inside the interval spends no token.
            let syncs = rendezvous.syncs
            _ = try await pa.client.runDailyRound()
            _ = try await pb.client.runDailyRound()
            XCTAssertEqual(rendezvous.syncs, syncs)
        }
        let finalA = await status(pa, "bob")
        let finalB = await status(pb, "alice")
        XCTAssertEqual(finalA, .connected(ContactCard(wallet: "0xB"), left: true))
        XCTAssertEqual(finalB, .connected(ContactCard(wallet: "0xA"), left: true))
        XCTAssertLessThanOrEqual(clock.now().timeIntervalSince(start), 600)
        let next = await pa.client.nextRoundDate()
        XCTAssertEqual(next, clock.now().addingTimeInterval(30))
    }

    func testASyncThatSpentATokenAndFailedIsThatIntervalsStep() async throws {
        testTiming = TestTiming(testNumbers: [Self.a, Self.b])
        debugBuild = true
        let (pa, _) = try await pair()
        _ = try await pa.client.runDailyRound()
        clock.advance(days: 30.0 / 86_400)
        rendezvous.failNextSyncs = 1
        _ = try await pa.client.runDailyRound()
        XCTAssertEqual(rendezvous.syncs, 1, "the failed sync reached the rendezvous and spent its token")
        // Inside the same interval: no second sync for that introduction.
        _ = try await pa.client.runDailyRound()
        XCTAssertEqual(rendezvous.syncs, 1)
        clock.advance(days: 30.0 / 86_400)
        _ = try await pa.client.runDailyRound()
        XCTAssertEqual(rendezvous.syncs, 2)
    }

    func testARestartWithoutTestTimingKeepsTheNormalFirstSyncDelay() async throws {
        testTiming = TestTiming(testNumbers: [Self.a, Self.b])
        debugBuild = true
        let (pa, pb) = try await pair()
        // Opt-in under test timing: the next round is one interval away, not tomorrow.
        let maybeAfterOptIn = await pa.client.nextRoundDate()
        let afterOptIn = try XCTUnwrap(maybeAfterOptIn)
        XCTAssertLessThanOrEqual(afterOptIn.timeIntervalSince(clock.now()), 30)
        _ = try await pa.client.runDailyRound()
        _ = try await pb.client.runDailyRound()
        // The introductions were created under test timing. Reopen both as release builds.
        debugBuild = false
        let pa2 = try makePhone(Self.a, wallet: "0xA", book: [MCDContact(id: "bob", numbers: ["(415) 555-0101"])],
                                storage: pa.storage)
        let pb2 = try makePhone(Self.b, wallet: "0xB", book: [MCDContact(id: "alice", numbers: [Self.a])],
                                storage: pb.storage)
        clock.advance(days: 60.0 / 86_400)
        _ = try await pa2.client.runDailyRound()
        _ = try await pb2.client.runDailyRound()
        let active = await pa2.client.currentState().testTimingActive
        XCTAssertFalse(active)
        XCTAssertEqual(rendezvous.syncs, 0, "before the first-sync window")
        clock.advance(days: (16 * 60) / 86_400.0)
        await pa2.client.onForeground()
        await pb2.client.onForeground()
        XCTAssertGreaterThan(rendezvous.syncs, 0, "after dueAt, foreground L2 drain syncs")
    }

    func testTestTimingIsIgnoredInReleaseBuildsAndForOtherNumbers() async throws {
        for (debug, numbers) in [(false, Set([Self.a, Self.b])), (true, Set(["+16505550150"]))] {
            try setUpWithError()
            testTiming = TestTiming(testNumbers: numbers)
            debugBuild = debug
            let (pa, pb) = try await pair()
            _ = try await pa.client.runDailyRound()
            _ = try await pb.client.runDailyRound()
            let active = await pa.client.currentState().testTimingActive
            XCTAssertFalse(active)
            clock.advance(days: 60.0 / 86_400)
            _ = try await pa.client.runDailyRound()
            _ = try await pb.client.runDailyRound()
            XCTAssertEqual(rendezvous.syncs, 0, "still the daily cadence")
            let maybeNext = await pa.client.nextRoundDate()
            let next = try XCTUnwrap(maybeNext)
            let until = next.timeIntervalSince(clock.now())
            XCTAssertGreaterThanOrEqual(until, 60)
            XCTAssertLessThan(until, CadenceRules.firstDueMin + CadenceRules.firstDueSpan + 1)
        }
    }

    func testOneStepADayWithTheLostResponseRetryInsideIt() async throws {
        let (pa, pb) = try await pair()
        _ = try await pa.client.runDailyRound()
        _ = try await pb.client.runDailyRound()
        clock.advance(days: 2)
        rendezvous.loseNextResponses = 1
        let summary = try await pa.client.runDailyRound()
        XCTAssertEqual(rendezvous.syncs, 2, "the lost response was retried once, with a fresh token")
        XCTAssertEqual(summary.steps, 1)
        let again = try await pa.client.runDailyRound()
        XCTAssertTrue(again.alreadyRanToday)
        XCTAssertEqual(rendezvous.syncs, 2, "a second round the same day sends nothing")
        let s = await pa.client.currentState()
        XCTAssertEqual(s.contacts["bob"]?.matches.first?.status, .introducing(sinceDay: Epoch.day(of: clock.now())))
    }

    func testNothingSyncsBeforeTheDueTimeEvenOnANewDay() async throws {
        let (pa, _) = try await pair()
        // Stay well inside the 2–15 minute first-due window while crossing UTC midnight.
        clock.advance(days: (86_400 - 30) / 86_400.0) // 30 s before midnight
        _ = try await pa.client.runDailyRound()
        clock.advance(days: 45.0 / 86_400) // past midnight, still < 2 min since lookup
        directory.newDay()
        _ = try await pa.client.runDailyRound()
        XCTAssertEqual(rendezvous.syncs, 0, "a calendar day alone does not separate sessions")
    }

    // MARK: Onboarding

    func testOptInVerifiesThenEnrollsWithOneCredentialEach() async throws {
        let p = try makePhone(Self.a, wallet: "0xA", book: [])
        try await p.client.optIn()
        XCTAssertEqual(p.phone.purposes, [.verifyNumber, .enroll])
        XCTAssertEqual(directory.records[Self.a]?.count, 1)
        let s = await p.client.currentState()
        if case .awaitingDirectory = s.enrollment {} else { XCTFail("\(s.enrollment)") }
        XCTAssertNotNil(p.storage.records[.seed])
        XCTAssertEqual(directory.spent, 2, "the label and the own number: two of the day's quota")
        let next = await p.client.nextRoundDate()
        XCTAssertEqual(next.map { Epoch.day(of: $0) }, Epoch.day(of: clock.now()) + 1)
    }

    func testOptInSkipsVerificationWhenTheWalletIsAlreadyVerified() async throws {
        world.verified.insert("0xA")
        let p = try makePhone(Self.a, wallet: "0xA", book: [])
        try await p.client.optIn()
        XCTAssertEqual(p.phone.purposes, [.enroll])
        do {
            try await p.client.optIn()
            XCTFail("opted in twice")
        } catch {
            XCTAssertEqual(error as? MCDError, .alreadyOptedIn)
        }
    }

    func testAGrantForAnotherNumberIsNeverSpent() async throws {
        world.grantNumberOverride = Self.c
        let p = try makePhone(Self.a, wallet: "0xA", book: [])
        do {
            try await p.client.optIn()
            XCTFail("enrolled with another number's grant")
        } catch {
            XCTAssertEqual(error as? MCDError, .grantForAnotherNumber)
        }
        XCTAssertNil(directory.records[Self.a])
        XCTAssertNil(directory.records[Self.c])
    }

    func testCancelledSignInEnrollsNothing() async throws {
        let p = try makePhone(Self.a, wallet: "0xA", book: [])
        p.phone.cancel = true
        do {
            try await p.client.optIn()
            XCTFail()
        } catch {
            XCTAssertEqual(error as? MCDError, .phoneVerificationCancelled)
        }
        let s = await p.client.currentState()
        XCTAssertEqual(s.enrollment, .notOptedIn)
    }

    func testANumberEnrolledElsewhereNeedsConfirmationThenReroots() async throws {
        let other = try makePhone(Self.a, wallet: "0xOld", book: [])
        try await other.client.optIn()
        let p = try makePhone(Self.a, wallet: "0xA", book: [])
        do {
            try await p.client.optIn()
            XCTFail("rooted over another install")
        } catch {
            XCTAssertEqual(error as? MCDError, .actionRequired(.confirmReroot))
        }
        var s = await p.client.currentState()
        XCTAssertEqual(s.attention, [.confirmReroot])
        XCTAssertEqual(s.enrollment, .notOptedIn)

        world.rerootRateLimited = true
        do {
            try await p.client.confirmReroot()
            XCTFail()
        } catch {
            XCTAssertEqual(error as? MCDError, .rateLimited(.reroot))
        }
        world.rerootRateLimited = false
        try await p.client.confirmReroot()
        s = await p.client.currentState()
        XCTAssertEqual(s.attention, [])
        XCTAssertEqual(directory.records[Self.a]?.last?.link.generation, 1)
        XCTAssertEqual(directory.records[Self.a]?.last?.link.kind, .reroot)

        // The other install's own record no longer matches: it stops depositing.
        try builder.publish()
        _ = try await other.client.runDailyRound()
        let o = await other.client.currentState()
        XCTAssertEqual(o.enrollment, .paused(.recordSubstituted))
    }

    // MARK: Contacts

    func testMatchesAreTrackedPerNumber() async throws {
        let pa = try makePhone(Self.a, wallet: "0xA", book: [
            MCDContact(id: "bob", numbers: [Self.b, Self.c]),
            MCDContact(id: "bob-work", numbers: ["+1 415 555 0101"]),
        ])
        let pb = try makePhone(Self.b, wallet: "0xB", book: [])
        try await pa.client.optIn()
        try await pb.client.optIn()
        try builder.publish()
        _ = try await pa.client.runDailyRound()
        let s = await pa.client.currentState()
        let bob = try XCTUnwrap(s.contacts["bob"]?.matches)
        XCTAssertEqual(bob.count, 2, "two numbers, two matches")
        XCTAssertTrue(bob.map(\.status).contains(.onNodle))
        XCTAssertTrue(bob.map(\.status).contains(.notOnNodle))
        let shared = try XCTUnwrap(s.contacts["bob-work"]?.matches.first)
        XCTAssertTrue(bob.contains(shared), "a shared number has one match under both contacts")
    }

    func testCancelledIntroductionWithdrawsAndStopsSyncing() async throws {
        let (pa, pb) = try await pair()
        _ = try await pa.client.runDailyRound()
        _ = try await pb.client.runDailyRound()
        clock.advance(days: 2)
        _ = try await pa.client.runDailyRound()
        XCTAssertEqual(rendezvous.syncs, 1)
        let s = await pa.client.currentState()
        let m = try XCTUnwrap(s.contacts["bob"]?.matches.first)
        try await pa.client.cancelIntroduction(matchID: m.matchID)
        XCTAssertEqual(rendezvous.drops, 1)
        try await day(pa)
        XCTAssertEqual(rendezvous.syncs, 1, "a cancelled introduction never syncs again")
        do {
            try await pa.client.cancelIntroduction(matchID: "nope")
            XCTFail()
        } catch {
            XCTAssertEqual(error as? MCDError, .unknownMatch)
        }
    }

    func testANumberThatLeavesTheBookIsWithdrawn() async throws {
        let (pa, pb) = try await pair()
        _ = try await pa.client.runDailyRound()
        _ = try await pb.client.runDailyRound()
        clock.advance(days: 2)
        _ = try await pa.client.runDailyRound()
        // No snapshot, as on a cold launch before the book is read: nothing was removed.
        pa.contacts.book = nil
        try await day(pa)
        XCTAssertEqual(rendezvous.drops, 0)
        let kept = await pa.client.currentState()
        XCTAssertNotNil(kept.contacts["bob"])
        pa.contacts.book = []
        try await day(pa)
        XCTAssertEqual(rendezvous.drops, 1)
        let s = await pa.client.currentState()
        XCTAssertNil(s.contacts["bob"])
    }

    // MARK: Leaving

    func testDeleteWithdrawsDepositsDeletesTheEnrollmentAndKeepsOnlyFailedDrops() async throws {
        let (pa, pb) = try await pair()
        _ = try await pa.client.runDailyRound()
        _ = try await pb.client.runDailyRound()
        clock.advance(days: 2)
        _ = try await pa.client.runDailyRound()
        rendezvous.failDrops = true
        try await pa.client.deleteMyData()
        XCTAssertNil(directory.records[Self.a], "the directory deleted the enrollment")
        XCTAssertEqual(pa.phone.purposes.last, .delete)
        XCTAssertNil(pa.storage.records[.seed])
        XCTAssertNil(pa.storage.records[.tokens])
        XCTAssertTrue(world.verified.contains("0xA"), "the app's wallet stays bound to its number")
        let s = await pa.client.currentState()
        XCTAssertEqual(s.enrollment, .notOptedIn)
        XCTAssertTrue(s.contacts.isEmpty)

        rendezvous.failDrops = false
        clock.advance(days: 1)
        _ = try await pa.client.runDailyRound()
        XCTAssertEqual(rendezvous.drops, 1, "the failed drop was retried")
        XCTAssertTrue(rendezvous.sides.values.allSatisfy { $0.count <= 1 })
    }

    func testDeleteRefusesAGrantForAnotherNumber() async throws {
        let p = try makePhone(Self.a, wallet: "0xA", book: [])
        try await p.client.optIn()
        world.grantNumberOverride = Self.c
        do {
            try await p.client.deleteMyData()
            XCTFail()
        } catch {
            XCTAssertEqual(error as? MCDError, .grantForAnotherNumber)
        }
        XCTAssertNotNil(directory.records[Self.a])
    }

    // MARK: Recovery

    func testRecoveryCalls() async throws {
        let p = try makePhone(Self.a, wallet: "0xA", book: [])
        try await p.client.optIn()
        try await p.client.verifyPhoneAgain()
        try await p.client.revokeOtherDevices()
        XCTAssertEqual(world.revokes, 1)
        p.phone.e164 = Self.c
        do {
            try await p.client.verifyPhoneAgain()
            XCTFail()
        } catch {
            XCTAssertEqual(error as? MCDError, .numberChanged)
        }
        try await p.client.reset()
        let s = await p.client.currentState()
        XCTAssertEqual(s.enrollment, .notOptedIn)
        XCTAssertNil(p.storage.records[.seed])
    }

    func testCohortFullAsksTheUser() async throws {
        world.cohortFull = true
        let p = try makePhone(Self.a, wallet: "0xA", book: [])
        do {
            try await p.client.optIn()
            XCTFail()
        } catch {}
        var s = await p.client.currentState()
        XCTAssertEqual(s.attention, [.tooManyDevices])
        try await p.client.revokeOtherDevices()
        s = await p.client.currentState()
        XCTAssertEqual(s.attention, [])
    }

    func testUnreadableStateAsksForAReset() async throws {
        let storage = MemoryStorage()
        storage.records[.state] = Array("not json".utf8)
        let p = try makePhone(Self.a, wallet: "0xA", book: [], storage: storage)
        do {
            _ = try await p.client.runDailyRound()
            XCTFail()
        } catch {
            XCTAssertEqual(error as? MCDError, .actionRequired(.resetRequired))
        }
        let s = await p.client.currentState()
        XCTAssertEqual(s.attention, [.resetRequired])
        try await p.client.reset()
        let t = await p.client.currentState()
        XCTAssertEqual(t.attention, [])
    }

    func testDamagedSessionsOrTokensAskForAResetInsteadOfFailingConstruction() async throws {
        for (record, own) in [(MCDRecord.sessions, Self.a), (.tokens, Self.b)] {
            let storage = MemoryStorage()
            storage.records[record] = Array("not json".utf8)
            let p = try makePhone(own, wallet: "0x\(own)", book: [], storage: storage)
            let s = await p.client.currentState()
            XCTAssertEqual(s.attention, [.resetRequired], "\(record)")
            do {
                try await p.client.optIn()
                XCTFail()
            } catch {
                XCTAssertEqual(error as? MCDError, .actionRequired(.resetRequired))
            }
            try await p.client.reset()
            XCTAssertNil(storage.records[record])
            try await p.client.optIn()
            let t = await p.client.currentState()
            XCTAssertEqual(t.attention, [])
        }
    }

    func testALockedDeviceIsNotDamage() async throws {
        let storage = LockedStorage()
        let p = try makePhone(Self.a, wallet: "0xA", book: [], storage: storage)
        do {
            _ = try await p.client.runDailyRound()
            XCTFail()
        } catch {
            XCTAssertEqual(error as? MCDError, .storageLocked)
        }
        let s = await p.client.currentState()
        XCTAssertEqual(s.attention, [], "no reset asked for a locked phone")
    }

    func testStorageProtectionIsASetting() async throws {
        let p = try makePhone(Self.a, wallet: "0xA", book: [])
        var s = await p.client.currentState()
        XCTAssertEqual(s.storageProtection, .background)
        try await p.client.setStorageProtection(.locked)
        s = await p.client.currentState()
        XCTAssertEqual(s.storageProtection, .locked)
    }

    // MARK: Signals, metadata, card, configuration

    func testSignalsStayOnTheDeviceAndTravelOnlyInTheirOwnRun() async throws {
        let reporter = FakeReporter()
        let p = try makePhone(Self.a, wallet: "0xA", book: [], signals: reporter)
        try await p.client.optIn()
        builder.phoneMetadataVersion = "0.0.1"
        try builder.publish()
        _ = try await p.client.runDailyRound()
        let s = await p.client.currentState()
        XCTAssertTrue(s.discovery.phoneMetadataMismatch, "a mismatch proceeds and is reported")
        XCTAssertEqual(s.enrollment, .active(generation: 0), "lookups still ran")
        XCTAssertTrue(reporter.reports.isEmpty, "never from the round")
        var sent = try await p.client.reportSignalsIfDue()
        XCTAssertFalse(sent, "not before its random time")
        clock.advance(days: 2)
        sent = try await p.client.reportSignalsIfDue()
        XCTAssertTrue(sent)
        XCTAssertEqual(reporter.reports, [FleetSignals(phoneMetadataMismatch: true)])
        sent = try await p.client.reportSignalsIfDue()
        XCTAssertFalse(sent, "cleared after the report")

        let quiet = try makePhone(Self.b, wallet: "0xB", book: [])
        try await quiet.client.optIn()
        _ = try await quiet.client.runDailyRound()
        clock.advance(days: 2)
        let none = try await quiet.client.reportSignalsIfDue()
        XCTAssertFalse(none, "no reporter, nothing sent")
    }

    func testContactCardFitsTheEnvelopeAndDecodesLeniently() throws {
        let card = ContactCard(wallet: "0x0123456789abcdef0123456789abcdef01234567")
        XCTAssertEqual(String(decoding: try card.encoded(), as: UTF8.self),
                       #"{"wallet":"0x0123456789abcdef0123456789abcdef01234567"}"#)
        XCTAssertThrowsError(try ContactCard(wallet: "0xA", ext: ["x:y": String(repeating: "z", count: 200)]).encoded())
        XCTAssertThrowsError(try ContactCard(wallet: "").encoded())
        XCTAssertEqual(ContactCard.decode(Array(#"{"wallet":"0xB","aboutMe":"hi","ext":{"a:b":"c"}}"#.utf8)),
                       ContactCard(wallet: "0xB", ext: ["a:b": "c"]))
        XCTAssertNil(ContactCard.decode(Array(#"{"aboutMe":"hi"}"#.utf8)))
        XCTAssertNil(ContactCard.decode([1, 2, 3]))
        XCTAssertEqual("\(card)", "ContactCard(..)")
    }

    func testAnOversizedCardFailsAtTheSender() async throws {
        let (pa, _) = try await pair()
        let big = try makePhone(Self.c, wallet: "0xC", book: [],
                                card: ContactCard(wallet: "0xC", ext: ["x:y": String(repeating: "z", count: 200)]))
        try await big.client.optIn()
        try builder.publish()
        do {
            _ = try await big.client.runDailyRound()
            XCTFail()
        } catch {
            XCTAssertEqual(error as? MCDError, .invalidContactCard)
        }
        _ = pa
    }

    func testConfiguration() throws {
        XCTAssertNoThrow(try MCDConfig.production.validate())
        XCTAssertEqual(MCDConfig.production.manifestKeyBytes?.count, 32)
        var c = config
        c.rendezvousURL = URL(string: "http://rv.test")!
        XCTAssertThrowsError(try c.validate())
        c = config
        c.manifestKey = "abcd"
        XCTAssertThrowsError(try c.validate())
    }

    func testNextRoundIsARandomSecondOfTheNextUTCDay() {
        let now = Date(timeIntervalSince1970: 1_000 * 86_400 + 5)
        for _ in 0..<50 {
            XCTAssertEqual(Epoch.day(of: MCDClient.nextRoundDate(after: now)), 1_001)
        }
    }

    func testStatesStreamStartsWithTheCurrentState() async throws {
        let p = try makePhone(Self.a, wallet: "0xA", book: [])
        var it = p.client.states.makeAsyncIterator()
        let first = await it.next()
        XCTAssertEqual(first?.enrollment, .notOptedIn)
        XCTAssertEqual("\(first!)".contains("+1"), false)
    }

    func testForegroundRunsTodaysRoundOnce() async throws {
        let (pa, _) = try await pair()
        await pa.client.onForeground()
        var s = await pa.client.currentState()
        XCTAssertEqual(s.discovery.lastRoundDay, Epoch.day(of: clock.now()))
        pa.contacts.book?.append(MCDContact(id: "carol", numbers: [Self.c]))
        await pa.client.onForeground()
        s = await pa.client.currentState()
        XCTAssertEqual(s.contacts["carol"]?.matches.first?.status, .checking, "read, evaluated tomorrow")
    }
}
