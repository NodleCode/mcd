import Foundation

/// The one entry point an app integrates (docs/integration/01-api-design.md). It owns every
/// protocol rule: sessions with trust-relay, phone verification and grants, L1 discovery under
/// the quota with the self-record check, L2 match then leave, Privacy Pass, and persistence.
/// The app supplies identity, contacts, its card and scheduling, through `MCDProviders`.
///
/// Create one per process and keep it. State-changing operations run one at a time, start to
/// finish, whether they come from the UI or a background task.
public actor MCDClient {
    let config: MCDConfig
    let providers: MCDProviders
    let manifestKey: [UInt8]
    let sessions: TrustRelaySessions
    let wallet: TokenWallet
    let l1: L1Client
    let rendezvous: RendezvousClient
    let waitBeforeRetry: @Sendable () async throws -> Void

    private var state = ClientState()
    private var loaded = false
    /// The deposit from the last matching self-record check, for its exact manifest. In memory
    /// only: a new process syncs nothing until a round has checked the own record again.
    private var deposit: IntroductionRunner.Deposit?
    private var phase: EnrollmentStatus?
    private var tokensRemaining = 0
    private var cachedSeed: DeviceSeed?
    private var stateContinuations: [UUID: AsyncStream<MCDState>.Continuation] = [:]
    private var eventContinuations: [UUID: AsyncStream<MCDEvent>.Continuation] = [:]

    public init(config: MCDConfig, providers: MCDProviders) throws {
        try self.init(config: config, providers: providers, waitBeforeRetry: IntroductionRunner.sleepBeforeRetry)
    }

    /// Whether this package was compiled for a debug build. Only then can `MCDConfig.testTiming` apply.
    static let isDebugBuild: Bool = {
        #if DEBUG
        return true
        #else
        return false
        #endif
    }()

    /// Set at init: tests choose it, apps get `isDebugBuild`.
    private let debugBuild: Bool

    /// Tests pass a `waitBeforeRetry` that does not sleep, and a small token batch.
    init(config: MCDConfig, providers: MCDProviders, tokenBatch: Int = TokenWallet.defaultBatch,
         debugBuild: Bool = MCDClient.isDebugBuild,
         waitBeforeRetry: @escaping @Sendable () async throws -> Void) throws {
        try config.validate()
        self.debugBuild = debugBuild
        self.config = config
        self.providers = providers
        manifestKey = config.manifestKeyBytes!
        self.waitBeforeRetry = waitBeforeRetry
        let trustRelay = TrustRelayClient(transport: providers.transport, config: config)
        let sessions = TrustRelaySessions(client: trustRelay, wallet: providers.wallet, storage: providers.storage,
                                              clock: providers.clock)
        self.sessions = sessions
        l1 = L1Client(transport: providers.transport, artifactsURL: config.artifactsURL, manifestKey: manifestKey,
                      tokens: DirectoryTokens(sessions: sessions), layout: config.artifactLayout)
        rendezvous = RendezvousClient(transport: providers.rendezvousTransport, baseURL: config.rendezvousURL)
        let clock = providers.clock
        wallet = try TokenWallet(transport: providers.transport, issuer: config.trustRelayURL,
                                 bearer: { try await sessions.walletToken() }, issuerName: config.issuerName,
                                 originInfo: config.originInfo, store: PurseStore(storage: providers.storage),
                                 batch: tokenBatch, clock: { clock.now() })
    }

    // MARK: Observation

    /// The current state, published after every change.
    public func currentState() async -> MCDState {
        _ = try? ensureLoaded()
        return view()
    }

    /// A new stream for one consumer. It yields the current state first.
    public nonisolated var states: AsyncStream<MCDState> {
        AsyncStream { continuation in
            let id = UUID()
            Task { await self.register(state: continuation, id: id) }
            continuation.onTermination = { _ in Task { await self.unregister(state: id) } }
        }
    }

    /// A new stream of one-shot events for one consumer. Missed events are in the state.
    public nonisolated var events: AsyncStream<MCDEvent> {
        AsyncStream { continuation in
            let id = UUID()
            Task { await self.register(event: continuation, id: id) }
            continuation.onTermination = { _ in Task { await self.unregister(event: id) } }
        }
    }

    private func register(state c: AsyncStream<MCDState>.Continuation, id: UUID) {
        stateContinuations[id] = c
        _ = try? ensureLoaded()
        c.yield(view())
    }

    private func unregister(state id: UUID) { stateContinuations[id] = nil }
    private func register(event c: AsyncStream<MCDEvent>.Continuation, id: UUID) { eventContinuations[id] = c }
    private func unregister(event id: UUID) { eventContinuations[id] = nil }

    private func publish() {
        let v = view()
        for c in stateContinuations.values { c.yield(v) }
    }

    private func emit(_ e: MCDEvent) {
        for c in eventContinuations.values { c.yield(e) }
    }

    /// When the background round should next run: a uniformly random second of the next UTC day.
    public func nextRoundDate() -> Date? {
        guard let at = state.nextRoundAt else { return nil }
        #if DEBUG
        // While test timing applies, never later than one step interval away, whatever was stored
        // (a daily deadline from opt-in or a failed round included).
        if let fast = testTiming() {
            let bound = now().addingTimeInterval(fast.stepInterval)
            return at > now() ? min(at, bound) : bound
        }
        #endif
        return at
    }

    /// Whether `MCDConfig.testTiming` applies. Always false in a release build, which has none of it.
    private var testTimingApplies: Bool {
        #if DEBUG
        return testTiming() != nil
        #else
        return false
        #endif
    }

    #if DEBUG
    /// `MCDConfig.testTiming`, when it applies: a debug build verified on one of its numbers.
    private func testTiming() -> TestTiming? {
        guard debugBuild, let t = config.testTiming, let own = state.ownE164, t.testNumbers.contains(own) else { return nil }
        return t
    }
    #endif

    /// The counts not yet reported, for diagnostics screens. Counts only, never a value.
    public func pendingSignals() -> FleetSignals {
        _ = try? ensureLoaded()
        return state.signals
    }

    // MARK: One operation at a time

    private var busy = false
    private var waiters: [CheckedContinuation<Void, Never>] = []

    /// Actor isolation alone lets two operations interleave at every `await`. This gate holds each
    /// state-changing operation until it finishes.
    private func exclusive<T: Sendable>(_ op: () async throws -> T) async throws -> T {
        while busy { await withCheckedContinuation { waiters.append($0) } }
        busy = true
        defer {
            busy = false
            phase = nil
            publish()
            if !waiters.isEmpty { waiters.removeFirst().resume() }
        }
        try ensureLoaded()
        // Damaged records leave nothing safe to do but `reset()`.
        if state.attention.contains(.resetRequired) { throw MCDError.actionRequired(.resetRequired) }
        return try await op()
    }

    /// Loads the state, and checks that the sessions and token records open too. A record that
    /// does not open or decode is unrecoverable here, so it raises `resetRequired`, which `reset()`
    /// clears. A device that is locked under `StorageProtection.locked` is not damage: that stays
    /// `storageLocked`, and the next call tries again.
    private func ensureLoaded() throws {
        guard !loaded else { return }
        var loadedState: ClientState?
        var damaged = false
        do {
            if let bytes = try providers.storage.read(.state) {
                loadedState = try JSONDecoder().decode(ClientState.self, from: Data(bytes))
            }
        } catch MCDError.storageLocked {
            throw MCDError.storageLocked
        } catch {
            damaged = true
        }
        do {
            if let bytes = try providers.storage.read(.sessions) { _ = try TrustRelaySessions.decode(bytes) }
            if let bytes = try providers.storage.read(.tokens) { _ = try JSONDecoder().decode(TokenPurse.self, from: Data(bytes)) }
        } catch MCDError.storageLocked {
            throw MCDError.storageLocked
        } catch {
            damaged = true
        }
        state = loadedState ?? ClientState()
        loaded = true
        if damaged {
            state.flag(.resetRequired)
            throw MCDError.actionRequired(.resetRequired)
        }
    }

    private func save() throws {
        try providers.storage.write(.state, [UInt8](try JSONEncoder().encode(state)))
    }

    private func now() -> Date { providers.clock.now() }
    private func today() -> UInt32 { Epoch.day(of: now()) }

    /// The seed, created with the first enrollment. A missing seed once enrolled is unrecoverable
    /// here: the way back is `reset()` and a re-root.
    private func seed(create: Bool) throws -> DeviceSeed {
        if let s = cachedSeed { return s }
        if let bytes = try providers.storage.read(.seed) {
            guard let s = DeviceSeed(bytes: bytes) else { throw flagReset() }
            cachedSeed = s
            return s
        }
        guard create else { throw flagReset() }
        let s = DeviceSeed.generate()
        try providers.storage.write(.seed, s.exportForTransfer())
        cachedSeed = s
        return s
    }

    private func flagReset() -> MCDError {
        state.flag(.resetRequired)
        try? save()
        emit(.actionRequired(.resetRequired))
        return .actionRequired(.resetRequired)
    }

    // MARK: User actions

    /// Opts in (section 9.1): SIWE sessions signed by the app's wallet, phone verification unless
    /// the wallet already has a live phone record, the `k_log` label, the root grant, enrollment,
    /// and the own number's evaluation. One SMS normally covers it: `.enroll` can be answered by a
    /// forced token refresh inside the 300 s window.
    public func optIn() async throws {
        try await exclusive {
            guard state.record == nil, !state.rerootPending else { throw MCDError.alreadyOptedIn }
            phase = .verifyingPhone
            publish()
            var own: String?
            do {
                _ = try await sessions.directoryToken()
            } catch MCDError.trustRelay(_, "phone_unverified") {
                let cred = try await credential(.verifyNumber)
                try await guarded(.verifyPhone) { try await self.sessions.verifyPhone(idToken: cred.idToken, revoke: false) }
                own = cred.e164
            }
            let cred = try await credential(.enroll)
            if let own, own != cred.e164 { throw MCDError.numberChanged }
            state.ownE164 = cred.e164
            phase = .enrolling
            publish()
            let manifest = try await fetchManifest()
            let keys = try seed(create: true).keys(index: state.keyIndex)
            let grants = OneShotGrant(sessions: sessions, idToken: cred.idToken, own: cred.e164)
            do {
                let record = try await guarded(.enroll) {
                    try await EnrollmentClient(transport: self.providers.transport, l1: self.l1, grants: grants)
                        .root(own: cred.e164, keys: keys, manifest: manifest)
                }
                enrolled(record)
            } catch EnrollmentError.refused(_, "kind_mismatch") {
                state.rerootPending = true
                state.flag(.confirmReroot)
                try save()
                emit(.actionRequired(.confirmReroot))
                throw MCDError.actionRequired(.confirmReroot)
            }
            try save()
            // The own number first: the self-check needs its output before any lookup.
            _ = try? await evaluate(manifest: manifest)
            try save()
        }
    }

    /// Takes the number over from the install that enrolled it (section 9.4). The other install's
    /// self-check then fails, and it stops depositing.
    public func confirmReroot() async throws {
        try await exclusive {
            guard state.rerootPending, let own = state.ownE164 else { throw MCDError.notOptedIn }
            let cred = try await credential(.reroot)
            guard cred.e164 == own else { throw MCDError.numberChanged }
            phase = .enrolling
            publish()
            let manifest = try await fetchManifest()
            let keys = try seed(create: true).keys(index: state.keyIndex)
            let grants = OneShotGrant(sessions: sessions, idToken: cred.idToken, own: own)
            let record = try await guarded(.reroot) {
                try await EnrollmentClient(transport: self.providers.transport, l1: self.l1, grants: grants)
                    .reroot(own: own, keys: keys, manifest: manifest)
            }
            state.rerootPending = false
            state.clear(.confirmReroot)
            enrolled(record)
            try save()
            _ = try? await evaluate(manifest: manifest)
            try save()
        }
    }

    private func enrolled(_ record: Enrollment.Record) {
        state.record = StoredRecord(record)
        state.enrolledAt = now()
        state.ownRecordSeen = false
        state.pause = nil
        deposit = nil
        var plan = state.plan ?? EvaluationPlan(day: today())
        if let own = state.ownE164, state.outputs[own] == nil { plan.enqueue([own], first: true) }
        state.plan = plan
        state.nextRoundAt = Self.nextRoundDate(after: now())
    }

    /// Stops one match's introduction: no more `sync`, and a `drop` if it deposited. The number is
    /// left out of later automatic introductions. A `drop` that fails is retried by later rounds.
    public func cancelIntroduction(matchID: String) async throws {
        try await exclusive {
            guard let (e164, n) = state.numbers.first(where: { $0.value.matchID == matchID }) else {
                throw MCDError.unknownMatch
            }
            state.numbers[e164]?.excluded = true
            try save()
            if var intro = n.introduction, intro.firstDay != nil, !intro.left, let pair = try? pair(for: e164, n) {
                let snapshot = state, storage = providers.storage
                try? await runner().withdraw(&intro, keys: pair) { saved in
                    var s = snapshot
                    s.numbers[e164]?.introduction = saved
                    try storage.write(.state, [UInt8](try JSONEncoder().encode(s)))
                }
                state.numbers[e164]?.introduction = intro
                try save()
            }
        }
    }

    /// Leaves MCD (section 9.5): a `delete` grant checked against the own number, every deposit
    /// withdrawn while the keys still derive it, `POST /v1/enroll/delete`, then everything local
    /// deleted but the `(idx, side)` of drops that failed. The wallet stays bound to the number at
    /// trust-relay: it is the app's wallet (decision D1).
    public func deleteMyData() async throws {
        try await exclusive {
            guard let own = state.ownE164 else { throw MCDError.notOptedIn }
            phase = .deleting
            publish()
            await retryPendingDrops()
            if let record = state.record {
                let cred = try await credential(.delete)
                guard cred.e164 == own else { throw MCDError.numberChanged }
                let grant = try await guarded(.delete) {
                    try await self.sessions.grant(idToken: cred.idToken, kind: "delete", commitment: nil)
                }
                guard JWTClaims.string("phone_number", in: grant) == own else { throw MCDError.grantForAnotherNumber }
                let manifest = try await fetchManifest()
                try await withdrawAll(own: own, record: record)
                try await EnrollmentClient(transport: providers.transport, l1: l1, grants: OneShotGrant(sessions: sessions, idToken: "", own: own))
                    .delete(grant: grant, manifest: manifest)
            }
            try await wipe()
        }
    }

    /// Withdraws every deposit, each decision persisted before its `drop`. A failed `drop` is kept
    /// by `(idx, side)` only, which needs no key to retry.
    private func withdrawAll(own: String, record: StoredRecord) async throws {
        let runner = runner()
        for e164 in state.numbers.keys.sorted() {
            guard let n = state.numbers[e164], var intro = n.introduction, intro.firstDay != nil, !intro.left,
                  let pair = try? pair(for: e164, n) else { continue }
            let snapshot = state, storage = providers.storage
            do {
                try await runner.withdraw(&intro, keys: pair) { saved in
                    var s = snapshot
                    s.numbers[e164]?.introduction = saved
                    try storage.write(.state, [UInt8](try JSONEncoder().encode(s)))
                }
            } catch {
                state.pendingDrops.append(PendingDrop(idx: pair.idx, side: pair.side,
                                                      until: now().addingTimeInterval(8 * 86_400)))
            }
            state.numbers[e164]?.introduction = intro
            try save()
        }
    }

    /// Deletes every local record, keeping only the drops still owed.
    private func wipe() async throws {
        let drops = state.pendingDrops
        try providers.storage.delete(.seed)
        cachedSeed = nil
        try providers.storage.delete(.tokens)
        try providers.storage.delete(.sessions)
        await wallet.forget()
        await sessions.forget()
        state = ClientState()
        state.pendingDrops = drops
        deposit = nil
        try save()
    }

    // MARK: Recovery (section 7.1)

    /// For `.verifyPhoneAgain`: `POST /v1/verify/phone` again with the same wallet. The enrollment is
    /// untouched. Firebase must verify the enrolled number.
    public func verifyPhoneAgain() async throws {
        try await exclusive {
            let cred = try await credential(.verifyNumber)
            if let own = state.ownE164, own != cred.e164 { throw MCDError.numberChanged }
            try await guarded(.verifyPhone) { try await self.sessions.verifyPhone(idToken: cred.idToken, revoke: false) }
            state.clear(.verifyPhoneAgain)
            try save()
        }
    }

    /// For `.tooManyDevices`: `POST /v1/verify/phone/revoke`, which evicts every other wallet
    /// verified with this number. The app warns the user first.
    public func revokeOtherDevices() async throws {
        try await exclusive {
            let cred = try await credential(.verifyNumber)
            if let own = state.ownE164, own != cred.e164 { throw MCDError.numberChanged }
            try await guarded(.verifyPhone) { try await self.sessions.verifyPhone(idToken: cred.idToken, revoke: true) }
            state.clear(.tooManyDevices)
            try save()
        }
    }

    /// For `.resetRequired`: deletes the local records and returns to `notOptedIn`. Nothing on a
    /// server changes: the next `optIn()` finds the number enrolled and asks to re-root.
    public func reset() async throws {
        while busy { await withCheckedContinuation { waiters.append($0) } }
        busy = true
        defer {
            busy = false
            publish()
            if !waiters.isEmpty { waiters.removeFirst().resume() }
        }
        if !loaded {
            if let bytes = try? providers.storage.read(.state),
               let s = try? JSONDecoder().decode(ClientState.self, from: Data(bytes)) { state = s }
            loaded = true
        }
        try await wipe()
    }

    /// The storage-protection setting (decision D4). Re-seals in place: run it in the foreground.
    public func setStorageProtection(_ protection: StorageProtection) async throws {
        try await exclusive { try providers.storage.setProtection(protection) }
    }

    // MARK: Lifecycle (section 8)

    /// On every foreground: runs today's round if it has not run, else re-reads the book and drains due L2 work.
    public func onForeground() async {
        _ = try? ensureLoaded()
        if state.record != nil, state.lastRoundDay != today() || testTimingApplies {
            _ = try? await runDailyRound()
        } else {
            _ = try? await exclusive {
                try await readContacts(session: UUID())
                if CadenceRules.hasPendingDueL2Work(numbers: state.numbers, now: now()) {
                    try await l2Drain()
                }
            }
        }
    }

    /// The daily round (sections 8.1, 9.2 and 9.3). Safe to run again on the same day: introduction
    /// steps run once per UTC day, and a repeat runs only the token-free work.
    public func runDailyRound() async throws -> RoundSummary {
        try await exclusive { try await runDailyRoundBody() }
    }

    private func runDailyRoundBody() async throws -> RoundSummary {
        let session = UUID()
        var summary = RoundSummary()
        await retryPendingDrops()
        guard state.record != nil, let own = state.ownE164 else {
            try save()
            return summary
        }
        summary.alreadyRanToday = state.lastRoundDay == today()
        try await readContacts(session: session)
        let manifest = try await fetchManifest()
        summary.evaluated = try await evaluate(manifest: manifest)
        try await checkAndLookUp(manifest: manifest, own: own, session: session, summary: &summary)
        do { try await wallet.replenish() } catch { try recordFailure(error) }
        tokensRemaining = await wallet.count
        try await steps(manifest: manifest, own: own, session: session, summary: &summary)
        tokensRemaining = await wallet.count
        state.lastRoundDay = today()
        let tokens = await wallet.count
        scheduleNextRound(truncatedL2Drain: summary.deferredForTokens > 0, tokenCount: tokens)
        if !state.signals.isEmpty, state.nextReportAt == nil, providers.signals != nil {
            state.nextReportAt = Self.nextRoundDate(after: now())
        }
        try save()
        emit(.roundCompleted(summary))
        return summary
    }

    /// Sends the counts, in a background run of its own at its random time, never in a round:
    /// a report must travel apart from the identified L1 path (architecture section 5.4).
    /// Returns whether a report was sent. Does nothing without a reporter (decision D6).
    @discardableResult
    public func reportSignalsIfDue() async throws -> Bool {
        try await exclusive {
            guard let reporter = providers.signals, !state.signals.isEmpty,
                  let due = state.nextReportAt, now() >= due else { return false }
            try await reporter.report(state.signals)
            state.signals = FleetSignals()
            state.nextReportAt = nil
            try save()
            return true
        }
    }

    /// A uniformly random second of the next UTC day (guide 05, rule 8).
    static func nextRoundDate(after now: Date) -> Date {
        let nextDay = (Double(Epoch.day(of: now)) + 1) * 86_400
        return Date(timeIntervalSince1970: nextDay + Double(Int.random(in: 0..<86_400)))
    }

    private func scheduleNextRound(truncatedL2Drain: Bool, tokenCount: Int) {
        guard state.record != nil || !state.pendingDrops.isEmpty else {
            state.nextRoundAt = nil
            return
        }
        #if DEBUG
        if let fast = testTiming() {
            state.nextRoundAt = now().addingTimeInterval(fast.stepInterval)
            return
        }
        #endif
        state.nextRoundAt = CadenceRules.scheduleDailyNextRound(
            state: state, tokenCount: tokenCount, now: now(), truncatedL2Drain: truncatedL2Drain)
    }

    /// Bounded L2 follow-up for background wakes after today's round already ran.
    /// Prefer this over `runDailyRound` when `nextRoundDate` was set for a first-due or drain deadline.
    public func drainDueL2() async throws {
        try await exclusive {
            guard state.record != nil else { return }
            if state.lastRoundDay != today(), !testTimingApplies {
                _ = try await runDailyRoundBody()
                return
            }
            try await l2Drain()
        }
    }

    /// L2-only follow-up after today's full round: tokens and introduction steps in a new session.
    private func l2Drain() async throws {
        let session = UUID()
        var summary = RoundSummary()
        await retryPendingDrops()
        // After a same-day restart the memory-only deposit is gone; rebuild before stepping.
        if deposit == nil, let manifest = try heldManifest(), let own = state.ownE164 {
            try await restoreDeposit(manifest: manifest, own: own)
        }
        do { try await wallet.replenish() } catch { try recordFailure(error) }
        tokensRemaining = await wallet.count
        if let manifest = try heldManifest(), let own = state.ownE164 {
            try await steps(manifest: manifest, own: own, session: session, summary: &summary)
        }
        tokensRemaining = await wallet.count
        scheduleNextRound(truncatedL2Drain: summary.deferredForTokens > 0, tokenCount: tokensRemaining)
        try save()
    }

    /// Re-runs the self-check against the held manifest so token-requiring intros can deposit.
    private func restoreDeposit(manifest: Manifest, own: String) async throws {
        var directory = Directory(manifest: manifest)
        try await l1.download(.filter, into: &directory)
        try await l1.download(.keyTable, into: &directory)
        guard let record = state.record, let out = state.outputs[own],
              let key = DiscoveryPublicKey(bytes: record.discoveryKey) else { return }
        guard case .match = try directory.checkSelf(
            out, enrolled: Entry(publicKey: key, generation: record.generation)
        ) else { return }
        let value = try await providers.card.ownCard().encoded()
        deposit = try directory.deposit(value: value)
        state.ownRecordSeen = true
        state.pause = nil
    }

    private func heldManifest() throws -> Manifest? {
        guard let bytes = state.manifest else { return nil }
        return try Manifest.verify(bytes, pinnedKey: manifestKey)
    }

    // MARK: Contacts

    /// Canonicalizes the book, maps each number back to every contact holding it, queues new numbers
    /// and marks those that left. A number leaving before its introduction completes is withdrawn
    /// by the next steps. After a connection, removal stays local.
    private func readContacts(session: UUID) async throws {
        // No snapshot (no permission, or the book is not readable yet) is not an empty book: it
        // must not read as every contact removed.
        guard let book = try await providers.contacts.contacts() else { return }
        let region = providers.contacts.defaultRegion()
        var ids = [String: [String]]()
        for c in book {
            for raw in c.numbers {
                guard case let .success(e164) = Canonicalization.canonicalize(raw, defaultRegion: region),
                      e164 != state.ownE164 else { continue }
                if !(ids[e164]?.contains(c.id) ?? false) { ids[e164, default: []].append(c.id) }
            }
        }
        for k in ids.keys { ids[k]?.sort() }
        state.contactIDs = ids
        var fresh = [String]()
        for e164 in ids.keys.sorted() {
            if state.numbers[e164] == nil {
                state.numbers[e164] = NumberState(matchID: Self.randomID())
            }
            state.numbers[e164]?.inBook = true
            if state.outputs[e164] == nil { fresh.append(e164) }
        }
        for (e164, n) in state.numbers where ids[e164] == nil {
            let settled = n.introduction.map { $0.left || $0.firstDay == nil } ?? true
            if settled && !(n.introduction?.leaving ?? false) {
                state.numbers[e164] = nil
                state.outputs[e164] = nil
            } else {
                state.numbers[e164]?.inBook = false
            }
        }
        var plan = state.plan ?? EvaluationPlan(day: today())
        if let own = state.ownE164, state.outputs[own] == nil { plan.enqueue([own], first: true) }
        plan.enqueue(fresh)
        state.plan = plan
        try save()
    }

    static func randomID() -> String { Hex.encode(Sodium.randomBytes(16)) }

    // MARK: L1

    /// Fetches the newest manifest. The epoch never goes back, one epoch has one body, and a direct
    /// successor must chain. A later epoch after a gap is accepted, since archived manifests are
    /// gone after 7 days and a client that skipped days could otherwise never resume.
    private func fetchManifest() async throws -> Manifest {
        let (status, body) = try await providers.transport.send(
            method: "GET", url: config.artifactsURL.appendingPathComponent("manifest.bin"), headers: [:], body: nil)
        guard status == 200 else { throw L1Error.http(status: status, code: nil) }
        let bytes = [UInt8](body)
        let m: Manifest
        do { m = try Manifest.verify(bytes, pinnedKey: manifestKey) } catch { throw L1Error.manifest(error) }
        if let held = try state.manifest.map({ try Manifest.verify($0, pinnedKey: manifestKey) }) {
            if m.epoch < held.epoch { throw L1Error.manifest(.epochNotIncreasing) }
            if m.epoch == held.epoch, m.bodyHash != held.bodyHash { throw L1Error.manifest(.prevHashMismatch) }
            if m.epoch == held.epoch + 1 {
                do { try m.checkSuccessor(of: held) } catch { throw L1Error.manifest(error) }
            }
        }
        if state.manifest.map({ Hash.sha256($0) }) != Hash.sha256(bytes) {
            state.manifest = bytes
            state.keepManifestHash(epoch: m.epoch, hash: m.bodyHash)
        }
        if !m.phoneMetadataMatches {
            // Proceed and report (docs/03 section 5): lookups still run.
            state.phoneMetadataMismatch = true
            state.signals.phoneMetadataMismatch = true
        } else {
            state.phoneMetadataMismatch = false
        }
        if state.outputsKeyEpoch != m.keyEpoch { rotateKeyEpoch(to: m.keyEpoch) }
        return m
    }

    /// A `k_epoch` rotation kills every cached output: every number goes back into the plan, own
    /// number first.
    private func rotateKeyEpoch(to keyEpoch: UInt32) {
        state.outputs = [:]
        state.outputsKeyEpoch = keyEpoch
        deposit = nil
        var plan = state.plan ?? EvaluationPlan(day: today())
        plan.enqueue(state.numbers.keys.sorted())
        if let own = state.ownE164 { plan.enqueue([own], first: true) }
        state.plan = plan
        for k in state.numbers.keys { state.numbers[k]?.lookedUpEpoch = nil }
    }

    /// Spends today's quota on the plan, own number first. Returns how many were evaluated.
    private func evaluate(manifest: Manifest) async throws -> Int {
        var plan = state.plan ?? EvaluationPlan(day: today())
        if let own = state.ownE164, state.outputs[own] == nil { plan.enqueue([own], first: true) }
        let run = await Evaluator(client: l1).run(&plan, today: today(), manifest: manifest)
        state.plan = plan
        for (e164, out) in run.outputs { state.outputs[e164] = out }
        try save()
        if let e = run.error { try recordFailure(e) }
        if !plan.pending.isEmpty, plan.remaining == 0 {
            emit(.quotaExhausted(pending: plan.pending.count, resetsAt: nextMidnight()))
        }
        return run.outputs.count
    }

    private func nextMidnight() -> Date { Date(timeIntervalSince1970: (Double(today()) + 1) * 86_400) }

    /// Downloads both artifacts in full, filter first, checks the own record, and looks every
    /// evaluated number up again in this manifest from its cached output.
    private func checkAndLookUp(manifest: Manifest, own: String, session: UUID, summary: inout RoundSummary) async throws {
        var directory = Directory(manifest: manifest)
        try await l1.download(.filter, into: &directory)
        try await l1.download(.keyTable, into: &directory)
        deposit = nil
        guard let record = state.record, let out = state.outputs[own],
              let key = DiscoveryPublicKey(bytes: record.discoveryKey) else { return }
        switch try directory.checkSelf(out, enrolled: Entry(publicKey: key, generation: record.generation)) {
        case .match:
            let value = try await providers.card.ownCard().encoded()
            deposit = try directory.deposit(value: value)
            state.ownRecordSeen = true
            state.pause = nil
        case .missing:
            // Expected until the first build that carries the enrollment.
            if state.ownRecordSeen { state.pause = .recordMissing }
        case .staleGeneration:
            if state.ownRecordSeen { state.pause = .recordStale }
        case .substituted:
            state.pause = .recordSubstituted
        }
        guard deposit != nil else {
            try save()
            return
        }
        var found = [String: [String]]()
        for (e164, out) in state.outputs where e164 != own {
            guard var n = state.numbers[e164], n.lookedUpEpoch != manifest.epoch else { continue }
            let before = n
            switch try directory.lookup(out) {
            case .notMember:
                n.lookup = .notMember
            case .unresolvable:
                if n.lookup != .unresolvable { state.count(unresolvable: 1) }
                n.lookup = .unresolvable
            case let .resolved(entry):
                if n.publicKey != entry.publicKey.bytes || n.generation != entry.generation || n.lookup != .resolved {
                    // A new key or generation is a new idx: the pair introduces itself again, never
                    // in this session, and a random two to fifteen minutes after this lookup (rule 7).
                    if n.introduction?.left == false, n.introduction?.firstDay != nil, let old = try? pair(for: e164, before) {
                        state.pendingDrops.append(PendingDrop(idx: old.idx, side: old.side,
                                                              until: now().addingTimeInterval(8 * 86_400)))
                    }
                    n.introduction = nil
                    n.lastStepDay = nil
                    n.cardInvalid = false
                    n.createdSession = session
                    n.dueAt = now().addingTimeInterval(
                        CadenceRules.firstDueDelay(randomExtra: Double(Int.random(in: 0..<Int(CadenceRules.firstDueSpan))))
                    )
                    #if DEBUG
                    // Test timing's own delay counts from the lookup. The normal deadline is kept.
                    n.lookedUpAt = now()
                    #endif
                    found[n.matchID] = state.contactIDs[e164] ?? []
                }
                n.lookup = .resolved
                n.publicKey = entry.publicKey.bytes
                n.generation = entry.generation
            }
            n.lookedUpEpoch = manifest.epoch
            state.numbers[e164] = n
        }
        try save()
        summary.newMatches = found.count
        if !found.isEmpty { emit(.matchesFound(found)) }
    }

    // MARK: L2

    private func runner() -> IntroductionRunner {
        IntroductionRunner(rendezvous: rendezvous, tokens: wallet, waitBeforeRetry: waitBeforeRetry)
    }

    private func pair(for e164: String, _ n: NumberState) throws -> PairKeys {
        guard let own = state.ownE164, let record = state.record, let pub = n.publicKey, let gen = n.generation else {
            throw Directory.Failure.selfCheckRequired
        }
        let keys = try seed(create: false).keys(index: state.keyIndex)
        return try L2.derive(ownE164: own, ownKey: keys.discovery, ownGeneration: record.generation,
                             peer: Party(e164: e164, publicKey: pub, generation: gen))
    }

    /// Steps every due introduction: token-free work first (a pending `drop`, the 90-day cap, a
    /// withdrawal), then introductions in progress, then new and unmatched ones. One step per
    /// introduction per UTC day, the lost-response retry inside it. Never one created in this
    /// session, nor before its due time. Running out of tokens stops only the steps needing one.
    private func steps(manifest: Manifest, own: String, session: UUID, summary: inout RoundSummary) async throws {
        let today = self.today(), now = self.now()
        let deposit = self.deposit.flatMap { $0.isFor(manifest) ? $0 : nil }
        // Due and not yet stepped in this period: the normal deadline and the UTC day, or, while test
        // timing applies, its delay after the lookup and its step interval.
        func ready(_ n: NumberState) -> Bool {
            #if DEBUG
            if let fast = testTiming() {
                let due = n.lookedUpAt.map { $0.addingTimeInterval(fast.firstSyncDelay) } ?? n.dueAt ?? .distantPast
                return due <= now && n.lastStepAt.map { now.timeIntervalSince($0) >= fast.stepInterval } ?? true
            }
            #endif
            return (n.dueAt ?? .distantPast) <= now && n.lastStepDay != today
        }
        func tokenFree(_ n: NumberState) -> Bool {
            guard let i = n.introduction, !i.left else { return false }
            return i.leaving || (i.firstDay.map { today >= $0 &+ Introduction.unrequitedCapDays } ?? false)
        }
        func withdrawing(_ n: NumberState) -> Bool {
            (n.excluded || !n.inBook) && n.introduction?.firstDay != nil && n.introduction?.left == false
        }
        func priority(_ n: NumberState) -> Int {
            if tokenFree(n) || withdrawing(n) { return 0 }
            return n.introduction?.peer != nil ? 1 : 2
        }
        let order = state.numbers
            .filter { $0.value.lookup == .resolved && !($0.value.introduction?.left ?? false) }
            .sorted { (priority($0.value), $0.key) < (priority($1.value), $1.key) }
            .map(\.key)
        let runner = runner()
        var outOfTokens = false
        var deferred = 0
        for e164 in order {
            guard var n = state.numbers[e164] else { continue }
            let free = tokenFree(n) || withdrawing(n)
            if !free {
                guard !n.excluded, n.inBook, n.createdSession != session,
                      ready(n) else { continue }
                if outOfTokens {
                    deferred += 1
                    continue
                }
            }
            let pair: PairKeys
            do { pair = try self.pair(for: e164, n) } catch is PairError {
                // An invalid peer key leaves that contact unusable (docs/02 section 1), and never
                // stops the round for the others.
                n.lookup = .unresolvable
                state.numbers[e164] = n
                state.count(unresolvable: 1)
                try save()
                continue
            }
            var intro = n.introduction ?? Introduction()
            let before = intro
            let snapshot = state, storage = providers.storage
            let persist: IntroductionRunner.Persist = { saved in
                var s = snapshot
                s.numbers[e164]?.introduction = saved
                try storage.write(.state, [UInt8](try JSONEncoder().encode(s)))
            }
            // A token taken means a `sync` started: that is this period's step even if it then threw.
            let tokensBefore = await wallet.count
            do {
                if withdrawing(n) && !intro.leaving {
                    try await runner.withdraw(&intro, keys: pair, persist: persist)
                } else {
                    let outcome = try await runner.round(&intro, keys: pair, deposit: deposit, today: today, persist: persist)
                    if [.stay, .leftAfterFirstAck, .leftAfterPeerLeft, .lostResponse].contains(outcome) {
                        n.lastStepDay = today
                        #if DEBUG
                        n.lastStepAt = now
                        #endif
                        summary.steps += 1
                    }
                }
            } catch TokenWalletError.exhausted {
                outOfTokens = true
                deferred += 1
                continue
            } catch Directory.Failure.selfCheckRequired {
                // Thrown before anything changed: this one syncs after a matching self-check.
                continue
            } catch {
                // The step may have changed the introduction before throwing, for instance a
                // durable decision to leave whose `drop` was lost. Keep it, and go on.
                if await wallet.count < tokensBefore {
                    n.lastStepDay = today
                    #if DEBUG
                    n.lastStepAt = now
                    #endif
                }
                apply(intro, before: before, to: &n, e164: e164, manifest: manifest, summary: &summary)
                state.numbers[e164] = n
                try save()
                continue
            }
            apply(intro, before: before, to: &n, e164: e164, manifest: manifest, summary: &summary)
            state.numbers[e164] = n
            try save()
        }
        summary.deferredForTokens = deferred
        if deferred > 0 { emit(.tokensExhausted(deferred: deferred)) }
    }

    private func apply(_ intro: Introduction, before: Introduction, to n: inout NumberState, e164: String,
                       manifest: Manifest, summary: inout RoundSummary) {
        var intro = intro
        state.count(failedOpens: intro.failedOpens - before.failedOpens)
        intro.failedOpens = 0
        let hashes = state.manifestHashes
        let views = intro.resolveViews(newestEpoch: manifest.epoch) { hashes[$0] }
        state.count(viewMismatches: views.values.filter { $0 == .mismatch }.count)
        if before.peer == nil, let peer = intro.peer {
            if let card = ContactCard.decode(peer.value) {
                summary.connected += 1
                emit(.connected(matchID: n.matchID, contactIDs: state.contactIDs[e164] ?? [], card: card))
            } else {
                n.cardInvalid = true
                state.count(failedOpens: 1)
            }
        }
        if !before.left, intro.left { summary.left += 1 }
        n.introduction = intro
    }

    /// Retries the `drop`s a deletion or a re-keyed peer left. Token-free, best effort.
    private func retryPendingDrops() async {
        guard !state.pendingDrops.isEmpty else { return }
        var left = [PendingDrop]()
        for d in state.pendingDrops where d.until > now() {
            do { try await rendezvous.drop(idx: d.idx, side: d.side) } catch { left.append(d) }
        }
        state.pendingDrops = left
        try? save()
    }

    // MARK: Errors

    private func credential(_ purpose: PhonePurpose) async throws -> PhoneCredential {
        let c = try await providers.phone.freshCredential(purpose: purpose)
        guard E164.isValid(c.e164) else { throw MCDError.invalidNumber }
        return c
    }

    /// Runs a trust-relay or directory call, turning refusals the user can act on into state.
    private func guarded<T: Sendable>(_ op: MCDOperation, _ body: () async throws -> T) async throws -> T {
        do { return try await body() } catch {
            if case MCDError.trustRelay(429, "rate_limited") = error {
                emit(.rateLimited(op))
                throw MCDError.rateLimited(op)
            }
            try recordFailure(error)
            throw error
        }
    }

    /// Records refusals that need the user, whatever operation hit them.
    private func recordFailure(_ error: Error) throws {
        let action: ActionRequired?
        switch error {
        case MCDError.trustRelay(_, "phone_unverified"), MCDError.issuance(_, "phone_unverified"),
             L1Error.http(403, "phone_unverified"):
            action = state.record == nil ? nil : .verifyPhoneAgain
        case MCDError.trustRelay(_, "phone_cohort_full"): action = .tooManyDevices
        case MCDError.trustRelay(_, "phone_blocked"), MCDError.trustRelay(_, "wallet_blocked"),
             MCDError.issuance(_, "phone_blocked"), MCDError.issuance(_, "wallet_blocked"):
            action = .blocked
        default: action = nil
        }
        guard let action else { return }
        state.flag(action)
        try save()
        emit(.actionRequired(action))
    }

    // MARK: The view

    private func view() -> MCDState {
        let enrollment: EnrollmentStatus
        if let phase {
            enrollment = phase
        } else if state.record == nil {
            enrollment = .notOptedIn
        } else if let p = state.pause {
            enrollment = .paused(p)
        } else if !state.ownRecordSeen {
            enrollment = .awaitingDirectory(enrolledAt: state.enrolledAt ?? .distantPast)
        } else {
            enrollment = .active(generation: state.record!.generation)
        }
        var contacts = [String: ContactDiscovery]()
        for (e164, ids) in state.contactIDs {
            guard let n = state.numbers[e164] else { continue }
            let m = Match(matchID: n.matchID, status: status(n))
            for id in ids { contacts[id, default: ContactDiscovery(matches: [])].matches.append(m) }
        }
        for id in contacts.keys { contacts[id]?.matches.sort { $0.matchID < $1.matchID } }
        let plan = state.plan
        let remaining = plan.flatMap { $0.day == today() ? $0.remaining : nil }
        let pending = plan?.pending.count ?? 0
        let discovery = DiscoveryStatus(
            evaluated: state.outputs.keys.filter { $0 != state.ownE164 }.count, pending: pending,
            quotaRemainingToday: remaining, quotaResetsAt: pending > 0 && remaining == 0 ? nextMidnight() : nil,
            tokensRemaining: tokensRemaining, phoneMetadataMismatch: state.phoneMetadataMismatch,
            lastRoundDay: state.lastRoundDay)
        var attention = state.attention
        if state.rerootPending, !attention.contains(.confirmReroot) { attention.append(.confirmReroot) }
        let protection = (try? providers.storage.protection()) ?? .background
        return MCDState(enrollment: enrollment, discovery: discovery, contacts: contacts, attention: attention,
                        storageProtection: protection, testTimingActive: testTimingApplies)
    }

    private func status(_ n: NumberState) -> ContactStatus {
        switch n.lookup {
        case .pending: return .checking
        case .notMember: return .notOnNodle
        case .unresolvable: return .unavailable
        case .resolved:
            if n.cardInvalid { return .unavailable }
            guard let intro = n.introduction, let first = intro.firstDay else { return .onNodle }
            if let peer = intro.peer, let card = ContactCard.decode(peer.value) {
                return .connected(card, left: intro.left)
            }
            if intro.left { return n.excluded || !n.inBook ? .onNodle : .noAnswer }
            return .introducing(sinceDay: first)
        }
    }
}

/// The pairwise `mcd-directory` session, for `POST /v1/evaluate`.
struct DirectoryTokens: L1TokenProvider {
    let sessions: TrustRelaySessions
    func bearerToken() async throws -> String { try await sessions.directoryToken() }
}

/// One enrollment grant from one fresh ID token, refused unless it names the own number: the
/// directory enrolls or deletes whatever number the grant carries.
struct OneShotGrant: EnrollmentGrantProvider {
    let sessions: TrustRelaySessions
    let idToken: String
    let own: String

    func grant(kind: Enrollment.Kind, commitment: String) async throws -> String {
        let g = try await sessions.grant(idToken: idToken, kind: kind.wireName, commitment: commitment)
        guard JWTClaims.string("phone_number", in: g) == own else { throw MCDError.grantForAnotherNumber }
        return g
    }
}

/// The token purse in its own sealed record.
struct PurseStore: TokenStore {
    let storage: MCDStorage
    func load() throws -> TokenPurse {
        try storage.read(.tokens).map { try JSONDecoder().decode(TokenPurse.self, from: Data($0)) } ?? TokenPurse()
    }

    func save(_ purse: TokenPurse) throws {
        try storage.write(.tokens, [UInt8](try JSONEncoder().encode(purse)))
    }
}
