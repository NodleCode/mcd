import Contacts
import Foundation
import MCD
import MCDHarness

/// Presentation state over one `MCDClient`, the facade the Nodle apps integrate. Shows counts and
/// statuses only: no number, key, token or `idx` is ever displayed in a log line or sent off the
/// device (AGENTS.md "Never log").
@MainActor
final class HarnessModel: ObservableObject {
    static let roundTask = "com.nodle.mcd.harness.round"

    /// The one owner of the client for foreground and background work in this process.
    static let shared = HarnessModel()

    @Published var status = "Import a configuration to start."
    @Published var mode = "Not configured"
    @Published var state: MCDState?
    @Published var signals = FleetSignals()
    @Published var lastRound: RoundSummary?
    @Published var roundLoopRunning = false
    private var roundLoop: Task<Void, Never>?
    @Published var selfTest: [String] = []
    @Published var busy = false
    @Published var awaitingCode = false
    @Published var walletAddress: String?

    private(set) var client: MCDClient?
    private let contacts = HarnessContacts()
    private var started: Task<Void, Never>?
    private var watching: Task<Void, Never>?
    private var codeContinuation: CheckedContinuation<String, Error>?
    /// The number Firebase signs in with, canonical E.164, set when onboarding starts.
    private var signInNumber: String?

    private init() {}

    /// Initializes exactly once, however many callers ask.
    func startOnce() async {
        if started == nil { started = Task { await load() } }
        await started?.value
    }

    /// Builds the client from `config.json`, the harness wallet and Firebase sign-in.
    private func load() async {
        client = nil
        watching?.cancel()
        do {
            let root = try HarnessDirectory.appDefault()
            guard let data = try? Data(contentsOf: root.configURL), let config = try? HarnessConfig.parse(data) else {
                mode = "Not configured"
                return
            }
            guard FirebasePhoneSignIn.configure() else {
                mode = "No GoogleService-Info.plist"
                status = "Sign-in needs the Firebase iOS config in the build (see the runbook)."
                return
            }
            let phone = FirebasePhoneSignIn(
                phoneNumber: { await MainActor.run { HarnessModel.shared.signInNumber } },
                askForCode: { try await HarnessModel.shared.askForCode() })
            let account = try Self.walletAccount()
            walletAddress = account.address
            let providers = MCDProviders(
                phone: phone, contacts: contacts, card: HarnessCard(wallet: account.address), wallet: account,
                storage: try root.environment(config).storage())
            let c = try MCDClient(config: config.mcd, providers: providers)
            client = c
            mode = "Live: \(config.trustRelayURL.host ?? "")"
            watching = Task { [weak self] in
                for await s in c.states { self?.state = s }
            }
            await refresh()
            status = "Ready."
        } catch {
            status = "Could not start: \(Self.describe(error))"
        }
    }

    /// The SIWE wallet's key, sealed under its own Secure Enclave key like the seed. A random
    /// 32-octet value is a valid secp256k1 key except with probability about 2^-128. In the Nodle App
    /// this is the app's own wallet (decision D1).
    static func walletAccount() throws -> EthereumAccount {
        let vault = try SeedVault.device(service: "com.nodle.mcd.harness.wallet")
        do {
            return try EthereumAccount(secretKey: vault.loadOrCreate().exportForTransfer())
        } catch EthereumAccount.Failure.invalidKey {
            try vault.delete()
            return try EthereumAccount(secretKey: vault.loadOrCreate().exportForTransfer())
        }
    }

    func importConfig(_ text: String) async {
        await exclusive {
            let c = try HarnessConfig.parse(Data(text.utf8))
            let dir = try HarnessDirectory.appDefault()
            try dir.write(JSONEncoder().encode(c), to: dir.configURL)
            await self.load()
        }
    }

    /// Production as deployed, to edit or import as is.
    static func productionTemplate() -> String {
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return String(decoding: (try? enc.encode(HarnessConfig.production)) ?? Data(), as: UTF8.self)
    }

    // MARK: SMS code prompt

    /// Suspends a Firebase sign-in until the user enters the SMS code, or cancels.
    func askForCode() async throws -> String {
        try await withCheckedThrowingContinuation { cont in
            codeContinuation?.resume(throwing: MCDError.phoneVerificationCancelled)
            codeContinuation = cont
            awaitingCode = true
        }
    }

    func submitCode(_ code: String) {
        awaitingCode = false
        codeContinuation?.resume(returning: code.trimmingCharacters(in: .whitespacesAndNewlines))
        codeContinuation = nil
    }

    func cancelCode() {
        awaitingCode = false
        codeContinuation?.resume(throwing: MCDError.phoneVerificationCancelled)
        codeContinuation = nil
    }

    // MARK: Actions, each one facade call

    func optIn(number: String, region: String) async {
        guard case let .success(e164) = Canonicalization.canonicalize(number, defaultRegion: region) else {
            status = "That number cannot register (canonicalization rejected it)."
            return
        }
        signInNumber = e164
        await run("Enrolled. Introductions start once the next daily build carries the record.") { try await $0.optIn() }
    }

    func confirmReroot() async { await run("Re-rooted.") { try await $0.confirmReroot() } }
    func verifyPhoneAgain() async { await run("Phone verified again.") { try await $0.verifyPhoneAgain() } }
    func revokeOtherDevices() async { await run("Other wallets for this number were evicted.") { try await $0.revokeOtherDevices() } }
    func reset() async { await run("Reset. Opt in again to re-root.") { try await $0.reset() } }

    func deleteMyData() async {
        await run("Deleted. The next build leaves this number out.") { try await $0.deleteMyData() }
    }

    func setProtection(_ p: StorageProtection) async {
        await run("Storage protection: \(p.rawValue).") { try await $0.setStorageProtection(p) }
    }

    func cancel(_ matchID: String) async {
        await run("Introduction cancelled.") { try await $0.cancelIntroduction(matchID: matchID) }
    }

    /// Asks for contacts access. The facade then reads the book afresh on every round, through
    /// `HarnessContacts`, so a cold launch never looks like an emptied book.
    func importContacts(region: String) async {
        await exclusive {
            guard try await CNContactStore().requestAccess(for: .contacts) else {
                self.status = "Contacts access was not granted."
                return
            }
            self.contacts.setRegion(region)
            await self.client?.onForeground()
            let n = (try? await self.contacts.contacts())?.count ?? 0
            self.status = "Contacts: \(n) read."
            await self.refresh()
        }
    }

    /// A round every 30 s, only while test timing applies: refused when it does not, and stopped as
    /// soon as it no longer does (after a reset, a delete, or on a number that is not a test number).
    func toggleRoundLoop() {
        if let loop = roundLoop {
            loop.cancel()
            roundLoop = nil
            roundLoopRunning = false
            return
        }
        guard state?.testTimingActive == true else {
            status = "Test timing does not apply: the round loop stays off."
            return
        }
        roundLoopRunning = true
        roundLoop = Task { [weak self] in
            while !Task.isCancelled, self?.state?.testTimingActive == true {
                await self?.runRound()
                try? await Task.sleep(nanoseconds: 30_000_000_000)
            }
            // A cancelled loop was stopped by the toggle, which already cleared these, and a new
            // loop may own them now: only a loop that ended by itself clears them.
            guard !Task.isCancelled else { return }
            self?.roundLoop = nil
            self?.roundLoopRunning = false
        }
    }

    func runRound() async {
        await run(nil) { c in
            let summary = try await c.runDailyRound()
            await MainActor.run {
                self.lastRound = summary
                self.status = "Round: \(summary.evaluated) evaluated, \(summary.steps) steps, \(summary.connected) connected."
            }
        }
        MCDBackground.schedule()
    }

    /// The device checks `swift test` cannot run: the real Keychain items and the Secure Enclave.
    func runSelfTest() async {
        var lines = [String]()
        do {
            let store = KeychainBlobStore(service: "com.nodle.mcd.harness.selftest", account: UUID().uuidString)
            defer { try? store.delete() }
            let added = try store.add([1, 2, 3]), duplicate = try store.add([4]), read = try store.read()
            let ok = added && !duplicate && read == [1, 2, 3]
            lines.append("Keychain add, add-if-absent, read: \(ok ? "pass" : "FAIL")")
        } catch {
            lines.append("Keychain: FAIL \(Self.describe(error))")
        }
        lines.append("Secure Enclave available: \(SecureEnclaveSealingKey.isAvailable)")
        do {
            let base = FileManager.default.temporaryDirectory.appendingPathComponent("mcd-selftest-\(UUID().uuidString)")
            defer { try? FileManager.default.removeItem(at: base) }
            let keys = SecureEnclaveKeyFactory(service: "com.nodle.mcd.harness.selftest")
            let s = try SealedFileStorage(root: base, keys: keys)
            try s.write(.state, [1, 2, 3])
            try s.setProtection(.locked)
            let back = try s.read(.state)
            try s.setProtection(.background)
            try s.delete(.state)
            try? keys.delete(id: "sealing-key-2")
            lines.append("Sealed storage, re-sealed both ways: \(back == [1, 2, 3] ? "pass" : "FAIL")")
        } catch {
            lines.append("Sealed storage: FAIL \(Self.describe(error))")
        }
        selfTest = lines
    }

    /// Runs one action at a time, start to finish. Buttons are disabled while `busy`.
    private func exclusive(_ body: @escaping () async throws -> Void) async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        do {
            try await body()
        } catch {
            status = "Failed: \(Self.describe(error))"
        }
    }

    private func run(_ done: String?, _ body: @escaping @Sendable (MCDClient) async throws -> Void) async {
        await exclusive {
            guard let client = self.client else { self.status = "Import a configuration first."; return }
            try await body(client)
            if let done { self.status = done }
            await self.refresh()
        }
    }

    func refresh() async {
        guard let client else { return }
        state = await client.currentState()
        signals = await client.pendingSignals()
    }

    /// Error descriptions without values: every library error type is a value-free enum.
    static func describe(_ error: Error) -> String {
        switch error {
        case let e as MCDError: "\(e)"
        case let e as L1Error: "L1 \(e)"
        case let e as EnrollmentError: "enrollment \(e)"
        case let e as RendezvousError: "rendezvous \(e)"
        case let e as SeedUnavailable: "seed \(e)"
        default: String(describing: type(of: error))
        }
    }

    // MARK: Counts for the screen

    func count(_ matches: (ContactStatus) -> Bool) -> Int {
        guard let s = state else { return 0 }
        var seen = Set<String>(), n = 0
        for m in s.contacts.values.flatMap(\.matches) where seen.insert(m.matchID).inserted && matches(m.status) { n += 1 }
        return n
    }
}
