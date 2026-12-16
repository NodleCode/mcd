import CryptoKit
import Foundation
import MCD
import XCTest
@testable import MCDHarness

/// A software stand-in for the Secure Enclave, which `swift test` on macOS cannot use.
final class SoftwareKeys: SealingKeyFactory, @unchecked Sendable {
    struct Key: SealingKey {
        let key = P256.KeyAgreement.PrivateKey()
        var publicKey: P256.KeyAgreement.PublicKey { key.publicKey }
        func sharedSecret(with peer: P256.KeyAgreement.PublicKey) throws -> SharedSecret {
            try key.sharedSecretFromKeyAgreement(with: peer)
        }
    }

    let lock = NSLock()
    var keys: [String: Key] = [:]

    func loadOrCreate(id: String, protection: StorageProtection) throws -> SealingKey {
        lock.lock()
        defer { lock.unlock() }
        if let k = keys[id] { return k }
        let k = Key()
        keys[id] = k
        return k
    }

    func delete(id: String) throws {
        lock.lock()
        defer { lock.unlock() }
        keys[id] = nil
    }
}

struct NoPhone: PhoneVerifier {
    func freshCredential(purpose: PhonePurpose) async throws -> PhoneCredential { throw MCDError.phoneVerificationCancelled }
}

final class HarnessCoreTests: XCTestCase {
    static func config(manifestKey: String = String(repeating: "ab", count: 32)) -> HarnessConfig {
        HarnessConfig(trustRelayURL: URL(string: "https://tr.example.test")!,
                      artifactsURL: URL(string: "https://cdn.example.test")!, artifactLayout: .builderDirectory,
                      rendezvousURL: URL(string: "https://rv.example.test")!, manifestKey: manifestKey,
                      issuerName: "tr.example.test", originInfo: "rv.example.test",
                      siweDomain: "tr.example.test", siweURI: "https://tr.example.test", siweChainID: 324)
    }

    func tempDir() -> URL { FileManager.default.temporaryDirectory.appendingPathComponent("harness-\(UUID().uuidString)") }

    func testEachEnvironmentGetsItsOwnDirectoryAndStorage() throws {
        let a = Self.config(), b = HarnessConfig.production
        XCTAssertEqual(a.environmentID, Self.config().environmentID, "stable")
        XCTAssertNotEqual(a.environmentID, b.environmentID)
        var c = a
        c.manifestKey = String(repeating: "cd", count: 32)
        XCTAssertNotEqual(a.environmentID, c.environmentID, "a new manifest key is a new directory")
        let url = tempDir()
        defer { try? FileManager.default.removeItem(at: url) }
        let root = try HarnessDirectory(url: url)
        XCTAssertEqual(try url.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup, true)
        let ea = try root.environment(a), eb = try root.environment(b)
        XCTAssertNotEqual(ea.url, eb.url)
        XCTAssertEqual(ea.url.deletingLastPathComponent().standardizedFileURL, url.standardizedFileURL)
        XCTAssertEqual(root.configURL.deletingLastPathComponent().standardizedFileURL, url.standardizedFileURL)
        let keys = SoftwareKeys()
        let sa = try ea.storage(keys: keys), sb = try eb.storage(keys: keys)
        try sa.write(.state, [1])
        XCTAssertNil(try sb.read(.state), "one environment's records are not another's")
        try root.write(Data("{}".utf8), to: root.configURL)
        XCTAssertEqual(try Data(contentsOf: root.configURL), Data("{}".utf8))
    }

    func testConfigurationMapsToTheFacadeAndProductionIsTheFacadesOwn() throws {
        let c = Self.config()
        XCTAssertEqual(c.mcd.rendezvousURL, c.rendezvousURL)
        XCTAssertEqual(c.mcd.manifestKey, c.manifestKey)
        // The facade's production values, plus test timing for the reserved numbers (Debug builds only).
        var expected = MCDConfig.production
        #if DEBUG
        expected.testTiming = TestTiming(testNumbers: HarnessConfig.testNumbers)
        #endif
        XCTAssertEqual(HarnessConfig.production.mcd, expected)
        let json = try JSONEncoder().encode(c)
        XCTAssertEqual(try HarnessConfig.parse(json), c)
        var bad = c
        bad.manifestKey = "00"
        XCTAssertThrowsError(try HarnessConfig.parse(JSONEncoder().encode(bad)))
    }

    func testProvidersFeedTheFacade() async throws {
        let contacts = HarnessContacts(read: { [MCDContact(id: "1", numbers: ["(415) 555-0101"])] })
        contacts.setRegion("GB")
        let book = try await contacts.contacts()
        XCTAssertEqual(book?.map(\.id), ["1"])
        XCTAssertEqual(contacts.defaultRegion(), "GB")
        let denied = try await HarnessContacts(read: { nil }).contacts()
        XCTAssertNil(denied, "no access is no snapshot, never an empty book")
        let card = try await HarnessCard(wallet: "0xA").ownCard()
        XCTAssertEqual(card, ContactCard(wallet: "0xA"))

        let url = tempDir()
        defer { try? FileManager.default.removeItem(at: url) }
        let account = try EthereumAccount(secretKey: [UInt8](repeating: 0, count: 31) + [1])
        let client = try MCDClient(
            config: Self.config().mcd,
            providers: MCDProviders(phone: NoPhone(), contacts: contacts, card: HarnessCard(wallet: account.address),
                                    wallet: account, storage: try HarnessDirectory(url: url).storage(keys: SoftwareKeys())))
        let state = await client.currentState()
        XCTAssertEqual(state.enrollment, .notOptedIn)
        let next = await client.nextRoundDate()
        XCTAssertNil(next)
    }
}
