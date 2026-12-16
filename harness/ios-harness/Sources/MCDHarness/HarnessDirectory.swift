import Contacts
import Foundation
import MCD

/// The harness's directory in the app container, excluded from backup as a whole. It holds the
/// configuration, and one subdirectory per environment for the facade's sealed records, so
/// switching environments never sends one environment's sessions to another's trust-relay, spends
/// tokens minted for another rendezvous, or chains a manifest against another directory's.
public struct HarnessDirectory: Sendable {
    public let url: URL

    public init(url: URL) throws {
        self.url = url
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        var u = url
        try u.setResourceValues(values)
    }

    /// `Application Support/mcd-harness`.
    public static func appDefault() throws -> HarnessDirectory {
        let base = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                               appropriateFor: nil, create: true)
        return try HarnessDirectory(url: base.appendingPathComponent("mcd-harness", isDirectory: true))
    }

    /// The subdirectory for one environment.
    public func environment(_ config: HarnessConfig) throws -> HarnessDirectory {
        try HarnessDirectory(url: url.appendingPathComponent(config.environmentID, isDirectory: true))
    }

    public var configURL: URL { url.appendingPathComponent("config.json") }

    /// The facade's sealed records for this environment, under Secure Enclave keys of its own.
    public func storage(keys: SealingKeyFactory? = nil) throws -> SealedFileStorage {
        try SealedFileStorage(root: url.appendingPathComponent("mcd", isDirectory: true),
                              keys: keys ?? SecureEnclaveKeyFactory(service: "com.nodle.mcd.harness.\(url.lastPathComponent)"))
    }

    /// Writes `data` with complete data protection, atomically.
    public func write(_ data: Data, to file: URL) throws {
        var options: Data.WritingOptions = [.atomic]
        #if os(iOS)
        options.insert(.completeFileProtection)
        #endif
        try data.write(to: file, options: options)
    }
}

/// The address book, read afresh from `CNContactStore` on every call, so a cold launch never hands
/// the facade a stale or empty snapshot. Without access it returns nil, "no snapshot", which the
/// facade never reads as removals. Tests pass their own reader.
public final class HarnessContacts: ContactsSource, @unchecked Sendable {
    private let lock = NSLock()
    private var region: String
    private let read: @Sendable () throws -> [MCDContact]?

    public init(region: String = "US", read: @escaping @Sendable () throws -> [MCDContact]? = HarnessContacts.readStore) {
        self.region = region
        self.read = read
    }

    public func setRegion(_ region: String) {
        lock.lock()
        defer { lock.unlock() }
        self.region = region
    }

    public func contacts() async throws -> [MCDContact]? { try read() }

    public func defaultRegion() -> String {
        lock.lock()
        defer { lock.unlock() }
        return region
    }

    /// The whole book, or nil unless access is granted (full, or the iOS 18 limited selection).
    public static func readStore() throws -> [MCDContact]? {
        let status = CNContactStore.authorizationStatus(for: .contacts)
        var granted = status == .authorized
        #if os(iOS)
        if #available(iOS 18.0, *) { granted = granted || status == .limited }
        #endif
        guard granted else { return nil }
        var book = [MCDContact]()
        let keys = [CNContactPhoneNumbersKey as CNKeyDescriptor, CNContactIdentifierKey as CNKeyDescriptor]
        try CNContactStore().enumerateContacts(with: CNContactFetchRequest(keysToFetch: keys)) { contact, _ in
            book.append(MCDContact(id: contact.identifier, numbers: contact.phoneNumbers.map { $0.value.stringValue }))
        }
        return book
    }
}

/// The harness's card: its SIWE wallet's address, as the Nodle App's card carries the app wallet's.
public struct HarnessCard: ContactCardSource {
    let wallet: String

    public init(wallet: String) {
        self.wallet = wallet
    }

    public func ownCard() async throws -> ContactCard { ContactCard(wallet: wallet) }
}
