import Foundation

// The interfaces the app implements (docs/integration/01-api-design.md section 4). Each returns
// data and makes no protocol decision.

/// Why the client asks for a fresh Firebase ID token. trust-relay accepts each ID token for
/// exactly one operation, within 300 s of its sign-in (TOKEN-SPEC 9.1 and 11).
public enum PhonePurpose: String, Sendable, Equatable {
    case verifyNumber
    case enroll
    case reroot
    case delete
}

/// A fresh Firebase ID token and the canonical E.164 number it verified. Never printed.
public struct PhoneCredential: Sendable, CustomStringConvertible {
    public let idToken: String
    public let e164: String

    public init(idToken: String, e164: String) {
        self.idToken = idToken
        self.e164 = e164
    }

    public var description: String { "PhoneCredential(..)" }
}

/// Runs the app's Firebase phone sign-in. While the last sign-in is under 300 s old, a forced
/// token refresh answers without another SMS. Throw `MCDError.phoneVerificationCancelled` when the
/// user backs out.
public protocol PhoneVerifier: Sendable {
    func freshCredential(purpose: PhonePurpose) async throws -> PhoneCredential
}

/// One address-book contact: the app's own stable identifier and its numbers as written.
public struct MCDContact: Sendable, Equatable, CustomStringConvertible {
    public let id: String
    public let numbers: [String]

    public init(id: String, numbers: [String]) {
        self.id = id
        self.numbers = numbers
    }

    public var description: String { "MCDContact(..)" }
}

/// The address book.
public protocol ContactsSource: Sendable {
    /// The whole book as it is now, or nil when there is no snapshot to give: no permission, or not
    /// readable yet (a cold launch before the app has read it). Nil changes nothing, while an empty
    /// array means the book is empty, so every number in it was removed. Never answer an
    /// unreadable book with an empty one.
    func contacts() async throws -> [MCDContact]?
    /// ISO 3166 region for numbers written without a country code.
    func defaultRegion() -> String
}

/// What a connected peer receives (decision D5): whisper-connect's Paths L2 card (`L2Profile`
/// JSON), reduced to `wallet` and the optional namespaced `ext`, so it fits the envelope's 180
/// octets. A contact's wallet address shows its on-chain history: never logged.
public struct ContactCard: Sendable, Equatable, Codable, CustomStringConvertible {
    public let wallet: String
    public let ext: [String: String]

    public init(wallet: String, ext: [String: String] = [:]) {
        self.wallet = wallet
        self.ext = ext
    }

    public var description: String { "ContactCard(..)" }

    enum CodingKeys: String, CodingKey { case wallet, ext }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        wallet = try c.decode(String.self, forKey: .wallet)
        ext = try c.decodeIfPresent([String: String].self, forKey: .ext) ?? [:]
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(wallet, forKey: .wallet)
        // An empty map is not encoded, as `L2Profile` does.
        if !ext.isEmpty { try c.encode(ext, forKey: .ext) }
    }

    /// The envelope's value: the card's JSON, refused above `Payload.maxValueLength`.
    func encoded() throws(MCDError) -> [UInt8] {
        let enc = JSONEncoder()
        enc.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        guard !wallet.isEmpty, let data = try? enc.encode(self) else { throw .invalidContactCard }
        guard data.count <= Payload.maxValueLength else { throw .invalidContactCard }
        return [UInt8](data)
    }

    /// The peer's card, unknown keys ignored. Nil for a value that does not decode or has no
    /// wallet, which counts as a failed open.
    static func decode(_ value: [UInt8]) -> ContactCard? {
        guard let c = try? JSONDecoder().decode(ContactCard.self, from: Data(value)), !c.wallet.isEmpty else { return nil }
        return c
    }
}

/// This user's card, stable across calls.
public protocol ContactCardSource: Sendable {
    func ownCard() async throws -> ContactCard
}

/// The app's own wallet (decision D1), the one it already signs into trust-relay with. It must be
/// an externally owned account: trust-relay verifies SIWE by `ecrecover`.
public protocol WalletSigner: Sendable {
    /// EIP-55 address.
    var address: String { get }
    /// EIP-191 `personal_sign` of `message`: 65 octets `r || s || v`, hex, `v` 27 or 28.
    func signPersonal(_ message: String) async throws -> String
}

/// Wall time. Tests inject a fixed one.
public protocol MCDClock: Sendable {
    func now() -> Date
}

public struct SystemClock: MCDClock {
    public init() {}
    public func now() -> Date { Date() }
}

/// Counts since the last successful report. No identifier, no running total.
public struct FleetSignals: Sendable, Equatable, Codable {
    public var failedOpens: Int
    public var viewMismatches: Int
    public var unresolvable: Int
    public var phoneMetadataMismatch: Bool

    public init(failedOpens: Int = 0, viewMismatches: Int = 0, unresolvable: Int = 0, phoneMetadataMismatch: Bool = false) {
        self.failedOpens = failedOpens
        self.viewMismatches = viewMismatches
        self.unresolvable = unresolvable
        self.phoneMetadataMismatch = phoneMetadataMismatch
    }

    var isEmpty: Bool { failedOpens == 0 && viewMismatches == 0 && unresolvable == 0 && !phoneMetadataMismatch }
}

/// The channel the counts travel on (architecture section 5.4). None at launch (decision D6): the
/// counts stay on the device. A report must carry no account, device or installation identifier,
/// and use a connection of its own.
public protocol FleetSignalReporter: Sendable {
    func report(_ signals: FleetSignals) async throws
}

/// Everything an `MCDClient` needs from the app. `storage`, `clock` and the transports default.
public struct MCDProviders: Sendable {
    public var phone: PhoneVerifier
    public var contacts: ContactsSource
    public var card: ContactCardSource
    public var wallet: WalletSigner
    public var storage: MCDStorage
    public var clock: MCDClock
    public var signals: FleetSignalReporter?
    /// L1 and trust-relay traffic. Rendezvous traffic always uses `rendezvousTransport`, so a
    /// `sync` never rides a connection an identified request used (rule 7).
    public var transport: HTTPTransport
    public var rendezvousTransport: HTTPTransport

    public init(phone: PhoneVerifier, contacts: ContactsSource, card: ContactCardSource, wallet: WalletSigner,
                storage: MCDStorage, clock: MCDClock = SystemClock(), signals: FleetSignalReporter? = nil,
                transport: HTTPTransport = URLSessionTransport(),
                rendezvousTransport: HTTPTransport = URLSessionTransport()) {
        self.phone = phone
        self.contacts = contacts
        self.card = card
        self.wallet = wallet
        self.storage = storage
        self.clock = clock
        self.signals = signals
        self.transport = transport
        self.rendezvousTransport = rendezvousTransport
    }
}
