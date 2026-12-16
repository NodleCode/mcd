import Foundation

/// What the UI shows (docs/integration/01-api-design.md section 6). State is the source of truth:
/// events are hints, and an app that missed them finds the same facts here.
public struct MCDState: Sendable, Equatable, CustomStringConvertible {
    public var enrollment: EnrollmentStatus
    public var discovery: DiscoveryStatus
    /// By the app's contact id. Contacts with no usable number are absent.
    public var contacts: [String: ContactDiscovery]
    public var attention: [ActionRequired]
    public var storageProtection: StorageProtection
    /// `TestTiming` is in force: a debug build verified on one of its test numbers. Show it.
    public var testTimingActive = false

    public var description: String { "MCDState(\(enrollment), contacts: \(contacts.count))" }
}

public enum EnrollmentStatus: Sendable, Equatable {
    case notOptedIn
    case verifyingPhone
    case enrolling
    /// Enrolled. The own record is not in a published directory yet: no introductions until it is.
    case awaitingDirectory(enrolledAt: Date)
    case active(generation: UInt32)
    /// The own record is missing, stale or substituted in the current directory. Deposits stop.
    case paused(PauseReason)
    case deleting
}

public enum PauseReason: String, Sendable, Equatable, Codable {
    case recordMissing
    case recordStale
    case recordSubstituted
}

public struct DiscoveryStatus: Sendable, Equatable {
    public var evaluated: Int
    public var pending: Int
    public var quotaRemainingToday: UInt64?
    /// The next UTC midnight, while numbers wait for quota.
    public var quotaResetsAt: Date?
    public var tokensRemaining: Int
    public var phoneMetadataMismatch: Bool
    public var lastRoundDay: UInt32?
}

/// One entry per distinct canonical number the contact holds.
public struct ContactDiscovery: Sendable, Equatable {
    public var matches: [Match]
}

/// One canonical number's discovery. `matchID` is an opaque random id kept for the number and
/// never derived from it. A number two contacts share has one `matchID`, under both.
public struct Match: Sendable, Equatable {
    public var matchID: String
    public var status: ContactStatus
}

public enum ContactStatus: Sendable, Equatable {
    /// Waiting for today's or a later day's L1 quota.
    case checking
    case notOnNodle
    /// On Nodle. Its introduction starts in a later session.
    case onNodle
    /// Depositing daily until the peer answers, up to 90 days.
    case introducing(sinceDay: UInt32)
    /// The peer's envelope opened. `left` once both sides have confirmed and left the store.
    case connected(ContactCard, left: Bool)
    /// 90 days with no answer.
    case noAnswer
    /// Listed in the directory but unusable: its key is invalid, or its card did not decode.
    case unavailable
}

public enum ActionRequired: String, Sendable, Equatable, Codable {
    /// The number is enrolled by another install. `confirmReroot()` takes it over.
    case confirmReroot
    /// trust-relay's 5-wallet cap for this number is full: `revokeOtherDevices()`.
    case tooManyDevices
    /// The phone record expired or was revoked: `verifyPhoneAgain()`.
    case verifyPhoneAgain
    /// The seed or state no longer opens on this device. Only `reset()` recovers.
    case resetRequired
    /// trust-relay blocked this number or wallet. Nothing the user can do in the app.
    case blocked
}

public enum MCDOperation: String, Sendable, Equatable {
    case reroot, delete, verifyPhone, enroll
}

public enum MCDEvent: Sendable, Equatable {
    /// Each match id with the contact ids holding its number.
    case matchesFound([String: [String]])
    case connected(matchID: String, contactIDs: [String], card: ContactCard)
    case quotaExhausted(pending: Int, resetsAt: Date)
    case tokensExhausted(deferred: Int)
    case rateLimited(MCDOperation)
    case actionRequired(ActionRequired)
    case roundCompleted(RoundSummary)
}

public struct RoundSummary: Sendable, Equatable {
    public var evaluated = 0
    public var newMatches = 0
    /// Introduction steps run, each one `sync` plus its one retry at most.
    public var steps = 0
    public var connected = 0
    public var left = 0
    public var deferredForTokens = 0
    /// True when today's steps had already run and only token-free work ran.
    public var alreadyRanToday = false
}

/// How the seed, state and sessions are protected at rest (decision D4), a user setting.
public enum StorageProtection: String, Sendable, Equatable, Codable {
    /// Default. Readable after the first unlock since boot, so background rounds run while locked.
    case background
    /// Sealed whenever the phone is locked. Rounds run only while the app is in use.
    case locked
}

/// Errors carry a reason code and never a number, token, `idx` or response body.
public enum MCDError: Error, Equatable, Sendable {
    case misconfigured(String)
    case invalidContactCard
    case phoneVerificationCancelled
    /// The verified number is not canonical E.164.
    case invalidNumber
    /// A grant names another number than the verified one, or no readable one: spending it would
    /// enroll or delete the wrong number.
    case grantForAnotherNumber
    /// Firebase verified another number than the one enrolled: delete, then opt in again.
    case numberChanged
    case notOptedIn
    case alreadyOptedIn
    case unknownMatch
    case actionRequired(ActionRequired)
    case rateLimited(MCDOperation)
    case trustRelay(status: Int, code: String?)
    case issuance(status: Int, code: String?)
    /// The data is sealed while the phone is locked (`StorageProtection.locked`). Try in the foreground.
    case storageLocked
    case storage(String)
}
