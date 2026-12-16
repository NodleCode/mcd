import Foundation

/// One finalized token and the `not-before` of the issuer key it was minted under.
public struct StoredToken: Codable, Sendable, Equatable, CustomStringConvertible {
    public let bytes: [UInt8]
    public let notBefore: Int64

    public init(bytes: [UInt8], notBefore: Int64) {
        self.bytes = bytes
        self.notBefore = notBefore
    }

    static let epochSecs: Int64 = 604_800
    /// Origins refuse the token from `notBefore + 2 epochs` (TOKEN-SPEC 12.3 step 5).
    func usable(at now: Date) -> Bool { Int64(now.timeIntervalSince1970) < notBefore + 2 * Self.epochSecs }

    public var description: String { "StoredToken(..)" }
}

/// What the wallet keeps: its unspent tokens and the issuer key it last minted under. The wallet
/// is its only writer, so no other save can restore a token it already handed out.
public struct TokenPurse: Codable, Sendable, Equatable {
    public var tokens: [StoredToken] = []
    /// The `not-before` of the issuer key this epoch's batch was minted under.
    public var mintedForKey: Int64?

    public init() {}
}

public protocol TokenStore: Sendable {
    func load() throws -> TokenPurse
    func save(_ purse: TokenPurse) throws
}

enum TokenWalletError: Error, Equatable {
    /// No usable token is left. The `sync` waits for the next round, after the next batch.
    case exhausted
}

/// Privacy Pass tokens for `v1/sync`, minted from trust-relay
/// (`POST /v1/privacy-pass/token-request`, TOKEN-SPEC 9.1 and 12).
///
/// One fixed batch per issuer key, whatever the contact traffic (architecture open question 3):
/// minting when syncs run short would show the issuer this client's workload. `token()` never
/// mints, so a round that runs out defers its remaining syncs to the next round. Tokens are secrets
/// until spent: never logged.
public actor TokenWallet: PrivacyPassTokenProvider {
    /// The fixed batch: below every tier's weekly allotment (2,100 unattested), and enough for
    /// about 70 introduction steps a day.
    public static let defaultBatch = 512

    let transport: HTTPTransport
    let issuer: URL
    let bearer: @Sendable () async throws -> String
    let challengeDigest: [UInt8]
    let batch: Int
    let store: TokenStore
    let clock: @Sendable () -> Date
    /// Loaded on first use, so a damaged record surfaces from an operation the caller can recover
    /// from, never from construction.
    private var cached: TokenPurse?
    private var replenishing: Task<Int, Error>?

    public init(transport: HTTPTransport, issuer: URL, bearer: @escaping @Sendable () async throws -> String,
                issuerName: String, originInfo: String, store: TokenStore, batch: Int = TokenWallet.defaultBatch,
                clock: @escaping @Sendable () -> Date = Date.init) throws {
        self.transport = transport
        self.issuer = issuer
        self.bearer = bearer
        challengeDigest = PrivacyPass.challengeDigest(issuerName: issuerName, originInfo: originInfo)
        self.batch = max(1, batch)
        self.store = store
        self.clock = clock
    }

    private var purse: TokenPurse {
        get throws {
            if let p = cached { return p }
            let p = try store.load()
            cached = p
            return p
        }
    }

    private func set(_ p: TokenPurse) throws {
        cached = p
        try store.save(p)
    }

    /// Forgets the in-memory purse, after its record was deleted.
    public func forget() { cached = nil }

    public var count: Int { (try? purse.tokens.count) ?? 0 }

    /// The next usable token. Expired tokens are dropped first, and the removal is saved before
    /// the token is returned, so a crash after the `sync` is sent can never bring a possibly
    /// redeemed token back.
    public func token() async throws -> [UInt8] {
        var p = try unexpired()
        guard !p.tokens.isEmpty else {
            cached = p
            throw TokenWalletError.exhausted
        }
        let t = p.tokens.removeFirst()
        try set(p)
        return t.bytes
    }

    private func unexpired() throws -> TokenPurse {
        var p = try purse
        let now = clock()
        p.tokens.removeAll { !$0.usable(at: now) }
        return p
    }

    struct IssueRequest: Encodable { let tokenRequests: [String] }
    struct IssueResponse: Decodable {
        let tokenResponses: [String]
        let issued: UInt64
    }

    /// Mints this epoch's batch if the newest issuer key has none yet. trust-relay signs the first
    /// `issued` requests. It answers `issued: 0` before this wallet's jittered refresh time, and the
    /// next round asks again. Returns how many tokens were added.
    ///
    /// Overlapping callers share one replenishment, so two can never mint two batches under one key.
    @discardableResult
    public func replenish() async throws -> Int {
        if let t = replenishing { return try await t.value }
        let task = Task { try await self.mint() }
        replenishing = task
        defer { replenishing = nil }
        return try await task.value
    }

    private func mint() async throws -> Int {
        var p = try unexpired()
        let (dirStatus, dirBody) = try await transport.send(
            method: "GET", url: issuer.appendingPathComponent(".well-known/private-token-issuer-directory"),
            headers: [:], body: nil)
        guard dirStatus == 200 else { throw MCDError.issuance(status: dirStatus, code: nil) }
        let directory = try IssuerDirectory.parse(dirBody, issuer: issuer)
        guard let key = directory.issuanceKey(at: clock()) else { throw PrivacyPass.Failure.malformedResponse }
        if p.mintedForKey == key.notBefore {
            try set(p)
            return 0
        }
        let pending = try (0..<batch).map { _ in try PrivacyPass.prepare(issuer: key, challengeDigest: challengeDigest) }
        let (status, body) = try await transport.send(
            method: "POST", url: directory.requestURI,
            headers: ["Authorization": "Bearer \(try await bearer())", "Content-Type": "application/json"],
            body: try JSONEncoder().encode(IssueRequest(tokenRequests: pending.map { Base64URL.encode($0.request) })))
        guard status == 200 else {
            throw MCDError.issuance(status: status, code: (try? JSONDecoder().decode(ErrorBody.self, from: body))?.error)
        }
        guard let r = try? JSONDecoder().decode(IssueResponse.self, from: body),
              r.tokenResponses.count == Int(r.issued), r.tokenResponses.count <= pending.count
        else { throw PrivacyPass.Failure.malformedResponse }
        var minted = [StoredToken]()
        for (p, response) in zip(pending, r.tokenResponses) {
            guard let sig = Base64URL.decode(response) else { throw PrivacyPass.Failure.malformedResponse }
            minted.append(StoredToken(bytes: try PrivacyPass.finalize(p, blindSignature: sig), notBefore: key.notBefore))
        }
        // Re-read: tokens spent while the request was in flight stay spent.
        p = try unexpired()
        p.tokens += minted
        if r.issued > 0 { p.mintedForKey = key.notBefore }
        try set(p)
        return minted.count
    }
}
