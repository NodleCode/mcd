import Foundation

/// An EIP-4361 message the way trust-relay parses it: no statement, Issued At to the second.
public enum Siwe {
    public static func message(domain: String, address: String, uri: String, chainID: Int, nonce: String,
                               issuedAt: Date) -> String {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime]
        return message(domain: domain, address: address, uri: uri, chainID: chainID, nonce: nonce,
                       issuedAt: f.string(from: issuedAt))
    }

    static func message(domain: String, address: String, uri: String, chainID: Int, nonce: String,
                        issuedAt: String) -> String {
        "\(domain) wants you to sign in with your Ethereum account:\n\(address)\n\n\n"
            + "URI: \(uri)\nVersion: 1\nChain ID: \(chainID)\nNonce: \(nonce)\nIssued At: \(issuedAt)"
    }
}

/// An access token with its expiry and refresh token. Never printed.
struct TrustRelaySession: Codable, Sendable, Equatable, CustomStringConvertible {
    var accessToken: String
    var expiresAt: Date
    var refreshToken: String?

    func valid(at now: Date) -> Bool { now.addingTimeInterval(60) < expiresAt }
    var description: String { "TrustRelaySession(..)" }
}

/// trust-relay's client-facing routes (TOKEN-SPEC sections 2, 8, 9.1 and 11).
struct TrustRelayClient: Sendable {
    let transport: HTTPTransport
    let config: MCDConfig

    struct NonceResponse: Decodable { let nonce: String }
    struct SessionRequest: Encodable { let message: String; let signature: String; let audience: String? }
    struct SessionResponse: Decodable { let accessToken: String; let expiresIn: Double; let refreshToken: String? }
    struct RefreshRequest: Encodable { let refreshToken: String }
    struct ChallengeResponse: Decodable { let challenge: String }
    struct PhoneRequest: Encodable { let idToken: String; let challenge: String }
    struct PhoneResponse: Decodable { let accessToken: String; let expiresIn: Double }
    struct GrantRequest: Encodable {
        let idToken: String
        let challenge: String
        /// Omitted for `delete`, which commits to no key (TOKEN-SPEC section 11).
        let discoveryPubkeySha256: String?
        let kind: String
    }
    struct GrantResponse: Decodable { let grant: String }

    func call<Res: Decodable>(_ method: String, _ path: String, bearer: String? = nil, body: (any Encodable)? = nil) async throws -> Res {
        var headers = ["Accept": "application/json"]
        if body != nil { headers["Content-Type"] = "application/json" }
        if let bearer { headers["Authorization"] = "Bearer \(bearer)" }
        let (status, data) = try await transport.send(
            method: method, url: config.trustRelayURL.appendingPathComponent(path), headers: headers,
            body: try body.map { try JSONEncoder().encode($0) })
        guard status == 200 else {
            // Only a plain reason code survives: a server could echo a number or a token.
            throw MCDError.trustRelay(status: status, code: (try? JSONDecoder().decode(ErrorBody.self, from: data))?.error)
        }
        guard let r = try? JSONDecoder().decode(Res.self, from: data) else {
            throw MCDError.trustRelay(status: status, code: "malformed_response")
        }
        return r
    }

    /// A SIWE session. `audience` nil is the wallet profile; `mcd-directory` is the pairwise one.
    func session(_ wallet: WalletSigner, audience: String?, now: Date) async throws -> TrustRelaySession {
        let nonce: NonceResponse = try await call("GET", "v1/auth/nonce")
        let message = Siwe.message(domain: config.siweDomain, address: wallet.address, uri: config.siweURI,
                                   chainID: config.siweChainID, nonce: nonce.nonce, issuedAt: now)
        let r: SessionResponse = try await call(
            "POST", "v1/auth/session",
            body: SessionRequest(message: message, signature: try await wallet.signPersonal(message), audience: audience))
        return TrustRelaySession(accessToken: r.accessToken, expiresAt: now.addingTimeInterval(r.expiresIn),
                                 refreshToken: r.refreshToken)
    }

    func refresh(_ token: String, now: Date) async throws -> TrustRelaySession {
        let r: SessionResponse = try await call("POST", "v1/auth/session/refresh", body: RefreshRequest(refreshToken: token))
        return TrustRelaySession(accessToken: r.accessToken, expiresAt: now.addingTimeInterval(r.expiresIn),
                                 refreshToken: r.refreshToken)
    }

    func challenge(walletBearer: String) async throws -> String {
        let r: ChallengeResponse = try await call("POST", "v1/verify/challenge", bearer: walletBearer, body: [String: String]())
        return r.challenge
    }

    /// `POST /v1/verify/phone`, or `/v1/verify/phone/revoke`, which takes the same body and also
    /// evicts every other wallet from the number's cohort.
    func verifyPhone(walletBearer: String, idToken: String, challenge: String, revoke: Bool) async throws -> PhoneResponse {
        try await call("POST", revoke ? "v1/verify/phone/revoke" : "v1/verify/phone", bearer: walletBearer,
                       body: PhoneRequest(idToken: idToken, challenge: challenge))
    }

    func grant(walletBearer: String, idToken: String, challenge: String, commitment: String?, kind: String) async throws -> String {
        let r: GrantResponse = try await call(
            "POST", "v1/verify/phone/enrollment-grant", bearer: walletBearer,
            body: GrantRequest(idToken: idToken, challenge: challenge, discoveryPubkeySha256: commitment, kind: kind))
        return r.grant
    }
}

/// The app wallet's two refresh families, kept apart from the app's own session: the wallet
/// profile (phone verification, grants, Privacy Pass issuance) and the pairwise `mcd-directory`
/// profile (L1). Refresh tokens are persisted at once in their own record, so no state snapshot can
/// roll one back after it rotated.
actor TrustRelaySessions {
    static let directoryAudience = "mcd-directory"
    static let walletKey = "wallet", directoryKey = "mcd-directory"

    let client: TrustRelayClient
    let wallet: WalletSigner
    let storage: MCDStorage
    let clock: MCDClock
    /// Loaded on first use, so a damaged record surfaces from an operation, never from construction.
    private var cached: [String: TrustRelaySession]?

    init(client: TrustRelayClient, wallet: WalletSigner, storage: MCDStorage, clock: MCDClock) {
        self.client = client
        self.wallet = wallet
        self.storage = storage
        self.clock = clock
    }

    /// Decodes a stored sessions record, or throws `MCDError.storage` when it does not decode.
    static func decode(_ bytes: [UInt8]) throws -> [String: TrustRelaySession] {
        guard let s = try? JSONDecoder().decode([String: TrustRelaySession].self, from: Data(bytes)) else {
            throw MCDError.storage("unreadable sessions")
        }
        return s
    }

    private var sessions: [String: TrustRelaySession] {
        get throws {
            if let s = cached { return s }
            let s = try storage.read(.sessions).map(Self.decode) ?? [:]
            cached = s
            return s
        }
    }

    private func set(_ key: String, _ session: TrustRelaySession?) throws {
        var s = try sessions
        s[key] = session
        cached = s
        try storage.write(.sessions, [UInt8](try JSONEncoder().encode(s)))
    }

    private var inflight: [String: Task<String, Error>] = [:]

    /// One acquisition per profile at a time: refresh tokens rotate and are single use, so two
    /// callers refreshing at once would spend one twice. Overlapping callers share one result.
    private func token(_ key: String, audience: String?) async throws -> String {
        if let t = inflight[key] { return try await t.value }
        let task = Task { try await self.acquire(key, audience: audience) }
        inflight[key] = task
        defer { inflight[key] = nil }
        return try await task.value
    }

    private func acquire(_ key: String, audience: String?) async throws -> String {
        let now = clock.now()
        let held = try sessions[key]
        if let s = held, s.valid(at: now) { return s.accessToken }
        var fresh: TrustRelaySession?
        if let refresh = held?.refreshToken {
            fresh = try? await client.refresh(refresh, now: now)
        }
        if fresh == nil { fresh = try await client.session(wallet, audience: audience, now: now) }
        guard let session = fresh else { throw MCDError.trustRelay(status: 0, code: "malformed_response") }
        try set(key, session)
        return session.accessToken
    }

    func walletToken() async throws -> String { try await token(Self.walletKey, audience: nil) }

    /// The phone-gated pairwise session. `403 phone_unverified` until the wallet's number is verified.
    func directoryToken() async throws -> String { try await token(Self.directoryKey, audience: Self.directoryAudience) }

    /// Binds the wallet to the number Firebase verified. The pairwise session is minted afresh after,
    /// since trust-relay checks the phone gate when it mints.
    func verifyPhone(idToken: String, revoke: Bool) async throws {
        let bearer = try await walletToken()
        let challenge = try await client.challenge(walletBearer: bearer)
        let r = try await client.verifyPhone(walletBearer: bearer, idToken: idToken, challenge: challenge, revoke: revoke)
        if var w = try sessions[Self.walletKey] {
            w.accessToken = r.accessToken
            w.expiresAt = clock.now().addingTimeInterval(r.expiresIn)
            try set(Self.walletKey, w)
        }
        try set(Self.directoryKey, nil)
    }

    func grant(idToken: String, kind: String, commitment: String?) async throws -> String {
        let bearer = try await walletToken()
        let challenge = try await client.challenge(walletBearer: bearer)
        return try await client.grant(walletBearer: bearer, idToken: idToken, challenge: challenge,
                                      commitment: commitment, kind: kind)
    }

    /// Forgets every session, for a reset or a deletion.
    func clear() throws {
        cached = [:]
        try storage.delete(.sessions)
    }

    /// Forgets the in-memory sessions, after their record was deleted.
    func forget() { cached = nil }
}

/// Reads one claim of a JWT without verifying it. The directory verifies the signature; the client
/// only checks it is about to spend a grant on the right number.
enum JWTClaims {
    static func string(_ claim: String, in jwt: String) -> String? {
        let parts = jwt.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3, let payload = Base64URL.decode(String(parts[1])),
              let json = try? JSONSerialization.jsonObject(with: Data(payload)) as? [String: Any]
        else { return nil }
        return json[claim] as? String
    }
}
