import _CryptoExtras
import Crypto
import Foundation
import XCTest
@testable import MCD

/// trust-relay's session routes, checking what it checks of the SIWE fields, single-use nonces,
/// rotating refresh tokens and the phone gate. Signature recovery is the harness wallet's test.
final class SessionRelay: HTTPTransport, @unchecked Sendable {
    let lock = NSLock()
    let config: MCDConfig
    var nonces = Set<String>()
    var phoneVerified = false
    var sessions: [String?] = []
    var refreshes = 0
    var grants: [[String: String]] = []
    var liveRefresh: Set<String> = []
    var echoInError: String?

    init(config: MCDConfig) { self.config = config }

    static func json(_ o: Any, _ status: Int = 200) -> (status: Int, body: Data) {
        (status, try! JSONSerialization.data(withJSONObject: o))
    }

    func send(method: String, url: URL, headers: [String: String], body: Data?) async throws -> (status: Int, body: Data) {
        try await Task.sleep(nanoseconds: 2_000_000)  // an await, so overlapping callers interleave
        return try lock.locking {
            let req = (try? JSONSerialization.jsonObject(with: body ?? Data())) as? [String: Any] ?? [:]
            switch url.path {
            case "/v1/auth/nonce":
                let n = UUID().uuidString
                nonces.insert(n)
                return Self.json(["nonce": n])
            case "/v1/auth/session":
                let lines = try XCTUnwrap(req["message"] as? String).components(separatedBy: "\n")
                XCTAssertEqual(lines[0], "\(config.siweDomain) wants you to sign in with your Ethereum account:")
                XCTAssertEqual(lines[1], "0xA")
                XCTAssertTrue(lines.contains("URI: \(config.siweURI)"))
                XCTAssertTrue(lines.contains("Chain ID: \(config.siweChainID)"))
                XCTAssertEqual(req["signature"] as? String, "0xsig")
                let nonce = String(try XCTUnwrap(lines.first { $0.hasPrefix("Nonce: ") }).dropFirst(7))
                guard nonces.remove(nonce) != nil else { return Self.json(["error": "invalid_nonce"], 400) }
                let audience = req["audience"] as? String
                if audience == "mcd-directory", !phoneVerified { return Self.json(["error": "phone_unverified"], 403) }
                sessions.append(audience)
                liveRefresh.insert("rt-\(sessions.count)")
                return Self.json(["accessToken": "at-\(audience ?? "wallet")-\(sessions.count)", "expiresIn": 3600,
                                  "refreshToken": "rt-\(sessions.count)"])
            case "/v1/auth/session/refresh":
                guard let rt = req["refreshToken"] as? String, liveRefresh.remove(rt) != nil else {
                    return Self.json(["error": "invalid_token"], 401)
                }
                refreshes += 1
                liveRefresh.insert("rt-r\(refreshes)")
                return Self.json(["accessToken": "at-refreshed-\(refreshes)", "expiresIn": 3600, "refreshToken": "rt-r\(refreshes)"])
            case "/v1/verify/challenge":
                if let echo = echoInError { return Self.json(["error": echo], 403) }
                return Self.json(["challenge": "c"])
            case "/v1/verify/phone":
                phoneVerified = true
                return Self.json(["accessToken": "at-pv", "expiresIn": 3600])
            case "/v1/verify/phone/enrollment-grant":
                // `delete` commits to no key, so it must not send one (TOKEN-SPEC section 11).
                let kind = try XCTUnwrap(req["kind"] as? String)
                XCTAssertEqual(Set(req.keys), kind == "delete" ? ["idToken", "challenge", "kind"]
                                                               : ["idToken", "challenge", "discoveryPubkeySha256", "kind"])
                grants.append(req.compactMapValues { $0 as? String })
                return Self.json(["grant": "grant-jwt", "expiresIn": 300])
            default:
                return (404, Data())
            }
        }
    }
}

final class TrustRelaySessionTests: XCTestCase {
    let config = MCDConfig(trustRelayURL: URL(string: "https://tr.test")!, siweDomain: "tr.test", siweURI: "https://tr.test",
                           siweChainID: 324, artifactsURL: URL(string: "https://dir.test/")!,
                           manifestKey: String(repeating: "ab", count: 32), rendezvousURL: URL(string: "https://rv.test")!,
                           issuerName: "tr.test", originInfo: "rv.test")

    func sessions(_ relay: SessionRelay, storage: MemoryStorage = MemoryStorage(), clock: TestClock) throws -> TrustRelaySessions {
        TrustRelaySessions(client: TrustRelayClient(transport: relay, config: config), wallet: FakeWallet(address: "0xA"),
                               storage: storage, clock: clock)
    }

    func stored(_ storage: MemoryStorage) throws -> [String: TrustRelaySession] {
        try JSONDecoder().decode([String: TrustRelaySession].self, from: Data(try XCTUnwrap(storage.records[.sessions])))
    }

    func testWalletSessionIsCachedThenRefreshed() async throws {
        let relay = SessionRelay(config: config), storage = MemoryStorage()
        let clock = TestClock(Date(timeIntervalSince1970: 1_800_000_000))
        let s = try sessions(relay, storage: storage, clock: clock)
        let t1 = try await s.walletToken()
        let t2 = try await s.walletToken()
        XCTAssertEqual(t1, t2)
        XCTAssertEqual(relay.sessions.count, 1, "one SIWE ceremony")
        clock.advance(days: 1)
        let t3 = try await s.walletToken()
        XCTAssertEqual(t3, "at-refreshed-1", "an expiring session is refreshed, not re-signed")
        XCTAssertEqual(try stored(storage)["wallet"]?.refreshToken, "rt-r1", "the rotated refresh token is kept")
        // A new client over the same storage reuses the saved refresh family.
        let again = try sessions(relay, storage: storage, clock: clock)
        let t4 = try await again.walletToken()
        XCTAssertEqual(t4, "at-refreshed-1")
    }

    func testOverlappingCallersShareOneRefresh() async throws {
        let relay = SessionRelay(config: config), storage = MemoryStorage()
        let clock = TestClock(Date(timeIntervalSince1970: 1_800_000_000))
        let s = try sessions(relay, storage: storage, clock: clock)
        _ = try await s.walletToken()
        clock.advance(days: 1)
        let tokens = try await withThrowingTaskGroup(of: String.self) { group in
            for _ in 0..<5 { group.addTask { try await s.walletToken() } }
            return try await group.reduce(into: Set<String>()) { $0.insert($1) }
        }
        XCTAssertEqual(tokens, ["at-refreshed-1"], "every caller got the one refreshed token")
        XCTAssertEqual(relay.refreshes, 1, "the single-use refresh token was spent once")
        XCTAssertEqual(relay.sessions.count, 1, "no fallback SIWE ceremony")
    }

    func testThePairwiseSessionIsPhoneGatedAndMintedAfresh() async throws {
        let relay = SessionRelay(config: config)
        let s = try sessions(relay, clock: TestClock(Date(timeIntervalSince1970: 1_800_000_000)))
        do {
            _ = try await s.directoryToken()
            XCTFail("minted a phone-gated session without a phone")
        } catch {
            XCTAssertEqual(error as? MCDError, .trustRelay(status: 403, code: "phone_unverified"))
        }
        try await s.verifyPhone(idToken: "id-1", revoke: false)
        let wallet = try await s.walletToken()
        XCTAssertEqual(wallet, "at-pv", "issuance uses the phone-verified wallet token")
        let dir = try await s.directoryToken()
        XCTAssertTrue(dir.hasPrefix("at-mcd-directory"))
        _ = try await s.grant(idToken: "id-2", kind: "root", commitment: "commit")
        _ = try await s.grant(idToken: "id-3", kind: "delete", commitment: nil)
        XCTAssertEqual(relay.grants.map { $0["kind"] }, ["root", "delete"])
        XCTAssertEqual(relay.grants.first?["discoveryPubkeySha256"], "commit")
        try await s.clear()
    }

    func testOnlyAPlainReasonCodeSurvivesFromAnErrorBody() async throws {
        let relay = SessionRelay(config: config)
        let s = try sessions(relay, clock: TestClock(Date(timeIntervalSince1970: 1_800_000_000)))
        for (echo, code) in [("+14155550100 is blocked", nil), ("phone_blocked", "phone_blocked"),
                             ("Bearer eyJhbGciOi", nil), (String(repeating: "a", count: 41), nil)] as [(String, String?)] {
            relay.echoInError = echo
            do {
                try await s.verifyPhone(idToken: "id", revoke: false)
                XCTFail()
            } catch {
                XCTAssertEqual(error as? MCDError, .trustRelay(status: 403, code: code), echo)
            }
        }
        XCTAssertEqual("\(TrustRelaySession(accessToken: "secret", expiresAt: Date(), refreshToken: "r"))", "TrustRelaySession(..)")
    }

    func testSiweMessageMatchesTrustRelaysParserFixture() {
        let m = Siwe.message(domain: "localhost", address: "0xAbC", uri: "http://localhost:3001", chainID: 324,
                             nonce: "abc123", issuedAt: Date(timeIntervalSince1970: 1_700_000_000))
        XCTAssertEqual(m, "localhost wants you to sign in with your Ethereum account:\n0xAbC\n\n\nURI: http://localhost:3001\n"
                       + "Version: 1\nChain ID: 324\nNonce: abc123\nIssued At: 2023-11-14T22:13:20Z")
    }

    func testJWTClaimsReadOnlyWellFormedTokens() {
        let jwt = FakeWorld.jwt(["phone_number": "+14155550100"])
        XCTAssertEqual(JWTClaims.string("phone_number", in: jwt), "+14155550100")
        XCTAssertNil(JWTClaims.string("phone_number", in: "a.b"))
        XCTAssertNil(JWTClaims.string("phone_number", in: "a.!!.c"))
    }
}

/// A trust-relay issuer: the directory and batch issuance, signing with a real key.
final class BatchIssuer: HTTPTransport, @unchecked Sendable {
    let lock = NSLock()
    let signer: _RSA.BlindSigning.PrivateKey<SHA384>
    var notBefore: Int
    var allotment = 5
    var requests: [Int] = []
    var refuse = false

    init(notBefore: Int) throws {
        self.notBefore = notBefore
        signer = try _RSA.BlindSigning.PrivateKey(keySize: .bits2048, parameters: PrivacyPass.parameters)
    }

    func send(method: String, url: URL, headers: [String: String], body: Data?) async throws -> (status: Int, body: Data) {
        try lock.locking {
            if url.path.hasSuffix("private-token-issuer-directory") {
                return SessionRelay.json([
                    "issuer-request-uri": "https://tr.test/v1/privacy-pass/token-request",
                    "token-keys": [["token-type": 2, "token-key": Base64URL.encode(try TestSPKI.pss(signer.publicKey)),
                                    "not-before": notBefore]],
                ])
            }
            if refuse { return SessionRelay.json(["error": "invalid_token"], 401) }
            XCTAssertEqual(headers["Authorization"], "Bearer wallet-jwt")
            let json = try XCTUnwrap(JSONSerialization.jsonObject(with: body ?? Data()) as? [String: Any])
            let reqs = try XCTUnwrap(json["tokenRequests"] as? [String]).map { try XCTUnwrap(Base64URL.decode($0)) }
            requests.append(reqs.count)
            let n = min(allotment, reqs.count)
            allotment -= n
            let sigs = try reqs.prefix(n).map { Base64URL.encode(Array(try signer.blindSignature(for: $0[3...]).rawRepresentation)) }
            return SessionRelay.json(["tokenResponses": sigs, "issued": n, "remaining": allotment, "allotment": 5])
        }
    }
}

final class MemoryPurse: TokenStore, @unchecked Sendable {
    let lock = NSLock()
    var purse = TokenPurse()
    func load() throws -> TokenPurse { lock.locking { purse } }
    func save(_ p: TokenPurse) throws { lock.locking { purse = p } }
}

final class TokenWalletTests: XCTestCase {
    let start = 1_800_000_000

    func wallet(_ issuer: BatchIssuer, store: MemoryPurse, clock: TestClock) throws -> TokenWallet {
        try TokenWallet(transport: issuer, issuer: URL(string: "https://tr.test")!, bearer: { "wallet-jwt" },
                        issuerName: "tr.test", originInfo: "rv.test", store: store, batch: 4, clock: { clock.now() })
    }

    func testOneBatchPerIssuerKeyWhateverTheTraffic() async throws {
        let issuer = try BatchIssuer(notBefore: start - 60), store = MemoryPurse()
        let clock = TestClock(Date(timeIntervalSince1970: TimeInterval(start)))
        let w = try wallet(issuer, store: store, clock: clock)
        let added = try await w.replenish()
        XCTAssertEqual(added, 4)
        let again = try await w.replenish()
        XCTAssertEqual(again, 0, "no second batch under the same key")
        let key = try PrivacyPass.IssuerKey(spki: TestSPKI.pss(issuer.signer.publicKey), notBefore: 0)
        let t1 = try await w.token()
        XCTAssertTrue(PrivacyPass.verifies(t1, under: key), "a token the origin accepts")
        XCTAssertEqual(Array(t1[34..<66]), PrivacyPass.challengeDigest(issuerName: "tr.test", originInfo: "rv.test"))
        XCTAssertEqual(store.purse.tokens.count, 3, "the removal is durable before the token is used")
        for _ in 0..<3 { _ = try await w.token() }
        do {
            _ = try await w.token()
            XCTFail("minted inline")
        } catch {
            XCTAssertEqual(error as? TokenWalletError, .exhausted)
        }
        XCTAssertEqual(issuer.requests, [4])

        // The next key: one more batch, cut to the allotment left.
        issuer.notBefore = start + 604_800
        clock.advance(days: 8)
        let next = try await w.replenish()
        XCTAssertEqual(next, 1)
        let count = await w.count
        XCTAssertEqual(count, 1)
    }

    func testOverlappingReplenishmentsMintOneBatch() async throws {
        let issuer = try BatchIssuer(notBefore: start - 60), store = MemoryPurse()
        let w = try wallet(issuer, store: store, clock: TestClock(Date(timeIntervalSince1970: TimeInterval(start))))
        let added = try await withThrowingTaskGroup(of: Int.self) { group in
            for _ in 0..<4 { group.addTask { try await w.replenish() } }
            return try await group.reduce(0, +)
        }
        XCTAssertEqual(issuer.requests, [4], "one batch under one key, however many callers")
        XCTAssertEqual(added, 16, "every caller saw the one batch of 4")
        let count = await w.count
        XCTAssertEqual(count, 4)
    }

    func testIssuedZeroIsAskedAgainNextRound() async throws {
        let issuer = try BatchIssuer(notBefore: start - 60), store = MemoryPurse()
        issuer.allotment = 0
        let w = try wallet(issuer, store: store, clock: TestClock(Date(timeIntervalSince1970: TimeInterval(start))))
        let none = try await w.replenish()
        XCTAssertEqual(none, 0)
        XCTAssertNil(store.purse.mintedForKey, "trust-relay's jittered refresh: not marked as minted")
        issuer.allotment = 5
        let some = try await w.replenish()
        XCTAssertEqual(some, 4)
    }

    func testExpiredTokensAreDroppedAndRefusalsSurface() async throws {
        let issuer = try BatchIssuer(notBefore: start - 60), store = MemoryPurse()
        store.purse.tokens = [StoredToken(bytes: [9, 9, 9], notBefore: Int64(start) - 3 * 604_800)]
        let w = try wallet(issuer, store: store, clock: TestClock(Date(timeIntervalSince1970: TimeInterval(start))))
        do {
            _ = try await w.token()
            XCTFail("handed out a token its key no longer covers")
        } catch {
            XCTAssertEqual(error as? TokenWalletError, .exhausted)
        }
        issuer.refuse = true
        do {
            try await w.replenish()
            XCTFail()
        } catch {
            XCTAssertEqual(error as? MCDError, .issuance(status: 401, code: "invalid_token"))
        }
        XCTAssertEqual("\(StoredToken(bytes: [1], notBefore: 0))", "StoredToken(..)")
    }
}
