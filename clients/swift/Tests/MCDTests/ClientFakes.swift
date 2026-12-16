import _CryptoExtras
import Crypto
import CryptoKit
import Foundation
import XCTest
@testable import MCD

/// `NSLock.withLock` needs macOS 14 / iOS 17; the test target builds for iOS 15 too.
extension NSLock {
    func locking<T>(_ body: () throws -> T) rethrows -> T {
        lock()
        defer { unlock() }
        return try body()
    }
}

class MemoryStorage: MCDStorage, @unchecked Sendable {
    let lock = NSLock()
    var records: [MCDRecord: [UInt8]] = [:]
    var current: StorageProtection = .background
    var unreadable = false

    func read(_ r: MCDRecord) throws -> [UInt8]? {
        try lock.locking {
            if unreadable && r == .state { throw MCDError.storage("unreadable state") }
            return records[r]
        }
    }

    func write(_ r: MCDRecord, _ bytes: [UInt8]) throws { lock.locking { records[r] = bytes } }
    func delete(_ r: MCDRecord) throws { lock.locking { records[r] = nil } }
    func protection() throws -> StorageProtection { lock.locking { current } }
    func setProtection(_ p: StorageProtection) throws { lock.locking { current = p } }
}

/// A phone locked under `StorageProtection.locked`: every record refuses to open.
final class LockedStorage: MemoryStorage, @unchecked Sendable {
    override func read(_ r: MCDRecord) throws -> [UInt8]? { throw MCDError.storageLocked }
}

final class TestClock: MCDClock, @unchecked Sendable {
    let lock = NSLock()
    var t: Date
    init(_ t: Date) { self.t = t }
    func now() -> Date { lock.locking { t } }
    func advance(days: Double) { lock.locking { t = t.addingTimeInterval(days * 86_400) } }
}

/// Firebase as the app drives it: every credential is a new ID token for the verified number.
final class FakePhone: PhoneVerifier, @unchecked Sendable {
    let lock = NSLock()
    var e164: String
    var purposes: [PhonePurpose] = []
    var cancel = false
    init(_ e164: String) { self.e164 = e164 }

    func freshCredential(purpose: PhonePurpose) async throws -> PhoneCredential {
        try lock.locking {
            if cancel { throw MCDError.phoneVerificationCancelled }
            purposes.append(purpose)
            return PhoneCredential(idToken: "idt:\(UUID().uuidString):\(e164)", e164: e164)
        }
    }
}

final class FakeContacts: ContactsSource, @unchecked Sendable {
    let lock = NSLock()
    var book: [MCDContact]?
    init(_ book: [MCDContact]?) { self.book = book }
    func contacts() async throws -> [MCDContact]? { lock.locking { book } }
    func defaultRegion() -> String { "US" }
}

struct FakeCard: ContactCardSource {
    let card: ContactCard
    func ownCard() async throws -> ContactCard { card }
}

struct FakeWallet: WalletSigner {
    let address: String
    func signPersonal(_ message: String) async throws -> String { "0xsig" }
}

final class FakeReporter: FleetSignalReporter, @unchecked Sendable {
    let lock = NSLock()
    var reports: [FleetSignals] = []
    func report(_ signals: FleetSignals) async throws { lock.locking { reports.append(signals) } }
}

/// trust-relay (SIWE sessions, phone verification, grants, Privacy Pass issuance) and the L1
/// directory, on one transport: everything a `sync` must never share a connection with.
final class FakeWorld: HTTPTransport, @unchecked Sendable {
    let lock = NSLock()
    let directory: FakeDirectory
    let signer: _RSA.BlindSigning.PrivateKey<SHA384>
    /// Wallet addresses with a live phone record.
    var verified: Set<String> = []
    var spentIDTokens: Set<String> = []
    var rerootRateLimited = false
    var cohortFull = false
    var revokes = 0
    /// Grants name this number instead of the ID token's.
    var grantNumberOverride: String?
    var paths: [String] = []
    var issued = 0
    /// The issuer key's `not-before`, near the test clock: tokens expire two epochs after it.
    var keyNotBefore = 0

    init(directory: FakeDirectory) throws {
        self.directory = directory
        signer = try _RSA.BlindSigning.PrivateKey(keySize: .bits2048, parameters: PrivacyPass.parameters)
    }

    static func json(_ o: Any, _ status: Int = 200) -> (status: Int, body: Data) {
        (status, try! JSONSerialization.data(withJSONObject: o))
    }

    static func jwt(_ claims: [String: String]) -> String {
        "eyJhbGciOiJFZERTQSJ9." + Base64URL.encode([UInt8](try! JSONSerialization.data(withJSONObject: claims))) + ".c2ln"
    }

    func send(method: String, url: URL, headers: [String: String], body: Data?) async throws -> (status: Int, body: Data) {
        if url.host != "tr.test" { return try await directory.send(method: method, url: url, headers: headers, body: body) }
        return try lock.locking {
            paths.append(url.path)
            let json = (try? JSONSerialization.jsonObject(with: body ?? Data())) as? [String: Any] ?? [:]
            switch url.path {
            case "/v1/auth/nonce": return Self.json(["nonce": "n"])
            case "/v1/auth/session":
                let wallet = String(try XCTUnwrap(json["message"] as? String).split(separator: "\n")[1])
                if json["audience"] as? String == "mcd-directory" {
                    guard verified.contains(wallet) else { return Self.json(["error": "phone_unverified"], 403) }
                    return Self.json(["accessToken": "test-jwt", "expiresIn": 3600, "refreshToken": "rd-\(wallet)"])
                }
                return Self.json(["accessToken": "wallet-jwt:\(wallet)", "expiresIn": 3600, "refreshToken": "rw-\(wallet)"])
            case "/v1/auth/session/refresh":
                return Self.json(["error": "invalid_token"], 401)
            case "/v1/verify/challenge": return Self.json(["challenge": "c"])
            case "/v1/verify/phone", "/v1/verify/phone/revoke":
                let wallet = try bearerWallet(headers)
                try spend(json)
                if url.path.hasSuffix("revoke") { revokes += 1 } else if cohortFull {
                    return Self.json(["error": "phone_cohort_full"], 409)
                }
                verified.insert(wallet)
                return Self.json(["accessToken": "wallet-jwt:\(wallet)", "expiresIn": 3600])
            case "/v1/verify/phone/enrollment-grant":
                _ = try bearerWallet(headers)
                let idToken = try spend(json)
                let kind = try XCTUnwrap(json["kind"] as? String)
                if kind == "reroot" && rerootRateLimited { return Self.json(["error": "rate_limited"], 429) }
                var claims = ["kind": kind, "phone_number": grantNumberOverride ?? String(idToken.split(separator: ":")[2])]
                claims["pk"] = json["discoveryPubkeySha256"] as? String
                return Self.json(["grant": Self.jwt(claims), "expiresIn": 300])
            case "/.well-known/private-token-issuer-directory":
                let spki = try TestSPKI.pss(signer.publicKey)
                return Self.json([
                    "issuer-request-uri": "https://tr.test/v1/privacy-pass/token-request",
                    "token-keys": [["token-type": 2, "token-key": Base64URL.encode(spki), "not-before": keyNotBefore]],
                ])
            case "/v1/privacy-pass/token-request":
                _ = try bearerWallet(headers)
                let reqs = try XCTUnwrap(json["tokenRequests"] as? [String]).map { try XCTUnwrap(Base64URL.decode($0)) }
                let sigs = try reqs.map { Base64URL.encode(Array(try signer.blindSignature(for: $0[3...]).rawRepresentation)) }
                issued += sigs.count
                return Self.json(["tokenResponses": sigs, "issued": sigs.count, "remaining": 1000, "allotment": 2100])
            default:
                return (404, Data())
            }
        }
    }

    private func bearerWallet(_ headers: [String: String]) throws -> String {
        let b = try XCTUnwrap(headers["Authorization"])
        guard b.hasPrefix("Bearer wallet-jwt:") else { throw URLError(.userAuthenticationRequired) }
        return String(b.dropFirst("Bearer wallet-jwt:".count))
    }

    /// One ID token buys exactly one operation (TOKEN-SPEC 9.1).
    @discardableResult
    private func spend(_ json: [String: Any]) throws -> String {
        let t = try XCTUnwrap(json["idToken"] as? String)
        XCTAssertTrue(spentIDTokens.insert(t).inserted, "an ID token was spent twice")
        return t
    }
}

/// Rendezvous `v1` in process: whole-side replace, peer side returned, tokens spent once.
final class TwoSidedRendezvous: HTTPTransport, @unchecked Sendable {
    let lock = NSLock()
    var sides: [String: [UInt8: String]] = [:]
    var spent: Set<String> = []
    var syncs = 0
    var drops = 0
    var hosts: Set<String> = []
    var loseNextResponses = 0
    /// The next `sync`s are stored and their token spent, then answered with a server error.
    var failNextSyncs = 0
    var failDrops = false

    func send(method: String, url: URL, headers: [String: String], body: Data?) async throws -> (status: Int, body: Data) {
        try lock.locking {
            hosts.insert(url.host ?? "")
            let json = try XCTUnwrap(JSONSerialization.jsonObject(with: body ?? Data()) as? [String: Any])
            let idx = try XCTUnwrap(json["idx"] as? String)
            let side = UInt8(try XCTUnwrap(json["side"] as? Int))
            switch url.path {
            case "/v1/sync":
                let token = try XCTUnwrap(headers["Authorization"])
                guard spent.insert(token).inserted else { return (401, Data(#"{"error":"token_spent"}"#.utf8)) }
                syncs += 1
                sides[idx, default: [:]][side] = try XCTUnwrap(json["envelopes"] as? [String]).first
                if loseNextResponses > 0 {
                    loseNextResponses -= 1
                    throw URLError(.networkConnectionLost)
                }
                if failNextSyncs > 0 {
                    failNextSyncs -= 1
                    return (500, Data(#"{"error":"internal"}"#.utf8))
                }
                let peer = sides[idx]?[1 - side].map { [$0] } ?? []
                return (200, try JSONSerialization.data(withJSONObject: ["envelopes": peer]))
            case "/v1/drop":
                if failDrops { throw URLError(.timedOut) }
                drops += 1
                sides[idx]?[side] = nil
                if sides[idx]?.isEmpty == true { sides[idx] = nil }
                return (204, Data())
            default:
                return (404, Data())
            }
        }
    }
}

/// Publishes a signed directory from the fake directory's enrollments: what `mcd-builder` does,
/// at toy size (16 buckets, one partition each), so a client's self-record check can match.
final class TestBuilder {
    let directory: FakeDirectory
    let signingSeed = [UInt8](repeating: 0x42, count: 32)
    var epoch: UInt64 = 0
    var prev = [UInt8](repeating: 0, count: 32)
    var phoneMetadataVersion = Canonicalization.metadataVersion
    static let log2m: UInt8 = 4

    init(directory: FakeDirectory) { self.directory = directory }

    var manifestKeyHex: String { Hex.encode(try! Ed25519.publicKey(seed: signingSeed)) }

    /// A new epoch carrying every number's latest record.
    func publish(extra: [String: Entry] = [:]) throws {
        let buckets = 1 << Int(Self.log2m)
        var filter = [[UInt32]](repeating: [], count: buckets)
        var table = [[[UInt8]]](repeating: [], count: buckets)
        epoch += 1
        var entries = extra
        for (e164, chain) in directory.records {
            let r = try XCTUnwrap(chain.last)
            entries[e164] = Entry(publicKey: try XCTUnwrap(DiscoveryPublicKey(bytes: r.link.discoveryKey)),
                                  generation: r.link.generation)
        }
        for (e164, entry) in entries.sorted(by: { $0.key < $1.key }) {
            let out = try directory.epoch.evaluate(try XCTUnwrap(L1.oprfInput(e164)))
            let tag = Filter.tag(out)
            let i1 = Int(Filter.i1(out, log2m: Self.log2m)), i2 = Int(Filter.alt(UInt64(i1), tag: tag, log2m: Self.log2m))
            let fi = filter[i1].count < Filter.slots ? i1 : i2
            XCTAssertLessThan(filter[fi].count, Filter.slots, "toy filter full")
            filter[fi].append(tag)
            let h1 = Int(Filter.h1(out, log2m: Self.log2m)), h2 = Int(Filter.h2(out, log2m: Self.log2m))
            let ti = table[h1].count < Filter.slots ? h1 : h2
            XCTAssertLessThan(table[ti].count, Filter.slots, "toy key table full")
            let key = SymmetricKey(data: KeyTable.recordKey(output: out, epoch: epoch))
            let box = try ChaChaPoly.seal(entry.publicKey.bytes + Bytes.u32(entry.generation), using: key,
                                          nonce: ChaChaPoly.Nonce(data: [UInt8](repeating: 0, count: 12)))
            table[ti].append(Array(box.ciphertext) + Array(box.tag))
        }
        let filterPart = filter.flatMap(Filter.encodeBucket)
        let tablePart = table.flatMap { b in
            b.flatMap { $0 } + [UInt8](repeating: 0, count: (Filter.slots - b.count) * KeyTable.recordLength)
        }
        func block(_ slotLen: UInt16, _ part: [UInt8]) -> [UInt8] {
            [Self.log2m, UInt8(Filter.slots)] + Bytes.u16(slotLen) + [Self.log2m] + Bytes.u32(1) + Hash.sha256(part)
        }
        func string(_ s: String) -> [UInt8] { Bytes.u16(UInt16(s.utf8.count)) + Array(s.utf8) }
        // Built in steps: Xcode 16.4's type checker times out on one long `+` chain.
        var body: [UInt8] = Manifest.magic + [1, 1]
        body += Bytes.u64(epoch)
        body += prev
        body += Bytes.u32(0)
        body += directory.epoch.pk
        body += directory.log.pk
        body += Bytes.u16(0)
        body += string("https://api.test")
        body += string(phoneMetadataVersion)
        body += block(UInt16(Filter.tagLength), filterPart)
        body += block(UInt16(KeyTable.recordLength), tablePart)
        let sig = try Ed25519.sign(seed: signingSeed, message: Manifest.signLabel + body)
        prev = Hash.sha256(body)
        directory.locked {
            directory.files["manifest.bin"] = body + sig
            directory.files[L1Client.partitionName(.filter, 0)] = filterPart
            directory.files[L1Client.partitionName(.keyTable, 0)] = tablePart
        }
    }
}
