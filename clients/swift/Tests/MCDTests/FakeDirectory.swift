import Foundation
import XCTest
@testable import MCD

/// An in-process L1 directory over the `l1-kat` artifacts: static files, `POST /v1/evaluate`
/// with a per-day quota, and `POST /v1/enroll` and `/v1/enroll/head` checking links with
/// `Enrollment.check`. Faults are switches.
final class FakeDirectory: HTTPTransport, @unchecked Sendable {
    private let lock = NSLock()
    var files: [String: [UInt8]] = [:]
    let epoch: TestOPRFServer
    let log: TestOPRFServer
    var keyEpoch: UInt32 = 0

    // Quota: units per day, per the caller's tier, and what is spent in the current day.
    var dailyLimit: UInt64 = 500
    var spent: UInt64 = 0
    var maxBatch = 500
    var omitRemainingOn429 = false

    // Faults.
    var corruptProof = false
    var answerKeyEpoch: UInt32?
    var status401 = false
    /// Refuse with 401 once this many batches have been evaluated.
    var unauthorizedAfter: Int?
    /// Answer every batch with `batch_too_large` and this `max`.
    var forcedBatchMax: Int?
    private(set) var fetched: [String] = []

    private(set) var batches: [Int] = []
    private(set) var records: [String: [Enrollment.Record]] = [:]
    private(set) var lastEnrollBody: [String: Any]?
    private(set) var lastDeleteBody: [String: Any]?
    private var spentGrants: Set<String> = []
    var unavailable = false

    init() throws {
        let kat = try Corpus.load("l1-kat.json")
        let seed = try kat.obj("oprf").hex("seed")
        epoch = try TestOPRFServer(seed: seed, info: Hash.ascii("nodle/mcd/l1/v1/k_epoch") + Bytes.u32(0))
        log = try TestOPRFServer(seed: seed, info: Hash.ascii("nodle/mcd/l1/v1/k_log"))
    }

    func serve(directory c: JSON) throws {
        files["manifest.bin"] = try c.hex("manifest")
        for (i, p) in try c.strings("filter_partitions").enumerated() {
            files[L1Client.partitionName(.filter, i)] = Hex.decode(p)
        }
        for (i, p) in try c.strings("key_table_partitions").enumerated() {
            files[L1Client.partitionName(.keyTable, i)] = Hex.decode(p)
        }
    }

    func newDay() { locked { spent = 0 } }

    /// The same directory, served under `mcd-builder publish`'s layout: each partition at
    /// `partitions/{sha256}.bin`.
    static func publishing(_ d: FakeDirectory) -> FakeDirectory {
        d.locked {
            for (name, bytes) in d.files where name != "manifest.bin" {
                d.files[Hex.encode(Hash.sha256(bytes)) + ".bin"] = bytes
                d.files[name] = nil
            }
        }
        return d
    }

    func locked<T>(_ f: () throws -> T) rethrows -> T {
        lock.lock()
        defer { lock.unlock() }
        return try f()
    }

    func send(method: String, url: URL, headers: [String: String], body: Data?) async throws -> (status: Int, body: Data) {
        try locked {
            if method == "GET" {
                fetched.append(url.lastPathComponent)
                guard let f = files[url.lastPathComponent] else { return (404, Data()) }
                return (200, Data(f))
            }
            var json = try XCTUnwrap(JSONSerialization.jsonObject(with: body ?? Data()) as? [String: Any])
            if let g = json["grant"] as? String, let plain = Self.plainGrant(g) { json["grant"] = plain }
            switch url.path {
            case "/v1/evaluate": return try evaluate(json, headers: headers)
            case "/v1/enroll": return try enroll(json)
            case "/v1/enroll/head": return try head(json)
            case "/v1/enroll/delete": return try delete(json)
            default: return (404, Data())
            }
        }
    }

    static func body(_ o: [String: Any]) -> Data { try! JSONSerialization.data(withJSONObject: o) }

    /// A JWT-shaped grant from the fake trust-relay, as the `grant:` string this fake checks.
    static func plainGrant(_ jwt: String) -> String? {
        let parts = jwt.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3, let payload = Base64URL.decode(String(parts[1])),
              let c = try? JSONSerialization.jsonObject(with: Data(payload)) as? [String: String],
              let kind = c["kind"], let phone = c["phone_number"] else { return nil }
        return c["pk"].map { "grant:\(kind):\(phone):\($0)" } ?? "grant:\(kind):\(phone)"
    }

    /// Enrolls `e164` directly, as another install would.
    func seed(record: Enrollment.Record, for e164: String) { locked { records[e164, default: []].append(record) } }

    private func evaluate(_ json: [String: Any], headers: [String: String]) throws -> (status: Int, body: Data) {
        if let after = unauthorizedAfter, batches.count >= after { return (401, Self.body(["error": "invalid_token"])) }
        if let m = forcedBatchMax { return (400, Self.body(["error": "batch_too_large", "max": m])) }
        guard !status401, headers["Authorization"] == "Bearer test-jwt" else {
            return (401, Self.body(["error": "invalid_token"]))
        }
        let elements = try XCTUnwrap(json["blindedElements"] as? [String]).map { try XCTUnwrap(Base64URL.decode($0)) }
        let key = (json["key"] as? String) ?? "epoch"
        guard elements.count <= maxBatch else { return (400, Self.body(["error": "batch_too_large", "max": maxBatch])) }
        guard spent + UInt64(elements.count) <= dailyLimit else {
            var b: [String: Any] = ["error": "quota_exceeded"]
            if !omitRemainingOn429 { b["remaining"] = dailyLimit - spent }
            return (429, Self.body(b))
        }
        spent += UInt64(elements.count)
        batches.append(elements.count)
        let server = key == "log" ? log : epoch
        var (d, proof) = try server.blindEvaluate(elements)
        if corruptProof { proof[40] ^= 1 }
        return (200, Self.body([
            "key": key, "keyEpoch": answerKeyEpoch ?? keyEpoch,
            "evaluatedElements": d.map(Base64URL.encode), "proof": Base64URL.encode(proof),
            "remaining": dailyLimit - spent,
        ]))
    }

    func label(_ e164: String) throws -> [UInt8] {
        Enrollment.label(outLog: try log.evaluate(try XCTUnwrap(L1.oprfInput(e164))))
    }

    /// Grants are `grant:<kind>:<number>:<commitment>`, standing in for trust-relay's JWT.
    private func enroll(_ json: [String: Any]) throws -> (status: Int, body: Data) {
        lastEnrollBody = json
        let e164 = try XCTUnwrap(json["phoneNumber"] as? String)
        let kindName = try XCTUnwrap(json["kind"] as? String)
        let kind: Enrollment.Kind = try XCTUnwrap(["root": .root, "reroot": .reroot, "rotate": .rotate][kindName])
        let dk = try XCTUnwrap(Base64URL.decode(try XCTUnwrap(json["discoveryKey"] as? String)))
        let ek = try XCTUnwrap(Base64URL.decode(try XCTUnwrap(json["enrollKey"] as? String)))
        let sig = try XCTUnwrap(Base64URL.decode(try XCTUnwrap(json["signature"] as? String)))
        if kind != .rotate {
            let commitment = Base64URL.encode(Enrollment.grantCommitment(suite: 1, discoveryKey: dk, enrollKey: ek))
            guard json["grant"] as? String == "grant:\(kindName):\(e164):\(commitment)" else {
                return (403, Self.body(["error": "grant_mismatch"]))
            }
        } else if json["grant"] != nil {
            return (400, Self.body(["error": "invalid_request"]))
        }
        let label = try label(e164)
        let current = records[e164]?.last
        let link = Enrollment.Link(
            kind: kind, generation: try XCTUnwrap((json["generation"] as? NSNumber)?.uint32Value),
            prev: current.map { Enrollment.recordHash(label: label, record: $0) } ?? [UInt8](repeating: 0, count: 32),
            discoveryKey: dk, enrollKey: ek)
        do {
            try Enrollment.check(label: label, current: current, link: link, signature: sig)
        } catch {
            // The directory's own spelling: snake_case reason codes (directory/src/error.rs).
            let code = "\(error)".replacingOccurrences(of: "([a-z])([A-Z])", with: "$1_$2", options: .regularExpression).lowercased()
            return (error == .kindMismatch || error == .wrongGeneration ? 409 : 403, Self.body(["error": code]))
        }
        records[e164, default: []].append(Enrollment.Record(link: link, signature: sig))
        return (201, Self.body(["generation": link.generation]))
    }

    /// docs/03 section 7.4: verify, spend, require `kind == delete` with no `pk`, delete, and answer
    /// `204` either way. Delete grants are `grant:delete:<number>`.
    private func delete(_ json: [String: Any]) throws -> (status: Int, body: Data) {
        lastDeleteBody = json
        if unavailable { return (503, Self.body(["error": "unavailable"])) }
        guard let grant = json["grant"] as? String, grant.hasPrefix("grant:") else {
            return (401, Self.body(["error": "invalid_grant"]))
        }
        guard spentGrants.insert(grant).inserted else { return (409, Self.body(["error": "grant_replayed"])) }
        let parts = grant.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 3, parts[1] == "delete" else { return (403, Self.body(["error": "grant_mismatch"])) }
        records[parts[2]] = nil
        return (204, Data())
    }

    private func head(_ json: [String: Any]) throws -> (status: Int, body: Data) {
        let parts = try XCTUnwrap(json["grant"] as? String).split(separator: ":").map(String.init)
        guard parts.count == 4, parts[1] == "reroot", let current = records[parts[2]]?.last else {
            return (409, Self.body(["error": "kind_mismatch"]))
        }
        return (200, Self.body([
            "generation": current.link.generation + 1,
            "prev": Base64URL.encode(Enrollment.recordHash(label: try label(parts[2]), record: current)),
        ]))
    }
}

struct StaticToken: L1TokenProvider {
    func bearerToken() async throws -> String { "test-jwt" }
}

struct FakeGrants: EnrollmentGrantProvider {
    let e164: String
    func grant(kind: Enrollment.Kind, commitment: String) async throws -> String {
        "grant:\(kind.wireName):\(e164):\(commitment)"
    }
}
