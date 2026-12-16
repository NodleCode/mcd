import Foundation

/// Fetches trust-relay's single-use enrollment grant for a root or re-root
/// (`POST /v1/verify/phone/enrollment-grant`), with `discoveryPubkeySha256` set to `commitment`.
/// The app owns the phone verification that call needs.
public protocol EnrollmentGrantProvider: Sendable {
    func grant(kind: Enrollment.Kind, commitment: String) async throws -> String
}

/// One generation's private keys: the discovery key `x` and the Ed25519 seed of `sk_enroll`.
/// Never printed.
public struct GenerationKeys: Sendable, CustomStringConvertible {
    public let discovery: DiscoveryPrivateKey
    let enrollSeed: [UInt8]

    public init?(discovery: DiscoveryPrivateKey, enrollSeed: [UInt8]) {
        guard enrollSeed.count == 32, (try? Ed25519.publicKey(seed: enrollSeed)) != nil else { return nil }
        self.discovery = discovery
        self.enrollSeed = enrollSeed
    }

    public var enrollKey: [UInt8] {
        // A 32-octet seed always yields a key, checked in init.
        try! Ed25519.publicKey(seed: enrollSeed)
    }

    public var description: String { "GenerationKeys(..)" }
}

public enum EnrollmentError: Error, Equatable, Sendable {
    /// The directory's refusal code: `kind_mismatch`, `wrong_generation`, `grant_mismatch`,
    /// `bad_signature`, `conflict` and so on.
    case refused(status: Int, code: String?)
    case malformedResponse
    case invalidE164
    /// The `k_log` evaluation failed. The label comes from one, charged like any lookup.
    case label(L1Error)
    /// A rotation needs the current record, which this device does not hold.
    case missingCurrentRecord
    /// The signed manifest's `api_endpoint` is not an absolute https URL.
    case invalidEndpoint
}

/// `POST /v1/enroll` and `POST /v1/enroll/head` (docs/03 section 7), on the manifest's
/// `api_endpoint`.
public struct EnrollmentClient: Sendable {
    let transport: HTTPTransport
    let l1: L1Client
    let grants: EnrollmentGrantProvider

    public init(transport: HTTPTransport, l1: L1Client, grants: EnrollmentGrantProvider) {
        self.transport = transport
        self.l1 = l1
        self.grants = grants
    }

    /// The own number's label: one VOPRF evaluation under `k_log`, verified against the
    /// manifest's `log_public_key`.
    public func label(own e164: String, manifest: Manifest) async throws -> [UInt8] {
        guard let input = L1.oprfInput(e164) else { throw EnrollmentError.invalidE164 }
        do {
            return Enrollment.label(outLog: try await l1.evaluate([input], key: .log, manifest: manifest).outputs[0])
        } catch let e as L1Error {
            throw EnrollmentError.label(e)
        }
    }

    /// Enrolls generation 0. Returns the stored record, which the device keeps: the next rotation
    /// signs over its hash.
    public func root(own e164: String, keys: GenerationKeys, manifest: Manifest) async throws -> Enrollment.Record {
        let label = try await label(own: e164, manifest: manifest)
        let grant = try await grants.grant(kind: .root, commitment: commitment(keys))
        let link = link(.root, generation: 0, prev: [UInt8](repeating: 0, count: 32), keys: keys)
        return try await submit(e164: e164, label: label, link: link, signerSeed: keys.enrollSeed, grant: grant, manifest: manifest)
    }

    /// Generation `current + 1`, signed by the current generation's `sk_enroll`. No grant.
    public func rotate(own e164: String, current: Enrollment.Record, currentKeys: GenerationKeys,
                       next: GenerationKeys, manifest: Manifest) async throws -> Enrollment.Record {
        guard current.link.enrollKey == currentKeys.enrollKey else { throw EnrollmentError.missingCurrentRecord }
        let label = try await label(own: e164, manifest: manifest)
        guard current.link.generation < .max else { throw EnrollmentError.refused(status: 0, code: "wrong_generation") }
        let link = link(.rotate, generation: current.link.generation + 1,
                        prev: Enrollment.recordHash(label: label, record: current), keys: next)
        return try await submit(e164: e164, label: label, link: link, signerSeed: currentKeys.enrollSeed, grant: nil,
                                manifest: manifest)
    }

    /// Replaces the chain's head after total key loss. `POST /v1/enroll/head` supplies the
    /// generation and `prev` the device no longer knows, authorized by the same re-root grant,
    /// which it does not spend.
    public func reroot(own e164: String, keys: GenerationKeys, manifest: Manifest) async throws -> Enrollment.Record {
        let label = try await label(own: e164, manifest: manifest)
        let grant = try await grants.grant(kind: .reroot, commitment: commitment(keys))
        let head: HeadResponse = try await post("v1/enroll/head", HeadRequest(grant: grant), manifest: manifest, expect: 200)
        guard let prev = Base64URL.decode(head.prev), prev.count == 32 else { throw EnrollmentError.malformedResponse }
        let link = link(.reroot, generation: head.generation, prev: prev, keys: keys)
        return try await submit(e164: e164, label: label, link: link, signerSeed: keys.enrollSeed, grant: grant, manifest: manifest)
    }

    /// Removes the number's enrollment from L1 (`POST /v1/enroll/delete`, docs/03 section 7.4),
    /// authorized by a trust-relay grant of kind `delete`, which carries no `pk`. The directory
    /// answers `204` whether or not the number had a record, so success says nothing about its
    /// state. Afterwards the device discards its stored record: the next enrollment is a root at
    /// generation 0, under new keys, like a re-root.
    public func delete(grant: String, manifest: Manifest) async throws {
        _ = try await send("v1/enroll/delete", DeleteRequest(grant: grant), manifest: manifest, expect: 204)
    }

    func link(_ kind: Enrollment.Kind, generation: UInt32, prev: [UInt8], keys: GenerationKeys) -> Enrollment.Link {
        Enrollment.Link(kind: kind, generation: generation, prev: prev,
                        discoveryKey: keys.discovery.publicKey.bytes, enrollKey: keys.enrollKey)
    }

    func commitment(_ keys: GenerationKeys) -> String {
        Base64URL.encode(Enrollment.grantCommitment(
            suite: Enrollment.suiteEd25519, discoveryKey: keys.discovery.publicKey.bytes, enrollKey: keys.enrollKey))
    }

    private func submit(e164: String, label: [UInt8], link: Enrollment.Link, signerSeed: [UInt8],
                        grant: String?, manifest: Manifest) async throws -> Enrollment.Record {
        let sig = try Enrollment.sign(label: label, link: link, signerSeed: signerSeed)
        let req = EnrollRequest(
            kind: link.kind.wireName, phoneNumber: e164, generation: link.generation, suite: link.suite,
            discoveryKey: Base64URL.encode(link.discoveryKey), enrollKey: Base64URL.encode(link.enrollKey),
            signature: Base64URL.encode(sig), grant: grant)
        let r: EnrollResponse = try await post("v1/enroll", req, manifest: manifest, expect: 201)
        guard r.generation == link.generation else { throw EnrollmentError.malformedResponse }
        return Enrollment.Record(link: link, signature: sig)
    }

    private func post<Req: Encodable, Res: Decodable>(_ path: String, _ req: Req, manifest: Manifest,
                                                      expect: Int) async throws -> Res {
        let data = try await send(path, req, manifest: manifest, expect: expect)
        guard let r = try? JSONDecoder().decode(Res.self, from: data) else { throw EnrollmentError.malformedResponse }
        return r
    }

    private func send<Req: Encodable>(_ path: String, _ req: Req, manifest: Manifest, expect: Int) async throws -> Data {
        guard let api = manifest.apiURL else { throw EnrollmentError.invalidEndpoint }
        let url = api.appendingPathComponent(path)
        let (status, data) = try await transport.send(
            method: "POST", url: url, headers: ["Content-Type": "application/json"], body: try JSONEncoder().encode(req))
        guard status == expect else {
            throw EnrollmentError.refused(status: status, code: (try? JSONDecoder().decode(ErrorBody.self, from: data))?.error)
        }
        return data
    }

    struct EnrollRequest: Encodable {
        let kind: String
        let phoneNumber: String
        let generation: UInt32
        let suite: UInt8
        let discoveryKey: String
        let enrollKey: String
        let signature: String
        let grant: String?
    }

    struct EnrollResponse: Decodable { let generation: UInt32 }
    struct HeadRequest: Encodable { let grant: String }
    struct DeleteRequest: Encodable { let grant: String }
    struct HeadResponse: Decodable { let generation: UInt32; let prev: String }
}
