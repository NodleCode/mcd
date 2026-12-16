import Foundation

/// Supplies the L1 bearer token: a trust-relay pairwise-`sub` JWT for audience `mcd-directory`
/// (architecture section 8.1). Fetching it is a trust-relay call the app already makes.
public protocol L1TokenProvider: Sendable {
    func bearerToken() async throws -> String
}

/// Which OPRF key evaluates: `k_epoch` for address-book lookups, `k_log` for the client's own
/// enrollment label (docs/03 section 7.1).
public enum OPRFKey: String, Sendable, Codable {
    case epoch
    case log
}

public enum L1Error: Error, Equatable, Sendable {
    /// `429`: the day's quota cannot cover the batch. `remaining` is what is left today, if known.
    case quotaExceeded(remaining: UInt64?)
    /// `400 batch_too_large`: the directory's own maximum batch size.
    case batchTooLarge(max: Int)
    case unauthorized
    case http(status: Int, code: String?)
    case malformedResponse
    /// The response names another key or key epoch than the manifest the client verified.
    case keyMismatch
    case proof(VOPRF.Failure)
    case manifest(Manifest.Failure)
    case directory(Directory.Failure)
    /// The signed manifest's `api_endpoint` is not an absolute https URL.
    case invalidEndpoint
}

/// The result of one evaluated batch: one 64-octet output per input, in order.
public struct Evaluation: Sendable {
    public let outputs: [[UInt8]]
    public let remaining: UInt64
}

/// How the builder laid out its output under `artifactsURL`.
public enum ArtifactLayout: String, Sendable, Codable {
    /// `mcd-builder publish` to a bucket (docs/04-deployment.md section 6): `manifest.bin`, and each
    /// partition content-addressed as `partitions/{sha256}.bin`.
    case published
    /// A local `mcd-builder` output directory: `manifest.bin`, `filter-NNNN.bin`, `key-table-NNNN.bin`.
    case builderDirectory
}

/// The L1 directory over HTTP: the manifest and partitions from static hosting, and
/// `POST /v1/evaluate` at the manifest's `api_endpoint`.
public struct L1Client: Sendable {
    let transport: HTTPTransport
    /// Where the builder's output is published, laid out as `layout` says.
    let artifactsURL: URL
    /// The Ed25519 manifest key, pinned in the app (architecture section 4.1).
    let manifestKey: [UInt8]
    let tokens: L1TokenProvider
    let layout: ArtifactLayout

    public init(transport: HTTPTransport, artifactsURL: URL, manifestKey: [UInt8], tokens: L1TokenProvider,
                layout: ArtifactLayout = .builderDirectory) {
        self.transport = transport
        self.artifactsURL = artifactsURL
        self.manifestKey = manifestKey
        self.tokens = tokens
        self.layout = layout
    }

    func get(_ name: String) async throws -> [UInt8] {
        let (status, body) = try await transport.send(
            method: "GET", url: artifactsURL.appendingPathComponent(name), headers: [:], body: nil)
        guard status == 200 else { throw L1Error.http(status: status, code: nil) }
        return [UInt8](body)
    }

    /// Fetches and verifies the manifest. When the client holds an earlier one, the new one must
    /// chain to it, unless `resync` is set for a deliberate resync across a gap. An unchanged
    /// manifest is returned as is.
    public func fetchManifest(holding previous: Manifest?, resync: Bool = false) async throws -> Manifest {
        let m: Manifest
        let bytes = try await get("manifest.bin")
        do { m = try Manifest.verify(bytes, pinnedKey: manifestKey) } catch { throw L1Error.manifest(error) }
        if let previous, !resync, m.bodyHash != previous.bodyHash {
            do { try m.checkSuccessor(of: previous) } catch { throw L1Error.manifest(error) }
        }
        return m
    }

    static func partitionName(_ a: Directory.Artifact, _ i: Int) -> String {
        let n = String(format: "%04d", i)
        return a == .filter ? "filter-\(n).bin" : "key-table-\(n).bin"
    }

    /// Where partition `index` of `artifact` lives under this client's layout.
    func partitionPath(_ a: Directory.Artifact, _ i: Int, manifest: Manifest) -> String {
        switch layout {
        case .builderDirectory: return Self.partitionName(a, i)
        case .published:
            let block = a == .filter ? manifest.filter : manifest.keyTable
            return "partitions/\(Hex.encode(block.partitionHashes[i])).bin"
        }
    }

    /// Downloads every partition of `artifact` the directory does not hold yet, checking each
    /// against the manifest. Phase 0 downloads both artifacts in full, the filter first, so the
    /// host learns nothing about which records a client needs (architecture section 4.2).
    /// Fetching only the partitions a contact needs is deliberately not offered: it is never a
    /// default, and it narrows contacts more as the population shrinks.
    public func download(_ artifact: Directory.Artifact, into directory: inout Directory) async throws {
        let block = artifact == .filter ? directory.manifest.filter : directory.manifest.keyTable
        for i in 0..<block.partitionCount where !directory.has(artifact, i) {
            let bytes = try await get(partitionPath(artifact, i, manifest: directory.manifest))
            do { try directory.add(artifact, index: i, bytes: bytes) } catch { throw L1Error.directory(error) }
        }
    }

    struct EvaluateRequest: Encodable {
        let blindedElements: [String]
        let key: OPRFKey
    }

    struct EvaluateResponse: Decodable {
        let key: OPRFKey
        let keyEpoch: UInt32
        let evaluatedElements: [String]
        let proof: String
        let remaining: UInt64
    }

    /// Blinds `inputs`, evaluates them in one batch, verifies the DLEQ proof against the key the
    /// signed manifest names (never one the service hands back), and finalizes.
    public func evaluate(_ inputs: [[UInt8]], key: OPRFKey = .epoch, manifest: Manifest) async throws -> Evaluation {
        let blinded: [VOPRF.Blinded]
        do { blinded = try inputs.map { try VOPRF.blind($0) } } catch let e as VOPRF.Failure { throw L1Error.proof(e) }
        let body = try JSONEncoder().encode(EvaluateRequest(
            blindedElements: blinded.map { Base64URL.encode($0.element) }, key: key))
        let bearer = try await tokens.bearerToken()
        guard let api = manifest.apiURL else { throw L1Error.invalidEndpoint }
        let url = api.appendingPathComponent("v1/evaluate")
        let (status, data) = try await transport.send(
            method: "POST", url: url,
            headers: ["Authorization": "Bearer \(bearer)", "Content-Type": "application/json"], body: body)
        switch status {
        case 200: break
        case 429: throw L1Error.quotaExceeded(remaining: (try? JSONDecoder().decode(ErrorBody.self, from: data))?.remaining)
        case 401: throw L1Error.unauthorized
        default:
            let e = try? JSONDecoder().decode(ErrorBody.self, from: data)
            if status == 400, e?.error == "batch_too_large", let max = e?.max { throw L1Error.batchTooLarge(max: max) }
            throw L1Error.http(status: status, code: e?.error)
        }
        guard let r = try? JSONDecoder().decode(EvaluateResponse.self, from: data),
              let evaluated = Optional(r.evaluatedElements.compactMap(Base64URL.decode)),
              evaluated.count == r.evaluatedElements.count,
              let proof = Base64URL.decode(r.proof)
        else { throw L1Error.malformedResponse }
        guard r.key == key, key == .log || r.keyEpoch == manifest.keyEpoch else { throw L1Error.keyMismatch }
        let publicKey = key == .epoch ? manifest.oprfPublicKey : manifest.logPublicKey
        do {
            let outputs = try VOPRF.finalize(blinded, evaluated: evaluated, proof: proof, publicKey: publicKey)
            return Evaluation(outputs: outputs, remaining: r.remaining)
        } catch {
            throw L1Error.proof(error)
        }
    }
}
