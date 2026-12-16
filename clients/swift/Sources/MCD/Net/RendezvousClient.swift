import Foundation

/// Supplies one unspent Privacy Pass token (RFC 9578, type 0x0002) per `sync`, serialized as
/// RFC 9578 section 2.2 defines. Issuance is a trust-relay call the app already makes, so the
/// library only redeems. Tokens are secrets until spent: never log one.
public protocol PrivacyPassTokenProvider: Sendable {
    func token() async throws -> [UInt8]
}

public enum RendezvousError: Error, Equatable, Sendable {
    /// No response arrived, so the write may or may not have committed.
    case lostResponse
    case http(status: Int, code: String?)
    case malformedResponse
}

/// Rendezvous `v1` (architecture section 5.2): `POST /v1/sync` and `POST /v1/drop`, one index per
/// request, `idx` in the body and never in the path.
public struct RendezvousClient: Sendable {
    let transport: HTTPTransport
    let baseURL: URL

    public init(transport: HTTPTransport, baseURL: URL) {
        self.transport = transport
        self.baseURL = baseURL
    }

    struct SyncRequest: Encodable {
        let idx: String
        let side: UInt8
        let envelopes: [String]
    }

    struct DropRequest: Encodable {
        let idx: String
        let side: UInt8
    }

    struct SyncResponse: Decodable {
        let envelopes: [String]
    }

    /// Replaces this side with `envelope` and returns the peer side's envelopes, empty when the
    /// peer side is.
    public func sync(idx: [UInt8], side: UInt8, envelope: [UInt8], token: [UInt8]) async throws(RendezvousError) -> [[UInt8]] {
        let body = SyncRequest(idx: Hex.encode(idx), side: side, envelopes: [Hex.encode(envelope)])
        let headers = ["Authorization": "PrivateToken token=\(Base64URL.encode(token))"]
        let data = try await post("v1/sync", body, headers: headers, expect: 200)
        guard let r = try? JSONDecoder().decode(SyncResponse.self, from: data) else { throw .malformedResponse }
        let envelopes = r.envelopes.compactMap(Hex.decode)
        guard envelopes.count == r.envelopes.count else { throw .malformedResponse }
        return envelopes
    }

    /// Discards this side's record. Carries no token.
    public func drop(idx: [UInt8], side: UInt8) async throws(RendezvousError) {
        _ = try await post("v1/drop", DropRequest(idx: Hex.encode(idx), side: side), headers: [:], expect: 204)
    }

    private func post<T: Encodable>(_ path: String, _ body: T, headers: [String: String], expect: Int) async throws(RendezvousError) -> Data {
        var h = headers
        h["Content-Type"] = "application/json"
        let response: (status: Int, body: Data)
        do {
            response = try await transport.send(method: "POST", url: baseURL.appendingPathComponent(path), headers: h,
                                                body: try JSONEncoder().encode(body))
        } catch {
            throw .lostResponse
        }
        guard response.status == expect else {
            throw .http(status: response.status, code: (try? JSONDecoder().decode(ErrorBody.self, from: response.body))?.error)
        }
        return response.body
    }
}
