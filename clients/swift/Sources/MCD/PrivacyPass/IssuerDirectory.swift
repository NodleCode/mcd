import Foundation

/// trust-relay's issuer directory (RFC 9578, TOKEN-SPEC 12.1): the previous and the current epoch
/// keys. The issuer signs under either, so the client blinds under the newest key whose
/// `not-before` has passed, as the Kotlin client does: a batch minted under the previous key would
/// die at the end of the current epoch, and blinding under another key than other clients splits
/// the anonymity set by platform.
public struct IssuerDirectory: Sendable {
    public let requestURI: URL
    public let keys: [PrivacyPass.IssuerKey]

    /// The key token requests are blinded against at `now`: the newest one already in force.
    public func issuanceKey(at now: Date) -> PrivacyPass.IssuerKey? {
        let t = Int64(now.timeIntervalSince1970)
        return keys.filter { $0.notBefore <= t }.max { $0.notBefore < $1.notBefore }
    }

    struct Body: Decodable {
        struct Key: Decodable {
            let tokenType: Int
            let tokenKey: String
            let notBefore: Int64

            enum CodingKeys: String, CodingKey {
                case tokenType = "token-type", tokenKey = "token-key", notBefore = "not-before"
            }
        }

        let issuerRequestURI: String
        let tokenKeys: [Key]

        enum CodingKeys: String, CodingKey {
            case issuerRequestURI = "issuer-request-uri", tokenKeys = "token-keys"
        }
    }

    /// Parses the directory fetched from `issuer`. The request URI must be on the issuer's own
    /// origin, since the wallet bearer is sent to it: a directory may only point issuance at its own
    /// issuer.
    public static func parse(_ data: Data, issuer: URL) throws -> IssuerDirectory {
        guard let body = try? JSONDecoder().decode(Body.self, from: data),
              let uri = URL(string: body.issuerRequestURI), let origin = Origin(uri), origin == Origin(issuer)
        else { throw PrivacyPass.Failure.malformedResponse }
        let keys = try body.tokenKeys.filter { $0.tokenType == Int(PrivacyPass.tokenType) }.map {
            guard let spki = Base64URL.decode($0.tokenKey) else { throw PrivacyPass.Failure.malformedKey }
            return try PrivacyPass.IssuerKey(spki: spki, notBefore: $0.notBefore)
        }
        guard !keys.isEmpty else { throw PrivacyPass.Failure.malformedResponse }
        return IssuerDirectory(requestURI: uri, keys: keys)
    }

    /// `scheme://host:port`, lower case, the default port filled in. HTTPS only.
    struct Origin: Equatable {
        let host: String
        let port: Int

        init?(_ url: URL) {
            guard url.scheme?.lowercased() == "https", let h = url.host?.lowercased(), !h.isEmpty else { return nil }
            host = h
            port = url.port ?? 443
        }
    }
}
