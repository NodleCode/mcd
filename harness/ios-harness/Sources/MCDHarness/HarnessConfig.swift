import CryptoKit
import Foundation
import MCD

/// Where the harness points: endpoints, `TokenChallenge` constants, the pinned manifest key, and
/// what trust-relay's SIWE check expects. Switching environments is a configuration change only.
public struct HarnessConfig: Codable, Sendable, Equatable {
    public var trustRelayURL: URL
    public var artifactsURL: URL
    public var artifactLayout: ArtifactLayout
    public var rendezvousURL: URL
    /// The builder's Ed25519 manifest key, hex.
    public var manifestKey: String
    /// trust-relay's and the rendezvous's bare hosts (architecture section 5.2).
    public var issuerName: String
    public var originInfo: String
    /// trust-relay's `[auth]` domain, URI and chain ID, which every SIWE message must carry.
    public var siweDomain: String
    public var siweURI: String
    public var siweChainID: Int

    public init(trustRelayURL: URL, artifactsURL: URL, artifactLayout: ArtifactLayout = .published, rendezvousURL: URL,
                manifestKey: String, issuerName: String, originInfo: String, siweDomain: String, siweURI: String,
                siweChainID: Int) {
        self.trustRelayURL = trustRelayURL
        self.artifactsURL = artifactsURL
        self.artifactLayout = artifactLayout
        self.rendezvousURL = rendezvousURL
        self.manifestKey = manifestKey
        self.issuerName = issuerName
        self.originInfo = originInfo
        self.siweDomain = siweDomain
        self.siweURI = siweURI
        self.siweChainID = siweChainID
    }

    public var manifestKeyBytes: [UInt8] { Hex.decode(manifestKey) ?? [] }

    /// Names one environment: the services and the manifest key. Everything the harness persists
    /// lives under a directory named after it, so switching environments never sends one
    /// environment's bearer tokens to another's trust-relay, spends tokens minted for another
    /// rendezvous, or chains a manifest against another directory's.
    public var environmentID: String {
        let identity = [trustRelayURL.absoluteString, artifactsURL.absoluteString, artifactLayout.rawValue,
                        rendezvousURL.absoluteString, manifestKey.lowercased(), issuerName, originInfo]
            .joined(separator: "\n")
        return "env-" + Hex.encode(Array(SHA256.hash(data: Data(identity.utf8))).prefix(8))
    }

    public static func parse(_ data: Data) throws -> HarnessConfig {
        let c = try JSONDecoder().decode(HarnessConfig.self, from: data)
        guard c.manifestKeyBytes.count == 32 else { throw MCDError.misconfigured("manifestKey must be 64 hex characters") }
        return c
    }

    #if DEBUG
    /// The fictional Firebase test numbers reserved for MCD app testing.
    public static let testNumbers: Set<String> = ["+16505550150", "+16505550151"]
    #endif

    /// The facade's configuration for this environment. In a Debug build it carries test timing,
    /// which applies only once verified on one of `testNumbers` (integration guide, section 9.1).
    public var mcd: MCDConfig {
        var c = MCDConfig(trustRelayURL: trustRelayURL, siweDomain: siweDomain, siweURI: siweURI,
                          siweChainID: siweChainID, artifactsURL: artifactsURL, artifactLayout: artifactLayout,
                          manifestKey: manifestKey, rendezvousURL: rendezvousURL, issuerName: issuerName,
                          originInfo: originInfo)
        #if DEBUG
        c.testTiming = TestTiming(testNumbers: Self.testNumbers)
        #endif
        return c
    }

    /// Production, as deployed: the facade's own values.
    public static let production: HarnessConfig = {
        let p = MCDConfig.production
        return HarnessConfig(trustRelayURL: p.trustRelayURL, artifactsURL: p.artifactsURL, artifactLayout: p.artifactLayout,
                             rendezvousURL: p.rendezvousURL, manifestKey: p.manifestKey, issuerName: p.issuerName,
                             originInfo: p.originInfo, siweDomain: p.siweDomain, siweURI: p.siweURI,
                             siweChainID: p.siweChainID)
    }()

    /// A staging stack. None of these hosts is running: point them at a new stack before use.
    public static func staging(trustRelayURL: URL, artifactsURL: URL, manifestKey: String) -> HarnessConfig {
        HarnessConfig(
            trustRelayURL: trustRelayURL,
            artifactsURL: artifactsURL, artifactLayout: .published,
            rendezvousURL: URL(string: "https://rendezvous-staging.nodle.com")!,
            manifestKey: manifestKey,
            issuerName: trustRelayURL.host ?? "",
            originInfo: "rendezvous-staging.nodle.com",
            siweDomain: "staging.nodle.com", siweURI: "https://staging.nodle.com", siweChainID: 324)
    }
}
