import Foundation

/// Where an `MCDClient` points (docs/integration/01-api-design.md section 5). The L1 API endpoint is
/// not configured: it comes from the signed manifest's `api_endpoint`.
public struct MCDConfig: Sendable, Equatable {
    public var trustRelayURL: URL
    /// trust-relay's `[auth]` domain, URI and chain ID, which every SIWE message must carry.
    public var siweDomain: String
    public var siweURI: String
    public var siweChainID: Int
    /// Where `manifest.bin` and the partitions are, laid out as `artifactLayout` says.
    public var artifactsURL: URL
    public var artifactLayout: ArtifactLayout
    /// The builder's Ed25519 manifest key, 64 hex characters. Every manifest is verified against it.
    public var manifestKey: String
    public var rendezvousURL: URL
    /// The bare hosts of the Privacy Pass `TokenChallenge` (architecture section 5.2).
    public var issuerName: String
    public var originInfo: String
    #if DEBUG
    /// Faster cadence for the reserved test numbers. Debug builds only: a release build of this
    /// package has neither the property nor `TestTiming`.
    public var testTiming: TestTiming?
    #endif

    public init(trustRelayURL: URL, siweDomain: String, siweURI: String, siweChainID: Int, artifactsURL: URL,
                artifactLayout: ArtifactLayout = .published, manifestKey: String, rendezvousURL: URL,
                issuerName: String, originInfo: String) {
        self.trustRelayURL = trustRelayURL
        self.siweDomain = siweDomain
        self.siweURI = siweURI
        self.siweChainID = siweChainID
        self.artifactsURL = artifactsURL
        self.artifactLayout = artifactLayout
        self.manifestKey = manifestKey
        self.rendezvousURL = rendezvousURL
        self.issuerName = issuerName
        self.originInfo = originInfo
    }

    /// Production, as deployed.
    public static let production = MCDConfig(
        trustRelayURL: URL(string: "https://trust-relay.nodle.com")!,
        siweDomain: "nodle.com", siweURI: "https://nodle.com", siweChainID: 324,
        artifactsURL: URL(string: "https://storage.googleapis.com/nodle-network-production-mcd-l1-artifacts/l1/production/")!,
        artifactLayout: .published,
        manifestKey: "d5f57939b6b49676887c66be764615f0df2113d6bb354f864f689941bc124989",
        rendezvousURL: URL(string: "https://rendezvous.nodle.com")!,
        issuerName: "trust-relay.nodle.com", originInfo: "rendezvous.nodle.com")

    var manifestKeyBytes: [UInt8]? { Hex.decode(manifestKey).flatMap { $0.count == 32 ? $0 : nil } }

    /// Every URL must be HTTPS, and the manifest key 32 octets.
    func validate() throws(MCDError) {
        for u in [trustRelayURL, artifactsURL, rendezvousURL] where u.scheme?.lowercased() != "https" {
            throw .misconfigured("every URL must be https")
        }
        guard manifestKeyBytes != nil else { throw .misconfigured("manifestKey must be 64 hex characters") }
    }
}

#if DEBUG
/// A faster cadence for end-to-end tests on production, so two phones go from opt-in to connected
/// and left in minutes. It applies only in a debug build (the app's Debug configuration, where
/// SwiftPM compiles this package with `DEBUG`) whose verified own number is in `testNumbers`, the
/// Firebase test numbers reserved for app testing. Anywhere else it is ignored, so a release build
/// that sets it changes nothing.
///
/// While it applies, a new introduction may be stepped `firstSyncDelay` after its lookup, but still
/// never in the session that created it, and each introduction takes one step per `stepInterval`
/// instead of one per UTC day. The lost-response retry, the self-check gate, match then leave,
/// tokens and quotas are unchanged.
public struct TestTiming: Sendable, Equatable {
    public var testNumbers: Set<String>
    public var stepInterval: TimeInterval
    public var firstSyncDelay: TimeInterval

    public init(testNumbers: Set<String>, stepInterval: TimeInterval = 30, firstSyncDelay: TimeInterval = 0) {
        precondition(stepInterval > 0 && firstSyncDelay >= 0, "stepInterval > 0, firstSyncDelay >= 0")
        self.testNumbers = testNumbers
        self.stepInterval = stepInterval
        self.firstSyncDelay = firstSyncDelay
    }
}
#endif
