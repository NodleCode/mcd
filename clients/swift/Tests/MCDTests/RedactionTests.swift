import XCTest
@testable import MCD

/// AGENTS.md "Never log": no key, number, index or connection material reaches a description,
/// which is what string interpolation and most loggers print.
final class RedactionTests: XCTestCase {
    func testSensitiveValuesAreRedacted() throws {
        let x = try XCTUnwrap(DiscoveryPrivateKey(bytes: [1] + [UInt8](repeating: 0, count: 31)))
        let peerX = try XCTUnwrap(DiscoveryPrivateKey(bytes: [2] + [UInt8](repeating: 0, count: 31)))
        let peer = Party(e164: "+14155550100", publicKey: peerX.publicKey.bytes, generation: 0)
        let keys = try L2.derive(ownE164: "+447700900123", ownPrivateKey: x.bytes, ownPublicKey: x.publicKey.bytes,
                                 ownGeneration: 0, peer: peer)
        let payload = Payload(day: 1, ack: false, manifestEpoch: 1, manifestHash: [UInt8](repeating: 9, count: 32),
                              value: Array("xmtp-address".utf8))
        let link = Enrollment.Link(kind: .root, generation: 0, prev: [UInt8](repeating: 0, count: 32),
                                   discoveryKey: x.publicKey.bytes, enrollKey: [UInt8](repeating: 0, count: 32))
        let blinded = try VOPRF.blind(Array("nodle/mcd/l1/v1/+14155550100".utf8))
        let printed = [
            "\(x)", "\(x.publicKey)", "\(peer)", "\(keys)", "\(payload)", "\(link)", "\(blinded)",
            "\(Entry(publicKey: x.publicKey, generation: 3))",
        ].joined(separator: " ")
        for secret in [Hex.encode(x.bytes), Hex.encode(x.publicKey.bytes), keys.idxHex, "+14155550100",
                       "4155550100", "xmtp-address", Hex.encode(blinded.element)] {
            XCTAssertFalse(printed.contains(secret), "a description printed \(secret.prefix(4))...")
        }
    }
}
