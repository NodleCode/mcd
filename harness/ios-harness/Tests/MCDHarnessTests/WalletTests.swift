import Foundation
import MCD
import libsecp256k1
import XCTest
@testable import MCDHarness

final class WalletTests: XCTestCase {
    func bytes(_ hex: String) -> [UInt8] {
        stride(from: 0, to: hex.count, by: 2).map {
            let i = hex.index(hex.startIndex, offsetBy: $0)
            return UInt8(hex[i...hex.index(after: i)], radix: 16)!
        }
    }

    func testAddressesOfKnownKeys() throws {
        // Private key 1, and Hardhat's well-known account 0: public test keys, never funded here.
        XCTAssertEqual(try EthereumAccount(secretKey: [UInt8](repeating: 0, count: 31) + [1]).address,
                       "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf")
        XCTAssertEqual(try EthereumAccount(secretKey: bytes("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80")).address,
                       "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266")
        XCTAssertThrowsError(try EthereumAccount(secretKey: [UInt8](repeating: 0, count: 32)))
        XCTAssertThrowsError(try EthereumAccount(secretKey: [UInt8](repeating: 0xff, count: 32)))
    }

    func testEIP55Examples() {
        for a in ["0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
                  "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB", "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb"] {
            XCTAssertEqual(EthereumAccount.checksumAddress(bytes(String(a.dropFirst(2)).lowercased())), a)
        }
        XCTAssertEqual(EthereumAccount.keccak256([]).map { String(format: "%02x", $0) }.joined(),
                       "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
    }

    func testPersonalSignRecoversToTheAddressWithALowS() throws {
        let half = bytes("7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0")
        for i in 0..<20 {
            var key = [UInt8](repeating: 0, count: 32)
            _ = SecRandomCopyBytes(kSecRandomDefault, 32, &key)
            let a = try EthereumAccount(secretKey: key)
            let msg = Siwe.message(domain: "localhost", address: a.address, uri: "http://localhost:3001", chainID: 324,
                                   nonce: "n\(i)", issuedAt: Date(timeIntervalSince1970: 1_800_000_000))
            let sig = bytes(String(try a.signPersonal(msg).dropFirst(2)))
            XCTAssertEqual(sig.count, 65)
            let sValue = Array(sig[32..<64])
            XCTAssertTrue(sValue.lexicographicallyPrecedes(half) || sValue == half, "low s")
            let v = Int32(sig[64]) - 27
            XCTAssertTrue(v == 0 || v == 1)
            var rsig = secp256k1_ecdsa_recoverable_signature()
            XCTAssertEqual(secp256k1_ecdsa_recoverable_signature_parse_compact(EthereumAccount.context, &rsig, Array(sig[0..<64]), v), 1)
            var pub = secp256k1_pubkey()
            XCTAssertEqual(secp256k1_ecdsa_recover(EthereumAccount.context, &pub, &rsig, EthereumAccount.eip191Hash(msg)), 1)
            var out = [UInt8](repeating: 0, count: 65)
            var len = 65
            secp256k1_ec_pubkey_serialize(EthereumAccount.context, &out, &len, &pub, UInt32(SECP256K1_EC_UNCOMPRESSED))
            XCTAssertEqual(out, a.uncompressedPublicKey)
        }
    }

    func testTheWalletSignsTheFacadesSiweMessageRecoverably() async throws {
        // trust-relay's own parser fixture (services/siwe/parse.rs), built by the facade's `Siwe`.
        let a = try EthereumAccount(secretKey: [UInt8](repeating: 0, count: 31) + [1])
        let signer: WalletSigner = a
        let msg = Siwe.message(domain: "localhost", address: signer.address, uri: "http://localhost:3001", chainID: 324,
                               nonce: "abc", issuedAt: Date(timeIntervalSince1970: 1_633_019_124.9))
        XCTAssertEqual(msg, "localhost wants you to sign in with your Ethereum account:\n\(a.address)\n\n\n"
                       + "URI: http://localhost:3001\nVersion: 1\nChain ID: 324\nNonce: abc\nIssued At: 2021-09-30T16:25:24Z")
        let hex = try await signer.signPersonal(msg)
        let sig = stride(from: 2, to: hex.count, by: 2).map {
            UInt8(hex[hex.index(hex.startIndex, offsetBy: $0)...hex.index(hex.startIndex, offsetBy: $0 + 1)], radix: 16)!
        }
        var rsig = secp256k1_ecdsa_recoverable_signature()
        _ = secp256k1_ecdsa_recoverable_signature_parse_compact(EthereumAccount.context, &rsig, Array(sig[0..<64]), Int32(sig[64]) - 27)
        var pub = secp256k1_pubkey()
        XCTAssertEqual(secp256k1_ecdsa_recover(EthereumAccount.context, &pub, &rsig, EthereumAccount.eip191Hash(msg)), 1)
        var out = [UInt8](repeating: 0, count: 65)
        var len = 65
        secp256k1_ec_pubkey_serialize(EthereumAccount.context, &out, &len, &pub, UInt32(SECP256K1_EC_UNCOMPRESSED))
        XCTAssertEqual(out, a.uncompressedPublicKey, "trust-relay recovers the address it signs in")
        XCTAssertEqual("\(a)", "EthereumAccount(..)")
    }
}
