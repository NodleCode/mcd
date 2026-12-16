import CryptoSwift
import Foundation
import libsecp256k1
import MCD

/// The harness's own Ethereum account, used only to sign trust-relay's SIWE session (TOKEN-SPEC
/// section 2). It is not a Nodle wallet and holds nothing. trust-relay needs a wallet-profile
/// session for phone verification, the enrollment grant and Privacy Pass issuance, and a pairwise
/// `mcd-directory` session for L1. The Secure Enclave has no secp256k1, so the key is sealed under
/// an enclave key like the account seed. Never printed.
public struct EthereumAccount: Sendable, CustomStringConvertible {
    let secretKey: [UInt8]
    let uncompressedPublicKey: [UInt8]

    /// The EIP-55 checksummed address, as SIWE requires.
    public let address: String

    public enum Failure: Error, Equatable, Sendable {
        case invalidKey
        case signingFailed
    }

    nonisolated(unsafe) static let context: OpaquePointer = secp256k1_context_create(UInt32(SECP256K1_CONTEXT_NONE))!

    public init(secretKey: [UInt8]) throws {
        guard secretKey.count == 32, secp256k1_ec_seckey_verify(Self.context, secretKey) == 1 else {
            throw Failure.invalidKey
        }
        var pub = secp256k1_pubkey()
        guard secp256k1_ec_pubkey_create(Self.context, &pub, secretKey) == 1 else { throw Failure.invalidKey }
        var out = [UInt8](repeating: 0, count: 65)
        var len = 65
        secp256k1_ec_pubkey_serialize(Self.context, &out, &len, &pub, UInt32(SECP256K1_EC_UNCOMPRESSED))
        self.secretKey = secretKey
        uncompressedPublicKey = out
        address = Self.checksumAddress(Array(Self.keccak256(Array(out[1...]))[12...]))
    }

    static func keccak256(_ b: [UInt8]) -> [UInt8] { SHA3(variant: .keccak256).calculate(for: b) }

    /// EIP-55: hex, uppercase where the keccak of the lowercase hex has a high nibble of 8 or more.
    static func checksumAddress(_ raw: [UInt8]) -> String {
        let lower = raw.map { String(format: "%02x", $0) }.joined()
        let hash = keccak256(Array(lower.utf8))
        let chars = lower.enumerated().map { i, c -> String in
            let nibble = (hash[i / 2] >> (i % 2 == 0 ? 4 : 0)) & 0x0f
            return c.isLetter && nibble >= 8 ? c.uppercased() : String(c)
        }
        return "0x" + chars.joined()
    }

    /// EIP-191 `personal_sign` prehash: keccak256 of the prefix, the decimal length and the message.
    static func eip191Hash(_ message: String) -> [UInt8] {
        let m = Array(message.utf8)
        return keccak256(Array("\u{19}Ethereum Signed Message:\n\(m.count)".utf8) + m)
    }

    /// `0x || r || s || v` as hex, 65 octets, with libsecp256k1's low `s` and `v` of 27 or 28, as
    /// trust-relay recovers it.
    public func signPersonal(_ message: String) throws -> String {
        var sig = secp256k1_ecdsa_recoverable_signature()
        guard secp256k1_ecdsa_sign_recoverable(Self.context, &sig, Self.eip191Hash(message), secretKey, nil, nil) == 1
        else { throw Failure.signingFailed }
        var compact = [UInt8](repeating: 0, count: 64)
        var recid: Int32 = 0
        secp256k1_ecdsa_recoverable_signature_serialize_compact(Self.context, &compact, &recid, &sig)
        return "0x" + (compact + [UInt8(27 + recid)]).map { String(format: "%02x", $0) }.joined()
    }

    public var description: String { "EthereumAccount(..)" }
}

/// The harness wallet signs trust-relay's SIWE for the facade, as the app's own wallet does in
/// the Nodle App (decision D1).
extension EthereumAccount: WalletSigner {}
