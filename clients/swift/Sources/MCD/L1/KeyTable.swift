import CryptoKit
import Foundation

/// The encrypted key table (docs/03 section 3).
public enum KeyTable {
    static let recordLength = 52
    static let bucketLength = Filter.slots * recordLength
    static let recordLabel = Hash.ascii("nodle/mcd/l1/v1/record")

    /// `HKDF-SHA-256(salt = u64(epoch), ikm = out, info = "nodle/mcd/l1/v1/record")`.
    static func recordKey(output: [UInt8], epoch: UInt64) -> [UInt8] {
        Hash.hkdf(salt: Bytes.u64(epoch), ikm: output, info: recordLabel, length: 32)
    }

    /// A record that authenticates and holds a valid key, or nil. A record that opens to an
    /// invalid key leaves the contact unresolved, exactly as one that does not open.
    static func open(record: ArraySlice<UInt8>, key: [UInt8]) -> Entry? {
        guard record.count == recordLength,
              let box = try? ChaChaPoly.SealedBox(combined: [UInt8](repeating: 0, count: 12) + record),
              let plain = try? ChaChaPoly.open(box, using: SymmetricKey(data: key)).bytes,
              plain.count == 36,
              let pub = DiscoveryPublicKey(bytes: Array(plain[0..<32]))
        else { return nil }
        return Entry(publicKey: pub, generation: Bytes.readU32(plain[32..<36]))
    }
}

/// A resolved contact: its published discovery key and generation. Never printed.
public struct Entry: Sendable, Equatable, CustomStringConvertible {
    public let publicKey: DiscoveryPublicKey
    public let generation: UInt32
    public var description: String { "Entry(..)" }

    public init(publicKey: DiscoveryPublicKey, generation: UInt32) {
        self.publicKey = publicKey
        self.generation = generation
    }
}
