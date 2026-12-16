import CryptoKit
import Foundation

/// Device-only storage for one opaque blob: the sealed seed. The Keychain implementation is
/// `KeychainBlobStore`.
public protocol BlobStore: Sendable {
    func read() throws -> [UInt8]?
    /// Writes `blob` only if none is stored, and returns false if one already was. This makes a
    /// concurrent first use, from two threads or an app and its extension, settle on one seed.
    func add(_ blob: [UInt8]) throws -> Bool
    func delete() throws
}

/// The non-exportable hardware key the seed is sealed under: a P-256 key agreement key whose
/// private half never leaves the Secure Enclave. `SecureEnclaveSealingKey` is the device one.
public protocol SealingKey: Sendable {
    var publicKey: P256.KeyAgreement.PublicKey { get }
    func sharedSecret(with peer: P256.KeyAgreement.PublicKey) throws -> SharedSecret
}

public enum SeedUnavailable: Error, Equatable, Sendable {
    /// The blob is damaged, from another format version, or sealed under another key: a reinstall,
    /// a restored backup of the blob, or a new device. Permanent: the way back is a re-root.
    case cannotOpen
    /// The sealing key refused the operation, for instance because the device locked between the
    /// Keychain read and the enclave call. Transient: the seed is intact, so retry later and never
    /// re-root on this.
    case sealingKeyUnavailable
}

/// The seed at rest, sealed under the hardware key. Format, version 1:
///
/// ```
/// 0x01 || ephemeral P-256 public key (65, X9.63) || AES-256-GCM(nonce 12 || ciphertext 32 || tag 16)
/// key = HKDF-SHA-256(ECDH(ephemeral, sealing), salt = ephemeral_pub || sealing_pub,
///                    info = "nodle/mcd/device/v1/seed-vault", L = 32)
/// ```
///
/// This format never leaves the device, so it is not a cross-platform format.
public struct SeedVault: Sendable {
    let store: BlobStore
    let sealingKey: SealingKey
    static let version: UInt8 = 1
    static let info = Hash.ascii("nodle/mcd/device/v1/seed-vault")
    static let blobLength = 1 + 65 + 12 + DeviceSeed.length + 16

    public init(store: BlobStore, sealingKey: SealingKey) {
        self.store = store
        self.sealingKey = sealingKey
    }

    public func load() throws -> DeviceSeed? {
        guard let blob = try store.read() else { return nil }
        return try open(blob)
    }

    /// The stored seed, or a new one stored first. Concurrent first uses all return the seed that
    /// was stored.
    public func loadOrCreate() throws -> DeviceSeed {
        if let seed = try load() { return seed }
        let seed = DeviceSeed.generate()
        if try store.add(try seal(seed)) { return seed }
        guard let stored = try load() else { throw SeedUnavailable.cannotOpen }
        return stored
    }

    /// Stores a seed received by direct transfer, replacing none: delete first to replace one.
    public func store(_ seed: DeviceSeed) throws -> Bool {
        try store.add(try seal(seed))
    }

    public func delete() throws { try store.delete() }

    func key(ephemeral: P256.KeyAgreement.PublicKey, secret: SharedSecret) -> SymmetricKey {
        secret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: ephemeral.x963Representation + sealingKey.publicKey.x963Representation,
            sharedInfo: Data(Self.info),
            outputByteCount: 32
        )
    }

    func seal(_ seed: DeviceSeed) throws -> [UInt8] {
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let secret = try ephemeral.sharedSecretFromKeyAgreement(with: sealingKey.publicKey)
        let box = try AES.GCM.seal(seed.bytes, using: key(ephemeral: ephemeral.publicKey, secret: secret))
        return [Self.version] + ephemeral.publicKey.x963Representation.bytes + box.combined!.bytes
    }

    func open(_ blob: [UInt8]) throws -> DeviceSeed {
        guard blob.count == Self.blobLength, blob[0] == Self.version,
              let ephemeral = try? P256.KeyAgreement.PublicKey(x963Representation: blob[1..<66])
        else { throw SeedUnavailable.cannotOpen }
        let secret: SharedSecret
        do { secret = try sealingKey.sharedSecret(with: ephemeral) } catch { throw SeedUnavailable.sealingKeyUnavailable }
        guard let box = try? AES.GCM.SealedBox(combined: blob[66...]),
              let plain = try? AES.GCM.open(box, using: key(ephemeral: ephemeral, secret: secret)),
              let seed = DeviceSeed(bytes: plain.bytes)
        else { throw SeedUnavailable.cannotOpen }
        return seed
    }
}
