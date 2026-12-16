import CryptoKit
import Foundation

/// The records an `MCDClient` keeps (docs/integration/01-api-design.md section 4.5). Sessions and
/// tokens are apart from the state, so no state snapshot can roll a rotated refresh token or a
/// spent token back.
public enum MCDRecord: String, Sendable, CaseIterable {
    case seed, state, sessions, tokens
}

/// Device-only, sealed, never backed up. Use `SealedFileStorage.device()`; an override must keep
/// those guarantees and replace each record atomically.
public protocol MCDStorage: Sendable {
    func read(_ record: MCDRecord) throws -> [UInt8]?
    func write(_ record: MCDRecord, _ bytes: [UInt8]) throws
    func delete(_ record: MCDRecord) throws
    func protection() throws -> StorageProtection
    /// Re-seals every record under the new protection. Run it while the device is unlocked.
    func setProtection(_ protection: StorageProtection) throws
}

/// Makes and forgets the hardware keys records are sealed under. The device one is the Secure
/// Enclave; tests pass software keys.
public protocol SealingKeyFactory: Sendable {
    func loadOrCreate(id: String, protection: StorageProtection) throws -> SealingKey
    func delete(id: String) throws
}

/// The Secure Enclave, with each key's handle in a device-only Keychain item whose accessibility,
/// like the key's own, follows the protection.
public struct SecureEnclaveKeyFactory: SealingKeyFactory {
    let service: String

    public init(service: String = "com.nodle.mcd.client") {
        self.service = service
    }

    public func loadOrCreate(id: String, protection: StorageProtection) throws -> SealingKey {
        let background = protection == .background
        return try SecureEnclaveSealingKey.loadOrCreate(
            handleStore: KeychainBlobStore(service: service, account: id, afterFirstUnlock: background),
            afterFirstUnlock: background)
    }

    public func delete(id: String) throws {
        try KeychainBlobStore(service: service, account: id).delete()
    }
}

/// Each record a file sealed under a hardware key, in one directory excluded from backup:
///
/// ```
/// 0x01 || ephemeral P-256 public key (65, X9.63) || AES-256-GCM(nonce 12 || ciphertext || tag 16)
/// key = HKDF-SHA-256(ECDH(ephemeral, sealing), salt = ephemeral_pub || sealing_pub,
///                    info = "nodle/mcd/device/v1/client-store/" || record, L = 32)
/// ```
///
/// Records live in a generation directory named by `current.json`, with the protection they were
/// sealed under. Changing the protection seals every record under a new key into a new generation,
/// then switches `current.json` atomically, then deletes the old generation and key: a crash part
/// way leaves the old, complete set.
public final class SealedFileStorage: MCDStorage, @unchecked Sendable {
    let root: URL
    let keys: SealingKeyFactory
    private let lock = NSLock()

    /// `NSLock.withLock` needs iOS 16; the package's floor is iOS 15.
    private func locked<T>(_ body: () throws -> T) rethrows -> T {
        lock.lock()
        defer { lock.unlock() }
        return try body()
    }

    struct Current: Codable, Equatable {
        var generation: Int
        var protection: StorageProtection
        /// A replaced generation whose files and key are not deleted yet. Persisted with the switch,
        /// so a crash before the deletion cannot leave an old copy, perhaps readable while locked,
        /// behind for good: the next open or `setProtection` finishes it.
        var pendingCleanup: Int?
    }

    /// Finishes a protection switch an earlier process left half done, and throws if it cannot.
    public init(root: URL, keys: SealingKeyFactory) throws {
        self.root = root
        self.keys = keys
        try Self.makeExcludedDirectory(root)
        try locked { try finishCleanup() }
    }

    /// `Application Support/MCD/`, with the Secure Enclave.
    public static func device() throws -> SealedFileStorage {
        let base = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                               appropriateFor: nil, create: true)
        return try SealedFileStorage(root: base.appendingPathComponent("MCD", isDirectory: true),
                                     keys: SecureEnclaveKeyFactory())
    }

    static func makeExcludedDirectory(_ url: URL) throws {
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        var u = url
        try u.setResourceValues(values)
    }

    var currentURL: URL { root.appendingPathComponent("current.json") }

    func current() throws -> Current {
        guard let data = try? Data(contentsOf: currentURL) else { return Current(generation: 0, protection: .background) }
        guard let c = try? JSONDecoder().decode(Current.self, from: data) else { throw MCDError.storage("current.json") }
        return c
    }

    private func writeCurrent(_ c: Current) throws {
        try JSONEncoder().encode(c).write(to: currentURL, options: Self.fileOptions(.background))
    }

    /// Deletes the generation a switch replaced, then forgets it. Any failure is thrown.
    private func finishCleanup() throws {
        var c = try current()
        guard let old = c.pendingCleanup else { return }
        let dir = generationURL(old)
        do {
            if FileManager.default.fileExists(atPath: dir.path) { try FileManager.default.removeItem(at: dir) }
            try keys.delete(id: keyID(old))
        } catch {
            throw MCDError.storage("cleanup of generation \(old) failed")
        }
        c.pendingCleanup = nil
        try writeCurrent(c)
    }

    func generationURL(_ g: Int) -> URL { root.appendingPathComponent("g\(g)", isDirectory: true) }
    func keyID(_ g: Int) -> String { "sealing-key-\(g)" }

    static func fileOptions(_ p: StorageProtection) -> Data.WritingOptions {
        var options: Data.WritingOptions = [.atomic]
        #if os(iOS)
        options.insert(p == .background ? .completeFileProtectionUntilFirstUserAuthentication : .completeFileProtection)
        #endif
        return options
    }

    public func protection() throws -> StorageProtection {
        try locked { try current().protection }
    }

    public func read(_ record: MCDRecord) throws -> [UInt8]? {
        try locked {
            let c = try current()
            let url = generationURL(c.generation).appendingPathComponent(record.rawValue)
            guard FileManager.default.fileExists(atPath: url.path) else { return nil }
            let blob: Data
            do { blob = try Data(contentsOf: url) } catch { throw MCDError.storageLocked }
            return try open([UInt8](blob), record: record, key: sealingKey(c))
        }
    }

    public func write(_ record: MCDRecord, _ bytes: [UInt8]) throws {
        try locked {
            let c = try current()
            try writeSealed(record, bytes, generation: c.generation, protection: c.protection, key: try sealingKey(c))
        }
    }

    public func delete(_ record: MCDRecord) throws {
        try locked {
            let url = generationURL(try current().generation).appendingPathComponent(record.rawValue)
            if FileManager.default.fileExists(atPath: url.path) { try FileManager.default.removeItem(at: url) }
        }
    }

    public func setProtection(_ protection: StorageProtection) throws {
        try locked {
            try finishCleanup()
            let old = try current()
            guard old.protection != protection else { return }
            let oldKey = try sealingKey(old)
            var plain = [MCDRecord: [UInt8]]()
            for r in MCDRecord.allCases {
                let url = generationURL(old.generation).appendingPathComponent(r.rawValue)
                guard FileManager.default.fileExists(atPath: url.path) else { continue }
                let blob: Data
                do { blob = try Data(contentsOf: url) } catch { throw MCDError.storageLocked }
                plain[r] = try open([UInt8](blob), record: r, key: oldKey)
            }
            let next = Current(generation: old.generation + 1, protection: protection, pendingCleanup: old.generation)
            // A leftover from a switch that crashed before `current.json` moved: never current,
            // so it is replaced whole.
            if FileManager.default.fileExists(atPath: generationURL(next.generation).path) {
                try FileManager.default.removeItem(at: generationURL(next.generation))
            }
            try keys.delete(id: keyID(next.generation))
            let newKey = try keys.loadOrCreate(id: keyID(next.generation), protection: protection)
            for (r, bytes) in plain {
                try writeSealed(r, bytes, generation: next.generation, protection: protection, key: newKey)
            }
            try writeCurrent(next)
            try finishCleanup()
        }
    }

    private func sealingKey(_ c: Current) throws -> SealingKey {
        do { return try keys.loadOrCreate(id: keyID(c.generation), protection: c.protection) } catch {
            throw MCDError.storageLocked
        }
    }

    private func writeSealed(_ record: MCDRecord, _ bytes: [UInt8], generation: Int, protection: StorageProtection,
                             key: SealingKey) throws {
        let dir = generationURL(generation)
        try Self.makeExcludedDirectory(dir)
        let sealed = try seal(bytes, record: record, key: key)
        do { try Data(sealed).write(to: dir.appendingPathComponent(record.rawValue), options: Self.fileOptions(protection)) } catch {
            throw MCDError.storageLocked
        }
    }

    static func info(_ r: MCDRecord) -> Data { Data(Hash.ascii("nodle/mcd/device/v1/client-store/" + r.rawValue)) }

    func symmetricKey(_ secret: SharedSecret, ephemeral: P256.KeyAgreement.PublicKey, key: SealingKey,
                      record: MCDRecord) -> SymmetricKey {
        secret.hkdfDerivedSymmetricKey(using: SHA256.self,
                                       salt: ephemeral.x963Representation + key.publicKey.x963Representation,
                                       sharedInfo: Self.info(record), outputByteCount: 32)
    }

    func seal(_ bytes: [UInt8], record: MCDRecord, key: SealingKey) throws -> [UInt8] {
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let secret = try ephemeral.sharedSecretFromKeyAgreement(with: key.publicKey)
        let box = try AES.GCM.seal(bytes, using: symmetricKey(secret, ephemeral: ephemeral.publicKey, key: key, record: record))
        return [1] + ephemeral.publicKey.x963Representation.bytes + box.combined!.bytes
    }

    func open(_ blob: [UInt8], record: MCDRecord, key: SealingKey) throws -> [UInt8] {
        guard blob.count > 1 + 65 + 12 + 16, blob[0] == 1,
              let ephemeral = try? P256.KeyAgreement.PublicKey(x963Representation: blob[1..<66])
        else { throw MCDError.storage("unreadable \(record.rawValue)") }
        let secret: SharedSecret
        do { secret = try key.sharedSecret(with: ephemeral) } catch { throw MCDError.storageLocked }
        guard let box = try? AES.GCM.SealedBox(combined: blob[66...]),
              let plain = try? AES.GCM.open(box, using: symmetricKey(secret, ephemeral: ephemeral, key: key, record: record))
        else { throw MCDError.storage("unreadable \(record.rawValue)") }
        return plain.bytes
    }
}
