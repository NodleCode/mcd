import CryptoKit
import Foundation
import Security

/// The Secure Enclave key the seed is sealed under. Its private half never leaves the enclave;
/// what is persisted is `dataRepresentation`, an opaque handle only this device's enclave can use,
/// kept in its own device-only Keychain item.
public struct SecureEnclaveSealingKey: SealingKey {
    let key: SecureEnclave.P256.KeyAgreement.PrivateKey

    public var publicKey: P256.KeyAgreement.PublicKey { key.publicKey }

    public func sharedSecret(with peer: P256.KeyAgreement.PublicKey) throws -> SharedSecret {
        try key.sharedSecretFromKeyAgreement(with: peer)
    }

    public static var isAvailable: Bool { SecureEnclave.isAvailable }

    /// Loads the enclave key handle from `store`, or creates the key and stores its handle. The
    /// key is never synced or backed up. By default it is usable only while the device is
    /// unlocked; `afterFirstUnlock` also allows it while locked, after the first unlock since boot.
    public static func loadOrCreate(handleStore: BlobStore, afterFirstUnlock: Bool = false) throws -> SecureEnclaveSealingKey {
        if let handle = try handleStore.read() {
            return SecureEnclaveSealingKey(key: try .init(dataRepresentation: Data(handle)))
        }
        var error: Unmanaged<CFError>?
        let accessible = afterFirstUnlock ? kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly : kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        guard let access = SecAccessControlCreateWithFlags(nil, accessible, .privateKeyUsage, &error)
        else { throw error!.takeRetainedValue() as Error }
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
        if try handleStore.add(key.dataRepresentation.bytes) { return SecureEnclaveSealingKey(key: key) }
        // Another caller stored its key first: use that one, so every caller seals under one key.
        guard let handle = try handleStore.read() else { throw SeedUnavailable.cannotOpen }
        return SecureEnclaveSealingKey(key: try .init(dataRepresentation: Data(handle)))
    }
}

/// One generic-password Keychain item, accessible only while unlocked, on this device only.
/// `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` and `kSecAttrSynchronizable = false` keep it off
/// iCloud Keychain and off every other device. It can still sit in an encrypted device backup that
/// restores only to this device. For the seed that is acceptable: the item holds ciphertext under a
/// Secure Enclave key, which no backup carries, so the backup copy opens nowhere but here.
/// `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` would exclude it from backups too, but iOS
/// deletes such items when the passcode is removed, which would lose the seed.
public struct KeychainBlobStore: BlobStore {
    let service: String
    let account: String
    /// `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` instead of `WhenUnlocked`, for records a
    /// background task reads while the phone is locked (`StorageProtection.background`).
    let afterFirstUnlock: Bool

    public init(service: String = "com.nodle.mcd", account: String, afterFirstUnlock: Bool = false) {
        self.service = service
        self.account = account
        self.afterFirstUnlock = afterFirstUnlock
    }

    public struct KeychainError: Error, Equatable {
        public let status: OSStatus
    }

    var query: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: false,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    public func read() throws -> [UInt8]? {
        var q = query
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &out)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = out as? Data else { throw KeychainError(status: status) }
        return data.bytes
    }

    public func add(_ blob: [UInt8]) throws -> Bool {
        var q = query
        q[kSecValueData as String] = Data(blob)
        q[kSecAttrAccessible as String] = afterFirstUnlock
            ? kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly : kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let status = SecItemAdd(q as CFDictionary, nil)
        if status == errSecDuplicateItem { return false }
        guard status == errSecSuccess else { throw KeychainError(status: status) }
        return true
    }

    public func delete() throws {
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw KeychainError(status: status) }
    }
}

extension SeedVault {
    /// The production vault: the seed and the enclave key handle in two device-only Keychain items.
    public static func device(service: String = "com.nodle.mcd") throws -> SeedVault {
        let key = try SecureEnclaveSealingKey.loadOrCreate(
            handleStore: KeychainBlobStore(service: service, account: "seed-sealing-key"))
        return SeedVault(store: KeychainBlobStore(service: service, account: "seed"), sealingKey: key)
    }
}
