import CryptoKit
import Foundation
import XCTest
@testable import MCD

final class MemoryBlobStore: BlobStore, @unchecked Sendable {
    private let lock = NSLock()
    var blob: [UInt8]?
    func read() throws -> [UInt8]? { lock.withLock { blob } }
    func add(_ b: [UInt8]) throws -> Bool {
        lock.withLock {
            guard blob == nil else { return false }
            blob = b
            return true
        }
    }
    func delete() throws { lock.withLock { blob = nil } }
}

/// A sealing key that refuses, as the enclave does while the device is locked.
struct RefusingSealingKey: SealingKey {
    let publicKey: P256.KeyAgreement.PublicKey
    func sharedSecret(with peer: P256.KeyAgreement.PublicKey) throws -> SharedSecret {
        throw CocoaError(.featureUnsupported)
    }
}

/// A software stand-in for the Secure Enclave key, so the vault's format is tested everywhere.
struct SoftwareSealingKey: SealingKey {
    let key = P256.KeyAgreement.PrivateKey()
    var publicKey: P256.KeyAgreement.PublicKey { key.publicKey }
    func sharedSecret(with peer: P256.KeyAgreement.PublicKey) throws -> SharedSecret {
        try key.sharedSecretFromKeyAgreement(with: peer)
    }
}

final class SeedTests: XCTestCase {
    let fixed = DeviceSeed(bytes: Array(0..<32))!

    func testDerivationIsDeterministicPerIndexAndDistinctAcross() throws {
        let a = try fixed.keys(index: 0)
        let b = try XCTUnwrap(DeviceSeed(bytes: fixed.exportForTransfer())).keys(index: 0)
        let c = try fixed.keys(index: 1)
        XCTAssertEqual(a.discovery.publicKey, b.discovery.publicKey)
        XCTAssertEqual(a.enrollKey, b.enrollKey)
        XCTAssertNotEqual(a.discovery.publicKey, c.discovery.publicKey)
        XCTAssertNotEqual(a.enrollKey, c.enrollKey)
        XCTAssertTrue(Ed25519.isCanonicalNotSmallOrder(a.enrollKey))
        XCTAssertNil(DeviceSeed(bytes: Array(0..<31)))
        XCTAssertEqual("\(fixed)", "DeviceSeed(..)")
    }

    /// `harness/vectors/device-kat.json`, the frozen derivation (docs/03 section 8).
    func testDeviceKATKeys() throws {
        let kat = try Corpus.load("device-kat.json")
        XCTAssertEqual(try kat.str("corpus"), "mcd-device")
        XCTAssertEqual(try kat.int("version"), 1)
        for c in try kat.list("keys") {
            let bytes = try c.hex("seed")
            let i = UInt32(try c.u64("index"))
            let name = "\(c.s("seed_name")) at index \(i)"
            let seed = try XCTUnwrap(DeviceSeed(bytes: bytes))
            let wide = Hash.hkdf(salt: [], ikm: bytes, info: DeviceSeed.xLabel + Bytes.u32(i), length: 64)
            XCTAssertEqual(wide, try c.hex("x_wide"), name)
            XCTAssertEqual(Sodium.reduce(wide), try c.hex("x"), name)
            let k = try seed.keys(index: i)
            XCTAssertEqual(k.discovery.bytes, try c.hex("x"), name)
            XCTAssertEqual(k.enrollSeed, try c.hex("enroll_seed"), name)
            XCTAssertEqual(k.discovery.publicKey.bytes, try c.hex("discovery_key"), name)
            XCTAssertEqual(k.enrollKey, try c.hex("enroll_key"), name)
        }
    }

    func testDeviceKATIndexRecovery() throws {
        for c in try Corpus.load("device-kat.json").list("index_recovery") {
            let seed = try XCTUnwrap(DeviceSeed(bytes: try c.hex("seed")))
            let key = try XCTUnwrap(DiscoveryPublicKey(bytes: try c.hex("discovery_key")))
            let want = (c["index"] as? NSNumber).map { UInt32($0.intValue) }
            XCTAssertEqual(seed.index(of: key, upTo: UInt32(try c.int("max"))), want, c.s("name"))
        }
    }

    func testIndexRecoveryFromThePublishedKey() throws {
        let k3 = try fixed.keys(index: 3)
        XCTAssertEqual(fixed.index(of: k3.discovery.publicKey, upTo: 8), 3)
        XCTAssertNil(fixed.index(of: k3.discovery.publicKey, upTo: 2))
        XCTAssertNil(fixed.index(of: try DeviceSeed.generate().keys(index: 0).discovery.publicKey, upTo: 8))
    }

    func testVaultSealsAndOpens() throws {
        let store = MemoryBlobStore(), key = SoftwareSealingKey()
        let vault = SeedVault(store: store, sealingKey: key)
        XCTAssertNil(try vault.load())
        let seed = try vault.loadOrCreate()
        XCTAssertEqual(try vault.loadOrCreate().exportForTransfer(), seed.exportForTransfer())
        let blob = try XCTUnwrap(store.blob)
        XCTAssertEqual(blob.count, SeedVault.blobLength)
        XCTAssertFalse((0...(blob.count - 32)).contains { Array(blob[$0..<$0 + 32]) == seed.exportForTransfer() },
                       "no plaintext seed at rest")

        // A tampered blob, another device's key or another version refuses to open.
        var tampered = blob
        tampered[90] ^= 1
        store.blob = tampered
        XCTAssertThrowsError(try vault.load()) { XCTAssertEqual($0 as? SeedUnavailable, .cannotOpen) }
        store.blob = blob
        XCTAssertThrowsError(try SeedVault(store: store, sealingKey: SoftwareSealingKey()).load())
        var version = blob
        version[0] = 2
        store.blob = version
        XCTAssertThrowsError(try vault.load())
        store.blob = Array(blob.prefix(70))
        XCTAssertThrowsError(try vault.load())

        // A refusal by the sealing key is transient, not a lost seed.
        store.blob = blob
        XCTAssertThrowsError(try SeedVault(store: store, sealingKey: RefusingSealingKey(publicKey: key.publicKey)).load()) {
            XCTAssertEqual($0 as? SeedUnavailable, .sealingKeyUnavailable)
        }
        XCTAssertEqual(try vault.load()?.exportForTransfer(), seed.exportForTransfer())

        // A transferred seed is stored only where none is.
        store.blob = blob
        XCTAssertFalse(try vault.store(fixed))
        try vault.delete()
        XCTAssertNil(try vault.load())
        XCTAssertTrue(try vault.store(fixed))
        XCTAssertEqual(try vault.load()?.exportForTransfer(), fixed.exportForTransfer())
    }

    func testConcurrentFirstUseSettlesOnOneSeed() async throws {
        let store = MemoryBlobStore(), key = SoftwareSealingKey()
        let seeds = try await withThrowingTaskGroup(of: [UInt8].self) { group in
            for _ in 0..<16 {
                group.addTask { try SeedVault(store: store, sealingKey: key).loadOrCreate().exportForTransfer() }
            }
            return try await group.reduce(into: Set<[UInt8]>()) { $0.insert($1) }
        }
        XCTAssertEqual(seeds.count, 1)
        XCTAssertEqual(try SeedVault(store: store, sealingKey: key).load()?.exportForTransfer(), seeds.first)
    }

    /// The real Secure Enclave, where the machine has one and the test process may use it.
    func testSecureEnclaveRoundTrip() throws {
        guard SecureEnclaveSealingKey.isAvailable else { throw XCTSkip("no Secure Enclave here") }
        let handles = MemoryBlobStore()
        let key: SecureEnclaveSealingKey
        do { key = try SecureEnclaveSealingKey.loadOrCreate(handleStore: handles) } catch {
            throw XCTSkip("Secure Enclave refused this test process: \(error)")
        }
        let vault = SeedVault(store: MemoryBlobStore(), sealingKey: key)
        let seed = try vault.loadOrCreate()
        let reloaded = try SecureEnclaveSealingKey.loadOrCreate(handleStore: handles)
        XCTAssertEqual(try SeedVault(store: vault.store, sealingKey: reloaded).load()?.exportForTransfer(),
                       seed.exportForTransfer())
    }

    /// The real Keychain item. An unsigned test process has no data protection Keychain entitlement,
    /// so this runs in a signed host (the harness app) and skips otherwise.
    func testKeychainBlobStore() throws {
        let store = KeychainBlobStore(service: "com.nodle.mcd.tests", account: UUID().uuidString)
        let added: Bool
        do { added = try store.add([1, 2, 3]) } catch let e as KeychainBlobStore.KeychainError where e.status == errSecMissingEntitlement {
            throw XCTSkip("no Keychain entitlement in this test process")
        }
        defer { try? store.delete() }
        XCTAssertTrue(added)
        XCTAssertFalse(try store.add([4]))
        XCTAssertEqual(try store.read(), [1, 2, 3])
        try store.delete()
        XCTAssertNil(try store.read())
    }
}
