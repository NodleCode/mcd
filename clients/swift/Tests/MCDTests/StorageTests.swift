import CryptoKit
import Foundation
import XCTest
@testable import MCD

final class SoftwareKeys: SealingKeyFactory, @unchecked Sendable {
    let lock = NSLock()
    var keys: [String: (SoftwareSealingKey, StorageProtection)] = [:]
    var failCreate = false
    var failDelete: Set<String> = []

    func loadOrCreate(id: String, protection: StorageProtection) throws -> SealingKey {
        try lock.locking {
            if let k = keys[id] { return k.0 }
            if failCreate { throw MCDError.storageLocked }
            let k = SoftwareSealingKey()
            keys[id] = (k, protection)
            return k
        }
    }

    func delete(id: String) throws {
        try lock.locking {
            if failDelete.contains(id) { throw MCDError.storageLocked }
            keys[id] = nil
        }
    }
}

final class StorageTests: XCTestCase {
    func tempDir() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("mcd-storage-\(UUID().uuidString)")
    }

    func testRecordsAreSealedAndReSealedWhenTheProtectionChanges() throws {
        let root = tempDir()
        defer { try? FileManager.default.removeItem(at: root) }
        let keys = SoftwareKeys()
        let s = try SealedFileStorage(root: root, keys: keys)
        XCTAssertEqual(try s.protection(), .background)
        XCTAssertNil(try s.read(.state))
        try s.write(.state, Array("hello".utf8))
        try s.write(.seed, [UInt8](repeating: 7, count: 32))
        let onDisk = try Data(contentsOf: root.appendingPathComponent("g0/state"))
        XCTAssertFalse(String(decoding: onDisk, as: UTF8.self).contains("hello"), "sealed at rest")
        XCTAssertEqual(try root.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup, true)

        try s.setProtection(.locked)
        XCTAssertEqual(try s.protection(), .locked)
        XCTAssertEqual(try s.read(.state), Array("hello".utf8))
        XCTAssertEqual(try s.read(.seed), [UInt8](repeating: 7, count: 32))
        XCTAssertEqual(Array(keys.keys.keys), ["sealing-key-1"], "the old key is gone")
        XCTAssertEqual(keys.keys["sealing-key-1"]?.1, .locked)
        XCTAssertFalse(FileManager.default.fileExists(atPath: root.appendingPathComponent("g0").path))
        try s.setProtection(.locked)
        XCTAssertEqual(Array(keys.keys.keys), ["sealing-key-1"], "no change, no re-seal")

        try s.delete(.seed)
        XCTAssertNil(try s.read(.seed))
        // A second instance over the same directory reads the same records.
        let again = try SealedFileStorage(root: root, keys: keys)
        XCTAssertEqual(try again.read(.state), Array("hello".utf8))
    }

    func testACrashBeforeTheSwitchLeavesTheOldSet() throws {
        let root = tempDir()
        defer { try? FileManager.default.removeItem(at: root) }
        let keys = SoftwareKeys()
        let s = try SealedFileStorage(root: root, keys: keys)
        try s.write(.state, [1, 2, 3])
        keys.failCreate = true
        XCTAssertThrowsError(try s.setProtection(.locked))
        XCTAssertEqual(try s.protection(), .background)
        XCTAssertEqual(try s.read(.state), [1, 2, 3])
    }

    func testASwitchInterruptedBeforeCleanupIsFinishedOnTheNextOpen() throws {
        let root = tempDir()
        defer { try? FileManager.default.removeItem(at: root) }
        let keys = SoftwareKeys()
        let s = try SealedFileStorage(root: root, keys: keys)
        try s.write(.state, [1, 2, 3])
        keys.failDelete = ["sealing-key-0"]
        XCTAssertThrowsError(try s.setProtection(.locked)) {
            XCTAssertEqual($0 as? MCDError, .storage("cleanup of generation 0 failed"), "a failed cleanup is surfaced")
        }
        XCTAssertEqual(try s.protection(), .locked, "the switch itself took effect")
        XCTAssertEqual(try s.read(.state), [1, 2, 3])
        XCTAssertNotNil(keys.keys["sealing-key-0"], "the old key is still there")
        XCTAssertThrowsError(try SealedFileStorage(root: root, keys: keys), "opening surfaces it too")

        keys.failDelete = []
        let again = try SealedFileStorage(root: root, keys: keys)
        XCTAssertNil(keys.keys["sealing-key-0"], "the next open finished the cleanup")
        XCTAssertFalse(FileManager.default.fileExists(atPath: root.appendingPathComponent("g0").path))
        XCTAssertEqual(try again.read(.state), [1, 2, 3])
        let current = try String(decoding: Data(contentsOf: root.appendingPathComponent("current.json")), as: UTF8.self)
        XCTAssertFalse(current.contains("pendingCleanup"), "nothing left pending")
    }

    func testARepeatedSetProtectionFinishesAPendingCleanup() throws {
        let root = tempDir()
        defer { try? FileManager.default.removeItem(at: root) }
        let keys = SoftwareKeys()
        let s = try SealedFileStorage(root: root, keys: keys)
        try s.write(.state, [4])
        keys.failDelete = ["sealing-key-0"]
        XCTAssertThrowsError(try s.setProtection(.locked))
        keys.failDelete = []
        try s.setProtection(.locked)
        XCTAssertEqual(Array(keys.keys.keys), ["sealing-key-1"])
    }

    func testARecordSealedUnderAnotherKeyDoesNotOpen() throws {
        let root = tempDir()
        defer { try? FileManager.default.removeItem(at: root) }
        let keys = SoftwareKeys()
        let s = try SealedFileStorage(root: root, keys: keys)
        try s.write(.state, [1, 2, 3])
        keys.keys = [:]
        XCTAssertThrowsError(try s.read(.state)) { XCTAssertEqual($0 as? MCDError, .storage("unreadable state")) }
        try Data([9]).write(to: root.appendingPathComponent("g0/sessions"))
        XCTAssertThrowsError(try s.read(.sessions))
    }
}
