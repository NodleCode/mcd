package com.nodle.mcd.keys

import com.nodle.mcd.McdException
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Where the sealed seed blob lives. On Android, a file under `noBackupFilesDir`. */
public interface BlobStore {
    public fun read(): ByteArray?

    public fun write(blob: ByteArray)

    public fun delete()
}

/** The wrapping key: non-exportable, in hardware where the platform has it. */
public fun interface WrappingKey {
    /** The key, created on first use. */
    public fun get(): SecretKey
}

/** The sealed seed failed to open: wrong key, a damaged blob, or a key the platform invalidated. */
public class SeedUnavailableException(message: String) : McdException(message)

/**
 * The account seed, stored encrypted under a non-exportable hardware key and never in a cloud
 * backup (architecture section 5.4, "Key loss and multi-device", decided 2026-11). A device that
 * loses it re-roots through phone verification.
 *
 * Blob: `version (1) || nonce (12) || AES-256-GCM(seed) || tag (16)`, with the version as `ad`.
 */
public class SeedVault(private val key: WrappingKey, private val store: BlobStore) {
    /** The stored seed, or null when none is stored. */
    public fun load(): DeviceSeed? = synchronized(LOCK) { loadLocked() }

    private fun loadLocked(): DeviceSeed? {
        val blob = store.read() ?: return null
        if (blob.size != BLOB_LEN || blob[0] != VERSION) throw SeedUnavailableException("sealed seed is malformed")
        val pt = try {
            cipher(Cipher.DECRYPT_MODE, blob.copyOfRange(1, 1 + NONCE_LEN)).doFinal(blob, 1 + NONCE_LEN, blob.size - 1 - NONCE_LEN)
        } catch (_: java.security.GeneralSecurityException) {
            throw SeedUnavailableException("sealed seed does not open")
        }
        try {
            return DeviceSeed(pt)
        } finally {
            pt.fill(0)
        }
    }

    /** Seals and stores [seed], replacing any stored one. */
    public fun save(seed: DeviceSeed): Unit = synchronized(LOCK) { saveLocked(seed) }

    private fun saveLocked(seed: DeviceSeed) {
        val raw = seed.export()
        try {
            // The cipher draws the nonce: Android Keystore refuses a caller-supplied one by default.
            val c = Cipher.getInstance(TRANSFORMATION).apply {
                init(Cipher.ENCRYPT_MODE, key.get())
                updateAAD(byteArrayOf(VERSION))
            }
            val ct = c.doFinal(raw)
            check(c.iv.size == NONCE_LEN) { "unexpected GCM nonce length" }
            store.write(byteArrayOf(VERSION) + c.iv + ct)
        } finally {
            raw.fill(0)
        }
    }

    /**
     * The stored seed, or a new one saved first. Atomic across every vault in the process, so
     * concurrent first uses all get the one seed that was persisted.
     */
    public fun loadOrCreate(): DeviceSeed = synchronized(LOCK) {
        loadLocked() ?: DeviceSeed.generate().also(::saveLocked)
    }

    public fun delete(): Unit = synchronized(LOCK) { store.delete() }

    private fun cipher(mode: Int, nonce: ByteArray): Cipher =
        Cipher.getInstance(TRANSFORMATION).apply {
            init(mode, key.get(), GCMParameterSpec(128, nonce))
            updateAAD(byteArrayOf(VERSION))
        }

    private companion object {
        /**
         * One lock for every vault in the process: an app holds one seed, and two vault instances
         * over the same storage (two `androidSeedVault(context)` calls) must not race on it.
         */
        val LOCK = Any()

        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val VERSION: Byte = 1
        const val NONCE_LEN = 12
        const val BLOB_LEN = 1 + NONCE_LEN + DeviceSeed.LEN + 16
    }
}
