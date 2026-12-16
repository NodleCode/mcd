package com.nodle.mcd.keys

import java.security.GeneralSecurityException
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * A 32-byte data key, stored wrapped by a hardware key in [wrapped] (a store that seals what it
 * stores, under the platform's non-exportable key), and unwrapped once per process.
 *
 * Sealing large records directly with the hardware key sends every byte through secure hardware
 * (on Android, through Binder into the TEE or StrongBox, at kilobytes a second for StrongBox). A
 * data key only goes there to be unwrapped. The bound is the same as for the hardware key alone:
 * the records stay out of backups and disk images, because the data key is stored only wrapped and
 * the wrapping key never leaves the hardware. Neither protects against malware on an unlocked
 * device, which could ask the hardware to unwrap either way.
 *
 * [available] is asked on every use: while it is false (a locked device under
 * `StorageProtection.LOCKED`) the cached key is dropped and nothing opens, so the cache never lets
 * a record open when the hardware key would not.
 */
public class DataKey(
    private val wrapped: BlobStore,
    private val available: () -> Boolean = { true },
    private val random: SecureRandom = SecureRandom(),
) {
    private var cached: SecretKey? = null

    public fun get(): SecretKey = synchronized(this) {
        if (!available()) {
            cached = null
            throw SeedUnavailableException("the records are locked")
        }
        cached ?: load().also { cached = it }
    }

    /** Forgets the unwrapped key, for example after its wrapping key was deleted. */
    public fun forget(): Unit = synchronized(this) { cached = null }

    private fun load(): SecretKey {
        val raw = wrapped.read() ?: ByteArray(LEN).also {
            random.nextBytes(it)
            wrapped.write(it)
        }
        if (raw.size != LEN) throw SeedUnavailableException("the data key is malformed")
        return SecretKeySpec(raw, "AES")
    }

    private companion object {
        const val LEN = 32
    }
}

/**
 * A [BlobStore] sealed in software with AES-256-GCM under [key]: `version (1) || nonce (12) ||
 * ciphertext || tag`, with [label] as associated data so one record's file cannot stand in for
 * another's.
 *
 * [legacy] is the same record as an earlier version stored it. It is read only while this store
 * holds nothing, and then rewritten here and deleted. The new record is written whole before the
 * old one is deleted, so a crash between the two leaves both, and the new one wins from then on:
 * the record migrates once and loses nothing. A rewrite that fails (a full disk, say) is not
 * damage: the old contents are still served, and the migration is retried by the next read or
 * write. [delete] removes the old record first, so a crash part way can never bring stale
 * contents back through a migration.
 */
public class EnvelopeBlobStore(
    private val key: DataKey,
    private val inner: BlobStore,
    private val label: String,
    private val legacy: BlobStore? = null,
    private val random: SecureRandom = SecureRandom(),
) : BlobStore {
    override fun read(): ByteArray? {
        inner.read()?.let { return open(it) }
        val old = legacy?.read() ?: return null
        // Valid data either way: a failed rewrite is retried later, never reported as damage.
        runCatching { write(old) }
        return old
    }

    override fun write(blob: ByteArray) {
        val nonce = ByteArray(NONCE).also(random::nextBytes)
        val c = Cipher.getInstance(T).apply {
            init(Cipher.ENCRYPT_MODE, key.get(), GCMParameterSpec(TAG_BITS, nonce))
            updateAAD(aad())
        }
        inner.write(byteArrayOf(VERSION) + nonce + c.doFinal(blob))
        // The old record is gone only once the new one is stored; a failed delete is retried next write.
        legacy?.let { runCatching { it.delete() } }
    }

    override fun delete() {
        // The old record first: with it gone, a crash before the new one is deleted leaves only
        // current data, never stale contents a later read would migrate back.
        legacy?.delete()
        inner.delete()
    }

    private fun open(blob: ByteArray): ByteArray {
        if (blob.size < 1 + NONCE + TAG_BITS / 8 || blob[0] != VERSION) throw SeedUnavailableException("sealed record is malformed")
        return try {
            Cipher.getInstance(T).run {
                init(Cipher.DECRYPT_MODE, key.get(), GCMParameterSpec(TAG_BITS, blob, 1, NONCE))
                updateAAD(aad())
                doFinal(blob, 1 + NONCE, blob.size - 1 - NONCE)
            }
        } catch (_: GeneralSecurityException) {
            throw SeedUnavailableException("sealed record does not open")
        }
    }

    private fun aad() = "nodle/mcd/client/record/v1/$label".encodeToByteArray()

    private companion object {
        const val T = "AES/GCM/NoPadding"
        const val VERSION: Byte = 1
        const val NONCE = 12
        const val TAG_BITS = 128
    }
}
