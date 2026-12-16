package com.nodle.mcd.android

import android.app.KeyguardManager
import android.content.Context
import android.os.Build
import com.nodle.mcd.client.GenerationMarker
import com.nodle.mcd.client.McdStorage
import com.nodle.mcd.client.StorageGenerations
import com.nodle.mcd.client.StorageProtection
import com.nodle.mcd.client.StorageRecords
import com.nodle.mcd.keys.BlobStore
import com.nodle.mcd.keys.DataKey
import com.nodle.mcd.keys.EnvelopeBlobStore
import com.nodle.mcd.keys.SeedUnavailableException
import com.nodle.mcd.keys.SeedVault
import com.nodle.mcd.keys.WrappingKey
import java.security.GeneralSecurityException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec

/**
 * The client's records on Android, stored in `noBackupFilesDir`, so no backup ever carries them
 * (architecture section 5.4):
 *
 * - the seed, sealed with AES-256-GCM directly under its own hardware Keystore key (StrongBox where
 *   the device has one);
 * - the state, the session refresh tokens and the held Privacy Pass tokens, sealed in software with
 *   AES-256-GCM under a 32-byte [DataKey], which is stored wrapped by a second hardware Keystore key
 *   and unwrapped once per process. Sealing hundreds of kilobytes directly with a Keystore key sent
 *   every byte through secure hardware on every save, which made rounds slow (0.2.1). The bound is
 *   unchanged: out of backups and disk images, not away from malware on an unlocked device. Under
 *   [StorageProtection.LOCKED] the data key is dropped and refused while the device is locked.
 *   Records 0.1.0 and 0.2.0 sealed directly are read once and rewritten this way.
 *
 * Each [StorageProtection] mode is a generation with its own keys and files, switched by
 * [StorageGenerations]: copy, then one atomic preferences commit naming the new generation current
 * and the old one pending deletion, then delete. A pending deletion is finished when the storage
 * opens and before every switch, and a deletion that fails is reported, never ignored. Only the
 * mode names are kept in preferences: they are not secret.
 */
public class AndroidMcdStorage(context: Context, private val allowSoftwareKeys: Boolean = false) : McdStorage {
    private val ctx = context.applicationContext
    private val prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    /**
     * One data key per generation, kept unwrapped for the life of the process. Declared before
     * [generations]: `init` finishes a pending deletion, and [destroy] forgets the generation's key.
     */
    private val dataKeys = HashMap<StorageProtection, DataKey>()

    private val generations = StorageGenerations(
        object : GenerationMarker {
            override fun read() = GenerationMarker.Marker(
                prefs.getString(MODE, null)?.let(StorageProtection::valueOf) ?: StorageProtection.BACKGROUND,
                prefs.getString(PENDING, null)?.let(StorageProtection::valueOf),
            )

            override fun write(marker: GenerationMarker.Marker) {
                // One commit for both keys: the switch and the pending deletion land together.
                val ok = prefs.edit()
                    .putString(MODE, marker.current.name)
                    .apply { marker.pendingDeletion?.let { putString(PENDING, it.name) } ?: remove(PENDING) }
                    .commit()
                check(ok) { "could not record the storage generation" }
            }
        },
        ::records,
        ::destroy,
        // setUnlockedDeviceRequired exists from Android 9: refuse LOCKED below it rather than
        // create keys that would silently open on a locked device.
        isSupported = { it != StorageProtection.LOCKED || Build.VERSION.SDK_INT >= Build.VERSION_CODES.P },
    )

    init {
        generations.open()
    }

    override val protection: StorageProtection get() = generations.current

    /** A generation whose files or keys could not be deleted yet. [changeProtection] retries it and throws if it fails. */
    public val pendingDeletion: StorageProtection? get() = generations.pendingDeletion

    override val seed: SeedVault get() = generations.records().seed
    override val state: BlobStore get() = generations.records().state
    override val sessions: BlobStore get() = generations.records().sessions
    override val tokens: BlobStore get() = generations.records().tokens!!

    override fun changeProtection(protection: StorageProtection): Unit = generations.change(protection)

    /** Under [StorageProtection.LOCKED] the keys open only while the device is unlocked. */
    override fun isAvailable(): Boolean = opens(protection)

    private fun opens(mode: StorageProtection): Boolean =
        mode == StorageProtection.BACKGROUND || !(ctx.getSystemService(KeyguardManager::class.java)?.isDeviceLocked ?: false)

    private fun records(mode: StorageProtection): StorageRecords {
        val tag = mode.name.lowercase()
        val locked = mode == StorageProtection.LOCKED
        val seedKey = KeystoreWrappingKey(ctx, "$SEED_ALIAS.$tag", allowSoftwareKeys, locked)
        val stateKey = KeystoreWrappingKey(ctx, "$STATE_ALIAS.$tag", allowSoftwareKeys, locked)
        val dataKey = synchronized(dataKeys) {
            dataKeys.getOrPut(mode) { DataKey(SealedBlobStore(stateKey, NoBackupFileStore(ctx, "mcd-datakey.$tag.bin")), { opens(mode) }) }
        }
        fun sealed(record: String, legacy: Boolean) = EnvelopeBlobStore(
            dataKey,
            NoBackupFileStore(ctx, "mcd-$record.$tag.v2.bin"),
            record,
            if (legacy) SealedBlobStore(stateKey, NoBackupFileStore(ctx, "mcd-$record.$tag.bin")) else null,
        )
        return StorageRecords(
            SeedVault(seedKey, NoBackupFileStore(ctx, "mcd-seed.$tag.bin")),
            sealed("state", legacy = true),
            sealed("sessions", legacy = true),
            sealed("tokens", legacy = false),
        )
    }

    /** Deletes a generation's files and keys. Throws when any of them could not be deleted. */
    private fun destroy(mode: StorageProtection) {
        val tag = mode.name.lowercase()
        val files = listOf("seed", "state", "sessions").map { "mcd-$it.$tag.bin" } +
            listOf("state", "sessions", "tokens").map { "mcd-$it.$tag.v2.bin" } +
            "mcd-datakey.$tag.bin"
        for (name in files) NoBackupFileStore(ctx, name).delete()
        synchronized(dataKeys) { dataKeys.remove(mode)?.forget() }
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        listOf("$SEED_ALIAS.$tag", "$STATE_ALIAS.$tag").filter(ks::containsAlias).forEach(ks::deleteEntry)
    }

    private companion object {
        const val PREFS = "mcd-storage"
        const val MODE = "protection"
        const val PENDING = "pending-deletion"
        const val SEED_ALIAS = "com.nodle.mcd.client.seed-wrap"
        const val STATE_ALIAS = "com.nodle.mcd.client.state-wrap"
    }
}

/**
 * A [BlobStore] that seals what it stores directly under a Keystore key: `nonce (12) || ciphertext ||
 * tag`, AES-256-GCM. Every byte crosses into secure hardware, so it suits small records: the client
 * uses it for the 32-byte [DataKey] and to read records 0.1.0 and 0.2.0 stored this way.
 */
public class SealedBlobStore(private val key: WrappingKey, private val inner: BlobStore) : BlobStore {
    override fun read(): ByteArray? {
        val blob = inner.read() ?: return null
        return try {
            Cipher.getInstance(T).run {
                init(Cipher.DECRYPT_MODE, key.get(), GCMParameterSpec(128, blob, 0, 12))
                doFinal(blob, 12, blob.size - 12)
            }
        } catch (_: GeneralSecurityException) {
            throw SeedUnavailableException("sealed record does not open")
        }
    }

    override fun write(blob: ByteArray) {
        val c = Cipher.getInstance(T).apply { init(Cipher.ENCRYPT_MODE, key.get()) }
        val ct = c.doFinal(blob)
        inner.write(c.iv + ct)
    }

    override fun delete(): Unit = inner.delete()

    private companion object {
        const val T = "AES/GCM/NoPadding"
    }
}
