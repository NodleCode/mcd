package com.nodle.mcd.android

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import com.nodle.mcd.keys.BlobStore
import com.nodle.mcd.keys.SeedUnavailableException
import com.nodle.mcd.keys.SeedVault
import com.nodle.mcd.keys.WrappingKey
import java.io.File
import java.io.IOException
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory

/**
 * The seed's wrapping key: AES-256-GCM in Android Keystore, non-exportable, in StrongBox where the
 * device has one and in the TEE otherwise (architecture section 5.4, decided 2026-11).
 *
 * A key Keystore holds in software is refused with [SeedUnavailableException], whether it was just
 * generated or found under the alias, because the architecture requires a hardware key. Emulators
 * have no secure hardware: pass [allowSoftwareBacked] there, and only there.
 *
 * It requires no user authentication, and by default no unlocked device, because the daily
 * background `sync` (architecture section 5.2) runs with the screen off. [unlockedDeviceRequired]
 * is the user's choice of `StorageProtection.LOCKED`. That keeps the seed out of backups and disk
 * images, not away from malware on an unlocked device, which is the bound the architecture states.
 */
public class KeystoreWrappingKey(
    private val context: Context,
    private val alias: String = DEFAULT_ALIAS,
    private val allowSoftwareBacked: Boolean = false,
    /** Usable only while the device is unlocked (`StorageProtection.LOCKED`). Android 9 and later. */
    private val unlockedDeviceRequired: Boolean = false,
) : WrappingKey {
    // Lookup through generation is one step under a process-wide lock, so two callers cannot both
    // find the alias missing and generate keys that replace each other.
    override fun get(): SecretKey = synchronized(LOCK) { checked(lookupOrGenerate()) }

    private fun lookupOrGenerate(): SecretKey {
        val ks = KeyStore.getInstance(PROVIDER).apply { load(null) }
        (ks.getKey(alias, null) as? SecretKey)?.let { return it }
        val strongBox = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
            context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        if (strongBox) {
            try {
                return generate(strongBox = true)
            } catch (_: StrongBoxUnavailableException) {
                // Advertised but refused at generation: fall back to the TEE.
            }
        }
        return generate(strongBox = false)
    }

    private fun checked(key: SecretKey): SecretKey {
        if (allowSoftwareBacked) return key
        val info = SecretKeyFactory.getInstance(key.algorithm, PROVIDER).getKeySpec(key, KeyInfo::class.java) as KeyInfo
        val hardware = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            info.securityLevel == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT ||
                info.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX ||
                info.securityLevel == KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE
        } else {
            @Suppress("DEPRECATION")
            info.isInsideSecureHardware
        }
        if (!hardware) throw SeedUnavailableException("the wrapping key is not hardware-backed")
        return key
    }

    private fun generate(strongBox: Boolean): SecretKey {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .apply { if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) setIsStrongBoxBacked(true) }
            .apply { if (unlockedDeviceRequired && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) setUnlockedDeviceRequired(true) }
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER).run {
            init(spec)
            generateKey()
        }
    }

    public companion object {
        public const val DEFAULT_ALIAS: String = "com.nodle.mcd.seed-wrap"
        private const val PROVIDER = "AndroidKeyStore"
        private val LOCK = Any()
    }
}

/**
 * The sealed seed in `noBackupFilesDir`, which Auto Backup and device-to-device backup skip, so the
 * seed never reaches a cloud copy. Each write goes to its own temporary file and renames into place,
 * so a rename always publishes that caller's complete blob.
 */
public class NoBackupFileStore(context: Context, name: String = DEFAULT_NAME) : BlobStore {
    private val file = File(context.noBackupFilesDir, name)

    override fun read(): ByteArray? = file.takeIf { it.exists() }?.readBytes()

    override fun write(blob: ByteArray) {
        val tmp = File.createTempFile(file.name, ".tmp", file.parentFile)
        try {
            tmp.writeBytes(blob)
            if (!tmp.renameTo(file)) throw IOException("could not store the sealed seed")
        } finally {
            tmp.delete() // a no-op after a successful rename
        }
    }

    /** Idempotent when nothing is stored; fails when a stored blob could not be removed. */
    override fun delete() {
        if (!file.delete() && file.exists()) throw IOException("could not delete the sealed seed")
    }

    public companion object {
        public const val DEFAULT_NAME: String = "mcd-seed.bin"
    }
}

/** The account seed vault on Android: Keystore-wrapped, stored outside every backup. */
public fun androidSeedVault(context: Context): SeedVault =
    SeedVault(KeystoreWrappingKey(context.applicationContext), NoBackupFileStore(context.applicationContext))
