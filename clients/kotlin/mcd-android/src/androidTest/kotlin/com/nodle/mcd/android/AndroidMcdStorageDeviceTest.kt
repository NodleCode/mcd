package com.nodle.mcd.android

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.KeyStore

/**
 * [AndroidMcdStorage] on a device: records 0.2.0 sealed directly under the Keystore key are read
 * once, rewritten under the data key and deleted, and new records round-trip.
 */
@RunWith(AndroidJUnit4::class)
class AndroidMcdStorageDeviceTest {
    private val ctx = InstrumentationRegistry.getInstrumentation().targetContext

    @Before
    @After
    fun clean() {
        ctx.noBackupFilesDir.listFiles { f -> f.name.startsWith("mcd-") }?.forEach(File::delete)
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        ks.aliases().toList().filter { it.startsWith("com.nodle.mcd.client.") }.forEach(ks::deleteEntry)
        ctx.getSharedPreferences("mcd-storage", 0).edit().clear().commit()
    }

    @Test
    fun test_a_0_2_0_record_migrates_to_the_data_key_once() {
        // As 0.2.0 wrote it: AES-GCM directly under the state key, in the old file.
        val stateKey = KeystoreWrappingKey(ctx, "com.nodle.mcd.client.state-wrap.background")
        val old = "{\"optedIn\":true}".encodeToByteArray()
        SealedBlobStore(stateKey, NoBackupFileStore(ctx, "mcd-state.background.bin")).write(old)
        SealedBlobStore(stateKey, NoBackupFileStore(ctx, "mcd-sessions.background.bin")).write("{}".encodeToByteArray())

        val storage = AndroidMcdStorage(ctx)
        assertArrayEquals(old, storage.state.read())
        assertArrayEquals("{}".encodeToByteArray(), storage.sessions.read())
        assertTrue(File(ctx.noBackupFilesDir, "mcd-state.background.v2.bin").exists())
        assertFalse(File(ctx.noBackupFilesDir, "mcd-state.background.bin").exists())
        assertTrue(File(ctx.noBackupFilesDir, "mcd-datakey.background.bin").exists())

        // A new process reads the migrated record, and new records round-trip.
        val again = AndroidMcdStorage(ctx)
        assertArrayEquals(old, again.state.read())
        again.tokens.write("tokens".encodeToByteArray())
        assertArrayEquals("tokens".encodeToByteArray(), AndroidMcdStorage(ctx).tokens.read())
    }

    @Test
    fun test_a_pending_deletion_at_startup_is_finished() {
        // A switch crashed after naming the new generation current: the old one is pending deletion.
        AndroidMcdStorage(ctx).state.write("current".encodeToByteArray())
        val leftovers = listOf("mcd-state.locked.v2.bin", "mcd-tokens.locked.v2.bin", "mcd-datakey.locked.bin", "mcd-state.locked.bin")
        leftovers.forEach { File(ctx.noBackupFilesDir, it).writeBytes(byteArrayOf(1, 2, 3)) }
        ctx.getSharedPreferences("mcd-storage", 0).edit().putString("pending-deletion", "LOCKED").commit()

        val storage = AndroidMcdStorage(ctx)
        assertTrue(storage.pendingDeletion == null)
        leftovers.forEach { assertFalse(it, File(ctx.noBackupFilesDir, it).exists()) }
        assertArrayEquals("current".encodeToByteArray(), storage.state.read())
    }
}
