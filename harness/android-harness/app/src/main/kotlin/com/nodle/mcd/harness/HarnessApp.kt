package com.nodle.mcd.harness

import android.app.Application
import com.nodle.mcd.android.AndroidMcdStorage
import com.nodle.mcd.android.KeystoreWrappingKey
import com.nodle.mcd.android.McdHost
import com.nodle.mcd.android.NoBackupFileStore
import com.nodle.mcd.android.SealedBlobStore
import com.nodle.mcd.client.ContactCard
import com.nodle.mcd.client.McdClient
import com.nodle.mcd.client.McdProviders
import com.nodle.mcd.harness.metrics.HarnessLog
import com.nodle.mcd.harness.wallet.Wallet
import com.nodle.mcd.harness.wallet.asSigner
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * The harness's one [McdClient], as an app holds it: built once per process from the saved
 * settings, and shared by the screen and [com.nodle.mcd.android.McdRoundWorker]. Changed settings
 * apply at the next launch: replacing the client while one of its calls runs would let two clients
 * work on the same files. Its events go to [HarnessLog] as fixed messages and counts.
 */
class HarnessApp : Application(), McdHost {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var built: Built? = null

    val phone = HarnessPhone()

    private class Built(val config: HarnessConfig, val client: McdClient, val storage: AndroidMcdStorage)

    override val mcdClient: McdClient get() = current().client

    /** The current client's storage, for the on-device seed check. */
    val storage: AndroidMcdStorage get() = current().storage

    /** Whether saved settings differ from the running client's: they apply after a restart. */
    val restartNeeded: Boolean get() = built?.let { it.config != HarnessConfig.load(this) } ?: false

    @Synchronized
    private fun current(): Built {
        built?.let { return it }
        val config = HarnessConfig.load(this)
        check(config.isComplete) { "set the manifest key in settings" }
        val storage = AndroidMcdStorage(this, config.allowSoftwareKeys)
        val client = McdClient.create(
            config.toMcdConfig(debug = BuildConfig.DEBUG && config.trustRelayUrl.startsWith("http://")),
            McdProviders(
                phone = phone,
                contacts = HarnessContacts(this),
                card = { ContactCard(wallet(config).address) },
                wallet = wallet(config).asSigner(),
                storage = storage,
            ),
            debugBuild = BuildConfig.DEBUG,
        )
        scope.launch { client.events.collect(HarnessLog::event) }
        return Built(config, client, storage).also { built = it }
    }

    /** The harness's throwaway SIWE wallet, sealed outside every backup. */
    private fun wallet(config: HarnessConfig): Wallet {
        val store = SealedBlobStore(
            KeystoreWrappingKey(this, WALLET_KEY_ALIAS, config.allowSoftwareKeys),
            NoBackupFileStore(this, WALLET_FILE),
        )
        return store.read()?.let(Wallet::fromBytes) ?: Wallet.generate().also { store.write(it.export()) }
    }

    private companion object {
        const val WALLET_KEY_ALIAS = "com.nodle.mcd.harness.wallet-wrap"
        const val WALLET_FILE = "harness-wallet.bin"
    }
}
