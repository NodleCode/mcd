package com.nodle.mcd.android

import android.content.Context
import android.content.pm.ApplicationInfo
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.nodle.mcd.client.ContactCardSource
import com.nodle.mcd.client.ContactsSource
import com.nodle.mcd.client.FleetSignalReporter
import com.nodle.mcd.client.McdClient
import com.nodle.mcd.client.McdConfig
import com.nodle.mcd.client.McdProviders
import com.nodle.mcd.client.PhoneVerifier
import com.nodle.mcd.client.WalletSigner
import java.util.concurrent.TimeUnit

/** Builds the process's one [McdClient] with Android's sealed, backup-free storage. */
public object McdAndroid {
    public fun create(
        context: Context,
        config: McdConfig,
        phone: PhoneVerifier,
        contacts: ContactsSource,
        card: ContactCardSource,
        wallet: WalletSigner,
        signals: FleetSignalReporter? = null,
        /** Emulators have no secure hardware. Never on a phone. */
        allowSoftwareKeys: Boolean = false,
    ): McdClient = McdClient.create(
        config,
        McdProviders(phone, contacts, card, wallet, AndroidMcdStorage(context, allowSoftwareKeys), signals = signals),
        // McdConfig.testTiming applies only in a debuggable build.
        debugBuild = context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0,
    )
}

/** Implemented by the app's `Application`, so background work shares the process's one client. */
public interface McdHost {
    public val mcdClient: McdClient
}

/**
 * Runs at the time the client chose. Same-day first-due / drain wakes use [McdClient.drainDueL2]
 * so the worker does not re-download the directory; a new UTC day still runs the full round.
 */
public class McdRoundWorker(context: Context, params: WorkerParameters) : CoroutineWorker(context, params) {
    override suspend fun doWork(): Result {
        val client = (applicationContext as? McdHost)?.mcdClient ?: return Result.failure()
        // A failed round is retried by the next day's, never in a burst of retries.
        runCatching { client.drainDueL2() }
        // A skipped or failed round still gets a future window: the client never returns a past time.
        McdScheduler.schedule(applicationContext, client, round = ExistingWorkPolicy.REPLACE, signals = ExistingWorkPolicy.KEEP)
        return Result.success()
    }
}

/** The fleet-signal report, in its own run apart from the round (decision D6: no reporter at launch). */
public class McdSignalWorker(context: Context, params: WorkerParameters) : CoroutineWorker(context, params) {
    override suspend fun doWork(): Result {
        val client = (applicationContext as? McdHost)?.mcdClient ?: return Result.failure()
        // A failed report keeps its counts and a future retry time.
        runCatching { client.runSignalReport() }
        // REPLACE: this work is still running, and KEEP would drop its own successor.
        McdScheduler.schedule(applicationContext, client, round = ExistingWorkPolicy.KEEP, signals = ExistingWorkPolicy.REPLACE)
        return Result.success()
    }
}

/**
 * Keeps the round scheduled at the client's next time: a random second of the next UTC day (guide
 * 05, rule 8), on any network. No foreground service and no exact alarm.
 */
public object McdScheduler {
    private const val ROUND = "mcd-daily-round"
    private const val SIGNALS = "mcd-signal-report"

    /** Call at app start and after opting in or deleting. Keeps an already scheduled round. */
    public fun ensureScheduled(context: Context) {
        val client = (context.applicationContext as? McdHost)?.mcdClient ?: return
        schedule(context, client, round = ExistingWorkPolicy.KEEP, signals = ExistingWorkPolicy.KEEP)
    }

    /**
     * Each worker passes REPLACE for its own work, which is still running when it schedules its
     * successor, and KEEP for the other. A null round time means opted out: the round is cancelled.
     */
    internal fun schedule(context: Context, client: McdClient, round: ExistingWorkPolicy, signals: ExistingWorkPolicy) {
        val wm = WorkManager.getInstance(context)
        val now = System.currentTimeMillis()
        val network = Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build()
        val roundAt = client.nextRoundAtMillis()
        if (roundAt == null) {
            wm.cancelUniqueWork(ROUND)
        } else {
            val request = OneTimeWorkRequestBuilder<McdRoundWorker>()
                .setInitialDelay((roundAt - now).coerceAtLeast(0), TimeUnit.MILLISECONDS)
                .setConstraints(network)
                .build()
            wm.enqueueUniqueWork(ROUND, round, request)
        }
        val report = client.nextSignalReportAtMillis() ?: return
        val request = OneTimeWorkRequestBuilder<McdSignalWorker>()
            .setInitialDelay((report - now).coerceAtLeast(0), TimeUnit.MILLISECONDS)
            .setConstraints(network)
            .build()
        wm.enqueueUniqueWork(SIGNALS, signals, request)
    }
}
