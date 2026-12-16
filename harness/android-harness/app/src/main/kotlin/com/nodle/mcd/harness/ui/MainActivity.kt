package com.nodle.mcd.harness.ui

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.pm.PackageManager
import android.os.Bundle
import android.text.InputType
import android.view.View
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import com.nodle.mcd.android.McdScheduler
import com.nodle.mcd.client.ContactStatus
import com.nodle.mcd.client.McdClient
import com.nodle.mcd.client.StorageProtection
import com.nodle.mcd.harness.HarnessApp
import com.nodle.mcd.harness.HarnessConfig
import com.nodle.mcd.harness.HarnessContacts
import com.nodle.mcd.harness.HarnessPhone
import com.nodle.mcd.harness.metrics.HarnessLog
import com.nodle.mcd.harness.metrics.Measurements
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * One screen over the client, as an app's would be: settings, the user actions, the round, and the
 * client's state, log and measurements below. The screen shows counts and codes only: no number,
 * card, key, token or `idx`, except what the tester types.
 */
class MainActivity : Activity() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private lateinit var status: TextView
    private lateinit var phone: PhoneAuth
    private lateinit var number: EditText
    private lateinit var code: EditText
    private lateinit var second: EditText
    private val fields = LinkedHashMap<String, View>()
    private val actions = mutableListOf<Button>()

    /** One action at a time: the phone inputs and the client call belong to the press that set them. */
    private val busy = java.util.concurrent.atomic.AtomicBoolean(false)
    private val app get() = application as HarnessApp

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        phone = PhoneAuth(this)
        val col = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(32, 32, 32, 32) }
        val config = HarnessConfig.load(this)

        col.addView(header("Settings"))
        HarnessConfig.FIELDS.forEach { (name, get) ->
            val v = get(config)
            val view = if (v == "true" || v == "false") {
                CheckBox(this).apply { text = name; isChecked = v.toBoolean() }
            } else {
                col.addView(TextView(this).apply { text = name; textSize = 11f })
                EditText(this).apply { hint = name; setText(v); inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI }
            }
            fields[name] = view
            col.addView(view)
        }
        col.addView(button("Save settings") { currentConfig().save(this) })

        col.addView(header("Identity"))
        number = EditText(this).apply { hint = "own number, E.164"; inputType = InputType.TYPE_CLASS_PHONE }
        code = EditText(this).apply { hint = if (phone.available) "SMS code" else "Firebase ID token (paste)"; inputType = InputType.TYPE_CLASS_TEXT }
        second = EditText(this).apply { hint = "second ID token for the grant (paste mode only)"; inputType = InputType.TYPE_CLASS_TEXT }
        col.addView(number)
        col.addView(button("Send SMS code") {
            phone.sendCode(number.text.toString().trim(), { refresh() }, { HarnessLog.log(HarnessLog.Event.FAILED_LOCAL); refresh() })
        }.apply { isEnabled = phone.available })
        col.addView(code)
        if (!phone.available) col.addView(second)
        col.addView(button("1. Opt in (verify, then enroll the root)") { run("opt in", HarnessLog.Event.OPTED_IN) { it.optIn() } })
        col.addView(button("Confirm re-root (needs a new code)") { run("re-root", HarnessLog.Event.REROOTED) { it.confirmReroot() } })
        col.addView(button("Verify phone again") { run("verify again", HarnessLog.Event.PHONE_VERIFIED) { it.verifyPhoneAgain() } })
        col.addView(button("Revoke other wallets on this number") { run("revoke", HarnessLog.Event.DEVICES_REVOKED) { it.revokeOtherDevices() } })

        col.addView(header("Discovery"))
        val manual = EditText(this).apply { hint = "fictional test numbers, comma separated E.164"; inputType = InputType.TYPE_CLASS_PHONE }
        col.addView(manual)
        col.addView(button("Add test numbers") {
            HarnessContacts.addTestNumbers(this, manual.text.toString().split(',').map { it.trim() }.filter { it.isNotEmpty() })
            refresh()
        })
        col.addView(button("Allow contacts") {
            if (checkSelfPermission(Manifest.permission.READ_CONTACTS) != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(arrayOf(Manifest.permission.READ_CONTACTS), 1)
            }
        })
        col.addView(button("2. Run the daily round now") { run("daily round (network included)") { it.runDailyRound() } })
        col.addView(button("Test timing: run a round every 30 s (on/off)") { toggleRoundLoop() })
        col.addView(button("Foreground (round if not run today)") { run("foreground") { it.onForeground() } })
        col.addView(button("Schedule the daily round") {
            runCatching { McdScheduler.ensureScheduled(this) }.onFailure(HarnessLog::failure)
            HarnessLog.log(HarnessLog.Event.SCHEDULED)
            refresh()
        })
        col.addView(button("Storage protection: switch") {
            run("storage protection", HarnessLog.Event.PROTECTION) {
                val next = if (it.state.value.storageProtection == StorageProtection.BACKGROUND) StorageProtection.LOCKED else StorageProtection.BACKGROUND
                it.setStorageProtection(next)
            }
        })

        col.addView(header("Leave"))
        col.addView(button("Delete my data (needs a new code)") {
            AlertDialog.Builder(this)
                .setTitle("Delete your discovery data?")
                .setMessage("Deposits are withdrawn, the directory drops your enrollment and the next build leaves your number out. trust-relay allows one deletion a day.")
                .setPositiveButton("Delete") { _, _ -> run("delete", HarnessLog.Event.DELETED) { it.deleteMyData() } }
                .setNegativeButton("Cancel", null)
                .show()
        })
        col.addView(button("Reset local records") { run("reset", HarnessLog.Event.RESET) { it.reset() } })

        col.addView(header("Device checks"))
        col.addView(button("Seed check (relaunch keeps it, reinstall loses it)") {
            scope.launch(Dispatchers.IO) {
                runCatching { HarnessLog.log(if (app.storage.seed.load() != null) HarnessLog.Event.SEED_KEPT else HarnessLog.Event.SEED_MISSING) }
                    .onFailure(HarnessLog::failure)
                launch(Dispatchers.Main) { refresh() }
            }
        })

        status = TextView(this).apply { setTextIsSelectable(true); textSize = 12f }
        col.addView(status)
        setContentView(ScrollView(this).apply { addView(col) })
        refresh()
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    private fun currentConfig(): HarnessConfig = HarnessConfig.fromFields(
        fields.mapValues { (_, v) -> if (v is CheckBox) v.isChecked.toString() else (v as EditText).text.toString() },
    )

    /**
     * Runs one client call off the main thread with the phone fields as its credentials, timed. A
     * press while another action runs is ignored, and the action buttons are disabled meanwhile.
     */
    private fun run(name: String, done: HarnessLog.Event? = null, block: suspend (McdClient) -> Unit) {
        if (!busy.compareAndSet(false, true)) return
        actions.forEach { it.isEnabled = false }
        currentConfig().save(this)
        app.phone.begin(HarnessPhone.Inputs(phone, number.text.toString().trim(), code.text.toString(), second.text.toString()))
        scope.launch(Dispatchers.IO) {
            try {
                runCatching { Measurements.timed(name) { block(app.mcdClient) } }
                    .onSuccess { done?.let { HarnessLog.log(it) } }
                    .onFailure(HarnessLog::failure)
            } finally {
                launch(Dispatchers.Main) {
                    busy.set(false)
                    actions.forEach { it.isEnabled = true }
                    refresh()
                }
            }
        }
    }

    /**
     * A round every 30 s, only while test timing applies: refused when it does not, and stopped as
     * soon as it no longer does (after a reset, a delete, or on a number that is not a test number).
     */
    private var roundLoop: kotlinx.coroutines.Job? = null

    private fun testTimingActive(): Boolean = runCatching { app.mcdClient.state.value.testTimingActive }.getOrDefault(false)

    private fun toggleRoundLoop() {
        roundLoop?.let { it.cancel(); roundLoop = null; refresh(); return }
        if (!testTimingActive()) {
            HarnessLog.log(HarnessLog.Event.TEST_TIMING_OFF)
            refresh()
            return
        }
        roundLoop = scope.launch {
            while (testTimingActive()) {
                run("daily round (network included)") { it.runDailyRound() }
                kotlinx.coroutines.delay(30_000)
            }
            roundLoop = null
            HarnessLog.log(HarnessLog.Event.TEST_TIMING_OFF)
            refresh()
        }
        refresh()
    }

    private fun refresh() {
        val state = runCatching { app.mcdClient.state.value }.getOrNull()
        val summary = state?.let { s ->
            val counts = s.contacts.values.flatMap { it.matches }.groupingBy { it.status.javaClass.simpleName }.eachCount()
            val left = s.contacts.values.flatMap { it.matches }.count { (it.status as? ContactStatus.Connected)?.left == true }
            (if (app.restartNeeded) "Settings changed: restart the app to apply them\n\n" else "") +
                (if (s.testTimingActive) "TEST TIMING: steps every 30 s, debug build on a reserved test number\n" else "") +
                (if (roundLoop != null) "Round loop running\n" else "") +
                "\n" +
                "State\n${s.enrollment}\n${s.discovery}\nmatches by status: $counts, left: $left\nattention: ${s.attention}\nprotection: ${s.storageProtection}\n\n"
        }.orEmpty()
        val m = Measurements.snapshot().entries.joinToString("\n") { (k, v) -> "$k: $v" }
        status.text = summary + "Log\n" + HarnessLog.snapshot().takeLast(60).joinToString("\n") + "\n\nMeasurements\n" + m
    }

    private fun header(text: String) = TextView(this).apply { this.text = text; textSize = 18f; setPadding(0, 24, 0, 8) }

    private fun button(text: String, onClick: (View) -> Unit) = Button(this).apply {
        this.text = text
        isAllCaps = false
        setOnClickListener(onClick)
        actions += this
    }
}
