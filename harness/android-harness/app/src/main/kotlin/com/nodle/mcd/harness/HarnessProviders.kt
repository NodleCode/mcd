package com.nodle.mcd.harness

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.provider.ContactsContract
import com.nodle.mcd.client.ContactsSource
import com.nodle.mcd.client.McdContact
import com.nodle.mcd.client.PhoneCredential
import com.nodle.mcd.client.PhonePurpose
import com.nodle.mcd.client.PhoneVerificationCancelled
import com.nodle.mcd.client.PhoneVerifier

/** The Firebase phone sign-in the verifier needs: [com.nodle.mcd.harness.ui.PhoneAuth] on a device, a fake in tests. */
interface FirebaseSession {
    val available: Boolean

    /** The number of the current sign-in, kept by Firebase across relaunches. Null when signed out. */
    val signedInNumber: String?

    /** Signs in with the SMS code (or takes a pasted ID token when Firebase is off) and returns a fresh ID token. */
    fun idToken(code: String): String

    /** A forced refresh of the current sign-in: a new ID token inside its 300 s window. */
    fun refreshedIdToken(): String?
}

/**
 * The screen's phone fields as the client's [PhoneVerifier]. Before each action the screen calls
 * [begin]. A cached Firebase sign-in is reused (a forced refresh, no new SMS) only when its number
 * is the one requested, and only after this action signed in. When the number field is empty, as
 * after a relaunch, the requested number is the persisted Firebase user's. Without Firebase, the
 * tester pastes ID tokens: [Inputs.code] first, [Inputs.second] for the grant.
 */
class HarnessPhone : PhoneVerifier {
    class Inputs(val auth: FirebaseSession, val number: String, val code: String, val second: String) {
        override fun toString(): String = "Inputs(..)"
    }

    @Volatile private var inputs: Inputs? = null
    private var signedInThisAction = false

    /** Called by the screen before each action, which the screen runs one at a time. */
    fun begin(i: Inputs) {
        inputs = i
        signedInThisAction = false
    }

    override suspend fun freshCredential(purpose: PhonePurpose): PhoneCredential {
        val i = inputs ?: throw PhoneVerificationCancelled()
        val requested = i.number.ifBlank { i.auth.signedInNumber ?: throw PhoneVerificationCancelled() }
        if (!i.auth.available) {
            val token = if (purpose == PhonePurpose.ENROLL && i.second.isNotBlank()) i.second else i.code
            return PhoneCredential(token.trim(), requested)
        }
        val cached = i.auth.signedInNumber
        val token = if (signedInThisAction && cached == requested) {
            i.auth.refreshedIdToken() ?: throw PhoneVerificationCancelled()
        } else {
            i.auth.idToken(i.code).also { signedInThisAction = true }
        }
        return PhoneCredential(token, i.auth.signedInNumber ?: requested)
    }
}

/**
 * The address book plus fictional test numbers the tester adds, once the contacts permission is
 * granted. Test numbers are kept in preferences, which this app never backs up: put no real number there.
 */
class HarnessContacts(private val context: Context) : ContactsSource {
    /** Read live on every call. Null without the permission: no snapshot, so nothing is withdrawn. */
    override suspend fun contacts(): List<McdContact>? {
        if (context.checkSelfPermission(Manifest.permission.READ_CONTACTS) != PackageManager.PERMISSION_GRANTED) return null
        val book = LinkedHashMap<String, MutableList<String>>()
        testNumbers(context).forEach { book["test:$it"] = mutableListOf(it) }
        context.contentResolver.query(
            ContactsContract.CommonDataKinds.Phone.CONTENT_URI,
            arrayOf(ContactsContract.CommonDataKinds.Phone.LOOKUP_KEY, ContactsContract.CommonDataKinds.Phone.NUMBER),
            null, null, null,
        )?.use { c ->
            while (c.moveToNext()) {
                val id = c.getString(0) ?: continue
                c.getString(1)?.let { book.getOrPut(id) { mutableListOf() } += it }
            }
        }
        return book.map { (id, numbers) -> McdContact(id, numbers) }
    }

    override fun defaultRegion(): String = HarnessConfig.load(context).defaultRegion

    companion object {
        private const val PREFS = "harness-test-numbers"

        fun testNumbers(context: Context): Set<String> =
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getStringSet("numbers", emptySet()).orEmpty()

        fun addTestNumbers(context: Context, numbers: List<String>) {
            val p = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            p.edit().putStringSet("numbers", testNumbers(context) + numbers).apply()
        }
    }
}
