package com.nodle.mcd.harness.ui

import android.app.Activity
import com.google.firebase.FirebaseApp
import com.google.firebase.FirebaseException
import com.google.firebase.FirebaseOptions
import com.google.firebase.auth.FirebaseAuth
import com.google.firebase.auth.PhoneAuthCredential
import com.google.firebase.auth.PhoneAuthOptions
import com.google.firebase.auth.PhoneAuthProvider
import com.google.android.gms.tasks.Tasks
import com.nodle.mcd.harness.BuildConfig
import com.nodle.mcd.harness.FirebaseSession
import java.util.concurrent.TimeUnit

/**
 * Firebase phone sign-in, the source of the ID tokens trust-relay verifies (TOKEN-SPEC section 9.1).
 * trust-relay never sends SMS. One ID token buys exactly one verification or grant, and a forced
 * refresh inside the sign-in's 300 s window is a new one ([refreshedIdToken]). Firebase's fictional test numbers work against a local trust-relay
 * configured for the same project.
 *
 * Configured from Gradle properties (`mcd.firebase.apiKey`, `.appId`, `.projectId`), so the
 * repository holds no project file. Without them, [available] is false and the screen takes a pasted
 * ID token instead.
 */
class PhoneAuth(private val activity: Activity) : FirebaseSession {
    override val available: Boolean = BuildConfig.FIREBASE_API_KEY.isNotEmpty() &&
        BuildConfig.FIREBASE_APP_ID.isNotEmpty() && BuildConfig.FIREBASE_PROJECT_ID.isNotEmpty()

    private val auth: FirebaseAuth? by lazy {
        if (!available) return@lazy null
        val app = FirebaseApp.getApps(activity).firstOrNull() ?: FirebaseApp.initializeApp(
            activity,
            FirebaseOptions.Builder()
                .setApiKey(BuildConfig.FIREBASE_API_KEY)
                .setApplicationId(BuildConfig.FIREBASE_APP_ID)
                .setProjectId(BuildConfig.FIREBASE_PROJECT_ID)
                .build(),
        )
        FirebaseAuth.getInstance(app)
    }

    private var verificationId: String? = null

    /** Sends the SMS. [onSent] runs on the main thread once a code can be entered. */
    fun sendCode(e164: String, onSent: () -> Unit, onFailed: (String) -> Unit) {
        val a = auth ?: return onFailed("firebase is not configured")
        val options = PhoneAuthOptions.newBuilder(a)
            .setPhoneNumber(e164)
            .setTimeout(60L, TimeUnit.SECONDS)
            .setActivity(activity)
            .setCallbacks(object : PhoneAuthProvider.OnVerificationStateChangedCallbacks() {
                override fun onVerificationCompleted(credential: PhoneAuthCredential) {
                    // Instant verification: no code to type. Sign in with it straight away.
                    pending = credential
                    onSent()
                }

                override fun onVerificationFailed(e: FirebaseException) = onFailed(e.javaClass.simpleName)

                override fun onCodeSent(id: String, token: PhoneAuthProvider.ForceResendingToken) {
                    verificationId = id
                    onSent()
                }
            })
            .build()
        PhoneAuthProvider.verifyPhoneNumber(options)
    }

    private var pending: PhoneAuthCredential? = null

    /**
     * A second ID token from the current sign-in, forced to refresh: trust-relay takes it as a new
     * credential while the sign-in's `auth_time` is under 300 s old, so opt-in needs one SMS. Null
     * when nobody is signed in. Off the main thread.
     */
    override fun refreshedIdToken(): String? {
        val user = auth?.currentUser ?: return null
        return Tasks.await(user.getIdToken(true)).token
    }

    /** The number of the current sign-in, as Firebase returned it. */
    override val signedInNumber: String? get() = auth?.currentUser?.phoneNumber

    /** Signs in with the code (or the instant credential) and returns a fresh ID token. Off the main thread. */
    override fun idToken(code: String): String {
        val a = auth ?: throw IllegalStateException("firebase is not configured")
        val credential = pending ?: PhoneAuthProvider.getCredential(
            verificationId ?: throw IllegalStateException("send a code first"),
            code.trim(),
        )
        pending = null
        val user = Tasks.await(a.signInWithCredential(credential)).user ?: throw IllegalStateException("no user")
        return Tasks.await(user.getIdToken(true)).token ?: throw IllegalStateException("no ID token")
    }
}
