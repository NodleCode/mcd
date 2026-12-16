package com.nodle.mcd.harness

import com.nodle.mcd.client.PhonePurpose
import com.nodle.mcd.client.PhoneVerificationCancelled
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class HarnessPhoneTest {
    /** A Firebase session that remembers its signed-in number, as Firebase does across relaunches. */
    private class Session(override var signedInNumber: String? = null, private val signsInAs: String = "+14155550101") : FirebaseSession {
        override val available = true
        val calls = mutableListOf<String>()

        override fun idToken(code: String): String {
            calls += "sign-in"
            signedInNumber = signsInAs
            return "id-${calls.size}"
        }

        override fun refreshedIdToken(): String? {
            calls += "refresh"
            return "id-${calls.size}"
        }
    }

    @Test
    fun test_one_sign_in_then_a_refresh_for_the_same_number() = runBlocking {
        val session = Session()
        val phone = HarnessPhone().apply { begin(HarnessPhone.Inputs(session, "+14155550101", "123456", "")) }
        assertEquals("+14155550101", phone.freshCredential(PhonePurpose.VERIFY_NUMBER).e164)
        phone.freshCredential(PhonePurpose.ENROLL)
        assertEquals(listOf("sign-in", "refresh"), session.calls)
    }

    @Test
    fun test_a_cached_sign_in_for_another_number_is_never_reused() = runBlocking {
        // Firebase is still signed in as another number from an earlier session.
        val session = Session(signedInNumber = "+14155550199", signsInAs = "+14155550101")
        val phone = HarnessPhone().apply { begin(HarnessPhone.Inputs(session, "+14155550101", "123456", "")) }
        phone.freshCredential(PhonePurpose.VERIFY_NUMBER)
        assertEquals(listOf("sign-in"), session.calls)
        // A new action never reuses the previous action's sign-in without signing in again.
        phone.begin(HarnessPhone.Inputs(session, "+14155550102", "123456", ""))
        phone.freshCredential(PhonePurpose.DELETE)
        assertEquals(listOf("sign-in", "sign-in"), session.calls)
    }

    @Test
    fun test_after_a_relaunch_the_persisted_user_number_is_the_request() = runBlocking {
        val session = Session(signedInNumber = "+14155550101")
        val phone = HarnessPhone().apply { begin(HarnessPhone.Inputs(session, "", "123456", "")) }
        assertEquals("+14155550101", phone.freshCredential(PhonePurpose.VERIFY_NUMBER).e164)
        // Nothing typed and nobody signed in: no credential.
        phone.begin(HarnessPhone.Inputs(Session(), "", "", ""))
        assertFailsWith<PhoneVerificationCancelled> { phone.freshCredential(PhonePurpose.VERIFY_NUMBER) }
    }
}
