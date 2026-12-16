package com.nodle.mcd.staging

import java.util.Base64
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Check 5 is only as good as its matcher: a secret inside any longer encoded blob must be found. */
class NeedleTest {
    private val secret = Random(7).nextBytes(32)
    private val needle = Telemetry.needle("nonce", secret)

    private fun found(text: String) = text.lowercase().contains(needle.hex) || needle.patterns.any { text.contains(it) }

    @Test
    fun test_found_in_any_encoding_at_any_offset() {
        for (pad in 0..5) {
            val blob = Random(pad).nextBytes(pad) + secret + Random(pad + 9).nextBytes(11)
            assertTrue(found("x " + Base64.getEncoder().encodeToString(blob) + " y"), "base64 at offset $pad")
            assertTrue(found(Base64.getUrlEncoder().withoutPadding().encodeToString(blob)), "base64url at offset $pad")
        }
        assertTrue(found(secret.joinToString("") { "%02X".format(it) }))
    }

    @Test
    fun test_not_found_in_unrelated_text() {
        assertFalse(found(Base64.getEncoder().encodeToString(Random(8).nextBytes(400))))
    }
}
