package com.nodle.mcd.client

import com.nodle.mcd.l2.IntroductionState
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class RulesTest {
    private val day = Rules.DAY_MILLIS

    @Test
    fun test_the_own_number_is_queued_first_until_evaluated() {
        val s = Persisted(ownE164 = "+14155550100")
        s.plan.pending.addAll(listOf("+14155550101", "+14155550100"))
        Rules.queueOwnFirst(s)
        assertEquals(listOf("+14155550100", "+14155550101"), s.plan.pending)
        s.plan.pending.removeAt(0)
        s.plan.outputs["+14155550100"] = "00"
        Rules.queueOwnFirst(s)
        assertEquals(listOf("+14155550101"), s.plan.pending)
    }

    @Test
    fun test_a_key_rotation_requeues_outputs_and_a_new_epoch_does_not() {
        val s = Persisted(ownE164 = "+14155550100")
        s.plan.outputs["+14155550100"] = "00"
        s.plan.outputs["+14155550101"] = "01"
        assertEquals(0, Rules.requeueForKeyEpoch(s, 1))
        assertEquals(0, Rules.requeueForKeyEpoch(s, 1))
        assertEquals(2, Rules.requeueForKeyEpoch(s, 2))
        assertEquals("+14155550100", s.plan.pending.first())
        assertTrue(s.plan.outputs.isEmpty())
    }

    @Test
    fun test_tokens_expire_two_issuer_epochs_after_their_key() {
        val s = Persisted()
        s.tokens += HeldToken("aa", 0)
        s.tokens += HeldToken("bb", Rules.ISSUER_EPOCH_SECS)
        assertEquals(1, Rules.dropExpired(s, 2 * Rules.ISSUER_EPOCH_SECS))
        assertEquals("bb", s.tokens.single().token)
    }

    @Test
    fun test_kept_views_are_compared_once_at_their_epoch() {
        val st = IntroductionState(notBeforeDay = 0u, peerViewEpoch = 5uL, peerViewHash = ByteArray(32) { 1 })
        assertFalse(Rules.compareKeptView(st, 4uL, ByteArray(32)))
        assertTrue(Rules.compareKeptView(st, 5uL, ByteArray(32)))
        assertNull(st.peerViewEpoch)
        assertFalse(Rules.compareKeptView(st, 5uL, ByteArray(32)))
    }

    @Test
    fun test_which_states_need_a_drop_and_which_work_is_token_free() {
        val fresh = IntroductionState(notBeforeDay = 0u)
        assertFalse(Rules.needsDrop(fresh))
        fresh.firstDepositDay = 10u
        assertTrue(Rules.needsDrop(fresh))
        assertFalse(Rules.tokenFree(fresh, 99))
        assertTrue(Rules.tokenFree(fresh, 100))
        val left = IntroductionState(notBeforeDay = 0u, status = IntroductionState.Status.LEFT, firstDepositDay = 1u)
        assertFalse(Rules.needsDrop(left))
        left.dropPending = true
        assertTrue(Rules.needsDrop(left) && Rules.tokenFree(left, 0))
    }

    @Test
    fun test_the_next_round_falls_in_the_next_utc_day() {
        val now = 20_784 * day + 13 * 3_600_000L
        for (second in listOf(0, 1, 43_200, 86_399)) {
            val at = now + Rules.delayToNextWindow(now, second)
            assertEquals(20_785L, at / day)
            assertEquals(second * 1000L, at % day)
        }
        assertEquals(1L, Rules.delayToNextWindow(20_785 * day - 1, 0))
        assertFailsWith<IllegalArgumentException> { Rules.delayToNextWindow(now, 86_400) }
    }

    @Test
    fun test_a_new_introduction_is_due_two_to_fifteen_minutes_later() {
        assertEquals(Rules.FIRST_DUE_MIN_MS, Rules.firstDueDelay(0))
        assertEquals(Rules.FIRST_DUE_MIN_MS + Rules.FIRST_DUE_SPAN_MS - 1, Rules.firstDueDelay(Rules.FIRST_DUE_SPAN_MS - 1))
        assertFailsWith<IllegalArgumentException> { Rules.firstDueDelay(Rules.FIRST_DUE_SPAN_MS) }
    }
}
