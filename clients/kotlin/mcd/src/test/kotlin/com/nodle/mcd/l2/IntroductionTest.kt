package com.nodle.mcd.l2

import com.nodle.mcd.internal.toHex
import com.nodle.mcd.keys.DeviceSeed
import com.nodle.mcd.l1.Entry
import com.nodle.mcd.l1.SelfCheckGrant
import com.nodle.mcd.l1.SelfCheckRequiredException
import com.nodle.mcd.support.FakeRendezvous
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class IntroductionTest {
    private val day0 = 20_782L
    private val rdv = FakeRendezvous()
    private var tokens = 0
    private val client = RendezvousClient("https://rendezvous.test", rdv) { tokens += 1; ByteArray(354) { 7 } }

    private val xKeys = DeviceSeed.generate().keys(0u)
    private val yKeys = DeviceSeed.generate().keys(2u)
    private val xParty = Party("+14155550100", Entry(xKeys.discoveryKey, 0u))
    private val yParty = Party("+447700900123", Entry(yKeys.discoveryKey, 2u))
    private val xPair = Pair.derive(xKeys.discoveryPrivateKey, xParty, yParty)
    private val yPair = Pair.derive(yKeys.discoveryPrivateKey, yParty, xParty)
    private val hash = ByteArray(32) { 5 }
    private val xView = OwnView("xmtp-x".encodeToByteArray(), 9u, hash, null)
    private val yView = OwnView("xmtp-y".encodeToByteArray(), 9u, hash, null)

    /** Each save, with the number of `drop` requests already sent when it happened. */
    private val saves = mutableListOf<kotlin.Pair<IntroductionState.Status, Int>>()
    private fun drops() = rdv.requests.count { it.first.endsWith("/v1/drop") }

    /** Each wait before a retry, with the number of `sync` requests already sent when it happened. */
    private val waits = mutableListOf<Int>()
    private fun syncs() = rdv.requests.count { it.first.endsWith("/v1/sync") }

    private fun intro(pair: Pair) = Introduction(
        pair,
        IntroductionState(notBeforeDay = day0.toUInt()),
        client,
        waitBeforeRetry = { waits += syncs() },
    ) {
        assertTrue(it.dropPending, "saved only on the way to a drop")
        saves += it.status to drops()
    }

    /** Steps [who] on [day] at an hour, keeping the fake's clock in step. */
    private fun at(day: Long, hour: Int, who: Introduction, view: OwnView?): SyncReport.Outcome {
        val t = day * 86_400 + hour * 3_600
        rdv.now = t
        return who.step(t, view).outcome
    }

    @Test
    fun test_match_then_leave_by_both_branches() {
        val x = intro(xPair)
        val y = intro(yPair)
        assertEquals(SyncReport.Outcome.SYNCED, at(day0, 1, x, xView)) // nothing yet
        assertEquals(SyncReport.Outcome.SYNCED, at(day0, 2, y, yView)) // Y opens X's envelope
        assertEquals(SyncReport.Outcome.SYNCED, at(day0 + 1, 1, x, xView)) // X opens Y's
        assertEquals(SyncReport.Outcome.SYNCED, at(day0 + 1, 2, y, yView)) // Y's ack stored, no X ack yet
        // X sees Y's ack for the first time, but its own ack was not stored before: it stays.
        assertEquals(SyncReport.Outcome.SYNCED, at(day0 + 2, 1, x, xView))
        // Y's first sight of X's ack, with its own ack stored before: branch one.
        assertEquals(SyncReport.Outcome.LEFT_ON_FIRST_ACK, at(day0 + 2, 2, y, yView))
        // X finds Y gone after having seen its ack: branch two.
        assertEquals(SyncReport.Outcome.LEFT_AFTER_PEER_LEFT, at(day0 + 3, 1, x, xView))
        assertEquals(0, rdv.sides(xPair.idxHex()))
        assertContentEquals("xmtp-y".encodeToByteArray(), x.state.peerValue)
        assertContentEquals("xmtp-x".encodeToByteArray(), y.state.peerValue)
        // Left pairs send nothing more.
        assertEquals(SyncReport.Outcome.NOT_DUE, at(day0 + 4, 1, x, xView))
        // Seven syncs, one token each. The two drops carry none.
        assertEquals(7, tokens)
    }

    @Test
    fun test_no_token_left_sends_nothing_and_records_no_deposit() {
        class NoToken : RuntimeException()
        val empty = RendezvousClient("https://rendezvous.test", rdv) { throw NoToken() }
        val x = Introduction(xPair, IntroductionState(notBeforeDay = day0.toUInt()), empty, waitBeforeRetry = {}) {}
        rdv.now = day0 * 86_400
        assertFailsWith<NoToken> { x.step(day0 * 86_400, xView) }
        assertEquals(0, syncs())
        // No deposit was made, so the 90-day cap has not started and remove() has nothing to drop.
        assertEquals(null, x.state.firstDepositDay)
        x.remove()
        assertEquals(0, drops())
    }

    @Test
    fun test_wire_shape_token_on_sync_only_and_idx_never_in_the_url() {
        val x = intro(xPair)
        at(day0, 1, x, xView)
        x.remove()
        val (syncUrl, syncHeaders, syncBody) = rdv.requests[0]
        val (dropUrl, dropHeaders, dropBody) = rdv.requests[1]
        assertEquals("https://rendezvous.test/v1/sync", syncUrl)
        assertTrue(syncHeaders.getValue("Authorization").startsWith("PrivateToken token="))
        assertTrue(syncBody.contains("\"idx\":\"${xPair.idxHex()}\"") && syncBody.contains("\"side\":0"))
        assertEquals("https://rendezvous.test/v1/drop", dropUrl)
        assertFalse("Authorization" in dropHeaders)
        assertEquals("""{"idx":"${xPair.idxHex()}","side":0}""", dropBody)
        rdv.requests.forEach { assertFalse(it.first.contains(xPair.idxHex())) }
        assertEquals(IntroductionState.Status.REMOVED, x.state.status)
    }

    @Test
    fun test_an_empty_peer_side_without_its_ack_never_leaves() {
        val x = intro(xPair)
        val y = intro(yPair)
        at(day0, 1, x, xView)
        at(day0, 2, y, yView) // Y holds X's envelope
        // X's record expires before X ever reads Y's: Y keeps re-asserting with ack set.
        for (d in 8L..12L) assertEquals(SyncReport.Outcome.SYNCED, at(day0 + d, 2, y, yView))
        assertEquals(IntroductionState.Status.ACTIVE, y.state.status)
        assertTrue(y.state.ownAckStored)
        // X comes back and reads Y's envelope with ack, but X's own ack was not stored: it stays.
        assertEquals(SyncReport.Outcome.SYNCED, at(day0 + 13, 1, x, xView))
        assertEquals(SyncReport.Outcome.SYNCED, at(day0 + 13, 2, y, yView))
        assertEquals(SyncReport.Outcome.SYNCED, at(day0 + 14, 1, x, xView))
        // Y's first sight of X's ack, with its own stored long before: Y leaves, then X follows.
        assertEquals(SyncReport.Outcome.LEFT_ON_FIRST_ACK, at(day0 + 14, 2, y, yView))
        assertEquals(SyncReport.Outcome.LEFT_AFTER_PEER_LEFT, at(day0 + 15, 1, x, xView))
    }

    @Test
    fun test_a_lost_response_is_retried_once_and_confirms_the_ack() {
        val x = intro(xPair)
        val y = intro(yPair)
        at(day0, 1, x, xView)
        at(day0, 2, y, yView)
        at(day0 + 1, 1, x, xView) // X opened Y's
        // X's ack write commits but the response is lost. The retry answers and confirms it.
        rdv.loseNext = 1
        val before = tokens
        val sent = syncs()
        assertEquals(emptyList(), waits, "no wait without a lost response")
        val t = (day0 + 2) * 86_400
        rdv.now = t
        val r = x.step(t, xView)
        assertEquals(SyncReport.Outcome.SYNCED, r.outcome)
        assertEquals(2, r.syncs)
        assertEquals(before + 2, tokens)
        // One wait, after the lost sync and before its one retry.
        assertEquals(listOf(sent + 1), waits)
        assertEquals(sent + 2, syncs())
        assertTrue(x.state.ownAckStored)
        // Both lost: nothing learned, ownAckStored unchanged, the cap counts from the first deposit.
        val lone = intro(yPair.let { Pair.derive(yKeys.discoveryPrivateKey, yParty, Party("+447700900124", Entry(xKeys.discoveryKey, 0u))) })
        rdv.loseNext = 2
        waits.clear()
        assertEquals(SyncReport.Outcome.LOST, at(day0, 3, lone, yView))
        assertEquals(1, waits.size, "both lost: still one wait and one retry, never a second")
        assertFalse(lone.state.ownAckStored)
        assertEquals(day0.toUInt(), lone.state.firstDepositDay)
        // A malformed body is a lost response too, never an empty peer side.
        rdv.malformedNext = true
        rdv.loseNext = 0
        assertEquals(SyncReport.Outcome.SYNCED, at(day0 + 1, 3, lone, yView))
    }

    @Test
    fun test_without_a_view_nothing_is_deposited_and_drops_still_go() {
        val x = intro(xPair)
        val y = intro(yPair)
        rdv.now = day0 * 86_400
        assertFailsWith<SelfCheckRequiredException> { x.step(rdv.now, null) }
        // A view a later check revoked is refused the same way.
        val revoked = OwnView("xmtp-x".encodeToByteArray(), 9u, hash, SelfCheckGrant().apply { this.revoked = true })
        assertFalse(revoked.isValid)
        assertFailsWith<SelfCheckRequiredException> { x.step(rdv.now, revoked) }
        assertEquals(0, tokens)
        assertEquals(null, x.state.firstDepositDay)
        // A pending drop is retried without a view.
        at(day0, 1, x, xView)
        at(day0, 2, y, yView)
        rdv.failDrops = 1
        assertFailsWith<java.io.IOException> { x.remove() }
        assertEquals(SyncReport.Outcome.DROP_RETRIED, at(day0 + 1, 1, x, null))
        assertEquals(1, rdv.sides(xPair.idxHex())) // only Y's side is left
        // The 90-day cap's drop needs no view either.
        assertEquals(SyncReport.Outcome.GAVE_UP, at(day0 + 90, 2, y, null))
        assertEquals(0, rdv.sides(yPair.idxHex()))
        assertEquals(2, tokens)
    }

    @Test
    fun test_unrequited_cap_drops_after_90_days() {
        val x = intro(xPair)
        for (d in 0L until 90L) assertEquals(SyncReport.Outcome.SYNCED, at(day0 + d, 1, x, xView))
        assertEquals(SyncReport.Outcome.GAVE_UP, at(day0 + 90, 1, x, xView))
        assertEquals(0, rdv.sides(xPair.idxHex()))
        assertEquals(IntroductionState.Status.GAVE_UP, x.state.status)
    }

    @Test
    fun test_not_before_the_lookup_day_and_removal_before_any_deposit() {
        val x = Introduction(xPair, IntroductionState(notBeforeDay = (day0 + 1).toUInt()), client) {}
        assertEquals(SyncReport.Outcome.NOT_DUE, at(day0, 1, x, xView))
        x.remove()
        assertTrue(rdv.requests.isEmpty())
        assertEquals(IntroductionState.Status.REMOVED, x.state.status)
    }

    @Test
    fun test_bad_envelopes_and_days_are_counted_not_matched() {
        val y = intro(yPair)
        val idx = xPair.idxHex()
        fun xEnvelope(day: Long, ack: Boolean = false, epoch: ULong = 9u, h: ByteArray = hash, tag: Int = 1) =
            Envelope.seal(xPair, Payload(day.toUInt(), tag, ack, epoch, h, "xmtp-x".encodeToByteArray()).encode()).toHex()
        rdv.now = day0 * 86_400
        rdv.put(idx, 0, xEnvelope(day0 - 22))
        var r = y.step(rdv.now, yView)
        assertEquals(1, r.failedOpens)
        assertEquals(null, y.state.peerValue)
        // Authenticated, but a day too far ahead or a field tag no suite uses yet: failed opens too.
        rdv.put(idx, 0, xEnvelope(day0 + 2))
        assertEquals(1, y.step(rdv.now, yView).failedOpens)
        rdv.put(idx, 0, xEnvelope(day0, tag = 2))
        assertEquals(1, y.step(rdv.now, yView).failedOpens)
        assertEquals(null, y.state.peerValue)
        rdv.put(idx, 0, "ab".repeat(256))
        r = y.step(rdv.now, yView)
        assertEquals(1, r.failedOpens)
        rdv.put(idx, 0, "zz".repeat(256))
        r = y.step(rdv.now, yView)
        assertEquals(1, r.failedOpens)
        // Same epoch, different hash: a counted mismatch. A newer epoch is kept for later.
        rdv.put(idx, 0, xEnvelope(day0, h = ByteArray(32) { 6 }))
        assertTrue(y.step(rdv.now, yView).viewMismatch)
        rdv.put(idx, 0, xEnvelope(day0, epoch = 10u, h = ByteArray(32) { 6 }))
        assertFalse(y.step(rdv.now, yView).viewMismatch)
        assertTrue(y.compareKeptView(10u, hash))
        assertFalse(y.compareKeptView(10u, hash))
        // A rollback below the highest accepted day is refused.
        rdv.put(idx, 0, xEnvelope(day0 - 1))
        assertEquals(1, y.step(rdv.now, yView).failedOpens)
        // Every one of them is in the persisted state, which survives a round trip.
        assertEquals(6L, y.state.failedOpens)
        val json = kotlinx.serialization.json.Json.encodeToString(IntroductionState.serializer(), y.state)
        assertEquals(6L, kotlinx.serialization.json.Json.decodeFromString(IntroductionState.serializer(), json).failedOpens)
    }

    @Test
    fun test_failed_opens_are_reported_once_and_kept_when_the_report_fails() {
        val a = IntroductionState(notBeforeDay = 0u, failedOpens = 2)
        val b = IntroductionState(notBeforeDay = 0u, failedOpens = 3)
        val reports = mutableListOf<Long>()
        kotlin.test.assertFailsWith<IllegalStateException> {
            Introduction.reportFailedOpens(listOf(a, b)) { error("offline") }
        }
        assertEquals(5L, a.failedOpens + b.failedOpens)
        Introduction.reportFailedOpens(listOf(a, b)) { reports += it }
        Introduction.reportFailedOpens(listOf(a, b)) { reports += it }
        assertEquals(listOf(5L), reports)
        assertEquals(0L, a.failedOpens + b.failedOpens)
    }

    @Test
    fun test_nothing_sensitive_is_formatted() {
        val x = intro(xPair)
        at(day0, 1, x, xView)
        val texts = listOf(x.state.toString(), xView.toString(), x.step(rdv.now, xView).toString(), xPair.toString())
        texts.forEach { assertFalse(it.contains(xPair.idxHex().take(8)) || it.contains("xmtp"), it) }
    }

    @Test
    fun test_a_failed_drop_is_retried_without_another_sync() {
        val x = intro(xPair)
        val y = intro(yPair)
        at(day0, 1, x, xView)
        at(day0, 2, y, yView)
        at(day0 + 1, 1, x, xView)
        at(day0 + 1, 2, y, yView)
        at(day0 + 2, 1, x, xView)
        // Y decides to leave, but its drop fails: the decision survives the exception.
        rdv.failDrops = 1
        kotlin.test.assertFailsWith<java.io.IOException> { at(day0 + 2, 2, y, yView) }
        assertEquals(IntroductionState.Status.LEFT, y.state.status)
        assertTrue(y.state.dropPending)
        val syncsBefore = tokens
        assertEquals(SyncReport.Outcome.DROP_RETRIED, at(day0 + 3, 2, y, yView))
        assertEquals(syncsBefore, tokens)
        assertFalse(y.state.dropPending)
        assertEquals(1, rdv.sides(yPair.idxHex()))
        // A removal whose drop fails is retried by remove() as well.
        rdv.failDrops = 1
        kotlin.test.assertFailsWith<java.io.IOException> { x.remove() }
        assertTrue(x.state.dropPending)
        x.remove()
        assertFalse(x.state.dropPending)
        assertEquals(0, rdv.sides(xPair.idxHex()))
    }

    @Test
    fun test_state_is_persisted_before_every_drop() {
        val x = intro(xPair)
        val y = intro(yPair)
        at(day0, 1, x, xView)
        at(day0, 2, y, yView)
        at(day0 + 1, 1, x, xView)
        at(day0 + 1, 2, y, yView)
        at(day0 + 2, 1, x, xView)
        assertEquals(SyncReport.Outcome.LEFT_ON_FIRST_ACK, at(day0 + 2, 2, y, yView))
        assertEquals(SyncReport.Outcome.LEFT_AFTER_PEER_LEFT, at(day0 + 3, 1, x, xView))
        // Each save came before its own drop, never after it.
        assertEquals(listOf(IntroductionState.Status.LEFT to 0, IntroductionState.Status.LEFT to 1), saves)
        assertEquals(2, drops())

        val z = intro(xPair)
        at(day0 + 4, 1, z, xView)
        z.remove()
        assertEquals(IntroductionState.Status.REMOVED to 2, saves.last())
        val capped = intro(yPair)
        at(day0 + 4, 2, capped, yView)
        assertEquals(SyncReport.Outcome.GAVE_UP, at(day0 + 94, 2, capped, yView))
        assertEquals(IntroductionState.Status.GAVE_UP to 3, saves.last())
        assertEquals(4, drops())
    }

    @Test
    fun test_a_deposit_that_commits_behind_an_error_status_is_still_dropped() {
        val x = intro(xPair)
        rdv.badGatewayNext = true
        kotlin.test.assertFails { at(day0, 1, x, xView) }
        assertEquals(1, rdv.sides(xPair.idxHex()), "the write committed")
        assertEquals(day0.toUInt(), x.state.firstDepositDay)
        x.remove()
        assertEquals(0, rdv.sides(xPair.idxHex()))
        assertEquals(IntroductionState.Status.REMOVED, x.state.status)
    }

    @Test
    fun test_a_failed_save_is_retried_before_the_drop() {
        var failSave = true
        val saved = mutableListOf<Int>()
        val x = Introduction(xPair, IntroductionState(notBeforeDay = day0.toUInt()), client) {
            if (failSave) throw java.io.IOException("disk full")
            saved += drops()
        }
        at(day0, 1, x, xView)
        kotlin.test.assertFailsWith<java.io.IOException> { x.remove() }
        assertTrue(x.state.dropPending)
        assertEquals(0, drops(), "no drop without a durable save")
        failSave = false
        x.remove()
        assertEquals(listOf(0), saved)
        assertEquals(1, drops())
        assertEquals(0, rdv.sides(xPair.idxHex()))
    }
}
