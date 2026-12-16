package com.nodle.mcd.client

import com.nodle.mcd.testing.TestTiming
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

class McdClientTest {
    private val world = World()
    private val alice = world.User("+14155550101")
    private val bob = world.User("+14155550102")

    init {
        alice.book = listOf(McdContact("bob-id", listOf("(415) 555-0102")))
        bob.book = listOf(McdContact("alice-id", listOf("+1 415 555 0101")), McdContact("nobody", listOf("+14155550199")))
    }

    private fun syncs() = world.rendezvous.requests.count { it.first.endsWith("/v1/sync") }

    private fun McdClient.matchOf(contactId: String) = state.value.contacts.getValue(contactId).matches.single()

    /** Both opt in, and a build carries both records. */
    private fun onboarded(): kotlin.Pair<McdClient, McdClient> = runBlocking {
        val a = alice.client()
        val b = bob.client()
        a.optIn()
        b.optIn()
        world.publish()
        a to b
    }

    @Test
    fun test_opt_in_verifies_then_enrolls_and_waits_for_the_next_build() = runBlocking {
        val a = alice.client()
        a.optIn()
        // Two ID tokens: one verifies the number, one buys the root grant.
        assertEquals(listOf(PhonePurpose.VERIFY_NUMBER, PhonePurpose.ENROLL), alice.purposes)
        assertEquals(1, world.enroll.chains.getValue(alice.e164).size)
        assertIs<EnrollmentStatus.AwaitingDirectory>(a.state.value.enrollment)
        assertTrue(a.nextRoundAtMillis()!! > world.nowMillis)
        assertFailsWith<McdClientException> { a.optIn() }.also { assertEquals(McdClientException.Reason.ALREADY_OPTED_IN, it.reason) }
    }

    @Test
    fun test_opt_in_skips_verification_when_the_wallet_has_a_phone_record() = runBlocking {
        val a = alice.client()
        world.relay.verified += "0x" + com.nodle.mcd.internal.sha256(alice.e164.encodeToByteArray()).copyOf(20).toHexString()
        a.optIn()
        assertEquals(listOf(PhonePurpose.ENROLL), alice.purposes)
        assertTrue("POST /v1/verify/phone" !in world.relay.calls)
    }

    @Test
    fun test_a_grant_for_another_number_is_never_spent() = runBlocking {
        val a = alice.client()
        world.relay.grantNumberOverride = "+14155550999"
        val e = assertFailsWith<McdClientException> { a.optIn() }
        assertEquals(McdClientException.Reason.GRANT_FOR_ANOTHER_NUMBER, e.reason)
        assertTrue(world.enroll.chains.isEmpty())
    }

    @Test
    fun test_full_introduction_one_step_a_day_then_both_leave() = runBlocking {
        val (a, b) = onboarded()
        a.runDailyRound()
        b.runDailyRound()
        assertIs<EnrollmentStatus.Active>(a.state.value.enrollment)
        assertEquals(ContactStatus.OnNodle, a.matchOf("bob-id").status)
        assertEquals(ContactStatus.NotOnNodle, b.state.value.contacts.getValue("nobody").matches.single().status)
        // Rule 7: nothing syncs in the session of the lookup, nor the same day.
        assertEquals(0, syncs())
        a.runDailyRound()
        assertEquals(0, syncs())

        var day = 0
        while (day < 10 && !(a.matchOf("bob-id").status.let { it is ContactStatus.Connected && it.left } &&
                b.matchOf("alice-id").status.let { it is ContactStatus.Connected && it.left })
        ) {
            world.advanceDays(1)
            day++
            val before = syncs()
            a.runDailyRound()
            b.runDailyRound()
            // A second round the same day spends no token.
            val after = syncs()
            a.runDailyRound()
            b.runDailyRound()
            assertEquals(after, syncs())
            assertTrue(after - before <= 2)
        }
        val ca = assertIs<ContactStatus.Connected>(a.matchOf("bob-id").status)
        val cb = assertIs<ContactStatus.Connected>(b.matchOf("alice-id").status)
        assertEquals(bob.card, ca.card)
        assertEquals(alice.card, cb.card)
        assertTrue(ca.left && cb.left)
        // Both sides dropped: nothing left in the store.
        val idx = world.rendezvous.requests.first().third.substringAfter("\"idx\":\"").take(64)
        assertEquals(0, world.rendezvous.sides(idx))
    }

    @Test
    fun test_test_timing_completes_an_introduction_in_minutes() = runBlocking {
        world.testTiming = TestTiming(setOf(alice.e164, bob.e164))
        world.debugBuild = true
        val (a, b) = onboarded()
        a.runDailyRound()
        b.runDailyRound()
        assertTrue(a.state.value.testTimingActive && b.state.value.testTimingActive)
        // The lookup's own session still never syncs (rule 7), even with no delay.
        assertEquals(0, syncs())
        val start = world.nowMillis
        var rounds = 0
        while (rounds < 20 && !(a.matchOf("bob-id").status.let { it is ContactStatus.Connected && it.left } &&
                b.matchOf("alice-id").status.let { it is ContactStatus.Connected && it.left })
        ) {
            world.nowMillis += 30_000
            rounds++
            a.runDailyRound()
            b.runDailyRound()
            // A second round inside the interval spends no token.
            val after = syncs()
            a.runDailyRound()
            b.runDailyRound()
            assertEquals(after, syncs())
        }
        assertTrue(assertIs<ContactStatus.Connected>(a.matchOf("bob-id").status).left)
        assertTrue(assertIs<ContactStatus.Connected>(b.matchOf("alice-id").status).left)
        assertTrue(world.nowMillis - start <= 10 * 60_000, "took ${(world.nowMillis - start) / 1000} s")
        assertEquals(world.nowMillis + 30_000, a.nextRoundAtMillis())
    }

    @Test
    fun test_switching_a_daily_install_to_test_timing_steps_its_introductions() = runBlocking {
        world.testTiming = TestTiming(setOf(alice.e164, bob.e164))
        world.debugBuild = false
        val (a, b) = onboarded()
        a.runDailyRound()
        b.runDailyRound()
        // Created under the daily cadence, so they are not due until the normal first-sync window.
        assertFalse(a.state.value.testTimingActive)
        world.debugBuild = true
        val a2 = alice.client()
        val b2 = bob.client()
        val start = world.nowMillis
        var rounds = 0
        while (rounds < 20 && !(a2.matchOf("bob-id").status.let { it is ContactStatus.Connected && it.left } &&
                b2.matchOf("alice-id").status.let { it is ContactStatus.Connected && it.left })
        ) {
            world.nowMillis += 30_000
            rounds++
            a2.runDailyRound()
            b2.runDailyRound()
        }
        assertTrue(a2.state.value.testTimingActive)
        assertTrue(assertIs<ContactStatus.Connected>(a2.matchOf("bob-id").status).left)
        assertTrue(assertIs<ContactStatus.Connected>(b2.matchOf("alice-id").status).left)
        assertTrue(world.nowMillis - start <= 10 * 60_000, "took ${(world.nowMillis - start) / 1000} s")
    }

    @Test
    fun test_a_restart_without_test_timing_keeps_the_normal_first_sync_delay() = runBlocking {
        world.testTiming = TestTiming(setOf(alice.e164, bob.e164))
        world.debugBuild = true
        val (a, b) = onboarded()
        a.runDailyRound()
        b.runDailyRound()
        // Opt-in under test timing schedules the next round one interval away, not tomorrow.
        assertTrue(a.nextRoundAtMillis()!! - world.nowMillis <= 30_000)
        // The introductions were created under test timing. Reopen as a release build.
        world.debugBuild = false
        val a2 = alice.client()
        val b2 = bob.client()
        world.nowMillis += 60_000
        a2.runDailyRound()
        b2.runDailyRound()
        assertFalse(a2.state.value.testTimingActive)
        assertEquals(0, syncs(), "before the first-sync window")
        world.nowMillis += 16 * 60_000L
        a2.onForeground()
        b2.onForeground()
        assertTrue(syncs() > 0, "after dueAt, foreground L2 drain syncs")
    }

    @Test
    fun test_test_timing_is_ignored_in_a_release_build_and_for_other_numbers() = runBlocking {
        for ((debug, numbers) in listOf(false to setOf("+14155550101", "+14155550102"), true to setOf("+16505550150"))) {
            val w = World().apply { testTiming = TestTiming(numbers); debugBuild = debug }
            val x = w.User("+14155550101", listOf(McdContact("y", listOf("+14155550102"))))
            val y = w.User("+14155550102", listOf(McdContact("x", listOf("+14155550101"))))
            val a = x.client()
            val b = y.client()
            a.optIn()
            b.optIn()
            w.publish()
            a.runDailyRound()
            b.runDailyRound()
            assertFalse(a.state.value.testTimingActive)
            w.nowMillis += 60_000
            a.runDailyRound()
            b.runDailyRound()
            // Still the daily cadence: first sync is not due in the first minute after lookup.
            assertEquals(0, w.rendezvous.requests.count { it.first.endsWith("/v1/sync") })
            val until = a.nextRoundAtMillis()!! - w.nowMillis
            assertTrue(until in 60_000 until Rules.FIRST_DUE_MIN_MS + Rules.FIRST_DUE_SPAN_MS + 1)
        }
    }

    @Test
    fun test_a_lost_response_is_retried_within_the_days_one_step() = runBlocking {
        val (a, b) = onboarded()
        a.runDailyRound()
        b.runDailyRound()
        world.advanceDays(2)
        world.rendezvous.loseNext = 1
        val before = syncs()
        a.runDailyRound()
        // The step sent the lost sync and its one retry, with a fresh token each.
        assertEquals(2, syncs() - before)
        val tokens = world.rendezvous.requests.takeLast(2).map { it.second.getValue("Authorization") }
        assertTrue(tokens[0] != tokens[1])
        a.runDailyRound()
        assertEquals(2, syncs() - before)
    }

    @Test
    fun test_no_deposit_before_the_own_record_is_published() = runBlocking {
        val a = alice.client()
        val b = bob.client()
        a.optIn()
        world.publish() // without Bob
        b.optIn()
        a.runDailyRound()
        assertIs<EnrollmentStatus.Active>(a.state.value.enrollment)
        b.runDailyRound()
        assertIs<EnrollmentStatus.AwaitingDirectory>(b.state.value.enrollment)
        assertEquals(ContactStatus.Checking, b.matchOf("alice-id").status.let { if (it == ContactStatus.OnNodle) ContactStatus.Checking else it })
        world.advanceDays(3)
        b.runDailyRound()
        // No self-check match: no lookups and no sync.
        assertEquals(0, world.rendezvous.requests.count { it.third.contains("idx") && it.first.endsWith("/v1/sync") })
        assertIs<EnrollmentStatus.Paused>(b.state.value.enrollment)
    }

    @Test
    fun test_a_number_enrolled_elsewhere_asks_to_reroot_once_a_day() = runBlocking {
        alice.client().optIn()
        val second = world.User(alice.e164)
        val a2 = second.client()
        a2.optIn()
        assertEquals(listOf(ActionRequired.CONFIRM_REROOT), a2.state.value.attention)
        a2.confirmReroot()
        assertEquals(2, world.enroll.chains.getValue(alice.e164).size)
        assertTrue(a2.state.value.attention.isEmpty())
        assertIs<EnrollmentStatus.AwaitingDirectory>(a2.state.value.enrollment)

        val third = world.User(alice.e164).client()
        third.optIn()
        val e = assertFailsWith<McdClientException> { third.confirmReroot() }
        assertEquals(McdClientException.Reason.RATE_LIMITED, e.reason)
    }

    @Test
    fun test_delete_withdraws_deposits_and_keeps_only_failed_drops() = runBlocking {
        val (a, b) = onboarded()
        a.runDailyRound()
        b.runDailyRound()
        world.advanceDays(2)
        a.runDailyRound() // Alice deposits; Bob has not answered yet
        world.rendezvous.failDrops = 1
        a.deleteMyData()
        assertEquals(EnrollmentStatus.NotOptedIn, a.state.value.enrollment)
        assertTrue(alice.e164 !in world.enroll.chains)
        assertNull(alice.storage.seedBlob.bytes)
        val stored = Persisted.decode(alice.storage.state.bytes!!)
        assertEquals(1, stored.pendingDrops.size)
        assertNull(stored.ownE164)
        assertTrue(stored.introductions.isEmpty())
        // The wallet stays bound to the number: that record is the app's.
        assertTrue("DELETE /v1/verify/phone" !in world.relay.calls)

        world.advanceDays(1)
        a.runDailyRound()
        assertTrue(Persisted.decode(alice.storage.state.bytes!!).pendingDrops.isEmpty())
        assertNull(a.nextRoundAtMillis())
    }

    @Test
    fun test_cancel_and_removal_from_the_book_drop_the_deposit() = runBlocking {
        val (a, b) = onboarded()
        a.runDailyRound()
        b.runDailyRound()
        world.advanceDays(2)
        a.runDailyRound()
        val matchId = a.matchOf("bob-id").matchId
        assertFailsWith<McdClientException> { a.cancelIntroduction("nope") }
        a.cancelIntroduction(matchId)
        assertTrue(world.rendezvous.requests.last().first.endsWith("/v1/drop"))
        world.advanceDays(1)
        val before = syncs()
        a.runDailyRound()
        assertEquals(before, syncs())

        // Bob's side: Alice leaves his book before the introduction completes.
        b.runDailyRound()
        bob.book = emptyList()
        b.onForeground()
        assertTrue(b.state.value.contacts.isEmpty())
    }

    @Test
    fun test_recovery_calls() = runBlocking {
        val a = alice.client()
        a.optIn()
        a.verifyPhoneAgain()
        a.revokeOtherDevices()
        assertTrue("POST /v1/verify/phone/revoke" in world.relay.calls)
        alice.phoneNumber = "+14155550111"
        assertEquals(McdClientException.Reason.NUMBER_CHANGED, assertFailsWith<McdClientException> { a.verifyPhoneAgain() }.reason)
        a.reset()
        assertEquals(EnrollmentStatus.NotOptedIn, a.state.value.enrollment)
        assertNull(alice.storage.seedBlob.bytes)
        a.setStorageProtection(StorageProtection.LOCKED)
        assertEquals(StorageProtection.LOCKED, a.state.value.storageProtection)
    }

    @Test
    fun test_a_value_that_is_not_a_card_is_a_failed_open_and_shown_unavailable() = runBlocking {
        val (a, b) = onboarded()
        a.runDailyRound()
        b.runDailyRound()
        // Bob's side of the pair deposits a value no app would send.
        world.advanceDays(2)
        depositFromBob("not a card".encodeToByteArray())
        a.runDailyRound()
        assertEquals(ContactStatus.Unavailable, a.matchOf("bob-id").status)
        val rec = Persisted.decode(alice.storage.state.bytes!!).introductions.values.single()
        assertEquals(1L, rec.state.failedOpens)
        assertTrue(rec.notACard)
        // The protocol carries on, as on Swift: the next day's step acks.
        world.advanceDays(1)
        val before = syncs()
        a.runDailyRound()
        assertEquals(before + 1, syncs())
        assertEquals(ContactStatus.Unavailable, a.matchOf("bob-id").status)
    }

    @Test
    fun test_a_lapsed_phone_record_asks_to_verify_again_and_keeps_asking() = runBlocking {
        val a = alice.client()
        a.optIn()
        world.relay.verified.clear()
        alice.book = listOf(McdContact("x", listOf("+14155550150")))
        world.advanceDays(1)
        a.runDailyRound()
        assertEquals(listOf(ActionRequired.VERIFY_PHONE_AGAIN), a.state.value.attention)
        assertEquals(listOf(ActionRequired.VERIFY_PHONE_AGAIN), Persisted.decode(alice.storage.state.bytes!!).attention.toList())
        a.verifyPhoneAgain()
        assertTrue(a.state.value.attention.isEmpty())
    }

    @Test
    fun test_no_contacts_snapshot_changes_nothing_and_an_empty_one_removes_everyone() = runBlocking {
        val (a, b) = onboarded()
        a.runDailyRound()
        b.runDailyRound()
        world.advanceDays(2)
        a.runDailyRound()
        // A cold launch before the book is readable: no snapshot, nothing withdrawn.
        alice.book = null
        val before = world.rendezvous.requests.size
        a.onForeground()
        world.advanceDays(1)
        a.runDailyRound()
        assertTrue(world.rendezvous.requests.drop(before).none { it.first.endsWith("/v1/drop") })
        assertIs<ContactStatus.Introducing>(a.matchOf("bob-id").status)
        // An empty book is a real answer: every introduction not yet complete stops and drops.
        alice.book = emptyList()
        a.onForeground()
        assertTrue(a.state.value.contacts.isEmpty())
        world.advanceDays(1)
        a.runDailyRound()
        assertTrue(world.rendezvous.requests.last().first.endsWith("/v1/drop"))
    }

    @Test
    fun test_concurrent_rounds_mint_one_batch_per_issuer_key() = runBlocking {
        val (a, _) = onboarded()
        listOf(launch { a.runDailyRound() }, launch { a.runDailyRound() }, launch { a.onForeground() }).joinAll()
        assertEquals(McdClient.TOKENS_PER_EPOCH, alice.minter.minted)
        assertEquals(1, alice.minter.requests)
        world.advanceDays(1)
        a.runDailyRound()
        assertEquals(McdClient.TOKENS_PER_EPOCH, alice.minter.minted)
    }

    @Test
    fun test_a_damaged_record_requires_a_reset_and_a_locked_one_does_not() = runBlocking {
        alice.client().optIn()
        val damages = listOf<(MemoryStorage) -> Unit>({ it.state.bytes = "{not json".encodeToByteArray() }, { it.sessions.bytes = byteArrayOf(1, 2) })
        for ((i, damage) in damages.withIndex()) {
            val user = world.User("+1415555012$i")
            damage(user.storage)
            val c = user.client() // never throws
            assertEquals(listOf(ActionRequired.RESET_REQUIRED), c.state.value.attention)
            for (call in listOf<suspend () -> Unit>({ c.optIn() }, { c.runDailyRound() }, { c.onForeground() }, { c.deleteMyData() }, { c.verifyPhoneAgain() })) {
                assertEquals(McdClientException.Reason.RESET_REQUIRED, assertFailsWith<McdClientException> { call() }.reason)
            }
            c.reset()
            assertTrue(c.state.value.attention.isEmpty())
            c.optIn()
            assertIs<EnrollmentStatus.AwaitingDirectory>(c.state.value.enrollment)
        }
        // Locked is not damage: the call is refused for now, and no reset is asked for.
        val locked = world.User("+14155550121")
        locked.storage.available = false
        val c = locked.client()
        assertTrue(c.state.value.attention.isEmpty())
        assertEquals(McdClientException.Reason.STORAGE_UNAVAILABLE, assertFailsWith<McdClientException> { c.optIn() }.reason)
        locked.storage.available = true
        c.optIn()
    }

    @Test
    fun test_one_request_mints_the_keys_batch_and_a_failure_is_retried_next_round() = runBlocking {
        val a = alice.client()
        a.optIn()
        world.publish()
        alice.minter.failAfterRequests = 0
        a.runDailyRound()
        assertTrue(alice.heldTokens().isEmpty())
        alice.minter.failAfterRequests = Int.MAX_VALUE
        world.advanceDays(1)
        a.runDailyRound()
        // The failed request and then one request for the whole batch.
        assertEquals(2, alice.minter.requests)
        assertEquals(McdClient.TOKENS_PER_EPOCH, alice.heldTokens().size)
    }

    @Test
    fun test_empty_issuance_stays_retryable_after_reload_under_the_same_key() = runBlocking {
        val a = alice.client()
        a.optIn()
        world.publish()
        alice.minter.emptyIssuesLeft = 1
        a.runDailyRound()
        assertEquals(1, alice.minter.requests)
        assertEquals(0, alice.minter.minted)
        assertTrue(alice.heldTokens().isEmpty())
        assertNull(Persisted.decode(alice.storage.state.bytes!!).tokensMintedForKey)
        // Reload under the same issuer key: empty issuance must not have marked the key minted.
        val reloaded = alice.client()
        reloaded.runDailyRound()
        assertEquals(2, alice.minter.requests)
        assertEquals(McdClient.TOKENS_PER_EPOCH, alice.minter.minted)
        assertEquals(McdClient.TOKENS_PER_EPOCH, alice.heldTokens().size)
        assertEquals(
            alice.minter.currentKey("unused"),
            Persisted.decode(alice.storage.state.bytes!!).tokensMintedForKey,
        )
    }

    @Test
    fun test_a_smaller_allotment_is_honoured_once() = runBlocking {
        val (a, _) = onboarded()
        alice.minter.allotment = 100
        a.runDailyRound()
        assertEquals(2, alice.minter.requests)
        assertEquals(100, alice.heldTokens().size)
        // The key's batch is done: no further request under it.
        world.advanceDays(1)
        a.runDailyRound()
        assertEquals(2, alice.minter.requests)
    }

    @Test
    fun test_a_peer_view_mismatch_at_the_same_epoch_is_counted() = runBlocking {
        val (a, b) = onboarded()
        a.runDailyRound()
        b.runDailyRound()
        world.advanceDays(2)
        depositFromBob(cardValue = CardCodec.encode(bob.card), hash = ByteArray(32) { 0x5a })
        a.runDailyRound()
        assertEquals(1L, Persisted.decode(alice.storage.state.bytes!!).counters.viewMismatches)
    }

    @Test
    fun test_skipped_rounds_and_unknown_state_schedule_a_future_window() = runBlocking {
        val a = alice.client()
        // Opted out: nothing to schedule.
        assertNull(a.nextRoundAtMillis())
        a.optIn()
        // A round that cannot open the store leaves its time behind; the next is still in the future.
        world.advanceDays(3)
        alice.storage.available = false
        a.runDailyRound()
        assertTrue(a.nextRoundAtMillis()!! > world.nowMillis)
        // A cold client on a locked device has read nothing: unknown is not opted out.
        val cold = alice.client()
        assertTrue(cold.nextRoundAtMillis()!! > world.nowMillis)
    }

    @Test
    fun test_a_failed_signal_report_is_retried_at_a_future_random_time() = runBlocking {
        var fail = true
        val reports = mutableListOf<FleetSignals>()
        alice.reporter = FleetSignalReporter { if (fail) throw java.io.IOException("offline") else reports += it }
        val a = alice.client()
        a.optIn()
        Persisted.decode(alice.storage.state.bytes!!).also { it.counters.unresolvable = 2 }.let { alice.storage.state.write(it.encode()) }
        a.runDailyRound()
        world.nowMillis = a.nextSignalReportAtMillis()!!
        assertFailsWith<java.io.IOException> { a.runSignalReport() }
        val retry = Persisted.decode(alice.storage.state.bytes!!).nextReportAtMillis!!
        assertTrue(retry > world.nowMillis)
        fail = false
        world.nowMillis = retry
        a.runSignalReport()
        assertEquals(2, reports.single().unresolvable)
    }

    /** Writes Bob's side of the Alice-Bob pair directly, as any holder of the index could. */
    private fun depositFromBob(cardValue: ByteArray, hash: ByteArray? = null) {
        val bobState = Persisted.decode(bob.storage.state.bytes!!)
        val keys = bob.storage.seed.load()!!.keys(0u)
        val aliceHead = world.enroll.chains.getValue(alice.e164).last().link
        val pair = com.nodle.mcd.l2.Pair.derive(
            keys.discoveryPrivateKey,
            com.nodle.mcd.l2.Party(bob.e164, com.nodle.mcd.l1.Entry(keys.discoveryKey, 0u)),
            com.nodle.mcd.l2.Party(alice.e164, com.nodle.mcd.l1.Entry(aliceHead.discoveryKey, aliceHead.generation)),
        )
        val manifest = com.nodle.mcd.l1.Manifest.verify(bobState.manifest!!.hexToByteArray(), world.config.manifestKeyHex.hexToByteArray())
        val payload = com.nodle.mcd.l2.Payload(
            com.nodle.mcd.l2.Epoch.dayOf(world.nowMillis / 1000), com.nodle.mcd.l2.Payload.FIELD_CONNECTION, false,
            manifest.epoch, hash ?: manifest.bodyHash, cardValue,
        )
        world.rendezvous.now = world.nowMillis / 1000
        world.rendezvous.put(pair.idxHex(), pair.side.wire, com.nodle.mcd.l2.Envelope.seal(pair, payload.encode()).toHexString())
    }

    @Test
    fun test_a_sealed_store_runs_nothing() = runBlocking {
        val a = alice.client()
        a.optIn()
        alice.storage.available = false
        assertEquals(RoundSummary(), a.runDailyRound())
        a.onForeground()
        assertEquals(0, world.rendezvous.requests.size)
    }

    @Test
    fun test_an_oversized_card_fails_at_the_sender() = runBlocking {
        val big = world.User("+14155550103", card = ContactCard("0xabc", mapOf("x:y" to "z".repeat(200))))
        val c = big.client()
        c.optIn()
        world.publish()
        assertEquals(McdClientException.Reason.CARD_TOO_LARGE, assertFailsWith<McdClientException> { c.runDailyRound() }.reason)
    }

    @Test
    fun test_signals_wait_for_their_own_random_time() = runBlocking {
        val reports = mutableListOf<FleetSignals>()
        alice.reporter = FleetSignalReporter { reports += it }
        val a = alice.client()
        a.optIn()
        Persisted.decode(alice.storage.state.bytes!!).also { it.counters.unresolvable = 3 }.let { alice.storage.state.write(it.encode()) }
        world.publish()
        a.runDailyRound()
        a.runSignalReport()
        assertTrue(reports.isEmpty())
        val due = a.nextSignalReportAtMillis()!!
        world.nowMillis = due
        a.runSignalReport()
        assertEquals(3, reports.single().unresolvable)
        assertNull(a.nextSignalReportAtMillis())
        // Without a reporter nothing is ever sent.
        assertNull(bob.client().nextSignalReportAtMillis())
    }

    @Test
    fun test_held_tokens_live_apart_and_spending_rewrites_only_the_state() = runBlocking {
        val (a, b) = onboarded()
        a.runDailyRound()
        b.runDailyRound()
        assertEquals(1, alice.storage.tokenBlob!!.writes)
        assertTrue(Persisted.decode(alice.storage.state.bytes!!).tokens.isEmpty())
        assertEquals(McdClient.TOKENS_PER_EPOCH, alice.heldTokens().size)
        repeat(6) {
            world.advanceDays(1)
            a.runDailyRound()
            b.runDailyRound()
        }
        assertIs<ContactStatus.Connected>(a.matchOf("bob-id").status)
        // Every spend moved the counter only: the batch was written once per mint (the issuer key
        // rotates weekly, so the week brought a second batch), never per spend.
        assertEquals(alice.minter.requests, alice.storage.tokenRecord.writes)
        val held = alice.heldTokens().size
        assertTrue(held < alice.minter.minted)
        assertEquals(held, a.state.value.discovery.tokensRemaining)
        assertEquals(held, alice.client().state.value.discovery.tokensRemaining)
        // No token was ever sent twice.
        val sent = world.rendezvous.requests.filter { it.first.endsWith("/v1/sync") }.map { it.second.getValue("Authorization") }
        assertEquals(sent.size, sent.toSet().size)
    }

    @Test
    fun test_a_record_from_before_0_2_1_moves_its_tokens_out_on_the_next_save() = runBlocking {
        val (a, _) = onboarded()
        a.runDailyRound()
        // As 0.2.0 stored it: the tokens inline, no batch.
        val legacy = Persisted.decode(alice.storage.state.bytes!!).apply {
            tokens = alice.heldTokens().toMutableList()
            tokenBatchId = null
            tokensSpent = 0
        }
        alice.storage.state.bytes = legacy.encode()
        alice.storage.tokenBlob!!.bytes = null
        val c = alice.client()
        assertEquals(McdClient.TOKENS_PER_EPOCH, c.state.value.discovery.tokensRemaining)
        c.onForeground()
        assertTrue(Persisted.decode(alice.storage.state.bytes!!).tokens.isEmpty())
        assertEquals(McdClient.TOKENS_PER_EPOCH, alice.heldTokens().size)
        assertEquals(McdClient.TOKENS_PER_EPOCH, alice.client().state.value.discovery.tokensRemaining)
    }

    @Test
    fun test_a_batch_is_trusted_only_when_the_state_names_it() = runBlocking {
        val (a, _) = onboarded()
        a.runDailyRound()
        val held = alice.heldTokens()
        val s = Persisted.decode(alice.storage.state.bytes!!)
        // A batch the state names as pending was just written: all of it is unspent.
        alice.storage.tokenRecord.bytes = TokenBatch("pending", held.take(10)).encode()
        s.pendingTokenBatch = "pending"
        alice.storage.state.bytes = s.encodeWithoutTokens()
        assertEquals(10, alice.client().state.value.discovery.tokensRemaining)
        // A batch the state does not name (left behind by a reset, say) gives nothing.
        val fresh = Persisted.decode(alice.storage.state.bytes!!).apply { tokenBatchId = "other"; pendingTokenBatch = null; tokensSpent = 0 }
        alice.storage.state.bytes = fresh.encodeWithoutTokens()
        assertEquals(0, alice.client().state.value.discovery.tokensRemaining)
        // A named batch that is missing gives no tokens rather than a guess.
        fresh.tokenBatchId = "pending"
        alice.storage.state.bytes = fresh.encodeWithoutTokens()
        alice.storage.tokenRecord.bytes = null
        assertEquals(0, alice.client().state.value.discovery.tokensRemaining)
    }

    @Test
    fun test_a_crash_after_the_first_batch_lands_keeps_it_and_mints_no_more() = runBlocking {
        val (a, _) = onboarded()
        // The first mint's batch is stored, then the process dies before the state names it.
        alice.storage.tokenRecord.afterWrite = {
            alice.storage.state.crashOnWrite = alice.storage.state.writes + 1
            alice.storage.tokenRecord.afterWrite = null
        }
        assertTrue(runCatching { a.runDailyRound() }.isFailure)
        alice.storage.state.crashOnWrite = 0
        val restarted = alice.client()
        assertEquals(McdClient.TOKENS_PER_EPOCH, restarted.state.value.discovery.tokensRemaining)
        restarted.runDailyRound()
        // The issuer already spent the allotment on that batch: it is not asked again.
        assertEquals(1, alice.minter.requests)
        assertEquals(McdClient.TOKENS_PER_EPOCH, alice.heldTokens().size)
    }

    @Test
    fun test_a_crash_before_the_first_batch_lands_keeps_the_tokens_inline() = runBlocking {
        val (a, _) = onboarded()
        alice.storage.tokenRecord.writes = 0
        alice.storage.tokenRecord.crashOnWrite = 1
        assertTrue(runCatching { a.runDailyRound() }.isFailure)
        alice.storage.tokenRecord.crashOnWrite = 0
        assertNull(alice.storage.tokenRecord.bytes)
        val restarted = alice.client()
        assertEquals(McdClient.TOKENS_PER_EPOCH, restarted.state.value.discovery.tokensRemaining)
        restarted.runDailyRound()
        assertEquals(1, alice.minter.requests)
        // The next save moved them into a batch the state names.
        assertTrue(Persisted.decode(alice.storage.state.bytes!!).tokens.isEmpty())
        assertEquals(McdClient.TOKENS_PER_EPOCH, alice.heldTokens().size)
    }

    @Test
    fun test_a_reset_ignores_a_batch_it_could_not_delete() = runBlocking {
        val (a, _) = onboarded()
        a.runDailyRound()
        val leftover = alice.storage.tokenRecord.bytes
        a.reset()
        alice.storage.tokenRecord.bytes = leftover
        assertEquals(0, alice.client().state.value.discovery.tokensRemaining)
    }

    @Test
    fun test_a_crash_before_the_state_save_reuses_no_token() = runBlocking {
        val (a, b) = onboarded()
        a.runDailyRound()
        b.runDailyRound()
        world.advanceDays(2)
        // The process dies at the next state write: the first spend, before its sync is sent.
        alice.storage.state.writes = 0
        alice.storage.state.crashOnWrite = 1
        runCatching { a.runDailyRound() }
        alice.storage.state.crashOnWrite = 0
        val afterCrash = alice.client()
        afterCrash.runDailyRound()
        val sent = world.rendezvous.requests.filter { it.first.endsWith("/v1/sync") }.map { it.second.getValue("Authorization") }
        assertEquals(sent.size, sent.toSet().size)
    }

    @Test
    fun test_a_storage_without_a_token_record_keeps_them_in_the_state() = runBlocking {
        val carol = world.User("+14155550103", splitTokens = false)
        val c = carol.client()
        c.optIn()
        world.publish()
        c.runDailyRound()
        assertEquals(McdClient.TOKENS_PER_EPOCH, Persisted.decode(carol.storage.state.bytes!!).tokens.size)
        assertEquals(McdClient.TOKENS_PER_EPOCH, carol.client().state.value.discovery.tokensRemaining)
    }

    @Test
    fun test_card_codec_reads_the_paths_l2_card() {
        val bytes = CardCodec.encode(ContactCard("0x1234"))
        assertEquals("""{"wallet":"0x1234"}""", bytes.decodeToString())
        assertEquals(ContactCard("0x1", mapOf("a:b" to "c")), CardCodec.decode("""{"wallet":"0x1","aboutMe":"hi","ext":{"a:b":"c"}}""".encodeToByteArray()))
        assertNull(CardCodec.decode("""{"aboutMe":"no wallet"}""".encodeToByteArray()))
        assertNull(CardCodec.decode(byteArrayOf(1, 2, 3)))
        assertEquals("ContactCard(..)", ContactCard("0x1").toString())
    }

    @Test
    fun test_a_new_introduction_is_not_stepped_in_the_lookup_session() = runBlocking {
        val (a, b) = onboarded()
        val before = syncs()
        a.runDailyRound()
        b.runDailyRound()
        assertEquals(before, syncs())
    }

    @Test
    fun test_foreground_l2_drain_steps_after_first_sync_is_due() = runBlocking {
        val (a, b) = onboarded()
        a.runDailyRound()
        b.runDailyRound()
        assertEquals(0, syncs())
        world.nowMillis += 16 * 60_000
        a.onForeground()
        b.onForeground()
        assertTrue(syncs() > 0)
    }

    @Test
    fun test_an_introduction_steps_at_most_once_per_utc_day() = runBlocking {
        val (a, b) = onboarded()
        a.runDailyRound()
        b.runDailyRound()
        world.nowMillis += 16 * 60_000
        a.onForeground()
        b.onForeground()
        val afterFirst = syncs()
        assertTrue(afterFirst > 0)
        a.onForeground()
        b.onForeground()
        assertEquals(afterFirst, syncs())
    }

    @Test
    fun test_production_config_is_https_and_a_bad_one_is_refused() {
        assertTrue(McdConfig.PRODUCTION.rendezvousUrl.startsWith("https://"))
        assertFailsWith<IllegalArgumentException> {
            McdConfig("http://x", "d", "u", 1, "https://a", "00".repeat(32), "https://r", "i", "o")
        }
    }
}
