package com.nodle.mcd.staging

import com.nodle.mcd.keys.DeviceSeed
import com.nodle.mcd.l1.Entry
import com.nodle.mcd.l2.Envelope
import com.nodle.mcd.l2.Introduction
import com.nodle.mcd.l2.IntroductionState
import com.nodle.mcd.l2.OwnView
import com.nodle.mcd.l2.Pair
import com.nodle.mcd.l2.Party
import com.nodle.mcd.l2.RendezvousClient
import com.nodle.mcd.l2.SyncReport.Outcome
import com.nodle.mcd.l2.SyncResponse
import com.nodle.mcd.l2.UncheckedOwnView
import java.security.SecureRandom
import java.util.Base64

class Result(val check: String, val pass: Boolean, val detail: String)

/**
 * The scripted L2 checks that need no phone, against one rendezvous.
 * Every pair is fresh: two throwaway device seeds with fictional numbers (+1 415 555 01xx, +44 7700
 * 900xxx), so nothing here ever names a real person, and each check drops what it deposited.
 */
class Checks(private val cfg: Config, private val wire: RecordingTransport, private val tokens: TokenPool) {
    private val rdv = RendezvousClient(cfg.rendezvousUrl, wire, tokens)
    private val random = SecureRandom()
    private val day = 86_400L
    private val json = "application/json"

    /** Both halves of one pair, as the two clients derive it. */
    private class Both(val a: Pair, val b: Pair)

    private var n = 0

    private fun freshPair(): Both {
        n += 1
        val x = DeviceSeed.generate().keys(0u)
        val y = DeviceSeed.generate().keys(0u)
        val xp = Party("+141555501%02d".format(n % 100), Entry(x.discoveryKey, 0u))
        val yp = Party("+447700900%03d".format(n % 1000), Entry(y.discoveryKey, 0u))
        return Both(Pair.derive(x.discoveryPrivateKey, xp, yp), Pair.derive(y.discoveryPrivateKey, yp, xp))
    }

    private fun material() = ByteArray(32).also(random::nextBytes)

    /** These throwaway pairs have no directory behind them, so no self-record check can vouch for a view. */
    @OptIn(UncheckedOwnView::class)
    private fun view(value: ByteArray = material()): OwnView = OwnView.unchecked(value, 1u, ByteArray(32) { 1 })

    private fun randomEnvelope() = ByteArray(Envelope.LEN).also(random::nextBytes)

    /** Sends a `sync` body with [authorization] as given, reading the refusal's body. */
    private fun rawSync(body: ByteArray, authorization: String?): Sent {
        val h = mutableMapOf("Content-Type" to json, "Accept" to json)
        if (authorization != null) h["Authorization"] = authorization
        return wire.postReadingRefusals("${cfg.rendezvousUrl.trimEnd('/')}/v1/sync", h, body)
    }

    private fun b64url(b: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(b)

    /** The status, and the body only when it is one of the rendezvous's fixed refusal strings. */
    private fun reason(s: Sent) = "${s.status}${s.responseText?.takeIf { it in REFUSALS }?.let { " \"$it\"" } ?: ""}"

    private companion object {
        /** Every non-200 body the rendezvous's `v1` sends (whisper-connect `rendezvous/openapi.yaml`). */
        val REFUSALS = setOf(
            "token required", "token invalid", "token spent", "rate", "unavailable",
            "bad body", "bad envelope", "bad idx", "bad side", "bad count", "bad size",
        )
    }

    /** Check 6: the clients' spelling, and the RFC 9577 variants the rendezvous also takes. */
    fun spelling(): Result {
        val p = freshPair()
        rdv.sync(p.a, randomEnvelope())
        val lib = wire.syncs().last()
        val auth = lib.authorization.orEmpty()
        val shape = Regex("^PrivateToken token=[A-Za-z0-9_-]+$").matches(auth) &&
            Base64.getUrlDecoder().decode(auth.substringAfter("token=")).size == 354
        val quoted = rawSync(lib.body, "PrivateToken token=\"${b64url(tokens.next())}\"")
        val lower = rawSync(lib.body, "privatetoken token=${b64url(tokens.next())}")
        val none = rawSync(lib.body, null)
        val bearer = rawSync(lib.body, "Bearer ${b64url(tokens.next())}")
        rdv.drop(p.a)
        val ok = shape && lib.status == 200 && quoted.status == 200 && lower.status == 200 &&
            none.status == 401 && none.responseText == "token required" && bearer.status == 401 && bearer.responseText == "token required"
        return Result(
            "6 spelling",
            ok,
            "Kotlin client sends `PrivateToken token=<base64url, unpadded, unquoted>` (354-octet token): ${if (shape) "yes" else "NO"}, " +
                "answered ${reason(lib)}. Quoted value ${reason(quoted)}, lower-case scheme ${reason(lower)}. " +
                "No header ${reason(none)}, `Bearer` scheme ${reason(bearer)}. The Swift client builds the same header " +
                "(`clients/swift/Sources/MCD/Net/RendezvousClient.swift`, unpadded base64url); its wire form is confirmed by the phone run.",
        )
    }

    /** Check 2, replay half: a token that already redeemed, presented again on another pair's body. */
    fun replay(): Result {
        val spent = wire.syncs().first { it.status == 200 && it.authorization?.startsWith("PrivateToken token=") == true }
        val other = freshPair()
        rdv.sync(other.a, randomEnvelope())
        val otherBody = wire.syncs().last().body
        val again = rawSync(otherBody, spent.authorization)
        val sameBody = rawSync(spent.body, spent.authorization)
        rdv.drop(other.a)
        val ok = again.status == 401 && again.responseText == "token spent" && sameBody.status == 401 && sameBody.responseText == "token spent"
        return Result(
            "2 replay",
            ok,
            "A redeemed token re-sent on another `idx`: ${reason(again)}. Re-sent on its own request: ${reason(sameBody)}.",
        )
    }

    /** Check 3: the response to a `sync` is lost after the request went out in full. */
    fun lostResponse(): Result {
        val p = freshPair()
        val x = Introduction(p.a, IntroductionState(notBeforeDay = 0u), rdv) {}
        val before = wire.syncs().size
        wire.cutNextSync = true
        val report = x.step(System.currentTimeMillis() / 1000, view())
        val attempts = wire.syncs().drop(before)
        val cut = attempts.firstOrNull()
        val retry = attempts.getOrNull(1)
        val fresh = cut != null && retry != null && cut.authorization != retry.authorization && cut.envelopeHex != retry.envelopeHex
        // The peer reads first, before anything else touches X's side: it must get exactly the retry's envelope.
        val y = Introduction(p.b, IntroductionState(notBeforeDay = 0u), rdv) {}
        val peer = y.step(System.currentTimeMillis() / 1000, view())
        val read = wire.syncs().last().responseEnvelopes
        val gotRetry = retry?.envelopeHex != null && read == listOf(retry.envelopeHex)
        val opened = y.state.peerValue != null
        // Did the cut request redeem? Presenting its token again tells: spent means it reached the store.
        val probe = cut?.let { rawSync(it.body, it.authorization) }
        val committed = when {
            probe?.status == 401 && probe.responseText == "token spent" -> "the cut request had redeemed its token (server processed it)"
            probe?.status == 200 -> "the cut request never reached the service (its token was still unspent)"
            else -> "the cut token's state is unknown (${probe?.let(::reason)})"
        }
        x.remove()
        y.remove()
        val ok = report.outcome == Outcome.SYNCED && report.syncs == 2 && cut?.status == null && retry?.status == 200 && fresh &&
            gotRetry && opened && peer.failedOpens == 0
        return Result(
            "3 lost response",
            ok,
            "Connection closed right after the request was written. The client retried at once: ${report.syncs} `sync`s, " +
                "retry answered ${retry?.let(::reason)}, fresh token and envelope: ${if (fresh) "yes" else "NO"}. " +
                "The peer's next `sync` read exactly the retry's envelope: ${if (gotRetry) "yes" else "NO"}, and opened it: ${if (opened) "yes" else "NO"}. " +
                "Then the cut token re-sent: $committed.",
        )
    }

    /**
     * Check 1 between two scripted clients: match then leave, one by each branch. Days are the
     * clients' own clocks stepped forward a day at a time; the rendezvous never sees them (they are
     * inside the sealed payload), so the run takes minutes instead of four days.
     */
    fun introduction(): Result {
        val p = freshPair()
        val now = System.currentTimeMillis() / 1000
        val a = Introduction(p.a, IntroductionState(notBeforeDay = 0u), rdv) {}
        val b = Introduction(p.b, IntroductionState(notBeforeDay = 0u), rdv) {}
        val ma = material()
        val mb = material()
        val va = view(ma)
        val vb = view(mb)
        val log = mutableListOf<String>()
        var d = 0L
        while (d < 6 && (a.state.status == IntroductionState.Status.ACTIVE || b.state.status == IntroductionState.Status.ACTIVE)) {
            log += "d$d A ${a.step(now + d * day, va).outcome}"
            log += "d$d B ${b.step(now + d * day + 3600, vb).outcome}"
            d += 1
        }
        val outcomes = log.map { it.substringAfterLast(' ') }
        val branches = outcomes.count { it == Outcome.LEFT_ON_FIRST_ACK.name } == 1 && outcomes.count { it == Outcome.LEFT_AFTER_PEER_LEFT.name } == 1
        val both = a.state.peerValue?.contentEquals(mb) == true && b.state.peerValue?.contentEquals(ma) == true
        // The store holds nothing. Reading a side means writing the other, so: the second leaver's last
        // `sync` read the first leaver's side empty (that is what LEFT_AFTER_PEER_LEFT means), and nothing
        // wrote it since. One probe on that side now reads the second leaver's side as its drop left it.
        val emptySecond = probeAfterBothLeft(p, log)
        val ok = branches && both && emptySecond == true &&
            a.state.status == IntroductionState.Status.LEFT && b.state.status == IntroductionState.Status.LEFT
        return Result(
            "1 introduce and leave",
            ok,
            "Steps: ${log.joinToString(", ") { it.replace("LEFT_ON_FIRST_ACK", "**left on first ack**").replace("LEFT_AFTER_PEER_LEFT", "**left after peer left**") }}. " +
                "Each opened the other's connection material: ${if (both) "yes" else "NO"}. " +
                "The second leaver's last `sync` read the first's side empty; afterwards one probe on the first leaver's side read the " +
                "second's side empty: ${emptySecond ?: "lost"} (probe dropped).",
        )
    }

    /**
     * Check 4: the deposit store loses every `v1` record mid-introduction, through [flush] (a command
     * the operator supplies, run once). Two pairs straddle it, one at each point the simulation measured:
     *
     * - **M**, flushed before either side stored an `ack`: the pair re-asserts and still leaves by both
     *   branches, at the cost of a day.
     * - **L**, flushed after its leaver stored its `ack`: the leaver still leaves on first sighting of
     *   the peer's `ack`, but the peer never sees the leaver's `ack` and keeps re-asserting
     *   (architecture 5.2's liveness cost: stranded, until the 90-day cap), holding the material it
     *   opened. The driver watches it for three more days, then removes it.
     */
    fun flush(flush: () -> Unit): Result {
        val now = System.currentTimeMillis() / 1000
        fun intro(pair: Pair) = Introduction(pair, IntroductionState(notBeforeDay = 0u), rdv) {}
        val m = freshPair()
        val l = freshPair()
        val (ma, mb, la, lb) = listOf(intro(m.a), intro(m.b), intro(l.a), intro(l.b))
        val vma = view()
        val vmb = view()
        val vla = view()
        val vlb = view()
        val logM = mutableListOf<String>()
        val logL = mutableListOf<String>()
        fun step(log: MutableList<String>, who: String, i: Introduction, v: OwnView, d: Long): SyncReportView {
            val r = i.step(now + d * day + if (who == "B") 3600 else 0, v)
            val read = wire.syncs().lastOrNull()?.responseEnvelopes?.size
            log += "d$d $who ${r.outcome}"
            return SyncReportView(r.outcome, read)
        }
        try {
            // Before the flush. M: day 0 only, so B has opened A but no ack is stored yet.
            step(logM, "A", ma, vma, 0)
            step(logM, "B", mb, vmb, 0)
            // L: days 0 and 1, so B's day-1 envelope carrying its ack is stored.
            for (d in 0L..1L) {
                step(logL, "A", la, vla, d)
                step(logL, "B", lb, vlb, d)
            }
            val bAckStored = lb.state.ownAckStored
            flush()
            logM += "FLUSH"
            logL += "FLUSH"

            // M after the flush: A's first read must be empty (B's day-0 envelope gone), then both leave.
            var firstReadM: Int? = null
            var d = 1L
            while (d < 8 && (ma.state.status == IntroductionState.Status.ACTIVE || mb.state.status == IntroductionState.Status.ACTIVE)) {
                val r = step(logM, "A", ma, vma, d)
                if (firstReadM == null) firstReadM = r.read
                step(logM, "B", mb, vmb, d)
                d += 1
            }
            val mBranches = logM.count { it.endsWith(Outcome.LEFT_ON_FIRST_ACK.name) } == 1 &&
                logM.count { it.endsWith(Outcome.LEFT_AFTER_PEER_LEFT.name) } == 1
            val mEmpty = probeAfterBothLeft(m, logM)

            // L after the flush: A reads empty (B's ack gone), B leaves on A's ack, A keeps re-asserting.
            val firstReadL = step(logL, "A", la, vla, 2).read
            val bLeft = step(logL, "B", lb, vlb, 2).outcome == Outcome.LEFT_ON_FIRST_ACK
            val stranded = (3L..5L).all { day ->
                val r = step(logL, "A", la, vla, day)
                r.outcome == Outcome.SYNCED && r.read == 0
            }
            val holds = la.state.peerValue != null && !la.state.seenPeerAck && la.state.status == IntroductionState.Status.ACTIVE
            la.remove()
            logL += "A removed"
            // Both sides are now dropped: a probe on B's side reads A's side empty.
            val lEmpty = (rdv.sync(l.b, randomEnvelope()) as? SyncResponse.Envelopes)?.envelopes?.isEmpty()
            rdv.drop(l.b)

            val ok = firstReadM == 0 && mBranches && mEmpty == true &&
                bAckStored && firstReadL == 0 && bLeft && stranded && holds && lEmpty == true
            fun fmt(log: List<String>) = log.joinToString(", ") {
                it.replace("LEFT_ON_FIRST_ACK", "**left on first ack**").replace("LEFT_AFTER_PEER_LEFT", "**left after peer left**")
            }
            return Result(
                "4 flush mid-introduction",
                ok,
                "Every `v1` deposit record was removed between the steps marked FLUSH. " +
                    "Pair M (flushed before any ack was stored): ${fmt(logM)}. A's first read after the flush held ${firstReadM ?: "?"} envelopes; " +
                    "both branches taken: ${if (mBranches) "yes" else "NO"}; store empty after: ${mEmpty ?: "lost"}. " +
                    "Pair L (flushed after B stored its ack: ${if (bAckStored) "yes" else "NO"}): ${fmt(logL)}. A's first read after the flush held " +
                    "${firstReadL ?: "?"} envelopes; B left on first ack: ${if (bLeft) "yes" else "NO"}; A then re-asserted alone for three days, " +
                    "reading an empty peer side each time: ${if (stranded) "yes" else "NO"}, still holding B's opened material without ever seeing B's ack: " +
                    "${if (holds) "yes" else "NO"}. A was then removed by the driver; store empty after: ${lEmpty ?: "lost"}.",
            )
        } finally {
            // Whatever failed, nothing stays in shared staging: drop every side, each on its own. A
            // side already dropped answers 204 again.
            listOf(m.a, m.b, l.a, l.b).forEach { runCatching { rdv.drop(it) } }
        }
    }

    /** Check 4 with the operator's flush command (`MCD_FLUSH_CMD`), run once through `sh -c`. */
    fun flushCheck(): Result = flush {
        val p = ProcessBuilder("sh", "-c", cfg.flushCommand!!).redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.DISCARD).start()
        check(p.waitFor() == 0) { "flush command failed" }
    }

    private class SyncReportView(val outcome: Outcome, val read: Int?)

    /** The probe of check 1: the second leaver's last read covered the first leaver's side; probe the other. */
    private fun probeAfterBothLeft(p: Both, log: List<String>): Boolean? {
        val probeSide = if (log.any { it.endsWith(" A ${Outcome.LEFT_ON_FIRST_ACK}") }) p.a else p.b
        val empty = (rdv.sync(probeSide, randomEnvelope()) as? SyncResponse.Envelopes)?.envelopes?.isEmpty()
        rdv.drop(probeSide)
        return empty
    }

    /** Check 2, the rest, over everything the driver sent. */
    fun freshAndDrop(): Result {
        val paid = wire.syncs().filter { it.authorization != null }
        val ok200 = wire.syncs().filter { it.status == 200 }
        val distinct = ok200.mapNotNull { it.authorization }.toSet().size == ok200.size
        val drops = wire.drops()
        val dropsBare = drops.all { it.authorization == null }
        val dropsOk = drops.all { it.status == 204 || it.status == 200 }
        return Result(
            "2 fresh token, drop bare",
            distinct && dropsBare && dropsOk && drops.isNotEmpty(),
            "${ok200.size} `sync`s answered 200, each with a token no other accepted `sync` used: ${if (distinct) "yes" else "NO"} " +
                "(${paid.size} carried a token in all, refusals included). ${drops.size} `drop`s, none with an `Authorization` header: " +
                "${if (dropsBare) "yes" else "NO"}, all answered 204: ${if (dropsOk) "yes" else "NO"}.",
        )
    }
}
