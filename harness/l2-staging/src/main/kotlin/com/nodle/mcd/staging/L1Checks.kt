package com.nodle.mcd.staging

import com.nodle.mcd.http.HttpException
import com.nodle.mcd.keys.DeviceSeed
import com.nodle.mcd.keys.SeedKeys
import com.nodle.mcd.l1.BucketArtifactSource
import com.nodle.mcd.l1.Directory
import com.nodle.mcd.l1.DirectoryClient
import com.nodle.mcd.l1.EnrollRecord
import com.nodle.mcd.l1.Enrollment
import com.nodle.mcd.l1.EnrollmentClient
import com.nodle.mcd.l1.Entry
import com.nodle.mcd.l1.Evaluation
import com.nodle.mcd.l1.OprfKey
import com.nodle.mcd.l1.OprfOutput
import com.nodle.mcd.l1.QuotaState
import com.nodle.mcd.l1.SelfCheck
import com.nodle.mcd.harness.wallet.asSigner
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import java.util.Base64

/**
 * The L1 checks against a deployed stack: the builder, the directory and
 * trust-relay's L1 configuration, through `clients/kotlin`. The own number is the Firebase test
 * number; contacts are fictional (+1 415 555 01xx). Spends the test number's whole `mcd:oprf` quota
 * for the UTC day, so run it once a day.
 */
class L1Checks(private val cfg: Config, private val wire: RecordingTransport, private val account: VerifiedWallet) {
    private val json = Json { ignoreUnknownKeys = true }
    private val own = cfg.testPhone
    private val contacts = List(12) { "+1415555%04d".format(100 + it) }

    /** Every secret this run handled, for check 5. In memory only. */
    val secrets = mutableListOf<Telemetry.Needle>()

    private val directoryBearer: String =
        runBlocking { account.relay.session(account.wallet.asSigner(), DIRECTORY_AUDIENCE) }.accessToken.also { secrets += Telemetry.textNeedle("bearer", it) }
    private val client = DirectoryClient(
        cfg.manifestKeyHex.hexToByteArray(),
        BucketArtifactSource(cfg.artifactsUrl, wire),
        wire,
        { directoryBearer },
    )

    private var first: Directory? = null
    private var second: Directory? = null
    private var ownOutput: OprfOutput? = null
    private var quota: QuotaState? = null
    private var label: ByteArray? = null
    private var rerooted: SeedKeys? = null
    private var rerootGeneration: UInt? = null
    private val notes = mutableListOf<String>()

    /** The directory's host, from the manifest's `api_endpoint`, to pick its spans out of the project's. */
    val directoryHost: String get() = first?.manifest?.apiEndpoint?.let { java.net.URI(it).host } ?: cfg.directoryService

    private fun now() = System.currentTimeMillis() / 1000

    private fun build() {
        val p = ProcessBuilder("sh", "-c", cfg.buildCommand).redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.DISCARD).start()
        check(p.waitFor() == 0) { "builder run failed" }
    }

    /** The evaluate requests sent since [from]: element count, status, and the `remaining` stated. */
    private class Call(val elements: Int, val status: Int?, val remaining: Long?)

    private fun evaluateCalls(from: Int): List<Call> = wire.sent.drop(from).filter { it.path == "/v1/evaluate" }.map { s ->
        val req = runCatching { json.parseToJsonElement(s.body.decodeToString()).jsonObject }.getOrNull()
        val resp = runCatching { json.parseToJsonElement(s.responseBody!!.decodeToString()).jsonObject }.getOrNull()
        Call(req?.get("blindedElements")?.jsonArray?.size ?: 0, s.status, resp?.get("remaining")?.jsonPrimitive?.longOrNull)
    }

    private fun keep(e: Evaluation) {
        quota = e.quota
        e.outputs.values.forEach { secrets += Telemetry.needle("oprf output", it.toByteArray()) }
    }

    /** Check 1, first half: a fresh publication, verified against the pinned key. */
    fun publish(): Result {
        build()
        val d = client.refresh(null)
        first = d
        return Result(
            "1a builder publish",
            true,
            "A builder run published epoch ${d.manifest.epoch} (key epoch ${d.manifest.keyEpoch}): manifest verified against the pinned " +
                "staging key, ${d.manifest.filter.partitionCount} filter and ${d.manifest.keyTable.partitionCount} key-table partitions verified " +
                "against it.",
        )
    }

    /** Check 2: the pairwise token, own number first, then a batch, every proof verified. */
    fun ownFirst(): Result {
        val m = first!!.manifest
        val claims = jwtClaims(directoryBearer)
        val from = wire.sent.size
        val ev = client.evaluate(listOf(own) + contacts.take(2), m, now())
        keep(ev)
        ownOutput = ev.outputs[own]
        val calls = evaluateCalls(from)
        val ok = claims.first == DIRECTORY_AUDIENCE && claims.second && ev.outputs.size == 3 && calls.all { it.status == 200 }
        return Result(
            "2 own number first",
            ok,
            "trust-relay minted a pairwise token for the phone-verified account: `aud` ${claims.first}, `mcd:oprf` in scope: " +
                "${if (claims.second) "yes" else "NO"}. Evaluated the own number first, then 2 contacts, in ${calls.size} request(s) of " +
                "${calls.joinToString("+") { it.elements.toString() }} element(s). Every batch's DLEQ proof verified against the manifest's " +
                "`oprf_public_key` before any output was used (the client refuses otherwise): ${ev.outputs.size} outputs.",
        )
    }

    /** Check 4: root, rotation and re-root, each link checked locally before it is sent. */
    fun enroll(): Result {
        val m = first!!.manifest
        val ev = client.evaluate(listOf(own), m, now(), quota, OprfKey.LOG)
        keep(ev)
        val l = Enrollment.label(ev.outputs[own] ?: error("no quota left for the label"))
        label = l
        secrets += Telemetry.needle("label", l)
        val enroll = EnrollmentClient(m.apiEndpoint, wire)
        val seed = DeviceSeed.generate()
        val k0 = seed.keys(0u)
        val k1 = seed.keys(1u)
        val k2 = DeviceSeed.generate().keys(0u)
        listOf(k0, k1, k2).forEach {
            secrets += Telemetry.needle("discovery key", it.discoveryKey)
            secrets += Telemetry.needle("enroll key", it.enrollKey)
        }
        val root: EnrollRecord? = try {
            enroll.root(own, l, k0, grant(k0, "root"))
        } catch (e: HttpException) {
            // One chain per number: a number rooted by an earlier run cannot root again.
            notes += "root refused with ${e.status} ${e.code}: the test number was rooted by an earlier run"
            null
        }
        val rotated = root?.let { enroll.rotate(own, l, it, k0, k1) }
        val rerootGrant = grant(k2, "reroot")
        val head = enroll.head(rerootGrant)
        val rr = enroll.reroot(own, l, head, k2, rerootGrant)
        rerooted = k2
        rerootGeneration = rr.link.generation
        val ok = root != null && root.link.generation == 0u && rotated?.link?.generation == 1u &&
            head.generation == 2u && rr.link.generation == 2u
        return Result(
            "4a root, rotate, re-root",
            ok,
            "`k_log` label evaluated (proof verified against `log_public_key`). " +
                (root?.let { "Root at generation ${it.link.generation} with a real root grant; " } ?: "Root NOT exercised (${notes.last()}); ") +
                (rotated?.let { "rotation to generation ${it.link.generation}, signed by the root's key; " } ?: "") +
                "then, as a device that lost its seed, a re-root grant for a new seed's keys, `POST /v1/enroll/head` answered generation " +
                "${head.generation}, and the re-root enrolled generation ${rr.link.generation}. Each grant took a fresh Firebase ID token.",
        )
    }

    /** A grant from a fresh Firebase ID token: for [keys] (`root`, `reroot`), or none (`delete`). */
    private fun grant(keys: SeedKeys?, kind: String): String {
        val bearer = account.bearer
        val g = account.relay.enrollmentGrant(bearer, firebaseIdToken(wire, cfg), account.relay.phoneChallenge(bearer), keys?.grantCommitment(), kind)
        secrets += Telemetry.textNeedle("grant", g)
        return g
    }

    /** Check 3: up to the tier's daily limit, a `429` with `remaining`, one smaller retry, then nothing until tomorrow. */
    fun quotaLimit(): Result {
        val m = first!!.manifest
        val from = wire.sent.size
        // No saved quota on purpose: knowing the count, the client would send only what is left and never
        // be refused. Asking for all ten makes the server state a smaller `remaining`, which the client
        // must retry at exactly once.
        val ev = client.evaluate(contacts.drop(2), m, now(), null)
        keep(ev)
        // Past the limit: a client with no stated count asks once more and must be refused with remaining 0.
        val after = client.evaluate(contacts.takeLast(1), m, now(), null)
        val calls = evaluateCalls(from)
        val spentToday = wire.sent.filter { it.path == "/v1/evaluate" && it.status == 200 }.sumOf { s ->
            runCatching { json.parseToJsonElement(s.body.decodeToString()).jsonObject["blindedElements"]!!.jsonArray.size }.getOrDefault(0)
        }
        val refusal = calls.firstOrNull { it.status == 429 }
        val retry = refusal?.let { r -> calls.getOrNull(calls.indexOf(r) + 1) }
        val last = calls.last()
        val ok = refusal != null && (refusal.remaining ?: -1) in 1 until refusal.elements && retry?.elements?.toLong() == refusal.remaining &&
            retry?.status == 200 && ev.quota.remaining == 0L && last.status == 429 && last.remaining == 0L &&
            after.outputs.isEmpty() && after.quota.remaining == 0L && spentToday.toLong() == cfg.tierLimit
        return Result(
            "3 tier limit",
            ok,
            "Requests: ${calls.joinToString(", ") { "${it.elements} → ${it.status}${it.remaining?.let { r -> " remaining $r" } ?: ""}" }}. " +
                "The client retried once at the stated count, then stopped with `remaining` 0; a later ask was refused `429` with `remaining` 0 " +
                "and the client keeps it until the next UTC day. Elements evaluated today, label included: $spentToday, " +
                "${if (spentToday.toLong() == cfg.tierLimit) "exactly" else "NOT"} the unattested tier's ${cfg.tierLimit} a day.",
        )
    }

    /** Check 1, second half, and check 4's last step: the next build chains, and the re-rooted key resolves. */
    fun chainAndResolve(): List<Result> {
        build()
        val prev = first!!.manifest
        val d = client.refresh(prev)
        second = d
        val direct = d.manifest.epoch == prev.epoch + 1uL
        val check = ownOutput?.let {
            if (d.manifest.keyEpoch == prev.keyEpoch) d.checkSelf(it, Entry(rerooted!!.discoveryKey, rerootGeneration!!)) else null
        }
        val resolves = check == SelfCheck.MATCH
        return listOf(
            Result(
                "1b second build chains",
                direct,
                "A second builder run published epoch ${d.manifest.epoch}. The client, holding epoch ${prev.epoch}, verified it " +
                    (if (direct) "as a direct successor: its `prev` chains to the held manifest." else "as a resync after a gap, not a direct successor."),
            ),
            Result(
                "4b enrolled key resolves",
                resolves,
                "The self-record check of the own number in epoch ${d.manifest.epoch}'s key table, against the re-rooted key at " +
                    "generation $rerootGeneration: ${check ?: "not possible (the key epoch changed between builds)"}.",
            ),
        )
    }

    /**
     * Check 4, the user leaving: a `delete` grant, `POST /v1/enroll/delete` answering `204`, then a
     * third build that leaves the number out. It also frees the number for the next run's root.
     */
    fun delete(): Result {
        val prev = second!!.manifest
        val g = grant(null, "delete")
        val r = wire.postReadingRefusals(
            "${prev.apiEndpoint.trimEnd('/')}/v1/enroll/delete",
            mapOf("Content-Type" to "application/json", "Accept" to "application/json"),
            """{"grant":"$g"}""".encodeToByteArray(),
        )
        // The grant is single-use: presenting it again must be refused.
        val again = wire.postReadingRefusals(
            "${prev.apiEndpoint.trimEnd('/')}/v1/enroll/delete",
            mapOf("Content-Type" to "application/json", "Accept" to "application/json"),
            """{"grant":"$g"}""".encodeToByteArray(),
        )
        build()
        val d = client.refresh(prev)
        val inFilter = ownOutput?.let { if (d.manifest.keyEpoch == prev.keyEpoch) d.contains(it) else null }
        val code = runCatching { json.parseToJsonElement(again.responseBody!!.decodeToString()).jsonObject["error"]?.jsonPrimitive?.content }
            .getOrNull()?.takeIf { Regex("[a-z_]{1,40}").matches(it) }
        val ok = r.status == 204 && again.status == 409 && code == "grant_replayed" && d.manifest.epoch == prev.epoch + 1uL && inFilter == false
        return Result(
            "4c delete",
            ok,
            "A `delete` grant (no key commitment) from a fresh Firebase ID token; `POST /v1/enroll/delete` answered ${r.status}, and the " +
                "same grant again ${again.status}${code?.let { " `$it`" } ?: ""}. A third builder run published epoch ${d.manifest.epoch}, " +
                "chained to ${prev.epoch}, and the own number is now ${
                    when (inFilter) {
                        null -> "unknown (the key epoch changed)"
                        true -> "still in the filter"
                        false -> "out of the filter"
                    }
                }.",
        )
    }

    /** Every number this run sent, in the spellings a log line might carry. */
    fun numberNeedles(): List<Telemetry.Needle> = (listOf(own) + contacts).flatMap { n ->
        val digits = n.removePrefix("+")
        val national = if (digits.startsWith("1")) digits.drop(1) else digits
        listOf(n, digits, national, "${national.take(3)}-${national.drop(3).take(3)}-${national.drop(6)}", "(${national.take(3)}) ${national.drop(3).take(3)}-${national.drop(6)}")
            .map { Telemetry.textNeedle("number", it) }
    }

    /** The blinded and evaluated elements and proofs this run exchanged with the directory. */
    fun elementNeedles(): List<Telemetry.Needle> = wire.sent.filter { it.path == "/v1/evaluate" }.flatMap { s ->
        val req = runCatching { json.parseToJsonElement(s.body.decodeToString()).jsonObject["blindedElements"]!!.jsonArray }.getOrNull().orEmpty()
        val resp = runCatching { json.parseToJsonElement(s.responseBody!!.decodeToString()).jsonObject["evaluatedElements"]!!.jsonArray }.getOrNull().orEmpty()
        (req + resp).mapNotNull { e -> runCatching { Base64.getUrlDecoder().decode(e.jsonPrimitive.content) }.getOrNull() }
            .map { Telemetry.needle("element", it) }
    }

    /** `aud` and whether `scope` holds `mcd:oprf`, read from the JWT's claims; the token is never printed. */
    private fun jwtClaims(jwt: String): kotlin.Pair<String, Boolean> {
        val claims = runCatching {
            json.parseToJsonElement(Base64.getUrlDecoder().decode(jwt.split('.')[1]).decodeToString()).jsonObject
        }.getOrNull() ?: return "unreadable" to false
        val aud = claims["aud"]?.let { a -> runCatching { a.jsonPrimitive.content }.getOrElse { a.jsonArray.joinToString(",") { it.jsonPrimitive.content } } }
        val scope = claims["scope"]?.jsonPrimitive?.content.orEmpty().split(' ')
        return (aud ?: "none") to ("mcd:oprf" in scope)
    }

    companion object {
        const val DIRECTORY_AUDIENCE = "mcd-directory"
    }
}
