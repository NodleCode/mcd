package com.nodle.mcd.l1

import com.nodle.mcd.ArtifactException
import com.nodle.mcd.E164
import com.nodle.mcd.McdException
import com.nodle.mcd.crypto.Voprf
import com.nodle.mcd.http.HttpTransport
import com.nodle.mcd.http.JSON_HEADERS
import com.nodle.mcd.http.b64url
import com.nodle.mcd.http.errorBody
import com.nodle.mcd.http.fail
import com.nodle.mcd.http.json
import com.nodle.mcd.http.unb64url
import com.nodle.mcd.l2.Epoch
import kotlinx.serialization.Serializable
import java.io.IOException

/** Which directory key evaluates (docs/03 sections 1 and 7.1). */
public enum class OprfKey(internal val wire: String) {
    /** `k_epoch`: address-book lookups, verified against the manifest's `oprf_public_key`. */
    EPOCH("epoch"),

    /** `k_log`: the client's own enrollment label, verified against `log_public_key`. */
    LOG("log"),
}

/**
 * Today's L1 quota as this client last learned it. Windows are fixed UTC days shared by every paid
 * scope (architecture section 8.1). [remaining] is null until a response states it. Persist it
 * between runs so a client never asks twice for an exhausted day.
 */
public data class QuotaState(val day: UInt, val remaining: Long?)

/** The result of one [DirectoryClient.evaluate] run. */
public class Evaluation internal constructor(
    /** Verified outputs, by canonical E.164. As sensitive as the numbers: keep them encrypted at rest. */
    public val outputs: Map<String, OprfOutput>,
    /** Numbers not evaluated yet, in the caller's order. Pass them to the next day's run. */
    public val pending: List<String>,
    public val quota: QuotaState,
) {
    override fun toString(): String = "Evaluation(outputs=${outputs.size}, pending=${pending.size}, quota=$quota)"
}

/** The directory answered with something that does not verify. Quota was spent, and nothing is usable. */
public class DirectoryMisbehavedException(message: String) : McdException(message)

/**
 * A later batch failed after earlier ones verified. [partial] holds their outputs, the numbers still
 * pending and the quota learned, so the caller keeps them and does not spend quota on them again.
 * [cause] is the failure: a [DirectoryMisbehavedException], an HTTP refusal or a lost connection.
 */
public class EvaluationInterruptedException(public val partial: Evaluation, cause: Exception) :
    McdException("evaluation interrupted after ${partial.outputs.size} verified outputs") {
    init {
        initCause(cause)
    }
}

/** The service evaluated under a `k_epoch` other than the held manifest's: refresh the manifest, then retry. */
public class KeyEpochMismatchException : McdException("evaluated under another key_epoch than the held manifest")

/**
 * The L1 client: fetch and verify the directory, and evaluate numbers through `POST /v1/evaluate`
 * within the daily quota (architecture sections 4 and 8.1).
 *
 * [bearer] supplies trust-relay's L1 access token (`aud` `mcd-directory`, scope `mcd:oprf`).
 * Nothing here logs: errors carry status and reason codes only.
 */
public class DirectoryClient(
    private val pinnedKey: ByteArray,
    private val artifacts: ArtifactSource,
    private val http: HttpTransport,
    private val bearer: () -> String,
    private val maxBatch: Int = MAX_BATCH,
) {
    init {
        require(maxBatch in 1..MAX_BATCH)
    }

    /**
     * Fetches and verifies the manifest and both artifacts. When the client holds [held], the new
     * manifest's epoch must not go back. A direct successor must chain to it. A newer epoch after a
     * gap is a deliberate resync (docs/03 section 5) and only needs the higher epoch. An equal epoch
     * must be the same manifest.
     */
    public fun refresh(held: Manifest? = null): Directory {
        val manifest = Manifest.verify(artifacts.manifest(), pinnedKey)
        if (held != null) {
            when {
                manifest.epoch < held.epoch -> throw ArtifactException("manifest epoch went back")
                manifest.epoch == held.epoch && !manifest.bodyHash.contentEquals(held.bodyHash) ->
                    throw ArtifactException("two manifests for one epoch")
                manifest.epoch == held.epoch + 1uL -> manifest.checkSuccessorOf(held)
            }
        }
        // Filter first: membership needs only the filter (architecture section 4.2).
        val filter = List(manifest.filter.partitionCount) { artifacts.filterPartition(it, manifest.filter.partitionHash(it)) }
        val keyTable = List(manifest.keyTable.partitionCount) {
            artifacts.keyTablePartition(it, manifest.keyTable.partitionHash(it))
        }
        return Directory.open(manifest, filter, keyTable)
    }

    /**
     * Evaluates [numbers] in order, as far as today's quota allows. Put the client's own number first
     * (the self-check, architecture section 4.4: [Directory.checkSelf] needs its output before any
     * lookup), then the contacts most likely to match.
     *
     * Each request carries at most `min(maxBatch, remaining)` elements. A `429` that states a smaller
     * `remaining` is retried once at that size; a second `429`, or one with none left or without a
     * count, ends the day. Every batch's proof is verified against [manifest]'s key before any output
     * is returned. When a batch fails after others verified, [EvaluationInterruptedException] carries
     * them; a failure before any batch verified is thrown as is.
     */
    public fun evaluate(
        numbers: List<String>,
        manifest: Manifest,
        nowSeconds: Long,
        quota: QuotaState? = null,
        key: OprfKey = OprfKey.EPOCH,
    ): Evaluation {
        require(numbers.all(E164::isValid)) { "numbers must be canonical E.164" }
        val today = Epoch.dayOf(nowSeconds)
        var remaining = quota?.takeIf { it.day == today }?.remaining?.coerceAtLeast(0)
        val outputs = LinkedHashMap<String, OprfOutput>()
        var pending = numbers.distinct()
        // One quota retry per batch: a second refusal ends the day rather than chasing a shrinking
        // count that other devices on the same number are also spending.
        var retried = false
        while (pending.isNotEmpty() && remaining != 0L) {
            val size = minOf(pending.size.toLong(), maxBatch.toLong(), remaining ?: Long.MAX_VALUE).toInt()
            val chunk = pending.take(size)
            val r = try {
                evaluateBatch(chunk, manifest, key)
            } catch (e: McdException) {
                throw interrupted(outputs, pending, today, remaining, e)
            } catch (e: IOException) {
                throw interrupted(outputs, pending, today, remaining, e)
            }
            when (r) {
                is BatchResult.Done -> {
                    chunk.zip(r.outputs).forEach { (n, o) -> outputs[n] = o }
                    pending = pending.drop(size)
                    remaining = r.remaining
                    retried = false
                }
                // A stated count below the chunk is retried once at that size; anything else ends today.
                is BatchResult.QuotaExceeded -> {
                    remaining = if (retried) 0L else r.remaining?.takeIf { it < size } ?: 0L
                    retried = true
                }
            }
        }
        return Evaluation(outputs, pending, QuotaState(today, remaining))
    }

    /** Keeps what earlier batches verified, so a retry does not spend quota on them again. */
    private fun interrupted(
        outputs: Map<String, OprfOutput>,
        pending: List<String>,
        today: UInt,
        remaining: Long?,
        cause: Exception,
    ): Exception =
        if (outputs.isEmpty()) cause else EvaluationInterruptedException(Evaluation(outputs, pending, QuotaState(today, remaining)), cause)

    private sealed interface BatchResult {
        class Done(val outputs: List<OprfOutput>, val remaining: Long) : BatchResult

        class QuotaExceeded(val remaining: Long?) : BatchResult
    }

    private fun evaluateBatch(numbers: List<String>, manifest: Manifest, key: OprfKey): BatchResult {
        val inputs = numbers.map(OprfOutput::input)
        val blinded = inputs.map { Voprf.blind(it) }
        val body = json.encodeToString(
            EvaluateRequest.serializer(),
            EvaluateRequest(blinded.map { b64url(it.element) }, key.wire),
        ).encodeToByteArray()
        val r = http.post("${manifest.apiEndpoint.trimEnd('/')}/v1/evaluate", JSON_HEADERS + auth(), body)
        if (r.status == 429) return BatchResult.QuotaExceeded(errorBody(r).remaining)
        if (r.status != 200) r.fail()
        val resp = runCatching { json.decodeFromString(EvaluateResponse.serializer(), r.body.decodeToString()) }
            .getOrElse { throw DirectoryMisbehavedException("malformed evaluate response") }
        if (resp.key != key.wire) throw DirectoryMisbehavedException("evaluated under another key")
        if (resp.keyEpoch !in 0..U32_MAX || resp.remaining < 0) throw DirectoryMisbehavedException("count out of range")
        if (key == OprfKey.EPOCH && resp.keyEpoch != manifest.keyEpoch.toLong()) throw KeyEpochMismatchException()
        val evaluated = resp.evaluatedElements.map { unb64url(it) ?: throw DirectoryMisbehavedException("malformed element") }
        val proof = unb64url(resp.proof) ?: throw DirectoryMisbehavedException("malformed proof")
        val pk = if (key == OprfKey.EPOCH) manifest.oprfPublicKey else manifest.logPublicKey
        val outs = Voprf.finalize(inputs, blinded, evaluated, proof, pk)
            ?: throw DirectoryMisbehavedException("evaluation proof does not verify")
        return BatchResult.Done(outs.map(::OprfOutput), resp.remaining)
    }

    private fun auth() = mapOf("Authorization" to "Bearer ${bearer()}")

    public companion object {
        /** The directory's own maximum batch (`mcd-directory` `MAX_BATCH`). */
        public const val MAX_BATCH: Int = 500
        private const val U32_MAX = 0xFFFF_FFFFL
    }
}

@Serializable
internal class EvaluateRequest(val blindedElements: List<String>, val key: String)

@Serializable
internal class EvaluateResponse(
    val key: String,
    val keyEpoch: Long,
    val evaluatedElements: List<String>,
    val proof: String,
    val remaining: Long,
)
