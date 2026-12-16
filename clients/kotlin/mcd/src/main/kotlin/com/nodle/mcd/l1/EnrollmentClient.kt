package com.nodle.mcd.l1

import com.nodle.mcd.E164
import com.nodle.mcd.McdException
import com.nodle.mcd.http.HttpTransport
import com.nodle.mcd.http.JSON_HEADERS
import com.nodle.mcd.http.b64url
import com.nodle.mcd.http.fail
import com.nodle.mcd.http.json
import com.nodle.mcd.http.unb64url
import com.nodle.mcd.keys.SeedKeys
import kotlinx.serialization.Serializable

/** What a client that lost its state needs to sign a re-root: the next generation and `prev`. */
public class EnrollHead internal constructor(public val generation: UInt, internal val prev: ByteArray) {
    override fun toString(): String = "EnrollHead(generation=$generation, ..)"
}

/** The enrollment service answered with something unusable. */
public class EnrollmentResponseException(message: String) : McdException(message)

/**
 * Appends generations to this number's enrollment chain through `POST /v1/enroll` and
 * `POST /v1/enroll/head` (docs/03 section 7, architecture section 3).
 *
 * A root and a re-root need trust-relay's single-use enrollment grant (`kind: root` or `reroot`),
 * which the app obtains after phone verification by sending [SeedKeys.grantCommitment] as
 * `discoveryPubkeySha256`. A rotation is signed by the current generation's `sk_enroll` and needs
 * no grant. [label] is the number's `k_log` label, [Enrollment.label] of a [DirectoryClient]
 * evaluation with [OprfKey.LOG]: it never changes, so evaluate it once and keep it.
 *
 * Every link is checked locally against the rules the service applies before it is sent, so a bug
 * here fails before it spends a grant. Keep the returned [EnrollRecord]: the next rotation needs it.
 */
public class EnrollmentClient(private val apiEndpoint: String, private val http: HttpTransport) {
    /** Generation 0, normally with a new seed's keys at index 0. */
    public fun root(e164: String, label: ByteArray, keys: SeedKeys, grant: String): EnrollRecord =
        submit(e164, label, null, EnrollKind.ROOT, 0u, keys, ByteArray(32), keys, grant)

    /** Generation `current + 1`, signed by [currentKeys], the keys that enrolled [current]. */
    public fun rotate(
        e164: String,
        label: ByteArray,
        current: EnrollRecord,
        currentKeys: SeedKeys,
        next: SeedKeys,
    ): EnrollRecord {
        require(currentKeys.enrollKey.contentEquals(current.link.enrollKey)) { "currentKeys did not enroll current" }
        require(current.link.generation != UInt.MAX_VALUE) { "the generation would overflow" }
        val prev = Enrollment.recordHash(label, current)
        return submit(e164, label, current, EnrollKind.ROTATE, current.link.generation + 1u, next, prev, currentKeys, null)
    }

    /**
     * The head a re-root must extend, authorized by a re-root grant, which this call does not spend.
     * A device that still holds its last [EnrollRecord] does not need it.
     */
    public fun head(grant: String): EnrollHead {
        val body = json.encodeToString(HeadRequest.serializer(), HeadRequest(grant)).encodeToByteArray()
        val r = http.post("$base/v1/enroll/head", JSON_HEADERS, body)
        if (r.status != 200) r.fail()
        val h = runCatching { json.decodeFromString(HeadResponse.serializer(), r.body.decodeToString()) }
            .getOrElse { throw EnrollmentResponseException("malformed head response") }
        val prev = unb64url(h.prev)?.takeIf { it.size == 32 } ?: throw EnrollmentResponseException("malformed head prev")
        if (h.generation < 1 || h.generation > UInt.MAX_VALUE.toLong()) throw EnrollmentResponseException("malformed head generation")
        return EnrollHead(h.generation.toUInt(), prev)
    }

    /**
     * Re-roots at [head] with [keys], under the re-root grant [head] was read with. The grant commits
     * to [keys] and not to a generation, so a device that lost its seed takes a new seed's keys at
     * index 0, gets the grant, reads the head, then enrolls at the head's generation.
     */
    public fun reroot(e164: String, label: ByteArray, head: EnrollHead, keys: SeedKeys, grant: String): EnrollRecord =
        submit(e164, label, null, EnrollKind.REROOT, head.generation, keys, head.prev, keys, grant)

    /**
     * Removes this number's enrollment from L1 (`POST /v1/enroll/delete`, docs/03 section 7.4),
     * authorized by trust-relay's enrollment grant of kind `delete`, which the app requests with no
     * `discoveryPubkeySha256`. The service answers `204` whether or not the number had a record, so
     * success says nothing about its state. Afterwards discard the stored [EnrollRecord]: the next
     * enrollment is a root at generation 0, under new keys, like a re-root.
     */
    public fun delete(grant: String) {
        val body = json.encodeToString(DeleteRequest.serializer(), DeleteRequest(grant)).encodeToByteArray()
        val r = http.post("$base/v1/enroll/delete", JSON_HEADERS, body)
        if (r.status != 204) r.fail()
    }

    private val base = apiEndpoint.trimEnd('/')

    private fun submit(
        e164: String,
        label: ByteArray,
        current: EnrollRecord?,
        kind: EnrollKind,
        generation: UInt,
        keys: SeedKeys,
        prev: ByteArray,
        signer: SeedKeys,
        grant: String?,
    ): EnrollRecord {
        require(E164.isValid(e164)) { "not a canonical E.164 number" }
        val link = EnrollLink(Enrollment.SUITE_ED25519, kind, generation, prev, keys.discoveryKey, keys.enrollKey)
        val sig = signer.sign(Enrollment.message(label, link))
        // A re-root extends a record this client may not hold, so its prev is the service's own.
        if (kind != EnrollKind.REROOT) Enrollment.checkLink(label, current, link, sig)
        val req = EnrollRequest(
            kind = kind.wire,
            phoneNumber = e164,
            generation = generation.toLong(),
            suite = Enrollment.SUITE_ED25519,
            discoveryKey = b64url(link.discoveryKey),
            enrollKey = b64url(link.enrollKey),
            signature = b64url(sig),
            grant = grant,
        )
        val r = http.post("$base/v1/enroll", JSON_HEADERS, json.encodeToString(EnrollRequest.serializer(), req).encodeToByteArray())
        if (r.status != 201) r.fail()
        val resp = runCatching { json.decodeFromString(EnrollResponse.serializer(), r.body.decodeToString()) }
            .getOrElse { throw EnrollmentResponseException("malformed enroll response") }
        if (resp.generation != generation.toLong()) throw EnrollmentResponseException("enrolled another generation")
        return EnrollRecord(link, sig)
    }
}

@Serializable
internal class EnrollRequest(
    val kind: String,
    val phoneNumber: String,
    val generation: Long,
    val suite: Int,
    val discoveryKey: String,
    val enrollKey: String,
    val signature: String,
    val grant: String? = null,
)

@Serializable
internal class EnrollResponse(val generation: Long)

@Serializable
internal class HeadRequest(val grant: String)

@Serializable
internal class HeadResponse(val generation: Long, val prev: String)

@Serializable
internal class DeleteRequest(val grant: String)
