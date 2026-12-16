package com.nodle.mcd.http

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.util.Base64

internal val json = Json {
    ignoreUnknownKeys = true
    encodeDefaults = true
    explicitNulls = false
}

internal val JSON_HEADERS = mapOf("Content-Type" to "application/json", "Accept" to "application/json")

/** `{"error": code, ...}`, the shape trust-relay and the directory use. */
@Serializable
internal class ErrorBody(val error: String? = null, val remaining: Long? = null)

/**
 * A reason code is lowercase words joined by underscores, at most 40 characters. Anything else is
 * dropped unread: a 64-character hex `idx`, a base64url token or a JWT cannot match.
 */
private val ERROR_CODE = Regex("(?=.{1,40}$)[a-z]+(_[a-z]+)*")

/**
 * The refusal's `error` code and `remaining` count, sanitized: a server-controlled string reaches
 * exception messages and crash reports, so text that is not a plain reason code, such as an echoed
 * token, is never kept. A negative count is dropped.
 */
internal fun errorBody(r: HttpResponse): ErrorBody {
    val raw = runCatching { json.decodeFromString(ErrorBody.serializer(), r.body.decodeToString()) }.getOrNull()
        ?: return ErrorBody()
    return ErrorBody(raw.error?.takeIf(ERROR_CODE::matches), raw.remaining?.takeIf { it >= 0 })
}

internal fun HttpResponse.fail(): Nothing = throw HttpException(status, errorBody(this).error)

internal fun b64url(b: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(b)

/** Decodes unpadded base64url, or null. */
internal fun unb64url(s: String): ByteArray? = runCatching { Base64.getUrlDecoder().decode(s) }.getOrNull()
