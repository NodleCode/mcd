package com.nodle.mcd.support

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.File

/**
 * Reads a frozen corpus from `harness/vectors/`, never a copy (harness/vectors/README.md, rule 4).
 * The Gradle test task passes the directory as `mcd.vectors`.
 */
object Corpus {
    private val dir: File by lazy {
        File(checkNotNull(System.getProperty("mcd.vectors")) { "run through Gradle, which sets mcd.vectors" })
    }

    fun load(name: String): JsonObject = Json.parseToJsonElement(File(dir, name).readText()).jsonObject
}

fun JsonElement.obj(key: String): JsonObject = jsonObject.getValue(key).jsonObject

fun JsonElement.arr(key: String): JsonArray = jsonObject.getValue(key).jsonArray

fun JsonElement.objs(key: String): List<JsonObject> = arr(key).map { it.jsonObject }

fun JsonElement.str(key: String): String = jsonObject.getValue(key).jsonPrimitive.content

fun JsonElement.hex(key: String): ByteArray = str(key).hexToByteArray()

fun JsonElement.uint(key: String): UInt = str(key).toUInt()

/** A JSON number or, for u64 values above 2^53, a decimal string. */
fun JsonElement.ulong(key: String): ULong = str(key).toULong()

fun JsonElement.int(key: String): Int = str(key).toInt()

fun JsonElement.optStr(key: String): String? =
    jsonObject[key]?.takeIf { it !is JsonNull }?.jsonPrimitive?.content

fun JsonElement.strs(key: String): List<String> = arr(key).map { it.jsonPrimitive.content }
