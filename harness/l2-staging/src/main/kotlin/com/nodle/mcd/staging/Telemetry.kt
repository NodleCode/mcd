package com.nodle.mcd.staging

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.net.URI
import java.net.URLEncoder
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.Instant
import java.util.Base64
import java.util.concurrent.TimeUnit

/**
 * Check 5 of both issues: every encoding of each secret the driver sent, searched for in one service's logs,
 * spans and metrics over the run's window. Read-only: `gcloud logging read`, and GETs on Cloud Trace
 * and Cloud Monitoring with the caller's `gcloud` credential. Only counts are ever printed.
 */
class Telemetry(private val cfg: Config, private val service: String, private val host: String) {
    /** One secret, by class, as the patterns a leak of it would show. */
    class Needle(val kind: String, val patterns: List<String>, val hex: String) {
        override fun toString(): String = "Needle($kind)"
    }

    class Source(val name: String, val items: Int, val hits: Map<String, Int>, val note: String = "")

    private val http = HttpClient.newHttpClient()
    private val json = Json { ignoreUnknownKeys = true }

    fun scan(needles: List<Needle>, from: Instant, to: Instant): List<Source> =
        listOf(logs(needles, from, to), traces(needles, from, to), metrics(needles, from, to))

    private fun logs(needles: List<Needle>, from: Instant, to: Instant): Source {
        val filter = """resource.type="cloud_run_revision" AND resource.labels.service_name="${service}" """ +
            """AND timestamp>="$from" AND timestamp<="$to""""
        val out = gcloud("logging", "read", filter, "--project", cfg.gcpProject, "--format=json", "--limit=20000")
        val entries = json.parseToJsonElement(out).jsonArray
        val v1 = entries.count { e ->
            e.jsonObject["httpRequest"]?.jsonObject?.get("requestUrl")?.jsonPrimitive?.content?.contains("/v1/") == true
        }
        return Source("Cloud Logging", entries.size, hits(needles, out), "$v1 request-log entries for /v1/")
    }

    private fun traces(needles: List<Needle>, from: Instant, to: Instant): Source {
        val texts = StringBuilder()
        var count = 0
        var ours = 0
        var page: String? = null
        do {
            val q = "startTime=$from&endTime=$to&view=COMPLETE&pageSize=500" + (page?.let { "&pageToken=${enc(it)}" } ?: "")
            val body = get("https://cloudtrace.googleapis.com/v1/projects/${cfg.gcpProject}/traces?$q")
            val o = json.parseToJsonElement(body).jsonObject
            val traces = (o["traces"] as? JsonArray).orEmpty()
            count += traces.size
            ours += traces.count { it.toString().contains(host) || it.toString().contains(service) }
            texts.append(body)
            page = o["nextPageToken"]?.jsonPrimitive?.content
        } while (page != null)
        return Source("Cloud Trace", count, hits(needles, texts.toString()), "$ours traces name the service")
    }

    private fun metrics(needles: List<Needle>, from: Instant, to: Instant): Source {
        val prefixes = listOf("run.googleapis.com/", "logging.googleapis.com/user/", "custom.googleapis.com/", "workload.googleapis.com/", "prometheus.googleapis.com/")
        val texts = StringBuilder()
        var series = 0
        var types = 0
        var invalid = 0
        for (prefix in prefixes) {
            val descFilter = enc("""metric.type = starts_with("$prefix")""")
            val descs = pages("https://monitoring.googleapis.com/v3/projects/${cfg.gcpProject}/metricDescriptors?filter=$descFilter")!!
                .flatMap { (json.parseToJsonElement(it).jsonObject["metricDescriptors"] as? JsonArray).orEmpty() }
            for (d in descs) {
                val type = d.jsonObject["type"]!!.jsonPrimitive.content
                val scope = if (prefix == "run.googleapis.com/") """ AND resource.labels.service_name = "${service}"""" else ""
                val f = enc("""metric.type = "$type"$scope""")
                // A metric on another resource (Cloud Run jobs) cannot take the service filter: 400, no series.
                val bodies = pages(
                    "https://monitoring.googleapis.com/v3/projects/${cfg.gcpProject}/timeSeries?filter=$f" +
                        "&interval.startTime=$from&interval.endTime=$to&view=HEADERS",
                    allow400 = true,
                ) ?: run { invalid += 1; continue }
                val n = bodies.sumOf { ((json.parseToJsonElement(it) as JsonObject)["timeSeries"] as? JsonArray)?.size ?: 0 }
                if (n > 0) types += 1
                series += n
                bodies.forEach(texts::append)
            }
        }
        return Source("Cloud Monitoring", series, hits(needles, texts.toString()), "$types metric types with series in the window, $invalid job-only types not applicable")
    }

    /** Every page of a Monitoring list call, following `nextPageToken`. Null on an allowed 400. */
    private fun pages(url: String, allow400: Boolean = false): List<String>? {
        val out = mutableListOf<String>()
        var page: String? = null
        do {
            val body = get(url + (page?.let { "&pageToken=${enc(it)}" } ?: ""), allow400) ?: return null
            out += body
            page = json.parseToJsonElement(body).jsonObject["nextPageToken"]?.jsonPrimitive?.content?.ifEmpty { null }
        } while (page != null)
        return out
    }

    private fun hits(needles: List<Needle>, text: String): Map<String, Int> {
        val lower = text.lowercase()
        return needles.groupBy { it.kind }.mapValues { (_, ns) ->
            ns.count { n -> lower.contains(n.hex) || n.patterns.any { text.contains(it) } }
        }
    }

    private fun get(url: String): String = get(url, allow400 = false)!!

    private fun get(url: String, allow400: Boolean): String? {
        val r = http.send(
            HttpRequest.newBuilder(URI(url)).header("Authorization", "Bearer ${accessToken()}")
                .header("x-goog-user-project", cfg.gcpProject).GET().build(),
            HttpResponse.BodyHandlers.ofString(),
        )
        if (allow400 && r.statusCode() == 400) return null
        if (r.statusCode() != 200) error("GET ${URI(url).host}${URI(url).path} answered ${r.statusCode()}")
        return r.body()
    }

    private var token: String? = null

    private fun accessToken(): String = token ?: gcloud("auth", "print-access-token").trim().also { token = it }

    private fun gcloud(vararg args: String): String {
        val p = ProcessBuilder(listOf("gcloud") + args).redirectError(ProcessBuilder.Redirect.DISCARD).start()
        val out = p.inputStream.readAllBytes().decodeToString()
        if (!p.waitFor(5, TimeUnit.MINUTES) || p.exitValue() != 0) error("gcloud ${args.take(2).joinToString(" ")} failed")
        return out
    }

    companion object {
        private fun enc(s: String) = URLEncoder.encode(s, Charsets.UTF_8)

        /**
         * Hex in either case, and base64 in both alphabets at every alignment, so a value logged
         * inside a longer encoded blob (a whole token, a whole body) is still found. The first and
         * last four characters of each base64 form depend on its neighbours and are left out.
         */
        /** A string as sent, such as a bearer token or a phone number in one of its spellings. */
        fun textNeedle(kind: String, value: String): Needle = Needle(kind, listOf(value), value.lowercase())

        fun needle(kind: String, value: ByteArray): Needle {
            val patterns = mutableSetOf<String>()
            for (pad in 0..2) {
                val e = Base64.getEncoder().withoutPadding().encodeToString(ByteArray(pad) + value)
                val core = e.substring(if (pad == 0) 0 else 4, e.length - 4)
                patterns += core
                patterns += core.replace('+', '-').replace('/', '_')
            }
            return Needle(kind, patterns.toList(), value.joinToString("") { "%02x".format(it) })
        }
    }
}
