package com.nodle.mcd.staging

import com.nodle.mcd.http.HttpException
import java.io.File
import java.time.Instant
import java.util.Base64
import kotlin.reflect.KFunction0
import kotlin.system.exitProcess

/**
 * The L2 staging driver: two scripted clients against the staging
 * rendezvous with real Privacy Pass tokens from staging trust-relay. Prints a Markdown report and
 * writes it to `MCD_RESULTS` (default `build/l2-staging-results.md`). It prints no token, nonce,
 * key, `idx` or envelope, and no number but the fictional ones in [Checks].
 *
 * `--check4` runs check 4 alone: it flushes the shared staging deposit store through `MCD_FLUSH_CMD`
 * mid-introduction, so it runs only with the owner's agreement (README.md).
 */
fun main(args: Array<String>) {
    val cfg = Config.fromEnv(args)
    val out = StringBuilder()
    fun say(s: String) {
        println(s)
        out.appendLine(s)
    }

    val started = Instant.now()
    val wire = RecordingTransport()
    val results = if (cfg.l1) l1(cfg, wire, started, ::say) else l2(cfg, wire, started, ::say)

    say("")
    say("| Check | Result | Detail |")
    say("|---|---|---|")
    results.forEach { say("| ${it.check} | ${if (it.pass) "pass" else "**FAIL**"} | ${it.detail.replace("|", "/")} |") }

    val file = File(System.getenv("MCD_RESULTS") ?: "build/l2-staging-results.md")
    file.parentFile?.mkdirs()
    file.writeText(out.toString())
    exitProcess(if (results.all { it.pass }) 0 else 1)
}

/** Runs [checks] in order. A check that throws fails with its class and status only, never a server's message. */
private fun runChecks(checks: List<KFunction0<Any>>): List<Result> = checks.flatMap { c ->
    try {
        when (val r = c()) {
            is Result -> listOf(r)
            is List<*> -> r.filterIsInstance<Result>()
            else -> emptyList()
        }
    } catch (e: Exception) {
        listOf(Result(c.name, false, "threw ${e.javaClass.simpleName}${(e as? HttpException)?.let { " ${it.status} ${it.code}" } ?: ""}"))
    }
}

private fun waitForTelemetry(cfg: Config, say: (String) -> Unit) {
    say("- waiting ${cfg.telemetryWaitSecs} s for logs, traces and metrics to land")
    Thread.sleep(cfg.telemetryWaitSecs * 1000)
}

private fun l2(cfg: Config, wire: RecordingTransport, started: Instant, say: (String) -> Unit): List<Result> {
    say("## L2 staging run, $started")
    say("")
    say("- rendezvous: ${cfg.rendezvousUrl}")
    say("- issuer: ${cfg.trustRelayUrl}")
    val digest = cfg.challenge.digest().joinToString("") { "%02x".format(it) }
    say("- challenge digest `$digest`: ${if (digest == cfg.expectedDigestHex) "matches" else "DIFFERS FROM"} the rendezvous's accepted digest")
    val tokens = TokenPool.mint(wire, cfg, count = 24, say)
    // Issuance went over the same transport; only rendezvous traffic is the subject of the checks.
    wire.sent.clear()
    val checks = Checks(cfg, wire, tokens)
    val results = runChecks(
        if (cfg.flushCommand != null) {
            listOf(checks::flushCheck)
        } else {
            listOf(checks::spelling, checks::replay, checks::lostResponse, checks::introduction, checks::freshAndDrop)
        },
    ).toMutableList()
    if (!cfg.skipTelemetry && cfg.flushCommand == null) {
        waitForTelemetry(cfg, say)
        results += l2Telemetry(cfg, wire, tokens, started)
    }
    say("- ${wire.syncs().size} `sync` and ${wire.drops().size} `drop` requests; ${tokens.handedOut.size} tokens used, ${tokens.remaining} left unspent")
    return results
}

private fun l1(cfg: Config, wire: RecordingTransport, started: Instant, say: (String) -> Unit): List<Result> {
    say("## L1 staging run, $started")
    say("")
    say("- artifacts: ${cfg.artifactsUrl}, manifest key `${cfg.manifestKeyHex}`")
    say("- issuer: ${cfg.trustRelayUrl}")
    val account = VerifiedWallet.signIn(wire, cfg, say)
    val checks = L1Checks(cfg, wire, account)
    val results = runChecks(listOf(checks::publish, checks::ownFirst, checks::enroll, checks::quotaLimit, checks::chainAndResolve, checks::delete)).toMutableList()
    if (!cfg.skipTelemetry) {
        waitForTelemetry(cfg, say)
        val needles = checks.secrets + checks.numberNeedles() + checks.elementNeedles()
        results += scan(cfg, cfg.directoryService, checks.directoryHost, needles, started)
    }
    return results
}

private fun l2Telemetry(cfg: Config, wire: RecordingTransport, tokens: TokenPool, from: Instant): Result {
    val needles = mutableListOf<Telemetry.Needle>()
    val seenTokens = (tokens.handedOut + wire.sent.mapNotNull { s -> s.authorization?.let(::tokenOf) }).distinctBy { it.toList() }
    seenTokens.forEach { t ->
        needles += Telemetry.needle("token", t)
        needles += Telemetry.needle("nonce", t.copyOfRange(2, 34))
    }
    wire.sent.mapNotNull { it.idxHex }.distinct().forEach { needles += Telemetry.needle("idx", it.hexToByteArray()) }
    wire.sent.mapNotNull { it.envelopeHex }.distinct().forEach { needles += Telemetry.needle("envelope", it.hexToByteArray()) }
    return scan(cfg, cfg.rendezvousService, java.net.URI(cfg.rendezvousUrl).host, needles, from)
}

/** Check 5 of either issue: [needles] searched for in [service]'s telemetry since [from]. */
private fun scan(cfg: Config, service: String, host: String, needles: List<Telemetry.Needle>, from: Instant): Result {
    return try {
        val sources = Telemetry(cfg, service, host).scan(needles, from.minusSeconds(60), Instant.now())
        val counts = needles.groupingBy { it.kind }.eachCount()
        val leaks = sources.sumOf { s -> s.hits.values.sum() }
        Result(
            "5 telemetry",
            leaks == 0 && sources.first().items > 0,
            "Searched `$service` for ${counts.entries.joinToString(", ") { "${it.value} ${it.key}s" }}: byte values as hex (either " +
                "case) and base64 or base64url at every alignment, strings as sent. " + sources.joinToString(" ") { s ->
                    "${s.name}: ${s.items} items (${s.note}), matches ${s.hits.values.sum()}."
                },
        )
    } catch (e: Exception) {
        Result("5 telemetry", false, "scan failed: ${e.javaClass.simpleName}${(e as? IllegalStateException)?.message?.let { " ($it)" } ?: ""}")
    }
}

/** The token in an `Authorization: PrivateToken token=...` value, quoted or not, or null. */
private fun tokenOf(authorization: String): ByteArray? =
    authorization.substringAfter("token=", "").trim('"').takeIf { it.isNotEmpty() }
        ?.let { runCatching { Base64.getUrlDecoder().decode(it) }.getOrNull() }
        ?.takeIf { it.size == 354 }
