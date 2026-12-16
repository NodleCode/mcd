package com.nodle.mcd.client

import com.nodle.mcd.http.HttpResponse
import com.nodle.mcd.http.HttpTransport
import com.nodle.mcd.internal.sha256
import com.nodle.mcd.keys.BlobStore
import com.nodle.mcd.keys.SeedVault
import com.nodle.mcd.l1.Entry
import com.nodle.mcd.l1.Manifest
import com.nodle.mcd.l1.OprfOutput
import com.nodle.mcd.support.FakeDirectory
import com.nodle.mcd.support.FakeEnrollService
import com.nodle.mcd.support.FakeRendezvous
import com.nodle.mcd.support.TestDirectory
import com.nodle.mcd.support.TestOprfServer
import com.nodle.mcd.testing.TestTiming
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.spec.SecretKeySpec

/**
 * Every service the facade talks to, in memory: trust-relay, the directory API, the artifacts bucket
 * and the rendezvous, on one clock. Directory builds publish the current enrollment chains.
 */
class World {
    val epochKey = TestOprfServer.derive(ByteArray(32) { 1 }, "epoch".encodeToByteArray())
    val logKey = TestOprfServer.derive(ByteArray(32) { 2 }, "log".encodeToByteArray())
    val directory = FakeDirectory(epochKey, logKey, dailyLimit = 500)
    val enroll = FakeEnrollService(logKey)
    val rendezvous = FakeRendezvous()
    val relay = FakeTrustRelay()
    var nowMillis = 20_000L * DAY + 9 * 3_600_000L
    private var idTokens = 0

    private val signing = ByteArray(32) { 7 }
    private val files = HashMap<String, ByteArray>()
    private var held: Manifest? = null
    private var epoch = 0uL

    val config = McdConfig(
        trustRelayUrl = "https://trust.test",
        siweDomain = "localhost",
        siweUri = "https://trust.test",
        siweChainId = 324,
        artifactsUrl = "https://artifacts.test/l1/",
        manifestKeyHex = com.nodle.mcd.crypto.Ed25519.publicKey(signing).toHexString(),
        rendezvousUrl = "https://rendezvous.test",
        issuerName = "trust.test",
        originInfo = "rendezvous.test",
    )

    /** One router for identified traffic, as the facade's default keeps the rendezvous apart. */
    val identified = object : HttpTransport {
        override fun get(url: String, headers: Map<String, String>): HttpResponse = route(url).get(url, headers)
        override fun post(url: String, headers: Map<String, String>, body: ByteArray): HttpResponse = route(url).post(url, headers, body)
    }

    private val artifacts = object : HttpTransport {
        override fun get(url: String, headers: Map<String, String>): HttpResponse =
            files[url.removePrefix("https://artifacts.test/l1/")]?.let { HttpResponse(200, it) } ?: HttpResponse(404, ByteArray(0))
        override fun post(url: String, headers: Map<String, String>, body: ByteArray) = HttpResponse(405, ByteArray(0))
    }

    private fun route(url: String): HttpTransport {
        directory.day = nowMillis / DAY
        rendezvous.now = nowMillis / 1000
        return when {
            url.startsWith("https://trust.test") -> relay
            url.startsWith("https://artifacts.test") -> artifacts
            url.startsWith("https://directory.test/v1/enroll") -> enroll
            url.startsWith("https://directory.test/v1/evaluate") -> directory
            else -> error("unrouted request")
        }
    }

    /** The rendezvous on the world's clock. */
    val rendezvousHttp = object : HttpTransport {
        override fun get(url: String, headers: Map<String, String>): HttpResponse = rendezvous.get(url, headers)
        override fun post(url: String, headers: Map<String, String>, body: ByteArray): HttpResponse {
            rendezvous.now = nowMillis / 1000
            return rendezvous.post(url, headers, body)
        }
    }

    /** Publishes a build of every enrolled number's current key, chained to the previous build. */
    fun publish() {
        epoch += 1u
        val d = TestDirectory(
            log2m = 6, epoch = epoch, oprfPublicKey = epochKey.pk, logPublicKey = logKey.pk,
            prevManifestHash = held?.bodyHash ?: ByteArray(32), signingSeed = signing,
        )
        for ((phone, chain) in enroll.chains) {
            val head = chain.last().link
            d.add(OprfOutput(epochKey.evaluateDirect(phone)), Entry(head.discoveryKey, head.generation))
        }
        val filter = d.filterPartitions()
        val table = d.keyTablePartitions()
        val manifest = d.manifest(filter, table)
        files["manifest.bin"] = manifest
        (filter + table).forEach { files["partitions/${sha256(it).toHexString()}.bin"] = it }
        held = Manifest.verify(manifest, d.verifyingKey)
    }

    init {
        publish() // production always has a build: an empty one here
    }

    fun advanceDays(days: Int) {
        nowMillis += days * DAY
    }

    /** [McdConfig.testTiming] for every client built after it is set, and whether the build is debuggable. */
    var testTiming: TestTiming? = null
    var debugBuild = false

    private fun clientConfig(): McdConfig = testTiming?.let {
        McdConfig(
            config.trustRelayUrl, config.siweDomain, config.siweUri, config.siweChainId, config.artifactsUrl,
            config.manifestKeyHex, config.rendezvousUrl, config.issuerName, config.originInfo, cadence = it,
        )
    } ?: config

    /** A user of the app: their storage, wallet, phone and address book. */
    inner class User(
        val e164: String,
        var book: List<McdContact>? = emptyList(),
        val card: ContactCard = ContactCard("0x" + e164.drop(1).padStart(40, '0')),
        splitTokens: Boolean = true,
    ) {
        val storage = MemoryStorage(splitTokens)

        /** The unspent tokens as stored, wherever this storage keeps them. */
        internal fun heldTokens(): List<HeldToken> {
            val s = Persisted.decode(storage.state.bytes!!)
            val id = s.tokenBatchId ?: return s.tokens
            val batch = TokenBatch.decode(storage.tokenBlob!!.bytes!!)
            return if (batch.id == id) batch.tokens.drop(s.tokensSpent) else batch.tokens
        }
        val purposes = mutableListOf<PhonePurpose>()
        var phoneNumber = e164
        val events = mutableListOf<McdEvent>()
        var reporter: FleetSignalReporter? = null
        val minter = FakeMinter { nowMillis }

        fun client(): McdClient = McdClient(
            clientConfig(),
            McdProviders(
                phone = { purpose -> purposes += purpose; PhoneCredential("id:$phoneNumber:${++idTokens}", phoneNumber) },
                contacts = object : ContactsSource {
                    override suspend fun contacts() = book
                    override fun defaultRegion() = "US"
                },
                card = { card },
                wallet = object : WalletSigner {
                    override val address = "0x" + sha256(e164.encodeToByteArray()).copyOf(20).toHexString()
                    override suspend fun signPersonal(message: String) = "0x" + "00".repeat(65)
                },
                storage = storage,
                clock = { nowMillis },
                signals = reporter,
                identifiedHttp = identified,
                rendezvousHttp = rendezvousHttp,
            ),
            SecureRandom(),
            minter,
            waitBeforeRetry = {},
            debugBuild = debugBuild,
        )
    }

    companion object {
        const val DAY = 86_400_000L
    }
}

/** Issues random tokens under the issuer key of the current week; the fake rendezvous checks only their header. */
class FakeMinter(private val nowMillis: () -> Long) : TokenMinter {
    var minted = 0
    var requests = 0

    /** Requests that fail with a lost connection, counted from now. */
    var failAfterRequests = Int.MAX_VALUE

    /** What the issuer still allows this epoch: a larger request is refused, stating it. */
    var allotment = Long.MAX_VALUE

    /**
     * Successful empty issuances left (HTTP 200, `issued: 0`). Each one consumes a request and
     * returns `[]` without minting, matching trust-relay refresh jitter / a spent epoch.
     */
    var emptyIssuesLeft = 0

    override fun currentKey(bearer: String): Long = nowMillis() / 1000 / Rules.ISSUER_EPOCH_SECS * Rules.ISSUER_EPOCH_SECS

    override fun issue(bearer: String, key: Long, count: Int): List<ByteArray> {
        require(count in 1..com.nodle.mcd.privacypass.PrivacyPassIssuer.MAX_BATCH)
        if (requests++ >= failAfterRequests) throw java.io.IOException("connection lost")
        if (emptyIssuesLeft > 0) {
            emptyIssuesLeft--
            return emptyList()
        }
        if (count > allotment) throw com.nodle.mcd.privacypass.AllotmentExceededException(allotment)
        minted += count
        return List(count) { ByteArray(64).also(SecureRandom()::nextBytes) }
    }
}

/**
 * trust-relay as the facade uses it. ID tokens are `id:<e164>:<n>`, each spent once. Grants are
 * JWT-shaped, carrying the number the ID token verified.
 */
class FakeTrustRelay : HttpTransport {
    val verified = HashSet<String>()
    var grantNumberOverride: String? = null
    val reroots = HashMap<String, Int>()
    val calls = mutableListOf<String>()
    private val spent = HashSet<String>()
    private val wallets = HashMap<String, String>()
    private val json = Json { ignoreUnknownKeys = true }

    private fun ok(body: String) = HttpResponse(200, body.encodeToByteArray())
    private fun err(status: Int, code: String) = HttpResponse(status, """{"error":"$code"}""".encodeToByteArray())

    override fun get(url: String, headers: Map<String, String>): HttpResponse {
        calls += "GET " + url.substringAfter("trust.test")
        return if (url.endsWith("/v1/auth/nonce")) ok("""{"nonce":"n"}""") else err(404, "not_found")
    }

    override fun post(url: String, headers: Map<String, String>, body: ByteArray): HttpResponse {
        val path = url.substringAfter("trust.test")
        calls += "POST $path"
        val req = Json.parseToJsonElement(body.decodeToString()).jsonObject
        return when (path) {
            "/v1/auth/session" -> {
                val address = req.getValue("message").jsonPrimitive.content.lines()[1]
                val audience = req["audience"]?.jsonPrimitive?.content
                if (audience == "mcd-directory" && address !in verified) return err(403, "phone_unverified")
                val token = if (audience == null) "wallet:$address" else "test-token"
                val refresh = if (audience == null) "r:$token" else "r:dir:$address"
                ok("""{"accessToken":"$token","expiresIn":900,"refreshToken":"$refresh"}""")
            }
            "/v1/auth/session/refresh" -> {
                val refresh = req.getValue("refreshToken").jsonPrimitive.content
                // The phone gate is checked at every mint of the pairwise session, refresh included.
                val token = if (refresh.startsWith("r:dir:")) {
                    if (refresh.removePrefix("r:dir:") !in verified) return err(403, "phone_unverified")
                    "test-token"
                } else {
                    refresh.removePrefix("r:")
                }
                ok("""{"accessToken":"$token","expiresIn":900,"refreshToken":"$refresh"}""")
            }
            "/v1/verify/challenge" -> ok("""{"challenge":"c"}""")
            "/v1/verify/phone" -> {
                val phone = spend(req) ?: return err(401, "invalid_token")
                val address = bearerAddress(headers)
                verified += address
                wallets[address] = phone
                ok("""{"accessToken":"wallet:$address"}""")
            }
            "/v1/verify/phone/revoke" -> {
                spend(req) ?: return err(401, "invalid_token")
                ok("""{"evicted":0}""")
            }
            "/v1/verify/phone/enrollment-grant" -> {
                val phone = spend(req) ?: return err(401, "invalid_token")
                val kind = req.getValue("kind").jsonPrimitive.content
                if (kind == "reroot") {
                    val n = reroots.merge(phone, 1, Int::plus)!!
                    if (n > 1) return err(429, "rate_limited")
                }
                val pk = req["discoveryPubkeySha256"]?.jsonPrimitive?.content
                val claims = buildString {
                    append("""{"phone_number":"${grantNumberOverride ?: phone}","kind":"$kind","jti":"${spent.size}"""")
                    if (pk != null) append(""","pk":"$pk"""")
                    append("}")
                }
                val b64 = Base64.getUrlEncoder().withoutPadding()
                ok("""{"grant":"e30.${b64.encodeToString(claims.encodeToByteArray())}.c2ln","expiresIn":300}""")
            }
            else -> err(404, "not_found")
        }
    }

    /** The ID token's number, once per token. */
    private fun spend(req: kotlinx.serialization.json.JsonObject): String? {
        val token = req.getValue("idToken").jsonPrimitive.content
        if (!spent.add(token)) return null
        return token.split(':')[1]
    }

    private fun bearerAddress(headers: Map<String, String>) = headers.getValue("Authorization").removePrefix("Bearer wallet:")
}

/** Storage in memory, sealing nothing: the platform implementations seal. [splitTokens] false keeps tokens in the state, as before 0.2.1. */
class MemoryStorage(splitTokens: Boolean = true) : McdStorage {
    class Blob : BlobStore {
        var bytes: ByteArray? = null
        var writes = 0
        /** The write (1-based, counted from now) at which the process dies before storing. */
        var crashOnWrite = 0
        override fun read() = bytes
        /** Runs after each stored write, for example to arm a crash elsewhere. */
        var afterWrite: (() -> Unit)? = null
        override fun write(blob: ByteArray) {
            if (++writes == crashOnWrite) throw java.io.IOException("process died")
            bytes = blob
            afterWrite?.invoke()
        }
        override fun delete() { bytes = null }
    }

    val seedBlob = Blob()
    override val seed = SeedVault({ SecretKeySpec(ByteArray(32) { 9 }, "AES") }, seedBlob)
    override val state = Blob()
    override val sessions = Blob()
    val tokenBlob: Blob? = if (splitTokens) Blob() else null

    /** [tokenBlob] where the test knows tokens are split. */
    val tokenRecord: Blob get() = tokenBlob!!
    override val tokens: BlobStore? get() = tokenBlob
    override var protection = StorageProtection.BACKGROUND
    var available = true

    override fun changeProtection(protection: StorageProtection) {
        this.protection = protection
    }

    override fun isAvailable() = available
}
