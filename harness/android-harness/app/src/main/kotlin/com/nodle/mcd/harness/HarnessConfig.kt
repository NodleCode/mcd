package com.nodle.mcd.harness

import android.content.Context
import com.nodle.mcd.client.ArtifactLayout
import com.nodle.mcd.client.McdConfig

/**
 * Where the harness points. The defaults are local services on the development machine, reached
 * from the emulator at 10.0.2.2 and from a phone on the same network by editing the hosts. Any
 * deployed stack is entered field by field.
 */
data class HarnessConfig(
    val trustRelayUrl: String,
    /** Where `manifest.bin` is: a served `mcd-builder build` directory, or the published bucket. */
    val artifactsUrl: String,
    /** True for the bucket `mcd-builder publish` writes (`partitions/{sha256}.bin`). */
    val artifactsArePublished: Boolean,
    val rendezvousUrl: String,
    /** The manifest's Ed25519 key, 64 hex characters. Every manifest is verified against it. */
    val manifestKeyHex: String,
    val siweDomain: String,
    val siweUri: String,
    val siweChainId: Long,
    /** The bare hosts in the Privacy Pass challenge (architecture section 5.2). */
    val issuerName: String,
    val originInfo: String,
    /** Region for address-book numbers without a country code. */
    val defaultRegion: String,
    /** Emulators have no secure hardware. Never set it on a phone. */
    val allowSoftwareKeys: Boolean,
) {
    /** Whether the manifest key is entered: the client cannot be built without it. */
    val isComplete: Boolean get() = manifestKeyHex.length == 64

    /** The client's configuration. Plain HTTP only in a debug build pointed at local services. */
    fun toMcdConfig(debug: Boolean): McdConfig = McdConfig(
        trustRelayUrl = trustRelayUrl,
        siweDomain = siweDomain,
        siweUri = siweUri,
        siweChainId = siweChainId,
        artifactsUrl = artifactsUrl,
        manifestKeyHex = manifestKeyHex.lowercase(),
        rendezvousUrl = rendezvousUrl,
        issuerName = issuerName,
        originInfo = originInfo,
        allowInsecureHttp = debug,
        artifactLayout = if (artifactsArePublished) ArtifactLayout.BUCKET else ArtifactLayout.BUILD_DIRECTORY,
        // TestTiming in debug builds (src/debug), null in release. It applies only once verified on
        // one of the reserved numbers (guide 02, section 9.1).
        cadence = HarnessCadence.cadence,
    )

    fun save(context: Context) {
        prefs(context).edit().apply {
            FIELDS.forEach { (k, get) -> putString(k, get(this@HarnessConfig)) }
        }.apply()
    }

    companion object {

        val LOCAL = HarnessConfig(
            trustRelayUrl = "http://10.0.2.2:3001",
            artifactsUrl = "http://10.0.2.2:8090",
            artifactsArePublished = false,
            rendezvousUrl = "http://10.0.2.2:8081",
            manifestKeyHex = "",
            siweDomain = "localhost",
            siweUri = "http://localhost:3001",
            siweChainId = 324,
            issuerName = "localhost",
            originInfo = "localhost",
            defaultRegion = "US",
            allowSoftwareKeys = false,
        )

        val FIELDS: List<Pair<String, (HarnessConfig) -> String>> = listOf(
            "trustRelayUrl" to { it.trustRelayUrl },
            "artifactsUrl" to { it.artifactsUrl },
            "artifactsArePublished" to { it.artifactsArePublished.toString() },
            "rendezvousUrl" to { it.rendezvousUrl },
            "manifestKeyHex" to { it.manifestKeyHex },
            "siweDomain" to { it.siweDomain },
            "siweUri" to { it.siweUri },
            "siweChainId" to { it.siweChainId.toString() },
            "issuerName" to { it.issuerName },
            "originInfo" to { it.originInfo },
            "defaultRegion" to { it.defaultRegion },
            "allowSoftwareKeys" to { it.allowSoftwareKeys.toString() },
        )

        fun load(context: Context): HarnessConfig {
            val p = prefs(context)
            fun s(k: String, d: String) = p.getString(k, null) ?: d
            val d = LOCAL
            return HarnessConfig(
                trustRelayUrl = s("trustRelayUrl", d.trustRelayUrl),
                artifactsUrl = s("artifactsUrl", d.artifactsUrl),
                artifactsArePublished = s("artifactsArePublished", d.artifactsArePublished.toString()).toBoolean(),
                rendezvousUrl = s("rendezvousUrl", d.rendezvousUrl),
                manifestKeyHex = s("manifestKeyHex", d.manifestKeyHex),
                siweDomain = s("siweDomain", d.siweDomain),
                siweUri = s("siweUri", d.siweUri),
                siweChainId = s("siweChainId", d.siweChainId.toString()).toLongOrNull() ?: d.siweChainId,
                issuerName = s("issuerName", d.issuerName),
                originInfo = s("originInfo", d.originInfo),
                defaultRegion = s("defaultRegion", d.defaultRegion),
                allowSoftwareKeys = s("allowSoftwareKeys", d.allowSoftwareKeys.toString()).toBoolean(),
            )
        }

        /** Endpoints only: nothing secret or personal is kept in preferences, which back up. */
        private fun prefs(context: Context) = context.getSharedPreferences("harness-config", Context.MODE_PRIVATE)

        fun fromFields(values: Map<String, String>): HarnessConfig {
            val d = LOCAL
            fun s(k: String, def: String) = values[k]?.trim()?.ifEmpty { null } ?: def
            return HarnessConfig(
                trustRelayUrl = s("trustRelayUrl", d.trustRelayUrl),
                artifactsUrl = s("artifactsUrl", d.artifactsUrl),
                artifactsArePublished = s("artifactsArePublished", "false").toBoolean(),
                rendezvousUrl = s("rendezvousUrl", d.rendezvousUrl),
                manifestKeyHex = values["manifestKeyHex"]?.trim().orEmpty(),
                siweDomain = s("siweDomain", d.siweDomain),
                siweUri = s("siweUri", d.siweUri),
                siweChainId = s("siweChainId", d.siweChainId.toString()).toLongOrNull() ?: d.siweChainId,
                issuerName = s("issuerName", d.issuerName),
                originInfo = s("originInfo", d.originInfo),
                defaultRegion = s("defaultRegion", d.defaultRegion).uppercase(),
                allowSoftwareKeys = s("allowSoftwareKeys", "false").toBoolean(),
            )
        }
    }
}
