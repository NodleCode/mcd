package com.nodle.mcd.harness

import com.nodle.mcd.client.ArtifactLayout
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class HarnessConfigTest {
    private val key = "d5f57939b6b49676887c66be764615f0df2113d6bb354f864f689941bc124989"

    @Test
    fun test_local_services_need_a_debug_build() {
        val local = HarnessConfig.LOCAL.copy(manifestKeyHex = key)
        assertTrue(local.isComplete)
        assertEquals(ArtifactLayout.BUILD_DIRECTORY, local.toMcdConfig(debug = true).artifactLayout)
        // Plain HTTP to local services is refused outside a debug build.
        assertFailsWith<IllegalArgumentException> { local.toMcdConfig(debug = false) }
        assertFalse(HarnessConfig.LOCAL.isComplete)
    }

    @Test
    fun test_production_fields_map_to_the_client() {
        val prod = HarnessConfig.fromFields(
            mapOf(
                "trustRelayUrl" to "https://trust-relay.nodle.com",
                "artifactsUrl" to "https://storage.googleapis.com/nodle-network-production-mcd-l1-artifacts/l1/production/",
                "artifactsArePublished" to "true",
                "rendezvousUrl" to "https://rendezvous.nodle.com",
                "manifestKeyHex" to key.uppercase(),
            ),
        )
        val c = prod.toMcdConfig(debug = false)
        assertEquals(ArtifactLayout.BUCKET, c.artifactLayout)
        assertEquals(key, c.manifestKeyHex)
    }
}
