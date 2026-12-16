package com.nodle.mcd.harness

import com.nodle.mcd.client.Cadence
import com.nodle.mcd.testing.TestTiming

/** Debug builds: test timing for the fictional Firebase test numbers reserved for MCD app testing. */
object HarnessCadence {
    val cadence: Cadence = TestTiming(setOf("+16505550150", "+16505550151"))
}
