package com.nodle.mcd.crypto

import com.ionspin.kotlin.crypto.LibsodiumInitializer

/**
 * libsodium, through ionspin's bindings: ristretto255, Ed25519 and ChaCha20-Poly1305 (stack doc
 * section 4). The Swift client uses the same library, so both clients fail in the same places.
 */
internal object Sodium {
    @Volatile
    private var ready = false

    fun ensure() {
        if (ready) return
        synchronized(this) {
            if (!LibsodiumInitializer.isInitialized()) {
                LibsodiumInitializer.initializeWithCallback {}
            }
            check(LibsodiumInitializer.isInitialized()) { "libsodium failed to initialise" }
            ready = true
        }
    }
}
