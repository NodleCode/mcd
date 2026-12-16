package com.nodle.mcd.staging

import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** The saved wallet signs staging sessions: it must stay owner-only and be shared, never half-written. */
class WalletFileTest {
    private val dir = Files.createTempDirectory("wallet-test")
    private val file = dir.resolve("sub/wallet.key").toFile()
    private fun mode() = PosixFilePermissions.toString(Files.getPosixFilePermissions(file.toPath()))

    @Test
    fun test_created_owner_only_then_reused() {
        val (w1, reused1) = loadOrCreateWallet(file)
        val (w2, reused2) = loadOrCreateWallet(file)
        assertFalse(reused1)
        assertTrue(reused2)
        assertEquals(w1.address, w2.address)
        assertEquals("rw-------", mode())
        assertEquals(listOf("wallet.key"), file.parentFile.list()!!.toList())
    }

    @Test
    fun test_a_readable_saved_key_is_made_owner_only() {
        val (w1, _) = loadOrCreateWallet(file)
        Files.setPosixFilePermissions(file.toPath(), PosixFilePermissions.fromString("rw-r--r--"))
        assertEquals(w1.address, loadOrCreateWallet(file).first.address)
        assertEquals("rw-------", mode())
    }

    @Test
    fun test_concurrent_creators_share_one_wallet() {
        val pool = Executors.newFixedThreadPool(8)
        val addresses = pool.invokeAll(List(8) { Callable { loadOrCreateWallet(file).first.address } }).map { it.get() }
        pool.shutdown()
        assertEquals(1, addresses.toSet().size)
        assertEquals(listOf("wallet.key"), file.parentFile.list()!!.toList())
    }
}
