package com.nodle.mcd.harness.wallet

import com.nodle.mcd.trustrelay.Siwe
import org.bouncycastle.crypto.ec.CustomNamedCurves
import java.math.BigInteger
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class WalletTest {
    @Test
    fun test_addresses_match_known_keys() {
        // Private key 1, and Hardhat's well-known account 0: public test keys, never funded here.
        assertEquals("0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf", Wallet.fromBytes(ByteArray(31) + byteArrayOf(1)).address)
        assertEquals(
            "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
            Wallet.fromBytes("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80".hexToByteArray()).address,
        )
    }

    @Test
    fun test_eip55_examples() {
        // From EIP-55.
        for (a in listOf("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359", "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB")) {
            assertEquals(a, Wallet.checksumAddress(a.removePrefix("0x").lowercase().hexToByteArray()))
        }
    }

    @Test
    fun test_personal_sign_recovers_to_the_address_with_a_low_s() {
        val half = CustomNamedCurves.getByName("secp256k1").n.shiftRight(1)
        repeat(20) {
            val w = Wallet.generate()
            val msg = Siwe.message("localhost", w.address, "http://localhost:3001", 324, "n$it", "2026-11-27T00:00:00Z")
            val sig = w.signPersonal(msg).removePrefix("0x").hexToByteArray()
            assertEquals(65, sig.size)
            val r = BigInteger(1, sig.copyOfRange(0, 32))
            val s = BigInteger(1, sig.copyOfRange(32, 64))
            assertTrue(s <= half)
            val v = sig[64].toInt()
            assertTrue(v == 27 || v == 28)
            val q = Wallet.recover(v - 27, r, s, Wallet.eip191Hash(msg))!!
            val address = Wallet.checksumAddress(Wallet.keccak256(q.getEncoded(false).copyOfRange(1, 65)).copyOfRange(12, 32))
            assertEquals(w.address, address)
            assertEquals(w.address, Wallet.fromBytes(w.export()).address)
        }
    }

    @Test
    fun test_siwe_message_shape_matches_trust_relay_tests() {
        // trust-relay's own parser test fixture (services/siwe/parse.rs), with its nonce filled in.
        assertEquals(
            "localhost wants you to sign in with your Ethereum account:\n0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266\n\n\n" +
                "URI: http://localhost:3001\nVersion: 1\nChain ID: 324\nNonce: abc\nIssued At: 2021-09-30T16:25:24Z",
            Siwe.message("localhost", "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266", "http://localhost:3001", 324, "abc", "2021-09-30T16:25:24Z"),
        )
    }
}
