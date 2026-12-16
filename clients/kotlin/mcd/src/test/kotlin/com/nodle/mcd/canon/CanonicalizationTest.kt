package com.nodle.mcd.canon

import com.google.i18n.phonenumbers.PhoneNumberUtil
import com.nodle.mcd.E164
import com.nodle.mcd.support.Corpus
import com.nodle.mcd.support.int
import com.nodle.mcd.support.objs
import com.nodle.mcd.support.optStr
import com.nodle.mcd.support.str
import com.nodle.mcd.support.strs
import java.io.File
import java.util.jar.JarFile
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * The canonicalization gate: `harness/vectors/canonicalization.json`. On Android this is close to
 * tautological, since the corpus comes from the same Java library (stack doc section 5, point 3).
 * What it catches is drift: a libphonenumber that is not the pinned release, or a contract step
 * done differently.
 */
class CanonicalizationTest {
    private val c = Corpus.load("canonicalization.json")

    @Test
    fun test_pinned_release_is_on_the_classpath() {
        assertEquals(1, c.int("version"))
        assertEquals(c.str("libphonenumber_version"), Canonicalizer.METADATA_VERSION)
        assertEquals(c.str("metadata_version"), Canonicalizer.METADATA_VERSION)
        val jar = File(PhoneNumberUtil::class.java.protectionDomain.codeSource.location.toURI())
        val found = JarFile(jar).use { it.manifest.mainAttributes.getValue("Bundle-Version") }
        assertEquals(Canonicalizer.METADATA_VERSION, found)
    }

    @Test
    fun test_declared_sets_match_the_corpus() {
        assertEquals(c.strs("supported_regions").toSet(), Canonicalizer.SUPPORTED_REGIONS)
        assertEquals(c.strs("accepted_types").toSet(), Canonicalizer.ACCEPTED_TYPES.map { it.name }.toSet())
        assertEquals(c.strs("reasons").toSet(), Canonical.Reason.entries.map { it.code }.toSet())
    }

    @Test
    fun test_every_case() {
        val canon = Canonicalizer()
        val failures = mutableListOf<String>()
        val cases = c.objs("cases")
        for ((i, case) in cases.withIndex()) {
            val want = case.optStr("e164")?.let { "accept $it" } ?: "reject ${case.str("reject")}"
            val got = when (val r = canon.canonicalize(case.str("raw"), case.str("default_region"))) {
                is Canonical.Accepted -> {
                    assertTrue(E164.isValid(r.e164))
                    "accept ${r.e164}"
                }
                is Canonical.Rejected -> "reject ${r.reason.code}"
            }
            // Fixtures are synthetic numbers from the generator, so naming the case index is safe.
            if (got != want) failures += "case $i (${case.optStr("form")}): want $want, got $got"
        }
        assertTrue(cases.size > 40_000)
        assertEquals(emptyList(), failures.take(20), "${failures.size} of ${cases.size} cases differ")
    }
}
