package com.nodle.mcd.canon

import com.google.i18n.phonenumbers.NumberParseException
import com.google.i18n.phonenumbers.PhoneNumberUtil
import com.google.i18n.phonenumbers.PhoneNumberUtil.PhoneNumberFormat
import com.google.i18n.phonenumbers.PhoneNumberUtil.PhoneNumberType

/** The outcome of canonicalizing one address-book entry. */
public sealed interface Canonical {
    /** The canonical E.164 number. Never formatted: it is on the "Never log" list. */
    public class Accepted(public val e164: String) : Canonical {
        override fun toString(): String = "Accepted(..)"
    }

    /** Not discoverable. Indistinguishable from "not registered" (architecture section 4.4). */
    public data class Rejected(val reason: Reason) : Canonical

    public enum class Reason(public val code: String) {
        PARSE_FAILED("parse_failed"),
        HAS_EXTENSION("has_extension"),
        INVALID_NUMBER("invalid_number"),
        UNSUPPORTED_REGION("unsupported_region"),
        UNACCEPTED_TYPE("unaccepted_type"),
    }
}

/**
 * The canonicalization contract (harness/vectors/canonicalization.md): a total function from a raw
 * address-book string and a default region to canonical E.164 or a reject, run on Google's
 * libphonenumber at the pinned release. The steps and their order are normative.
 */
public class Canonicalizer(
    private val supportedRegions: Set<String> = SUPPORTED_REGIONS,
) {
    private val util = PhoneNumberUtil.getInstance()

    /** [defaultRegion] is an ISO 3166-1 alpha-2 code, or `ZZ` when unknown. */
    public fun canonicalize(raw: String, defaultRegion: String): Canonical {
        val n = try {
            util.parse(raw, defaultRegion)
        } catch (_: NumberParseException) {
            return Canonical.Rejected(Canonical.Reason.PARSE_FAILED)
        }
        return when {
            n.hasExtension() -> Canonical.Rejected(Canonical.Reason.HAS_EXTENSION)
            !util.isValidNumber(n) -> Canonical.Rejected(Canonical.Reason.INVALID_NUMBER)
            util.getRegionCodeForNumber(n) !in supportedRegions -> Canonical.Rejected(Canonical.Reason.UNSUPPORTED_REGION)
            util.getNumberType(n) !in ACCEPTED_TYPES -> Canonical.Rejected(Canonical.Reason.UNACCEPTED_TYPE)
            else -> Canonical.Accepted(util.format(n, PhoneNumberFormat.E164))
        }
    }

    public companion object {
        /**
         * The pinned libphonenumber release, which ships its own metadata. A manifest whose
         * `phone_metadata_version` differs was built for a different contract (stack doc section 5).
         */
        public const val METADATA_VERSION: String = "9.0.43"

        /** Where phone verification is live: the Firebase SMS region policy, read 2026-11-25. */
        public val SUPPORTED_REGIONS: Set<String> = setOf(
            "BG", "CA", "CC", "CN", "CO", "DE", "FK", "GB", "GE", "GL", "IO", "KR", "PR", "SH", "SM", "TH", "TR", "US",
        )

        /** Registration is by SMS, so only these types can be registered. */
        public val ACCEPTED_TYPES: Set<PhoneNumberType> =
            setOf(PhoneNumberType.MOBILE, PhoneNumberType.FIXED_LINE_OR_MOBILE)
    }
}
