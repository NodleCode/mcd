# Phone-number canonicalization

**Status:** corpus version 1, generated from Google libphonenumber (Java) `9.0.43`.

This is the contract that [stack doc section 5](../../docs/01-implementation-stack.md#5-phone-number-canonicalization)
asks us to own: a total function from a raw address-book string and a default region to canonical
E.164 or a reject. The Kotlin and Swift clients run it with their platform's libphonenumber, and
both are gated on [`canonicalization.json`](canonicalization.json). The backend never parses a phone
number.

## The contract

Given `raw` (any string) and `default_region` (an ISO 3166-1 alpha-2 code, or `ZZ` for unknown),
apply these steps in order. The first one that fails decides the reject reason.

| Step | Check | Reject reason |
|---|---|---|
| 1 | `parse(raw, default_region)` succeeds | `parse_failed` |
| 2 | The parsed number has no extension | `has_extension` |
| 3 | `isValidNumber` | `invalid_number` |
| 4 | `getRegionCodeForNumber` is a supported region | `unsupported_region` |
| 5 | `getNumberType` is an accepted type | `unaccepted_type` |
| 6 | Accept: `format(number, E164)` | |

A rejected contact is not looked up. It is not discoverable, which architecture section 4.4 already
requires to be indistinguishable from "not registered". So the contract rejects whenever it is
unsure, and never guesses.

Validity comes before the region check on purpose. A number in an unsupported region still has to
parse and validate the same way in every implementation to land on `unsupported_region` rather than
`invalid_number`, so the drift regions below test the parser, not only the allow-list.

### Accepted types

`MOBILE` and `FIXED_LINE_OR_MOBILE`. The second is what libphonenumber returns where mobile and
fixed ranges overlap, as in the US and Canada. Registration is by SMS, so other types cannot be
registered, and looking them up would only spend L1 quota.

### Supported regions

The regions where phone verification is live: the Firebase project's SMS region policy, read on
2026-11-25.

`BG`, `CA`, `CC`, `CN`, `CO`, `DE`, `FK`, `GB`, `GE`, `GL`, `IO`, `KR`, `PR`, `SH`, `SM`, `TH`,
`TR`, `US`

A number outside these regions cannot register, so it is rejected. The region is the number's own
region, not the default region and not the calling code. `+44 7781 123456` is Guernsey (`GG`), and
`+1 876 ...` is Jamaica (`JM`), so both are rejected.

**Changing the SMS region policy without changing this list is a bug.** A region added to the
policy and not here can register users that nobody can discover.

### Reject reasons

| Reason | Meaning |
|---|---|
| `parse_failed` | libphonenumber could not parse the input |
| `has_extension` | The input carries an extension (`ext.`, `x`, `;ext=` and so on) |
| `invalid_number` | Parsed, but not a valid number in the pinned metadata |
| `unsupported_region` | Valid, but its region is not a supported region |
| `unaccepted_type` | Valid in a supported region, but not an accepted type |

The `reject` value is normative: an implementation must reject with the same reason. For
`parse_failed`, a `detail` field records libphonenumber's error type: `INVALID_COUNTRY_CODE`,
`NOT_A_NUMBER`, `TOO_SHORT_AFTER_IDD`, `TOO_SHORT_NSN` or `TOO_LONG`. `detail` is informative, since
the ports do not share Java's error types, and a client need not match it.

## The corpus

[`canonicalization.json`](canonicalization.json) is ASCII. Every other character in a `raw` string is
a `\u` escape, so unicode digits and whitespace are visible in review.

| Field | Meaning |
|---|---|
| `version` | Corpus version. Any change to an expected value is a new version |
| `libphonenumber_version` | The pinned Java release |
| `metadata_version` | The metadata release. The Java library ships its metadata inside the release, so the two are equal |
| `seed` | The generator's seed |
| `supported_regions`, `accepted_types`, `reasons` | As above |
| `cases[].raw` | The input string |
| `cases[].default_region` | The default region |
| `cases[].e164` | The expected canonical number, when accepted |
| `cases[].reject`, `cases[].detail` | The expected reject reason, and its informative detail |
| `cases[].form` | Informative. How the generator wrote the input, such as `national+separator+unicode_digits` |
| `cases[].note` | Informative. Why a hand-written case is there |

The cases are:

- **Hand-written hard cases** (`form` is `hard`), each with a `note`. Mexico's dropped mobile `1` and
  its old `044`, `045` and `01` prefixes, Argentina's mobile `9` and `15`, Brazil's ninth digit and
  carrier codes, India's trunk `0`, the 10-digit renumbering in Côte d'Ivoire (2021) and Benin
  (2024), Colombia's fixed-line renumbering (2021), shared calling codes (`+1`, `+44`, `+61`, `+7`),
  Italy's leading zero, San Marino through Italy's `0549`, and unicode digits, spaces, dashes and
  bidi marks.
- **2000 generated cases per supported region.** Numbers are sampled at random from the region's
  number ranges and classified by libphonenumber, then written the way address books hold them:
  E.164, international, national, RFC 3966, dialled from the region, `00` prefixes, a trunk `0`
  kept after the country code, `(0)`, bare national digits and the country code without `+`. Some
  are then decorated with other separators, parentheses, dropped or extra digits, extensions,
  keypad letters, labels, unicode digits, unicode whitespace and dashes, and padding. About half
  are accepted-type numbers of the region, a fifth are other types, and the rest are invalid
  numbers, other regions sharing the calling code, numbers from other supported regions, and
  garbage.
- **400 generated cases per drift region**: `AR`, `AU`, `BJ`, `BR`, `CI`, `GG`, `IM`, `IN`, `IT`,
  `JE`, `JM`, `KZ`, `MX`, `RU`. These default regions are unsupported, so their own numbers reject,
  but numbers from supported regions dialled from them still accept.

## Regenerating

The generator lives in [`harness/canon/`](../canon/) and needs JDK 21:

```bash
cd harness/canon && ./gradlew run
```

Gradle checks the libphonenumber jar against the SHA-256 in
[`gradle/verification-metadata.xml`](../canon/gradle/verification-metadata.xml), and the wrapper
pins Gradle by checksum too. The generator refuses to run if the libphonenumber on its classpath is
not the pinned release, or if this file disagrees with it. The region list paragraph, the backticked
types under "Accepted types", the rows and error types under "Reject reasons" and the version in
the status line must equal the generator's values exactly, with nothing missing and nothing extra. CI regenerates the corpus and fails on any difference, so the corpus changes only when the
generator or the pinned release does.

## Changing the corpus

Any change to an expected value changes what clients compute, which architecture section 3 treats
like a key rotation. So:

1. Bump the pinned release or change the contract in a PR of its own, and bump `CORPUS_VERSION`.
2. Regenerate and read the diff. Every changed expected value is a number whose canonical form or
   acceptance changed for real users.
3. Update this file's status line and the clients' pinned libphonenumber or metadata in step.

A metadata bump that moves no expected value still needs step 3, since the corpus samples numbers
rather than enumerating them.
