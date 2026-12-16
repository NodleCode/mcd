# MCD Swift client

The iOS client library for mutual contact discovery.
It implements the client side of L1 (the OPRF directory) and L2 (the rendezvous). The byte layouts
are specified in [`docs/02-wire-formats.md`](../../docs/02-wire-formats.md) and
[`docs/03-l1-artifact-formats.md`](../../docs/03-l1-artifact-formats.md). Where this code and the
docs disagree, the docs win.

## The app's entry point: `MCDClient`

Apps integrate one type, `MCDClient`, designed in
[`docs/integration/01-api-design.md`](../../docs/integration/01-api-design.md). The building blocks
below stay public for the harnesses and for tests, but an app that uses them directly takes on
every protocol rule the facade keeps for it.

| What | Where |
|---|---|
| The facade: user actions, recovery, the daily round, state and events | `Client/MCDClient.swift`, `Client/MCDState.swift` |
| What the app supplies: phone sign-in, contacts, its card, its wallet | `Client/Providers.swift` |
| Production endpoints and the pinned manifest key | `MCDConfig.production` |
| SIWE sessions for the app's wallet, phone verification, grants | `Client/TrustRelay.swift` |
| Privacy Pass minting, one batch per issuer key | `PrivacyPass/` |
| Sealed records and the storage-protection setting | `Client/Storage.swift` |
| The `BGProcessingTask` round (iOS) | `Client/MCDBackground.swift` |

`ClientTests` drives two clients through opt-in, discovery, introduction and leave against an
in-process trust-relay, directory (with a toy builder that publishes the enrolled keys, so the
self-record check matches) and rendezvous. It also covers the session and due-time gates, one
introduction step a day with the lost-response retry inside it, re-root, delete, recovery,
per-number matches, the card's size limit and the signals rule.

## The gate

Every frozen corpus in [`harness/vectors/`](../../harness/vectors/README.md) is read in place by the
tests and fails CI ([`swift.yml`](../../.github/workflows/swift.yml), on macOS and on an iOS Simulator) on
any mismatch:

| Corpus | Test |
|---|---|
| `crypto-kat.json` | `CryptoKATTests`: validation, ordering, `idx`/`k_lo`/`k_hi` from both views, payloads, envelopes, epoch checks |
| `l1-kat.json` | `L1KATTests`: OPRF outputs through the client's blind, verify and finalize, slices, filter, key table, manifests |
| `enroll-kat.json` | `EnrollKATTests`: labels, grant commitments, the chain and all 16 rejected records. Verify-based, since CryptoKit's Ed25519 signatures are randomized |
| `device-kat.json` | `SeedTests`: the device seed derivation and index recovery |
| `canonicalization.json` | `CanonicalizationTests`: all 41,713 rows (see below) |

The VOPRF client is also checked against RFC 9497 Appendix A.1.2
([`Tests/MCDTests/Resources/rfc9497-ristretto255-voprf.json`](Tests/MCDTests/Resources/rfc9497-ristretto255-voprf.json)).

```bash
swift test
xcodebuild test -scheme MCD -destination 'platform=iOS Simulator,name=iPhone 16' CODE_SIGNING_ALLOWED=NO
```

`scripts/check-libsodium.sh` fails unless every architecture of the device, simulator and macOS
slices of `Clibsodium.xcframework` exports each libsodium function the client calls. A device build
is the only link of the device slice, and CI runs none, so a swift-sodium bump to a minimal
libsodium (as ionspin's Android build was) would otherwise surface only on a phone.

## Dependencies

| Need | Library | Why |
|---|---|---|
| Privacy Pass (RFC 9578 type 2) | [`swift-crypto`](https://github.com/apple/swift-crypto) 4.5.2, `_CryptoExtras` | RFC 9474 blind RSA under `RSABSSA_SHA384_PSS_Deterministic`, gated on trust-relay's redemption vectors (`PrivacyPassTests`) |
| ristretto255 | libsodium 1.0.22 via [`swift-sodium`](https://github.com/jedisct1/swift-sodium) 0.12.0 (`Clibsodium`) | Stack doc section 4. libsodium's `is_valid_point` accepts the identity, so the identity is rejected separately |
| VOPRF (RFC 9497) | Built on libsodium's group operations | No Swift library implements ristretto255-SHA512. The RFC's vectors and the L1 corpus gate it |
| HKDF, SHA-2, ChaCha20-Poly1305, Ed25519 | CryptoKit | Ed25519 verification adds the canonical and small-order checks on `A` and `R` that BoringSSL omits (docs/03 section 7.3) |
| Canonicalization | [`libPhoneNumber-iOS`](https://github.com/iziz/libPhoneNumber-iOS) 2.1.4 | Bundles Google's metadata at exactly 9.0.43, the corpus's pinned release. A port of the Java API, so the contract's steps map one to one |

## Canonicalization against the Java corpus

The port agrees with Java on which rows are accepted, and on the E.164 of every accepted row, across
the whole corpus. That part of the test is strict. Two differences needed attention:

- **Unicode digits.** Java accepts any Unicode decimal digit. The port knows only ASCII, fullwidth
  and the two Arabic-Indic ranges, so it failed to parse 1,041 Thai, Devanagari and Bengali rows.
  `Canonicalization.asciiDigits` maps Unicode digits to ASCII before parsing, and mirrors Java's
  alpha path (three or more ASCII letters after the first digit), where Java drops non-ASCII digits.
- **Reject reasons.** 157 rows are rejected by both, with a different reason, almost always
  `parse_failed` here where Java says `invalid_number` (overlong inputs and trailing labels such as
  `(mobile)`) or `has_extension`. They are listed in
  [`canonicalization-known-divergences.json`](Tests/MCDTests/Resources/canonicalization-known-divergences.json).
  An unlisted difference fails the test, and so does a listed one that stops occurring.

## L1 and enrollment

- `L1Client` fetches the manifest and partitions from where the builder's output is published
  (`ArtifactLayout.published`: `manifest.bin` and `partitions/{sha256}.bin`, as
  `mcd-builder publish` writes the bucket, or `.builderDirectory`: `filter-NNNN.bin` and
  `key-table-NNNN.bin`, a local `mcd-builder` output), verifies the manifest against the
  pinned key and its chain, and calls `POST /v1/evaluate` at the manifest's `api_endpoint`. Every
  proof is verified against the key the signed manifest names, never one in the response.
- Partitions are downloaded in full, the filter first (architecture section 4.2), so the host
  learns nothing about which records a client needs. Lookups then run on the device. Fetching only
  a contact's partitions is not offered, since it is never a privacy-neutral default.
- `Directory.checkSelf` is the self-record check of architecture section 4.4, tier 2. After every
  manifest update the app passes its own number's `k_epoch` output and the discovery key and
  generation it enrolled. The result is `.match`, `.missing`, `.staleGeneration` or `.substituted`.
  `Directory.lookup` throws `.selfCheckRequired` until the check returned `.match` for that
  manifest, so no peer key reaches L2 from a directory that publishes something else for the
  device itself.
- `Evaluator` runs an `EvaluationPlan` the app persists: the own number first, chunks sized to the
  day's remaining quota (architecture section 8.1), a smaller retry on a `429` that says what is
  left, and a stop until the next UTC day otherwise. A run returns the outputs of every completed
  batch even when a later one fails, since their quota is spent.
- `EnrollmentClient` enrolls a root, a rotation or a re-root (`POST /v1/enroll`, and
  `POST /v1/enroll/head` for a device that lost its state), computing the label from one `k_log`
  evaluation. `delete(grant:manifest:)` leaves L1 (`POST /v1/enroll/delete`, docs/03 section 7.4) with a
  trust-relay grant of kind `delete`. The bearer token and the enrollment grant come from trust-relay through
  `L1TokenProvider` and `EnrollmentGrantProvider`, calls the app already makes.

## L2

- `L2.derive` checks both numbers, both keys, the private key and self-pairing before deriving
  `idx`, `k_lo` and `k_hi`. `Envelope` seals with a fresh random nonce and opens to a value, never
  an exception: a failure to open is counted.
- `RendezvousClient` speaks rendezvous `v1`: `POST /v1/sync` with
  `Authorization: PrivateToken token=<base64url>` (RFC 9577) and `POST /v1/drop` with no token,
  `idx` always in the body. Tokens come from `PrivacyPassTokenProvider`, since issuance is a
  trust-relay call the app already makes.
- `IntroductionRunner.round` runs match then leave for one pair from a persisted `Introduction`:
  `ack` once the peer's envelope is open, leave on the first sighting of the peer's `ack` if this
  side's own `ack` was already stored, or on an empty peer side after the peer's `ack`, never on an
  empty side alone. A lost `sync` response is retried once, after 2 s plus up to 500 ms of jitter
  (`retryWaitMilliseconds`, `retryJitterMilliseconds`), with a fresh envelope and token, so the
  lost write lands before the retry (architecture section 5.2). A `drop` that fails is retried before anything else, and every pair stops at the 90-day
  cap, counted from the first deposit sent, answered or not.
- `round` takes a `persist` hook and awaits it before every `drop`, so the peer's connection
  material and the decision to leave are durable before the record goes. The caller persists the
  state after each round too.
- Every peer envelope that completes no introduction adds to `failedOpens`: a failure to open, a
  field tag no suite uses yet, or a rejected day. `Introduction.reportFailedOpens` hands the sum
  over all states to the app's `FailedOpenReporter` and clears it. How that report reaches the
  operator is still open (architecture section 5.4).
- The peer's manifest claims (docs/02 section 6) are kept per epoch in `peerViews`, also after the
  pair leaves, until `resolveViews` compares them as this side's manifests arrive.
- `MCDClient` schedules: one index per request, a randomized daily window, and no `sync` in the
  session of the L1 lookup that produced the index, nor within a day of it.

## Keys

- `DeviceSeed` is the one account secret. `keys(index:)` derives a discovery key `x` and the
  Ed25519 seed of `sk_enroll` under docs/03 section 8: HKDF-SHA-256 under `nodle/mcd/device/v1/x`
  and `nodle/mcd/device/v1/enroll`, with `u32(i)` a key index local to the seed (0 at the seed's
  first enrollment, +1 per rotation), never the generation. `index(of:upTo:)` recovers the index of
  a seed received without it. The Kotlin client derives the same keys, so a seed moves between
  platforms.
- `SeedVault.device()` keeps the seed sealed under a Secure Enclave P-256 key (ECDH with an
  ephemeral key, HKDF, AES-GCM), in a Keychain item that is device-only and never synced. The
  enclave key's handle sits in a second such item. The private key never leaves the enclave, so
  an encrypted device backup, which may hold both items, opens only on this device.
- `SeedUnavailable.cannotOpen` is permanent (re-root). `sealingKeyUnavailable` is transient, for
  example a device that locked mid-operation: retry, never re-root on it.
- CI tests the vault with a software key and an in-memory store. The real enclave and Keychain
  tests run where they can (an Apple silicon Mac covers the enclave) and skip in an unsigned test
  process, which has no Keychain entitlement. The harness app is where both run for real.

## Never log

Phone numbers, keys, tokens, nonces and `idx` must never reach a log (AGENTS.md). The library logs
nothing, and every type that holds one of them prints a redacted description.
