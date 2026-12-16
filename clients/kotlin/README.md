# Kotlin client

The Android client library for mutual contact discovery.
It implements the client side of L1 and L2. The normative formats are in
[`docs/02-wire-formats.md`](../../docs/02-wire-formats.md) and
[`docs/03-l1-artifact-formats.md`](../../docs/03-l1-artifact-formats.md), and `crates/mcd-core` is
the normative implementation. Where this library and either one disagree, this library is the bug.

## For apps: `McdClient`

An app uses one class, `com.nodle.mcd.client.McdClient`, and supplies providers: the phone
verifier, the contacts, its contact card, its wallet signer and storage. Every protocol rule (match
then leave, persist before `drop`, the one retry of a lost `sync`, the self-record gate, rule 7's
session, delay and connection gates, token handling, failed-open counting) is inside it. On Android,
`mcd-android` adds `McdAndroid.create`, `AndroidMcdStorage` (the seed sealed under a Keystore key,
the other records in software under a Keystore-wrapped data key) with the user's
`StorageProtection` choice, and the `McdRoundWorker` scheduled by `McdScheduler`. `mcd-testing`
holds `TestTiming`, the faster cadence for end-to-end tests on reserved numbers: apps add it with
`debugImplementation` only, so no release build carries it. The design is
[`docs/integration/01-api-design.md`](../../docs/integration/01-api-design.md); the Android harness
is its first user. The building blocks below stay public for the harnesses and scripted checks.

## The gate

Every corpus in [`harness/vectors/`](../../harness/vectors/README.md) runs in CI (job
`kotlin-client`), read from the canonical file, never a copy:

| Corpus | Test | Covers |
|---|---|---|
| `l1-kat.json` | `L1KatTest` | OPRF outputs through blind, a proven evaluation and finalize, filter and key-table derivations, records, directories, bad manifests |
| `crypto-kat.json` | `L2KatTest` | Validation, ordering, `idx`, `k_lo`, `k_hi` and `side` from both views, rejected pairs, payloads, envelopes, epoch checks |
| `enroll-kat.json` | `EnrollKatTest` | `k_log` labels, the signed message, signatures, record hashes, grant commitments, 16 rejected records with their reason |
| `device-kat.json` | `DeviceSeedTest` | The device seed derivation: HKDF outputs, `x_i`, `sk_enroll`, both public keys at four indexes for three seeds, index recovery |
| `canonicalization.json` | `CanonicalizationTest` | 41,713 cases at libphonenumber 9.0.43, and the pinned release on the classpath |

RFC 9497 Appendix A.1.2 and RFC 9380 Appendix K.3 validate the VOPRF client against the standard
(`VoprfTest`). A mismatch with a corpus is a bug here or a finding to raise, never a reason to edit
the corpus.

## Libraries

| Need | Library | Why |
|---|---|---|
| ristretto255, Ed25519, ChaCha20-Poly1305 | libsodium through [`ionspin/kotlin-multiplatform-libsodium`](https://github.com/ionspin/kotlin-multiplatform-libsodium) 0.9.6 | Stack doc section 4. Same library as the Swift client, so both fail in the same places. JNA, so the corpus tests run on a plain JVM against the binding's desktop build. On Android, `mcd-android` packages its own libsodium (below) |
| HKDF-SHA-256 | BouncyCastle `HKDFBytesGenerator` | libsodium's HKDF is not bound. The stack doc already plans BouncyCastle for ML-KEM and blind RSA |
| Ed25519 key validation | BouncyCastle `validatePublicKeyPartial` | Canonical and not of small order, exactly docs/03 section 7.3's rule for `A` |
| Canonicalization | Google libphonenumber, `strictly` 9.0.43 | The corpus's release. A consumer resolving another release fails its build |

**Ed25519 verification goes through libsodium, not BouncyCastle.** BouncyCastle 1.87's
`Ed25519.verify` accepts the enrollment corpus's `small_order_r` and `r_with_order_4_component`
records, which docs/03 section 7.3 rejects. libsodium at the pinned release rejects both. libsodium's
development branch accepts the second, so an upgrade of the binding fails `EnrollKatTest` rather than
shipping.

The VOPRF client (blind, batched DLEQ verification, finalize) is RFC 9497's composition over
libsodium's group. No Kotlin VOPRF library exists, and the stack doc names none.

### libsodium on Android

The binding's Android AAR ships libsodium 1.0.20 built `--enable-minimal`: no ristretto255 in any
ABI, so key derivation and every OPRF call fail on a device with `UnsatisfiedLinkError`. 0.9.6 is the binding's
latest release. The binding loads whichever `libsodium.so` the APK holds, so `mcd-android` builds a
full one and ships it in its AAR:

- `:mcd-android:buildLibsodium` fetches the libsodium 1.0.22 release tarball, the release the Swift
  client's `Clibsodium` bundles, checks it against a pinned SHA-256 (of the tarball whose minisign
  signature verifies under libsodium's release key), and runs libsodium's own
  `dist-build/android-*.sh` with `LIBSODIUM_FULL_BUILD=1` for `arm64-v8a`, `armeabi-v7a`, `x86` and
  `x86_64` at API 26. It needs an NDK: `ANDROID_NDK_HOME`, else the newest one in the SDK.
- An app takes ours over the binding's with
  `packaging { jniLibs.pickFirsts += "lib/*/libsodium.so" }`. Which copy wins is not something to
  trust: the Android harness's `checkDebugLibsodium` and `checkReleaseLibsodium` run `llvm-nm` over
  each APK's `libsodium.so` and fail unless every ABI exports the eight ristretto255 functions
  `Ristretto.kt` calls and leaves no import unresolved (a library dlopen would refuse). CI runs
  both.
- The build points configure at the NDK's `llvm-ar` and `llvm-ranlib`. On macOS it otherwise picks
  the host's, which index ELF archives as Mach-O and leave the CPU-specific implementations
  unresolved.
- `LibsodiumDeviceTest` (instrumented, not in CI) runs `device-kat.json` and an OPRF blind,
  evaluate and unblind on a device or emulator:
  `./gradlew :mcd-android:connectedDebugAndroidTest`.

From 1.0.20 to 1.0.22, libsodium's Ed25519 verification and ristretto255 code changed only in
constant-time hardening, so the JVM corpus results carry over to the device.

## L1 client

`DirectoryClient` fetches the manifest and both artifacts through an `ArtifactSource`, verifies the
manifest against the pinned key and every partition against the manifest, and checks the chain
against the manifest the app already holds: no rollback, one manifest per epoch, a direct successor
must chain, and a later epoch after a gap is a deliberate resync.

`evaluate` blinds a batch, calls `POST /v1/evaluate` and verifies the batched DLEQ proof against the
manifest's `oprf_public_key` (or `log_public_key` for the enrollment label) before returning any
output. It spends the daily quota of architecture section 8.1 progressively: the app passes the
`QuotaState` and the `pending` list from the previous run, puts its own number first, and calls again
on a later UTC day. A `429` that states a smaller `remaining` is retried at that size, and one with
nothing left ends the day.

`Directory.checkSelf` is the self-record check of architecture section 4.4, tier 2. After every
manifest update the app passes its own number's `k_epoch` output and the discovery key and generation
it enrolled. The result is `MATCH`, `MISSING`, `STALE_GENERATION` or `SUBSTITUTED`. `Directory.lookup`
throws `SelfCheckRequiredException` until the check returned `MATCH` for that manifest, so no peer key
reaches L2 from a directory that publishes something else for the device itself.

`BucketArtifactSource` reads the bucket `mcd-builder publish` writes (docs/04-deployment.md):
`manifest.bin`, then each partition at `partitions/{sha256}.bin` by the hash the verified manifest
lists, filter first. `HttpArtifactSource` reads `mcd-builder build`'s local file names, for testing
against local services. All network calls go through `HttpTransport`,
blocking, and must run off the main thread.

## Keys and enrollment

One account seed yields a sequence of key pairs, each a discovery key `x` and an enrollment signer
`sk_enroll` (`DeviceSeed`, architecture section 3). Pairs are numbered by a key index local to the
seed, 0 for its first enrollment and one more per rotation, not by the published generation: a device
that lost its seed only learns the generation from `/v1/enroll/head`, under a grant that must already
commit to the new keys. `SeedVault` seals the seed with AES-256-GCM under a wrapping key, atomically
across every vault in the process, and `mcd-android` supplies the Android pieces:
`KeystoreWrappingKey` (Android Keystore, StrongBox where the device has it, the TEE otherwise,
non-exportable, and a software-backed key refused) and `NoBackupFileStore` (`noBackupFilesDir`, so no
cloud backup carries it). `androidSeedVault(context)` wires both.

**The seed derivation is frozen** in docs/03 section 8 and gated on `device-kat.json`, so a seed
moved between an Android device and an iOS one derives the same keys on both.

`EnrollmentClient` appends generations through `POST /v1/enroll`: a root and a re-root under
trust-relay's enrollment grant, for which the app sends `GenerationKeys.grantCommitment()` as
`discoveryPubkeySha256`, and a rotation signed by the current `sk_enroll`. A device that lost its
state asks `POST /v1/enroll/head` for the generation and `prev` to re-root at. Each link is checked
locally against the corpus-gated rules before it is sent, so a bug fails before it spends a grant.
The label comes from `DirectoryClient.evaluate(..., key = OprfKey.LOG)` once, and never changes.
`delete(grant)` leaves L1 (`POST /v1/enroll/delete`, docs/03 section 7.4) with a trust-relay grant of
kind `delete`, requested with no `discoveryPubkeySha256`; afterwards the next enrollment is a root at
generation 0 under new keys.

## L2 rendezvous

`RendezvousClient` speaks rendezvous `v1` (architecture section 5.2): `POST /v1/sync` with
`Authorization: PrivateToken token=<base64url>` and `idx` in the body only, and `POST /v1/drop` with
no credential. Tokens come from a `PrivacyPassTokens` the app implements, since issuance is a
trust-relay call it already makes. No response, or a body that does not parse, is `Lost`, never an
empty peer side.

`Introduction` runs match then leave for one pair, one `step` per daily cadence at a randomised time
and never in the session of the L1 lookup. It sets `ack` after opening the peer's envelope, leaves on
the **first** sighting of the peer's `ack` when its own was stored before, or on an empty peer side
after having seen that `ack`, and never on an empty side alone. A lost response is retried once,
after `RETRY_WAIT_MILLIS` (2 s) plus up to `RETRY_JITTER_MILLIS` (500 ms), with a fresh envelope and
token: the wait lets the lost write land before the retry (architecture section 5.2). Deposits nobody answers stop and drop after 90 days. The rules
are `harness/sim`'s `FirstAck` client with `--retry`. Persist `IntroductionState` after every step,
on the device only: it holds the peer's connection material. The `persist` callback the app passes
to `Introduction` saves the state and returns once it is durable; it runs before every `drop`, so a
crash after a committed `drop` restores a state that retries the `drop` rather than syncing again.
The first deposit's day is recorded before the `sync` is sent, so a write that commits behind an
error status still starts the 90-day cap and is dropped on removal.

Every peer envelope that completes no introduction adds to `IntroductionState.failedOpens`: a failure
to open, a field tag no suite uses yet, or a rejected day. `Introduction.reportFailedOpens` hands the
sum over all states to the app's `FailedOpenReporter` and clears it. How that report reaches the
operator is still open (architecture section 5.4).

## Privacy Pass issuance

`PrivacyPassIssuer` is the client half of RFC 9578 issuance protocol 2 against trust-relay's
batched `POST /v1/privacy-pass/token-request`: it reads the issuer directory, blinds each
`token_input` under the current key with BouncyCastle's `RSABSSA-SHA384-PSS-Deterministic`, and
finalizes the 354-octet tokens `RendezvousClient` spends through `PrivacyPassTokens`. The
Randomized variant, BouncyCastle's other option, yields tokens every origin refuses. `TokenChallenge`
holds the frozen challenge, production by default. The wallet bearer goes only to an `issuer-request-uri`
on the issuer's own HTTPS origin; plain HTTP needs `allowInsecureHttp`, for local services only. `PrivacyPassTest` is gated on trust-relay's
redemption vectors: tokens this client mints pass the same checks the fixture's valid tokens pass.

## Never log

The library has no logging. Types that hold a number, key, OPRF output, `idx` or connection material
override `toString` to print nothing of it, and exception messages carry reason codes only (AGENTS.md
"Never log"). Tests assert both.

## Build

JDK 21. The wrapper pins Gradle by checksum, and `gradle/verification-metadata.xml` pins every
dependency.

```bash
./gradlew :mcd:test :mcd:koverVerify :mcd-android:assembleRelease
```

The Android module needs the Android SDK (`ANDROID_HOME`, or `sdk.dir` in `local.properties`) and
an NDK, `make` and network access to GitHub for libsodium (see "libsodium on Android").

After changing a dependency, regenerate the checksums and review the diff:

```bash
./gradlew --write-verification-metadata sha256 :mcd:test :mcd:koverVerify :mcd-android:assembleRelease
```

Run it with an empty `GRADLE_USER_HOME`, so POMs a warm cache skips are recorded too. AGP's `aapt2`
is per operating system: keep the `-linux.jar` checksum the CI runner needs beside the one your
machine records.
