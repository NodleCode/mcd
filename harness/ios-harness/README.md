# iOS harness

The device harness for the Swift client,
laid out like whisper-connect's: this package holds the logic and its tests, and
[`../ios-harness-app`](../ios-harness-app) is a thin SwiftUI app over it. No Nodle App
dependency. It has not run on an iPhone yet, nor in a cross-platform introduction. CI runs its package tests and builds the app for the iOS Simulator.

## What the harness supplies to the facade

The harness drives `MCDClient`, the facade the Nodle apps integrate
([`docs/integration/01-api-design.md`](../../docs/integration/01-api-design.md)), through the
providers an app supplies. Every protocol rule (sessions, phone verification, grants, quota-bounded
discovery, the self-record check, match then leave, Privacy Pass, persistence) is in the library,
and its tests are in `clients/swift`.

| Provider | Harness implementation |
|---|---|
| `WalletSigner` | `EthereumAccount`: the harness's own secp256k1 wallet, sealed under a Secure Enclave key. In the Nodle App it is the app's own wallet (decision D1) |
| `PhoneVerifier` | The app's `FirebasePhoneSignIn`. A second credential within 240 s of a sign-in is a forced token refresh, so opt-in takes one SMS code |
| `ContactsSource` | `HarnessContacts`, filled from `CNContactStore` by the app |
| `ContactCardSource` | `HarnessCard`: the wallet's address, the Paths L2 card shape (decision D5) |
| `MCDStorage` | `HarnessDirectory.storage()`: `SealedFileStorage` in a per-environment directory excluded from backup, under its own Secure Enclave keys |
| Scheduling | `MCDBackground` registers the round as a `BGProcessingTask`. The app calls `onForeground()` on every activation |

## Configuration

The app imports one **configuration** (`HarnessConfig`): endpoints, the `TokenChallenge` hosts, the
pinned manifest key, the artifact layout, and trust-relay's SIWE domain, URI and chain ID.
`HarnessConfig.production`, and the app's "Fill production template" button, hold production's
values, which are the facade's `MCDConfig.production`. Each environment's records live in their own
directory, named after its endpoints and manifest key.

The dev mode that imported tokens and grants minted elsewhere is gone: the facade owns trust-relay
sessions, so the harness signs in for real, with Firebase test numbers where a real SMS is not wanted.

## Libraries added for live sign-in

| Need | Library | Why |
|---|---|---|
| secp256k1 recoverable ECDSA | [`swift-secp256k1`](https://github.com/21-DOT-DEV/swift-secp256k1) 0.25.1, `libsecp256k1` with the `recovery` trait | bitcoin-core's libsecp256k1: deterministic (RFC 6979), low-`s` signatures, which trust-relay recovers |
| Keccak-256 | [`CryptoSwift`](https://github.com/krzyzanowskim/CryptoSwift) 1.10.0 | EIP-191 and Ethereum addresses. Not SHA3-256, which CryptoKit has but pads differently |
| Phone sign-in | [`firebase-ios-sdk`](https://github.com/firebase/firebase-ios-sdk) 12.19.3, `FirebaseAuth` (app only) | The verification trust-relay checks. 13.x needs Swift tools 6.2, newer than the CI runner |

`WalletTests` checks known addresses (private key 1, Hardhat account 0), EIP-55, keccak, and that
every signature, including one over the facade's SIWE message, recovers to the account with a low `s`.
`HarnessCoreTests` checks the per-environment storage, the configuration's mapping to `MCDConfig`, and
a facade built from the harness providers.

## Privacy Pass

Token minting moved into the library (`clients/swift/Sources/MCD/PrivacyPass`), with its tests and
trust-relay's redemption vectors, and now blinds under the newest key in force and sends the wallet
bearer only to the issuer's own origin.

## Build and test

```bash
swift test
```

The facade's network flows run end to end in `clients/swift`'s `ClientTests` against in-process
services, and on a device against production or local services. The app's self-test runs the Keychain and Secure Enclave checks that `swift test` must skip.

## On-device runbook

A signed build on a physical iPhone, against production. About 20 minutes.

1. **Firebase config.** From the Firebase console of the project trust-relay verifies
   against (the Nodle App's Firebase project), download the iOS app's `GoogleService-Info.plist` (bundle ID `com.nodle.mcd.harness`;
   register the app first if it is not there) into `harness/ios-harness-app/MCDHarnessApp/`. It is
   git-ignored. Copy its `REVERSED_CLIENT_ID` into the `FIREBASE_REVERSED_CLIENT_ID` build setting,
   for the reCAPTCHA fallback.
2. **Test numbers (recommended).** In the Firebase console, add a fictional test number with a fixed
   code under Authentication, Sign-in method, Phone. Run with the scheme environment variable
   `MCD_FIREBASE_TEST_NUMBERS=1`, which turns off app verification for test numbers only. A real number
   needs APNs: enable Push Notifications on the target and upload an APNs key to Firebase.
3. **Build.** `cd harness/ios-harness-app && xcodegen generate && open MCDHarnessApp.xcodeproj`, set
   your development team, and run on the phone.
4. **Self-test.** Tap "Run Keychain, Secure Enclave and sealed storage checks". Expect every line to
   pass and `Secure Enclave available: true`.
5. **Configure.** "Fill production template", import. Mode reads `Live: trust-relay.nodle.com`, and
   the SIWE wallet address appears.
6. **Opt in.** Enter your number (or the test number) and tap "Opt in". Enter the SMS code once: the
   enrollment grant reuses the fresh sign-in. Expect enrollment `awaitingDirectory` until the next
   directory publish (normally ~04:00 UTC, or an owner on-demand `mcd-builder` run) carries the
   record — not until a 2–15 minute first-sync window.
7. **Discover.** "Import contacts", then "Run today's round" after the publish. The own number goes
   first. Expect the quota to stop at your tier's daily limit (5 unattested).
8. **Introduce.** With a second device enrolled under a number in each other's contacts (the Android
   harness works), run a round a day on both **after both are in a published directory**. A new
   match becomes first-sync *eligible* 2–15 minutes after its L1 lookup (never in that session);
   the deposit runs on a later round / session when the due time has passed. Expect
   "Introducing", then "Connected", then "Left the store", on both, and no failed opens.
   In a Debug build on a reserved test number (`+16505550150`, `+16505550151`, plus BG/UK) the
   status says "TEST TIMING": use "run a round every 30 s" on both devices after the publish —
   TestTiming accelerates L2 only; it does not publish enrollments (integration guide, section 9.1).
9. **Report.** Record the counts, any `Failed:` status text, and the self-test lines. They
   carry no number, key or token.

Without the plist, the app says so and does nothing else. There is no
contact-removal UI: a removal stays local (architecture section 5.4).
