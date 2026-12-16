# Android harness

The Android app that exercises `clients/kotlin` (`mcd` and `mcd-android`) on hardware, with no
dependency on the Nodle App (stack doc section 7). The two-device run has passed on Android
hardware. A cross-platform introduction with the iOS harness has not been run.

## What it supplies

The harness drives the library's `McdClient` facade, as an app would
([docs/integration/01-api-design.md](../../docs/integration/01-api-design.md)), so its runs exercise
the facade's rules rather than a copy of them. `HarnessApp` holds the process's one client and is its
`McdHost`. The providers:

| Provider | Here |
|---|---|
| `WalletSigner` | The harness's own throwaway secp256k1 `Wallet`, sealed under a Keystore key. An app passes its own wallet |
| `PhoneVerifier` | `HarnessPhone` over Firebase phone sign-in (`PhoneAuth`): the first credential of an action signs in with the SMS code, the next is a forced refresh of that sign-in, so opt-in takes one SMS. Without Firebase configured, the screen takes pasted ID tokens |
| `ContactsSource` | `HarnessContacts`: the address book once the permission is granted, plus fictional test numbers |
| `ContactCardSource` | The wallet address as the Paths L2 card |
| `McdStorage` | `mcd-android`'s `AndroidMcdStorage`: seed, state and sessions sealed under Keystore keys in `noBackupFilesDir` |
| Scheduling | `mcd-android`'s `McdRoundWorker` through `McdScheduler` |

Settings choose the artifact layout: the published bucket, or a served `mcd-builder build` directory
for local services. Backups are off (`allowBackup="false"`, data extraction rules excluding
everything), so no cloud copy carries the seed or the state (architecture section 5.4).

## Flow

Opt in (verify the phone if the wallet has no phone record, then enroll the root), add test numbers
or allow contacts, run the daily round, and schedule it. The state panel shows the enrollment status,
discovery counts and matches by status. "Confirm re-root", "Verify phone again", "Revoke other
wallets", "Storage protection", "Delete my data" and "Reset" are the facade's other calls. "Seed
check" reports whether a seed is stored, to confirm a relaunch keeps it and a reinstall loses it.

Debug builds set test timing for the reserved test numbers (`+16505550150`, `+16505550151`), from
`mcd-testing` as a `debugImplementation` (`app/src/debug/.../HarnessCadence.kt`; the release build
passes none and its APK has no `com.nodle.mcd.testing` classes). Once
verified on one of them, the state panel says "TEST TIMING" and "run a round every 30 s" takes a
two-phone introduction to connected and left in minutes (integration guide, section 9.1).

## Never log

`HarnessLog` is the only log. It takes a fixed event and numbers, or a facade event reduced to
counts and codes, shows on screen only, and never reaches logcat, a crash report or analytics.
Failures show their exception class, HTTP status and the facade's reason code, never a message a
server could shape. Measurements (stack doc section 8: evaluation, download,
trial decryption, envelope derivation per contact, token issuance) stay on the device.

## Endpoints

Point it at production (the values in [`../l2-staging/README.md`](../l2-staging/README.md#endpoints))
or at local services. The defaults are local: the emulator's view of the host, `10.0.2.2`: trust-relay on `3001`,
a served `mcd-builder build` output on `8090`, whisper-connect's rendezvous with `V1_ENABLED` on
`8081`. On a phone, edit the hosts. Debug builds allow plain HTTP for this; release builds are TLS
only. Set the manifest key to the builder's verifying key.

Emulators have no secure hardware, so the Keystore keys are refused unless `allowSoftwareKeys` is
ticked. Never tick it on a phone.

No removal UI, by design. Removing a contact after a match stays local (architecture section 5.4).

## Build

JDK 21 and the Android SDK. The build includes `clients/kotlin` from source.

```bash
./gradlew :app:testDebugUnitTest :app:assembleDebug
```

For Firebase phone sign-in, pass `-Pmcd.firebase.apiKey=... -Pmcd.firebase.appId=... -Pmcd.firebase.projectId=...`.
