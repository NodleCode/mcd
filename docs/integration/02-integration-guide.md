# 02 — Integration guide for the Nodle App

For the iOS and Android engineers adding mutual contact discovery (MCD) to the Nodle App
on iOS and Android. It covers what the client libraries do for you, what only the app can do, what
each screen must and must not say, and where the sharp edges are.

Layout, copy, navigation and visual design are yours. Everything marked **Must** comes from the
protocol or the security design and is not a product choice. Everything marked **Your call** is a
product or UX decision.

**API version.** This guide describes the facade in `clients/swift` and `clients/kotlin`. The design behind it is [01 — Client API design](01-api-design.md). Where the code differs
from the design, this guide follows the code and says so.

| If you want | Read |
|---|---|
| The whole picture in five minutes | [0](#0-what-mcd-does-for-the-user), [1](#1-adding-the-dependency) |
| To wire it up | [1](#1-adding-the-dependency), [3](#3-configuration), [4](#4-the-providers-you-implement), [6](#6-background-work) |
| To design the screens | [2](#2-permissions-consent-and-copy), [5](#5-state-and-events-to-ui) |
| What must never leak | [7](#7-what-must-never-be-logged) |
| Errors | [8](#8-error-catalogue) |
| To test before shipping | [9](#9-testing) |
| What is live and what is open | [10](#10-status-and-known-gaps) |

---

## 0. What MCD does for the user

A user who opts in finds out which of their contacts also use Nodle, and is connected with each
one who also has them in their address book. Neither the directory nor the rendezvous learns the
address book. A connection hands each side the other's contact card (their wallet address), which
the app then uses for messaging. One-sided interest reveals nothing to the other person.

```mermaid
flowchart LR
  A["Opt in<br/>(one SMS)"] --> B["Waiting for the<br/>next directory publish"]
  B --> C["Contacts checked<br/>a few a day"]
  C --> D["On Nodle"]
  D --> E["First L2 eligible<br/>2–15 min later"]
  E --> F["Introducing<br/>one step / UTC day"]
  F --> G["Connected<br/>card received"]
```

Two clocks, do not conflate them:

| Clock | What it gates | Production |
|---|---|---|
| Directory publish | When a new enrollment enters the filter (and thus when L1 can find a peer) | Daily at 04:00 UTC |
| First L2 sync after an L1 match | When the client becomes *eligible* to deposit for that match (actual sync is a later round / session) | Uniform 2–15 minutes later, never in the lookup session |

The 2–15 minute delay starts only after an L1 resolve that already found the peer; it sets the due
time, not a guaranteed wall-clock execution. Two phones that opt in before both are in a published
directory will not discover each other in that window — time-to-next-publish dominates mutual
discovery of *new* enrollments.

The client does all of that in one object per process: `McdClient` (Kotlin) or `MCDClient`
(Swift). The app supplies five small providers and schedules one background job.

---

## 1. Adding the dependency

One tag `vX.Y.Z` of this repository releases both platforms at the same version. The release
process, and how developers and CI get access, are in [03 — Releases](03-releases.md).

### 1.1 Android

| | |
|---|---|
| Coordinates | `com.nodle.mcd:mcd-android:<version>`, which brings `com.nodle.mcd:mcd`. For test timing (section 9.1), `debugImplementation("com.nodle.mcd:mcd-testing:<version>")`, never in release |
| Repository | GitHub Packages, `https://maven.pkg.github.com/NodleCode/mcd`, private |
| Credentials | A **classic** GitHub token with `read:packages`, for each developer and for CI. Fine-grained tokens do not work with GitHub Packages' Maven registry |
| App `minSdk` | 26. `StorageProtection.LOCKED` needs API 28 and is refused below it |
| Brings in | kotlinx-coroutines-core, kotlinx-serialization-json, androidx.work, libphonenumber 9.0.43, BouncyCastle `bcprov-jdk18on` 1.87, ionspin's libsodium binding, and a full libsodium build for four ABIs |

```kotlin
// settings.gradle.kts, next to the existing maven.nodle.io block
maven {
    url = uri("https://maven.pkg.github.com/NodleCode/mcd")
    credentials {
        username = providers.gradleProperty("gpr.user").orNull ?: System.getenv("GPR_USER")
        password = providers.gradleProperty("gpr.key").orNull ?: System.getenv("GPR_TOKEN")
        // Must: the token lives in ~/.gradle/gradle.properties or CI secrets, never in the repository.
    }
    content { includeGroup("com.nodle.mcd") }
}
```

**Must: keep Gradle module metadata for this repository.** Do not copy the `metadataSources {
mavenPom() ... }` restriction from the app's maven.nodle.io block. The POM names ionspin's JVM
artifact, and only the `.module` file lets Gradle choose its Android variant.

**Must: libsodium.** The binding's own AAR ships a *minimal* libsodium without ristretto255, and
MCD fails on a device with `UnsatisfiedLinkError` if that copy wins. `mcd-android` ships a
full build. Other dependencies may ship a `libsodium.so` too (the Nodle SDK's whisper-connect build
and lazysodium are candidates). Take one copy and check which one you got:

```kotlin
android {
    packaging { jniLibs.pickFirsts += "lib/*/libsodium.so" }
}
```

Which copy `pickFirsts` keeps depends on merge order, so do not trust it: copy the Android
harness's `CheckLibsodium` task (`harness/android-harness/app/build.gradle.kts`), which runs
`llvm-nm` over every ABI's `libsodium.so` in the APK and fails the build unless the eight
ristretto255 functions are exported. A full libsodium is a superset of a minimal one, so the other
users of `libsodium.so` are unaffected.

**BouncyCastle.** `mcd` needs `bcprov-jdk18on` 1.87 for blind RSA (Privacy Pass). The vendored
`xmtp-android` module brings web3j `crypto`, which also depends on BouncyCastle: Gradle resolves the
higher version. Check `./gradlew :<app module>:dependencies` after adding MCD.

### 1.2 iOS

| | |
|---|---|
| Package | This repository's root `Package.swift`, product **`MCD`**, by tag `vX.Y.Z` |
| Access | The repository is private: each developer's Xcode needs their GitHub account, and CI a token with read access to it |
| Minimums | iOS 15 for the library. `MCDBackground` uses `BackgroundTasks` |
| Brings in | swift-sodium 0.12.0 (full libsodium 1.0.22), libPhoneNumber-iOS 2.1.4, swift-crypto 4.5.2 |

The iOS app is CocoaPods-based. A SwiftPM package sits beside the Pods in the same Xcode project.

**Must: replace the `Sodium` pod.** The app links `Sodium` 0.9.1 through CocoaPods. That pod
vendors libsodium 1.0.18 built with `SODIUM_LIBRARY_MINIMAL`, which has no ristretto255, so MCD
cannot share it, and a second static libsodium next to it risks duplicate or mixed symbols. Remove
`pod 'Sodium'` and add swift-sodium **0.12.0** through SwiftPM (product `Sodium`), the version
`MCD` already uses. The Swift API is the same `Sodium` module. Then the app holds one full
libsodium. It also gains arm64 simulator support, which the 0.9.1 pod excludes.

---

## 2. Permissions, consent and copy

| Point | Must | Your call |
|---|---|---|
| Contacts permission | Ask in context, before opt-in or on the opt-in screen. iOS needs `NSContactsUsageDescription`. Say numbers are checked on the device and never leave it in the clear | Wording, timing, limited access on iOS 18 (the client works with whatever the book returns) |
| Opt-in screen | Say that, once on, **every contact who also uses Nodle and also has you in their contacts is connected with you automatically** (decision D2). Say what a connection shares: **your wallet address**, from which anyone can see that wallet's on-chain history (decision D5). One SMS verifies the number | Layout, illustrations, whether opt-in sits in onboarding or settings |
| Storage protection setting | Offer it. Default `BACKGROUND` | Wording. Suggested copy below |
| Delete my data | Say removal from the directory takes effect **within a day** (the next daily build), and that existing connections are not undone: they live in messaging | Where it sits |
| Removing a contact after a connection | Nothing to show: removal after a match stays local by design | — |

Suggested copy for the storage setting (decision D4):

- **Background discovery** (on, default): "Nodle checks once a day for contacts who also use Nodle,
  even while your phone is locked. Matches arrive faster."
- Off: "Keep discovery data sealed whenever your phone is locked. This protects it if your phone is
  taken while switched on, but Nodle only checks while you're using the app, so matches take
  longer."

`BACKGROUND` as the default still needs a security sign-off before release (design, section 4.5).

---

## 3. Configuration

Use the production constant. Nothing else needs configuring:

| | Kotlin | Swift |
|---|---|---|
| Constant | `McdConfig.PRODUCTION` | `MCDConfig.production` |

| Field | Production value |
|---|---|
| trust-relay | `https://trust-relay.nodle.com` |
| SIWE domain, URI, chain | `nodle.com`, `https://nodle.com`, `324` |
| Artifacts | `https://storage.googleapis.com/nodle-network-production-mcd-l1-artifacts/l1/production/` |
| Manifest key (pinned) | `d5f57939b6b49676887c66be764615f0df2113d6bb354f864f689941bc124989` |
| Rendezvous | `https://rendezvous.nodle.com` |
| Privacy Pass challenge | issuer `trust-relay.nodle.com`, origin `rendezvous.nodle.com` |

The directory's API endpoint comes from the signed manifest. Every URL must be HTTPS. Kotlin's
`McdConfig` takes `allowInsecureHttp` and `artifactLayout = BUILD_DIRECTORY` for a local stack
only; Swift's `MCDConfig` refuses any non-HTTPS URL (a difference from the design, which allowed
plain HTTP in debug builds).

**Test credentials.** There is no separate test environment (section 9). Testing uses the
production endpoints with:

- **Firebase test numbers** in the Nodle App's Firebase project. Ask the MCD
  owner for a number and its code. Someone with console access adds them under Authentication,
  Sign-in method, Phone numbers for testing. Never commit them.
- **A throwaway wallet** per developer and device, not your own: each number accepts at most five
  wallets (section 9.1).
- In debug builds, Firebase's app-verification bypass for test numbers:
  `Auth.auth().settings?.isAppVerificationDisabledForTesting = true` on iOS,
  `FirebaseAuth.getInstance().firebaseAuthSettings.setAppVerificationDisabledForTesting(true)` on
  Android. Never in release builds.

---

## 4. The providers you implement

A provider is a small interface the client calls. It returns data and makes no protocol decision.

| Provider | Kotlin | Swift | Required |
|---|---|---|---|
| Phone verifier | `PhoneVerifier` | `PhoneVerifier` | Yes |
| Contacts | `ContactsSource` | `ContactsSource` | Yes |
| Contact card | `ContactCardSource` | `ContactCardSource` | Yes |
| Wallet | `WalletSigner` | `WalletSigner` | Yes |
| Storage | `McdAndroid` builds it | `SealedFileStorage.device()` | Use the default |
| Clock | `McdClock.SYSTEM` | `SystemClock()` | Defaulted |
| Fleet signals | `FleetSignalReporter?` | `FleetSignalReporter?` | **None at launch** (decision D6) |
| HTTP | Defaults to two separate hardened transports | Same | Leave the defaults |

**Must: leave the transports alone.** The client keeps rendezvous traffic on its own connection
pool, apart from trust-relay and directory traffic, so no deposit rides a connection an identified
request used. Do not pass your OkHttp or Alamofire client, and never add an interceptor that logs
headers or bodies: they carry bearer tokens, ID tokens, Privacy Pass tokens and blinded numbers.

### 4.1 `PhoneVerifier` on Firebase

The client asks for a fresh Firebase ID token with a purpose: `VERIFY_NUMBER`, `ENROLL`, `REROOT`
or `DELETE`. trust-relay accepts a token only within **300 s of the sign-in's `auth_time`**, and
**each token buys exactly one operation**.

- **One SMS for onboarding.** Opt-in asks for `VERIFY_NUMBER` then, at once, `ENROLL`. Answer the
  second with a **forced refresh** of the same sign-in (`getIdToken(true)`,
  `getIDTokenForcingRefresh(true)`): a new token string, same `auth_time`. If the wallet already
  has a live phone record at trust-relay, opt-in skips `VERIFY_NUMBER` and asks only for `ENROLL`.
- **Must: reuse a sign-in only for the same number.** If the user deletes and opts in again with
  another number, a cached sign-in for the old one must not answer: it would re-enroll the old
  number. Compare the cached user's phone number with the one being verified.
- After the 300 s window, or for a different number, run a new SMS sign-in.
- Return Firebase's `phoneNumber` as `e164`. The client refuses a non-canonical number, and checks
  every grant's number against it before spending the grant.
- Throw `PhoneVerificationCancelled` / `MCDError.phoneVerificationCancelled` when the user backs out.
- After a relaunch, with no number on screen, use the number of Firebase's persisted current user.
- The client never stores the ID token. Whether the app stays signed in to Firebase is your call.

```kotlin
class FirebasePhoneVerifier(private val ui: SmsPrompt) : PhoneVerifier {
    private var signedInAt = 0L

    override suspend fun freshCredential(purpose: PhonePurpose): PhoneCredential {
        val auth = FirebaseAuth.getInstance()
        val wanted = ui.numberFor(purpose) ?: auth.currentUser?.phoneNumber ?: throw PhoneVerificationCancelled()
        val user = auth.currentUser
        val fresh = user != null && user.phoneNumber == wanted &&
            System.currentTimeMillis() - signedInAt < 240_000 // margin inside the 300 s window
        val signedIn = if (fresh) user!! else ui.signInWithSms(wanted).also { signedInAt = System.currentTimeMillis() }
        val token = signedIn.getIdToken(true).await().token ?: throw PhoneVerificationCancelled()
        return PhoneCredential(token, signedIn.phoneNumber ?: wanted)
    }
}
```

```swift
final class FirebasePhoneVerifier: PhoneVerifier, @unchecked Sendable {
    private var signedInAt = Date.distantPast
    let ui: SmsPrompt

    init(ui: SmsPrompt) {
        self.ui = ui
    }

    func freshCredential(purpose: PhonePurpose) async throws -> PhoneCredential {
        let current = Auth.auth().currentUser
        guard let wanted = await ui.number(for: purpose) ?? current?.phoneNumber else {
            throw MCDError.phoneVerificationCancelled
        }
        let user: User
        if let current, current.phoneNumber == wanted, Date().timeIntervalSince(signedInAt) < 240 {
            user = current
        } else {
            user = try await ui.signInWithSMS(wanted)
            signedInAt = Date()
        }
        let token = try await user.getIDToken(forcingRefresh: true)
        return PhoneCredential(idToken: token, e164: user.phoneNumber ?? wanted)
    }
}
```

`SmsPrompt` stands for your existing phone sign-in screen. The harnesses' `HarnessPhone` (Android)
and `FirebasePhoneSignIn` (iOS) are working references.

### 4.2 `ContactsSource`

```kotlin
class DeviceContacts(private val context: Context) : ContactsSource {
    override suspend fun contacts(): List<McdContact>? {
        if (context.checkSelfPermission(Manifest.permission.READ_CONTACTS) != PackageManager.PERMISSION_GRANTED) return null
        val book = LinkedHashMap<String, MutableList<String>>()
        val cursor = context.contentResolver.query(
            ContactsContract.CommonDataKinds.Phone.CONTENT_URI,
            arrayOf(ContactsContract.CommonDataKinds.Phone.LOOKUP_KEY, ContactsContract.CommonDataKinds.Phone.NUMBER),
            null, null, null,
        ) ?: return null // No cursor is no snapshot, never an empty book
        cursor.use { c ->
            while (c.moveToNext()) {
                val id = c.getString(0)
                val number = c.getString(1)
                if (id != null && number != null) book.getOrPut(id) { mutableListOf() } += number
            }
        }
        return book.map { (id, numbers) -> McdContact(id, numbers) }
    }

    override fun defaultRegion(): String = /* SIM country, else locale */ "US"
}
```

- **Must: return null, never an empty list, when there is no snapshot** (no permission, or the book
  is not readable yet). Null changes nothing. An empty list means the user removed every number,
  and stops every introduction not yet complete. Read the book live on each call rather than from a
  cache that is empty on a cold launch.
- `id` is your stable contact identifier (`LOOKUP_KEY`, `CNContact.identifier`). State and events
  name contacts by it, never by number.
- Pass numbers as written. The client canonicalizes them with the pinned libphonenumber release and
  `defaultRegion()` for numbers without a country code.
- A number that leaves the book before its introduction completes is withdrawn. After a connection,
  removal stays local.

On iOS, read `CNContactStore` with `CNContactPhoneNumbersKey` on each call when
`authorizationStatus(for: .contacts)` is `.authorized` or `.limited`, and return `nil` otherwise.

### 4.3 `ContactCardSource`

The card is the Paths L2 card, whisper-connect's `L2Profile` JSON, reduced to `wallet` and an
optional `ext` (decision D5):

```kotlin
val card = ContactCardSource { ContactCard(wallet = walletRepository.address()) }
```

- `wallet` is the app's wallet address, as in Paths' L2 card.
- The encoded card must fit 180 octets: `{"wallet":"0x…"}` is about 53. The client refuses a larger
  one (`CARD_TOO_LARGE`, `MCDError.invalidContactCard`) before sending, so a large `ext` fails at
  your end, not silently at every peer.
- A peer's card that does not decode, or has no `wallet`, is counted as a failed open and its match
  shown as `Unavailable`.

### 4.4 `WalletSigner`

The app's own wallet, the one it already signs into trust-relay with (decision D1). The client runs
its own two trust-relay sessions for that wallet and never touches the app's.

```kotlin
class AppWalletSigner(private val wallet: ZkSyncWallet) : WalletSigner {
    override val address: String get() = wallet.checksumAddress // EIP-55
    override suspend fun signPersonal(message: String): String = wallet.personalSign(message) // 0x + r||s||v hex, v 27 or 28
}
```

- **Must: an externally owned account.** trust-relay verifies SIWE with `ecrecover`. A smart-account
  signature (ERC-1271), including zkSync native account abstraction, fails with
  `invalid_signature`. Check that the zkSync2 wallet in both apps signs with its EOA key.
- `v` must be 27 or 28, not 0 or 1.
- The wallet's attestation with trust-relay (App Attest, Play Integrity), which the app already
  does, sets the daily lookup quota: 5 a day unattested, up to 500 for `strong` (decision D3).

### 4.5 Storage

Use the default. It keeps four sealed records (seed, state, sessions, held tokens) outside every backup:

| | Android (`McdAndroid.create`) | iOS (`SealedFileStorage.device()`) |
|---|---|---|
| Sealing | Seed: AES-GCM under a Keystore key, StrongBox where present. Other records: AES-GCM in software under a data key wrapped by a second Keystore key, unwrapped once per process (0.2.1) | ECDH to a Secure Enclave key, AES-GCM |
| Location | `noBackupFilesDir` | `Application Support/MCD/`, excluded from backup |
| Protection switch | `setStorageProtection(...)` on the client | Same |

**Must:** do not move these records into a database, the Keychain under other attributes, iCloud,
Google backup or any synced location. The state holds peers' contact cards and the seed derives
every index (architecture section 5.4). On Android keep `allowBackup` off or exclude
`noBackupFilesDir` (it is excluded by default). Never pass `allowSoftwareKeys = true` on a phone.

### 4.6 Creating the client

```kotlin
@HiltAndroidApp
class NodleApp : Application(), McdHost {
    override val mcdClient: McdClient by lazy {
        McdAndroid.create(this, McdConfig.PRODUCTION, phoneVerifier, DeviceContacts(this), cardSource, walletSigner)
    }

    override fun onCreate() {
        super.onCreate()
        McdScheduler.ensureScheduled(this)
    }
}
```

```swift
let client = try MCDClient(config: .production, providers: MCDProviders(
    phone: phoneVerifier, contacts: DeviceContacts(), card: cardSource, wallet: walletSigner,
    storage: try SealedFileStorage.device()))
```

**Must: one client per process.** It serializes its own operations. Two clients on the same files
can redeem a token twice or overwrite each other's state.

---

## 5. State and events to UI

State is the source of truth: `client.state` (`StateFlow`) on Android, `client.states`
(`AsyncStream`) or `await client.currentState()` on iOS. Events (`client.events`) are hints for
something worth reacting to now. An app that was not listening, because the round ran in the
background, finds the same facts in the state.

### 5.1 Enrollment

| State (Kotlin / Swift) | Meaning | Suggested UI |
|---|---|---|
| `NotOptedIn` / `.notOptedIn` | Off | Opt-in entry point |
| `VerifyingPhone`, `Enrolling` | `optIn()` running | Progress |
| `AwaitingDirectory` / `.awaitingDirectory` | Enrolled, own record not yet in a published directory — wait for the next publish (normally ~04:00 UTC) | "Setting up. Contacts appear after the next directory publish (normally tomorrow)." |
| `Active` / `.active` | Discovering | Normal |
| `Paused(MISSING / STALE_GENERATION / SUBSTITUTED)` / `.paused(...)` | Own record missing or wrong in the current directory. No deposits | "Discovery paused." `MISSING` right after enrollment is normal for a day. `SUBSTITUTED` can mean another install re-rooted the number |
| `Deleting` / `.deleting` | `deleteMyData()` running | Progress |

### 5.2 Per contact

`contacts` maps your contact id to one `Match` per distinct number. Each match has an opaque
`matchId` and a status. A contact with two numbers can match two people, so show both, or
summarise them.

| Status | Meaning | Suggested UI |
|---|---|---|
| `Checking` | Waiting for daily lookup quota | Nothing, or "checking" |
| `NotOnNodle` | Not registered | Optional invite |
| `OnNodle` | Registered. Introduction starts in a later session | "On Nodle" |
| `Introducing(sinceDay)` | Depositing daily, waiting for them to have you too | "Waiting for them". Never say they declined: they may not have you in their book, or not have opened the app |
| `Connected(card, left)` | Their card opened. `left` once both sides confirmed and left the rendezvous | "Connected", open the conversation with `card.wallet` |
| `NoAnswer` | 90 days, no answer | Same as `OnNodle`, or nothing |
| `Unavailable` | Listed but unusable (bad key, undecodable card) | Nothing |

### 5.3 Discovery and attention

| Field or event | Suggested UI |
|---|---|
| `discovery.evaluated`, `pending`, `quotaRemainingToday`, `quotaResetsAt` | "Checked 40 of 155 contacts. More tomorrow." Unattested users check 5 a day |
| `discovery.tokensRemaining`, `TokensExhausted` | Nothing for the user. Introductions resume after the weekly token refresh |
| `discovery.phoneMetadataMismatch` | Nothing for the user |
| `MatchesFound(matchId → contactIds)` | Optional in-app highlight. **Your call** whether to notify |
| `Connected(matchId, contactIds, card)` | Store the card where you store messaging identities, then offer to start a conversation. **Your call** whether to notify |
| `QuotaExhausted(pending, resetsAt)` | Optional "more tomorrow" |
| `RateLimited(operation)` | "Try again tomorrow" for re-root and delete |
| `RoundCompleted(summary)` | Nothing. Counts only, for your own diagnostics, never sent anywhere |
| `attention` / `ActionNeeded` / `.actionRequired` | See section 8.2 |

`Connected` is delivered at least once through state. Reconcile on launch: any `Connected` match
whose card you have not stored yet is new.

---

## 6. Background work

The round runs once a day at a random second of the next UTC day, which the client picks. Never
pick a fixed time: a fleet syncing in step is easier to correlate.

### 6.1 Android

`mcd-android` ships `McdRoundWorker` and `McdSignalWorker` (WorkManager) and `McdScheduler`.

1. Make your `Application` implement `McdHost` (section 4.6), so workers find the one client.
2. Call `McdScheduler.ensureScheduled(context)` at app start, after `optIn()` and after
   `deleteMyData()`.
3. Call `client.onForeground()` when the app comes to the foreground: it runs today's round if it
   has not run, else re-reads the contacts and drains due L2 work. `McdRoundWorker` uses
   `drainDueL2()` for same-day first-due / drain wakes so it does not re-download the directory.
   While the app stays foregrounded across a 2–15 minute first-due, either rely on that worker or
   delay-call `drainDueL2()` from your lifecycle scope when `nextRoundAtMillis()` is imminent —
   the facade has no ProcessLifecycleOwner and does not own a wall-clock sleep timer (fake test
   clocks cannot share one).

Hilt: with `HiltWorkerFactory` as the WorkManager factory, non-Hilt workers fall back to
WorkManager's default construction, so `McdRoundWorker` needs no Hilt wiring. No foreground
service, no exact alarm and no extra permission.

### 6.2 iOS

```swift
// application(_:didFinishLaunchingWithOptions:), before it returns
MCDBackground.register(identifier: "com.nodle.cash.mcd.round") { appDelegate.mcdClient }
MCDBackground.schedule()

// On every foreground (scenePhase .active or sceneDidBecomeActive)
Task { await client.onForeground() }
```

Info.plist:

| Key | Value |
|---|---|
| `BGTaskSchedulerPermittedIdentifiers` | `["com.nodle.cash.mcd.round"]` |
| `UIBackgroundModes` | include `processing` |
| `NSContactsUsageDescription` | Your copy (section 2) |

The handler runs the round as a `BGProcessingTask` with network required, cancels it when iOS
expires the task, and always schedules the next one. iOS runs processing tasks when it chooses,
often overnight and some days not at all, so `onForeground()` is what keeps daily users current.
Under `StorageProtection.LOCKED` a task that finds the phone locked exits and leaves the work to
`onForeground()`.

### 6.3 Both platforms

- A round is checkpointed and safe to kill. Each introduction steps at most once per UTC day,
  however many times rounds run.
- A newly found contact becomes first-sync eligible no earlier than 2–15 minutes later, never in
  the session that found it; the deposit runs on a later round once due. That delay is not the wait
  for a new enrollment to become visible — visibility waits on the next directory publish
  (two-clocks table at the top of this guide).
- **Must not:** call `runDailyRound()` on a timer of your own, or in a loop.

---

## 7. What must never be logged

These values must never reach a log line, analytics event, crash report, breadcrumb, screenshot
in a bug report or support ticket, at any level, debug included:

| Value | Why |
|---|---|
| E.164 numbers and raw contact numbers | The thing the directory exists to hide |
| Contact ids paired with any MCD status | Who in the book is on Nodle, and who connected |
| Contact cards (the peer's wallet address) | The peer's on-chain identity |
| Firebase ID tokens, trust-relay access and refresh tokens, enrollment grants | Account identity |
| Privacy Pass tokens | Link a rendezvous request to an issuance |
| Anything in the client's storage, the seed above all | Keys and the introduction state |
| `idx` or anything from the rendezvous wire | The rendezvous's access log is unavoidable, so the index must be absent everywhere else |

The libraries log nothing, and their types print placeholders. The traps are in the apps:

- **The Android app's analytics client writes every property to Timber at debug level**
  (`AmplitudeClient`). Never pass an MCD value through it.
- **Both apps' analytics carry account identity.** Crashlytics' user id is the user's Nodle key on
  Android, and Amplitude gets a user id. No MCD value goes to Amplitude, Firebase Analytics,
  Crashlytics or Adjust, not even counts: a per-account count of failed opens is about the user's
  social graph. Fleet signals stay on the device at launch (decision D6).
- Network inspectors and logging interceptors (Chucker, Flipper, Pulse, `HttpLoggingInterceptor`)
  must not see the client's traffic. It uses its own transports, so keep them off those.
- Crash reporters: MCD errors carry reason codes only. Do not attach state dumps.

---

## 8. Error catalogue

User actions throw. Kotlin throws `McdClientException(reason)`, or a library exception for an
unclassified server refusal. Swift throws `MCDError`, and may also pass on a library or provider
error unchanged (a transport failure, trust-relay's own error, or whatever your `PhoneVerifier`
throws).

Where failures surface:

| Call | Kotlin | Swift |
|---|---|---|
| User actions (`optIn`, `confirmReroot`, `deleteMyData`, recovery calls) | Throw | Throw |
| `runDailyRound()` | Throws | Throws |
| `onForeground()` | Throws: it runs the round when today's has not run | Does not throw |
| The bundled workers (`McdRoundWorker`, `MCDBackground`) | Catch round errors and reschedule | Catch round errors and reschedule |

**Must:** catch around every call you make yourself, including `runDailyRound()` and, on Android,
`onForeground()`. A failed step is retried by the next round, and anything the user must act on
lands in `attention`, so a caught round error needs no user-facing message.

### 8.1 The client's own errors

| Kotlin `Reason` | Swift `MCDError` | Cause | User sees |
|---|---|---|---|
| — | `phoneVerificationCancelled` | User backed out of the SMS step | Nothing |
| `NOT_OPTED_IN` | `notOptedIn` | Call needs an enrollment | Bug in the UI flow |
| `ALREADY_OPTED_IN` | `alreadyOptedIn` | `optIn()` twice | Nothing |
| `REROOT_NOT_PENDING` | `notOptedIn` | `confirmReroot()` without the prompt | Bug |
| `UNKNOWN_MATCH` | `unknownMatch` | Stale `matchId` | Refresh the list |
| `NOT_CANONICAL` | `invalidNumber` | Firebase returned a non-E.164 number | Generic failure. Report it |
| `NUMBER_CHANGED` | `numberChanged` | Verified another number than the enrolled one | "This is a different number. Delete discovery data, then turn it on again" |
| `GRANT_FOR_ANOTHER_NUMBER` | `grantForAnotherNumber` | trust-relay's grant names another number | Generic failure. Report it |
| `CARD_TOO_LARGE` | `invalidContactCard` | Card over 180 octets or empty wallet | Integration bug |
| `RATE_LIMITED` | `rateLimited(op)` | Second re-root or delete today, or issuance limits | "Try again tomorrow" |
| `TOO_MANY_DEVICES` | `trustRelay(400, "phone_cohort_full")`, and `.tooManyDevices` in `attention` | Five wallets already on this number | Section 8.2 |
| `PHONE_UNVERIFIED` | `trustRelay(403, "phone_unverified")`, and `.verifyPhoneAgain` in `attention` once enrolled | Phone record expired or revoked | Section 8.2 |
| `BLOCKED` | `trustRelay(403, "phone_blocked")` or `"wallet_blocked"`, and `.blocked` in `attention` | Operator blocked the number or wallet | "Discovery isn't available for this account" |
| `STORAGE_UNAVAILABLE` | `storageLocked` | `LOCKED` protection and the phone is locked | Nothing. Retried in the foreground |
| `RESET_REQUIRED` | `actionRequired(.resetRequired)` | A record is damaged | Section 8.2 |
| — | `misconfigured`, `storage`, `trustRelay(status, code)`, `issuance(status, code)` | Configuration, storage failure, unclassified server refusal | Generic failure |

Swift throws trust-relay's own error for these three and records the action in `attention`;
branch on `attention`, not on the thrown error, on both platforms. Kotlin maps trust-relay's `quota_exceeded` to `RATE_LIMITED` as well; Swift surfaces it as
`trustRelay(429, "quota_exceeded")` or `issuance(...)`. The design's `RateLimited` carried a retry
time; the code does not.

### 8.2 `ActionRequired`

| Kotlin / Swift | Trigger | Call | Suggested UI |
|---|---|---|---|
| `CONFIRM_REROOT` / `.confirmReroot` | Opt-in found the number enrolled by another install (directory `409 kind_mismatch`) | `confirmReroot()` (one SMS, one per number per day) | "Discovery is set up on another device. Continuing moves it here and stops it there." |
| `TOO_MANY_DEVICES` / `.tooManyDevices` | trust-relay `phone_cohort_full` | `revokeOtherDevices()` (one SMS) | "This number is verified on too many devices. Remove it from the others?" Warn that every other wallet verified with this number loses it, for all Nodle features |
| `VERIFY_PHONE_AGAIN` / `.verifyPhoneAgain` | trust-relay `phone_unverified` after enrollment (the 180-day record expired) | `verifyPhoneAgain()` (one SMS) | "Verify your number again to keep discovering." |
| `RESET_REQUIRED` / `.resetRequired` | Seed, state or sessions no longer open | `reset()` | "Discovery data on this device can't be read. Reset it?" The next opt-in goes through `CONFIRM_REROOT` |
| `BLOCKED` / `.blocked` | trust-relay `phone_blocked`, `wallet_blocked` | None | "Discovery isn't available for this account." |

### 8.3 Server reason codes

What each service can answer, and where it ends up. "Round" means the step fails quietly and the
next round retries.

**trust-relay** (`{"error": code}`):

| Code | Status | Where it can come from | Client and user |
|---|---|---|---|
| `invalid_request` | 400 | Any | Bug. Generic failure |
| `invalid_nonce`, `nonce_expired`, `nonce_used` | 400 | SIWE session | Transient. Retry |
| `invalid_signature` | 401 | SIWE session | **Integration bug**: the signer is not the EOA for `address`, or `v` is wrong |
| `invalid_token` | 401 | Expired bearer, or an ID token past its 300 s window | Sessions refresh themselves. For an ID token, the operation fails: retry with a new SMS |
| `insufficient_scope` | 403 | Wrong session profile | Bug |
| `phone_unverified` | 403 | Pairwise session, issuance | During opt-in: expected, the client verifies. Later: `VERIFY_PHONE_AGAIN` |
| `phone_cohort_full` | 400 | Phone verification | `TOO_MANY_DEVICES` |
| `phone_blocked`, `wallet_blocked` | 403 | Any | `BLOCKED` |
| `rate_limited` | 429 | Re-root and delete (one per number per day), per-IP and per-wallet issuance (six an hour) | `RateLimited` for user actions. Round for issuance |
| `quota_exceeded` | 429 | Privacy Pass allotment for the number this epoch | Round. Tokens resume next epoch |
| `service_unavailable`, `internal_error` | 503, 500 | Any | Transient |

**Directory** (`mcd-directory`):

| Code | Status | Meaning | Client and user |
|---|---|---|---|
| `quota_exceeded` | 429 | Today's lookup quota spent | `QuotaExhausted`. Resumes after UTC midnight |
| `kind_mismatch` | 409 | Root on an enrolled number | `CONFIRM_REROOT` |
| `invalid_grant` | 401 | Grant expired (300 s) or invalid | The operation fails. Retry with a new SMS |
| `grant_replayed` | 409 | Grant already spent | Retry the operation |
| `conflict` | 409 | Another enrollment won a race | Retry |
| `wrong_generation`, `bad_signature`, `grant_mismatch`, `invalid_key`, `unsupported_suite` | 409, 403, 403, 400, 400 | Enrollment chain or key does not fit | Bug, or another install changed the chain. Report it |
| `invalid_request`, `empty_batch`, `batch_too_large`, `invalid_element` | 400 | Malformed request | Bug |
| trust-relay codes passed through (`invalid_token`, `phone_unverified`) | 401, 403 | Bearer refused | As in the trust-relay table |
| `unavailable` | 503 | Database or trust-relay down | Round |

**Rendezvous** (plain-text bodies):

| Body | Status | Meaning | Client |
|---|---|---|---|
| `token required`, `token invalid` | 401 | Privacy Pass token missing or not accepted | Round. Bug if persistent |
| `token spent` | 401 | Token already redeemed, typically a retried request whose first copy landed | Round, with a fresh token next time |
| `rate` | 429 | Per-IP limit | Round |
| `bad body`, `bad envelope`, `bad idx`, `bad side`, `bad count`, `bad size` | 400 | Malformed request | Bug |
| `unavailable` | 503 | Spent-token store down | Round |

None of these reach the user directly. A lost `sync` response is retried once after about 2 s with
a fresh token, by design.

---

## 9. Testing

There is no staging environment. What there is, plainly:

| Route | Works today | Good for |
|---|---|---|
| Unit and UI tests against fakes | Yes | Every screen, every state, every error |
| Production with the mobile team's two Firebase test numbers | Yes, with hard limits | End-to-end checks of opt-in, rounds, introductions and delete |
| A local stack | Not built, and not needed | — |

The mobile team tests end to end on production with two Firebase test
numbers reserved for it (9.1), and with fakes for everything else. The team is small, so this does
not need to scale, and no local stack or staging is built for it.

### 9.1 Production with Firebase test numbers

This route is proven: the scripted driver `harness/l2-staging --l1` passes against production
with a test number. Its limits are real and shared:

| Limit | Value | What it means for you |
|---|---|---|
| Test numbers | A few Firebase Auth `testPhoneNumbers` in the Nodle App's Firebase project (fixed OTP, no SMS; Firebase allows 10 per project), such as **`+16505550150`** and **`+16505550151`**. Each is also in server `phone_test_numbers` (strong L1 quota, grant-budget exempt). List the same set in debug `TestTiming` for fast cadence. The full list and the verification codes come from the MCD owner, privately, and are never committed | One number per device. Agree who uses which on a given day |
| Lookups | 5 per number per UTC day unattested (more if the wallet is attested), shared by every wallet on the number | Opt-in spends 2. Two developers on one number starve each other |
| Wallets per number | 5, each kept 180 days | Use a throwaway wallet per device. Reinstalls fill the cohort. `revokeOtherDevices()` clears it |
| Re-roots and deletes | 1 each per number per UTC day | Enroll, delete, enroll again waits a day |
| Privacy Pass tokens | One allotment per number per weekly epoch, shared | Repeated rounds on one number run out of tokens |
| Directory build | Daily at 04:00 UTC (on-demand `gcloud run jobs execute mcd-builder` for rare debug) | A new enrollment is visible only after the next publish — not after the 2–15 min first-sync delay |
| Visibility | An enrolled test number is in the **production** directory until deleted | **Must:** every test ends with `deleteMyData()` |

An introduction test needs two devices, one on each number, each with the other number in its
address book. Plan on about a week, not a fixed number of days — publish and first-sync are
separate clocks (see the table at the top of this guide):

1. **Visible:** both enrollments must appear in a published directory (next 04:00 UTC build, or an
   owner-triggered on-demand run). Only then can a round's L1 lookup find the other number.
2. **Eligible:** a new introduction becomes first-sync eligible 2–15 minutes after that lookup
   (section 6); the deposit runs on a later round / session. That delay does not make two fresh
   opt-ins meet; it only starts after L1 already matched.
3. **Connected and left:** after that, each device takes at most one step per UTC day. The peer's
   card typically arrives by the second day both devices have synced, and leaving takes about two
   more (design, section 9.3).

Each step runs only when the device runs a round. On iOS that is when the background task fires or
the app comes to the foreground, so open both apps daily to keep to the minimum. A slow test is
not an error: check `lastRoundDay` and the introduction's status before suspecting one.

**Must:** test numbers are only for test builds. Firebase signs any device in with them, so a
release build must never offer them, and nothing real may be linked to their wallets.

#### Test timing: the whole flow in about 10 minutes

The week above is the real cadence, set by privacy rules 7 and 8. For tests, both clients have a
faster cadence that applies only when **both** hold:

- the app is a **debug build**: on Android, `McdAndroid.create` reads the app's debuggable flag
  (`McdClient.create(..., debugBuild = ...)` if you build the client yourself); on iOS, the app's
  Debug configuration, where SwiftPM compiles `MCD` with `DEBUG`;
- the **verified own number** is one of the configured test numbers.

**Must: no release artifact carries the test-timing code.**

- **Android:** `TestTiming` lives in `com.nodle.mcd:mcd-testing`, added with `debugImplementation`.
  `mcd` and `mcd-android` have only the `Cadence` interface, whose default is the daily cadence.
  Pass the cadence from your `debug` source set and `null` from `release`, as the Android harness
  does (`app/src/debug` and `app/src/release`, `HarnessCadence.kt`), then check that the release
  APK has no `com.nodle.mcd.testing` classes.
- **iOS:** `TestTiming` and `MCDConfig.testTiming` exist only with `DEBUG`, so a Release build of
  `MCD` has none of it. Set it inside `#if DEBUG`.

```kotlin
// src/debug/kotlin/.../McdCadence.kt
// Firebase Auth testPhoneNumbers (fixed OTP), each also listed in server
// phone_test_numbers. Add the rest of your team's set here.
// TestTiming only unlocks the faster client cadence;
// never put a live SMS line in phone_test_numbers (that lifts server abuse budgets).
val mcdCadence: Cadence? = TestTiming(setOf(
    "+16505550150", "+16505550151",
))
// src/release/kotlin/.../McdCadence.kt
val mcdCadence: Cadence? = null

McdConfig.PRODUCTION.let { p ->
    McdConfig(p.trustRelayUrl, p.siweDomain, p.siweUri, p.siweChainId, p.artifactsUrl, p.manifestKeyHex,
        p.rendezvousUrl, p.issuerName, p.originInfo, cadence = mcdCadence)
}
```

```swift
var config = MCDConfig.production
#if DEBUG
// The same Firebase Auth test numbers as above / server phone_test_numbers.
config.testTiming = TestTiming(testNumbers: [
    "+16505550150", "+16505550151",
])
#endif
```

While it applies, `state.testTimingActive` is true (show a banner), a new introduction may sync as
soon as the next round after its lookup (never in the lookup's own session), each introduction
takes one step every 30 seconds instead of one a day, and `nextRoundAtMillis()` / `nextRoundDate()`
is 30 seconds away. Everything else is unchanged: the self-check, match then leave, the
lost-response retry, tokens and quotas.

The flow, with both phones on the two numbers and each in the other's book:

1. Opt in on both phones.
2. Wait for the next directory publish (04:00 UTC), or ask the MCD owner for one on-demand
   `gcloud run jobs execute mcd-builder`. TestTiming accelerates L2 **after** that publish; it
   does not publish enrollments.
3. Run a round on both phones every ~30 seconds (the harnesses have a "round every 30 s" button).
   The first round after the build looks the other number up. The next rounds sync, connect and
   leave, usually within four or five rounds each.
4. Delete my data on both phones.

The runtime gate is a second layer: even a debug build applies test timing only once verified on
one of its numbers, so a developer on their real number gets the daily cadence.

### 9.2 A local stack

Not needed.
Each piece runs locally, but the chain has never been run end to end. Use 9.1 instead.

### 9.3 Fakes

Every provider is an interface, so the client runs in unit tests:

- Supply a fake `PhoneVerifier`, `ContactsSource`, `ContactCardSource` and `WalletSigner`.
- The libraries' own tests drive whole introductions between two clients against in-process fakes
  of trust-relay, the directory and the rendezvous: `clients/swift/Tests/MCDTests/ClientFakes.swift`
  and `clients/kotlin/mcd/src/test/kotlin/com/nodle/mcd/client/World.kt`. They are not shipped as a
  testing artifact. Copy what you need.
- For screens on Android, drive your UI from hand-built `McdState` values. Every state in section 5
  can be built that way.
- On iOS, `MCDState`, `DiscoveryStatus`, `ContactDiscovery` and `Match` have no public initializers,
  so an app cannot build them. Map them to your own presentation models and build fixtures of
  those. If that proves painful, ask for public constructors in the library.

### 9.4 Before release

- [ ] The APK's `libsodium.so` exports ristretto255 on every ABI (section 1.1).
- [ ] The iOS app links one libsodium, from swift-sodium 0.12.0 (section 1.2).
- [ ] No MCD value in logs, analytics or crash reports (section 7). Grep a debug session's logcat
      and Console output for a test number and a wallet address.
- [ ] Backups exclude the client's storage on both platforms.
- [ ] One end-to-end introduction between an iPhone and an Android phone on production test
      numbers, then `deleteMyData()` on both.

---

## 10. Status and known gaps

| Item | Status |
|---|---|
| Packages | Published on each `vX.Y.Z` tag ([03 — Releases and versioning](03-releases.md)) |
| Device runs | None yet on the facade. The harnesses run on it, but not on hardware |
| Testing environment | Production with the reserved test numbers, and fakes (section 9) |
| Fleet signals | Off at launch (D6). Counts stay on the device |
| `BACKGROUND` default protection | Needs a security sign-off (D4) |
| Offline token spend | A request that never left the device counts as a lost response, so an offline phone can spend two tokens per contact per day |
| Manifest rollback | Manifest rollback protection is partial: the epoch never goes back and one epoch has one body, but a gap is accepted without a chain check |

Differences between the two clients you may notice: Kotlin schedules a separate fleet-signal run
when a reporter is set (none at launch), Swift does not; Kotlin does not compare a peer's
directory view from an older manifest, Swift does; naming follows each platform.
