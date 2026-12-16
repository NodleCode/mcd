# 01 — Client API design: the `McdClient` facade

**Status:** decided and built. Section 13 lists the decisions. Where the code differs from this
design, the [integration guide](02-integration-guide.md) follows the code and says so.

**Audience:** MCD maintainers reviewing the shape, and the Nodle mobile team, who will build the
screens on top of it.

## 1. Why a facade

`clients/kotlin` and `clients/swift` are protocol building blocks: VOPRF, filter, key table,
enrollment, `Introduction`, `RendezvousClient`, Privacy Pass, seed vault. An app needs the
orchestration on top of them, and today that lives only in the test harnesses:

| Platform | Where the orchestration is | Size |
|---|---|---|
| Android | `harness/android-harness`: `Harness.kt`, `state/StateStore.kt`, `state/Rules.kt`, `work/DailyRound.kt`, `trustrelay/TrustRelayClient.kt`, `wallet/Wallet.kt` | about 1,300 lines |
| iOS | `harness/ios-harness`: `HarnessEngine.swift`, `HarnessStore.swift`, `TrustRelay.swift`, `TokenWallet.swift`, `PrivacyPass.swift`, `IssuerDirectory.swift`, `Wallet.swift` | about 1,200 lines |

That code carries rules whose violation breaks privacy or liveness, and an app team copying it
would have to re-derive each one:

| Rule | Where it is specified | What goes wrong without it |
|---|---|---|
| Match then leave (D4): leave only on the first sighting of the peer's `ack` with our own `ack` stored, or on an empty peer side after having seen it | Architecture 5.2, guide 05 | Pairs re-assert until the 90-day cap, or leave before the peer has the connection material |
| Persist the introduction state before every `drop` | `Introduction` docs | A crash after a committed `drop` restores a state that syncs again |
| Retry a lost `sync` once, 2 s plus 0–500 ms later, with a fresh envelope and token | Guide 05 rule 9 | Both phones re-assert until the cap behind the load balancer |
| No deposit until the own record matched in this exact manifest (self-record check, manifest gate) | Architecture 4.4 | A substituted directory key is used for L2 |
| Count every authenticated envelope that completes no introduction, report counts only | Architecture 5.2 | The fleet-wide fork signal goes dark |
| A `phone_metadata_version` mismatch proceeds and is reported | docs/03 section 5 | Either silent misses or a refused directory |
| No `sync` in the session of the L1 lookup that produced its `idx`. Randomise the daily window | Guide 05 rules 7 and 8 | L1 and L2 traffic correlate |
| Spend tokens from durable state, saved before use. Mint one fixed batch per issuer key | Architecture open question 3 | A token is redeemed twice, or minting shows the issuer this client's workload |
| Own number evaluated first, outputs re-queued on a `k_epoch` change | Architecture 8.1, 4.3 | Lookups run before the self-check, or against dead outputs |

The facade puts those rules in the libraries, behind an API an app can drive from its own UI. The
harnesses then become its first two users (section 12), so the existing harness checks exercise it.

### Goals

1. One entry point per platform, `McdClient` (Kotlin) and `MCDClient` (Swift), with the same shape.
2. Everything protocol-sensitive inside it. The app supplies identity, contacts, storage location
   and scheduling, through small providers that make no protocol decisions.
3. Observable state for the UI, plus one-shot events. Explicit calls for every user action.
4. A background contract an app can wire in a few lines on each OS.
5. Packaged releases, so the app never copies code (section 14).

### Non-goals for this version

- **Device-to-device transfer** of the seed and introduction state (architecture 5.4). A new
  install re-roots instead (section 9.4). Transfer can be added later without changing this API.
- **Rotation** of the discovery key. Nothing in phase 1 needs it except recovery with the seed but
  without the introduction state, which only transfer can produce.
- **Messaging.** The facade hands the peer's connection material to the app (section 6). Opening
  the XMTP conversation is the app's.
- **UI.** No screens, strings or resources ship in the libraries.

## 2. Who owns what

| Concern | Facade | App |
|---|---|---|
| SIWE sessions with trust-relay for MCD (wallet profile, pairwise `mcd-directory`), refresh rotation | **Owns** | Supplies its wallet signer, the same wallet it already uses with trust-relay (D1) |
| Firebase phone sign-in and the SMS screen | Asks for a fresh ID token, with a reason | **Owns** |
| Phone verification, enrollment grants, Privacy Pass issuance and redemption | **Owns** | — |
| Reading the address book, and the contacts permission | Canonicalizes what it is given | **Owns** |
| L1: manifest chain, artifacts, quota-aware evaluation, self-check, lookups | **Owns** | — |
| L2: introductions, D4, retries, drops, the 90-day cap | **Owns** | — |
| Persistence: format, sealing, write ordering | **Owns** | Offers the user the storage-protection setting (D4), and chooses the location only if it must (section 4.5) |
| Background scheduling | Supplies the worker / task handler and the next-run time | Registers it (section 8) |
| The contact card put in the envelope (the Paths L2 card, wallet only) | Encodes, size-checks and decodes it | Supplies its wallet address (D5) |
| What happens after a connection: XMTP conversation, notifications | Emits the event | **Owns** |
| Fleet signals transport (failed opens, view mismatches, metadata mismatch) | Counts on the device | Nothing at launch (D6) |
| Platform attestation with trust-relay, which sets the L1 quota tier | — | **Owns**, unchanged: the facade signs with the same wallet, so the wallet's attestation record sets its tier (D3) |

## 3. Shape

### 3.1 One client per process

The app creates one client at startup and keeps it for the process's life. Every operation, from
the UI or from a background task, goes through it. The client serializes state-changing operations
itself: the Android harness needed a process-wide lock because each worker built its own
`Harness`, and the iOS harness an actor plus an explicit gate, because actor isolation alone lets
two operations interleave at every `await`. The facade keeps both behaviours internal.

| | Kotlin | Swift |
|---|---|---|
| Type | `com.nodle.mcd.client.McdClient`, in `mcd` (JVM) | `MCDClient`, an `actor`, in `MCD` |
| Platform glue | `com.nodle.mcd.android.McdAndroid` in `mcd-android`: Keystore storage, WorkManager worker | `MCDBackground` in `MCD`, iOS only: `BGTaskScheduler` registration |
| Concurrency | `suspend` functions, run on `Dispatchers.IO` internally | `async` methods on the actor |
| State | `StateFlow<McdState>` | `var state: MCDState` plus `AsyncStream<MCDState>` |
| Events | `SharedFlow<McdEvent>` | `AsyncStream<MCDEvent>` |
| Errors | `McdException` subclasses with a `reason` enum | `MCDError` enum with associated values |

The core lives in the JVM module so JVM tests cover it, as `Rules` is covered today. The Android
module adds only what needs Android.

### 3.2 Kotlin sketch

```kotlin
public class McdClient {
    public val state: StateFlow<McdState>
    public val events: SharedFlow<McdEvent>

    // User actions (section 7)
    public suspend fun optIn()
    public suspend fun confirmReroot()
    public suspend fun cancelIntroduction(matchId: String)
    public suspend fun deleteMyData()

    // Recovery (section 7.1)
    public suspend fun verifyPhoneAgain()
    public suspend fun revokeOtherDevices()
    public suspend fun reset()

    // Settings (section 4.5)
    public suspend fun setStorageProtection(protection: StorageProtection)

    // Lifecycle (section 8)
    public suspend fun onForeground()
    public suspend fun runDailyRound(): RoundSummary
    public fun nextRoundAtMillis(): Long?

    public companion object {
        public fun create(config: McdConfig, providers: McdProviders): McdClient
    }
}

// mcd-android
public object McdAndroid {
    public fun create(
        context: Context,
        config: McdConfig,
        phone: PhoneVerifier,
        contacts: ContactsSource,
        card: ContactCardSource,
        wallet: WalletSigner,
        signals: FleetSignalReporter? = null,
    ): McdClient
}
```

### 3.3 Swift sketch

```swift
public actor MCDClient {
    public private(set) var state: MCDState
    public nonisolated var states: AsyncStream<MCDState> { get }
    public nonisolated var events: AsyncStream<MCDEvent> { get }

    public init(config: MCDConfig, providers: MCDProviders) throws

    public func optIn() async throws
    public func confirmReroot() async throws
    public func cancelIntroduction(matchID: String) async throws
    public func deleteMyData() async throws

    public func verifyPhoneAgain() async throws
    public func revokeOtherDevices() async throws
    public func reset() async throws

    public func setStorageProtection(_ protection: StorageProtection) async throws

    public func onForeground() async
    public func runDailyRound() async throws -> RoundSummary
    public func nextRoundDate() -> Date?
}
```

Each `AsyncStream` access returns a new stream for one consumer, which yields the current state
first. Names follow each platform's conventions (`McdClient`, `MCDClient`); the shapes are the same.

## 4. Providers the app supplies

A provider is a small interface the facade calls instead of a dependency it cannot have. Each one
returns data and makes no protocol decision.

| Provider | Required | Kotlin / Swift | What it does |
|---|---|---|---|
| Phone verifier | Yes | `PhoneVerifier` | Returns a fresh Firebase ID token and the number it verified, for a stated purpose |
| Contacts source | Yes | `ContactsSource` | Returns the address book as `(contactId, raw numbers)` |
| Contact card | Yes | `ContactCardSource` | Returns the wallet address the peer receives on a connection (D5) |
| Storage | Defaulted | `McdStorage` / `MCDStorage` | Sealed blobs outside every backup. Use the default |
| Clock | Defaulted | `McdClock` / `MCDClock` | Wall time. Tests inject one |
| Wallet signer | Yes | `WalletSigner` | Signs SIWE with the app's own wallet (D1) |
| Fleet signals | Optional | `FleetSignalReporter` | Receives counts only (D6) |
| HTTP transport | Optional | `HttpTransport` / `HTTPTransport` | Defaults to the libraries' hardened transports |

### 4.1 Phone verifier

```kotlin
public enum class PhonePurpose { VERIFY_NUMBER, ENROLL, REROOT, DELETE }

public class PhoneCredential(public val idToken: String, public val e164: String)

public fun interface PhoneVerifier {
    /** Throws [PhoneVerificationCancelled] when the user backs out. */
    public suspend fun freshCredential(purpose: PhonePurpose): PhoneCredential
}
```

- trust-relay accepts an ID token only within 300 s of the sign-in's `auth_time`, and **one ID
  token buys exactly one operation** (TOKEN-SPEC 9.1 and 11). Onboarding needs two: phone
  verification, then the root grant.
- **One SMS is enough for onboarding.** While the sign-in is fresh, `getIdToken(forceRefresh =
  true)` on Android or `getIDTokenForcingRefresh(true)` on iOS returns a new token string with the
  same `auth_time`, and trust-relay keys its single-use claim on the token's hash. So the app signs
  in once for `VERIFY_NUMBER` and answers `ENROLL` with a forced refresh if the 300 s window is
  still open, else with a new sign-in. The design accepts this behaviour. The facade asks for `ENROLL` immediately after `VERIFY_NUMBER`
  so the window is normally open.
- `e164` is Firebase's `phoneNumber`. The facade requires canonical E.164, and checks every grant's
  `phone_number` claim against it before spending the grant, not only `delete`'s as the Android
  harness does.
- The facade never stores the ID token, and the Firebase session is not its identity: the app may
  sign out of Firebase afterwards, as the iOS harness does.

### 4.2 Contacts source

```kotlin
public class McdContact(public val id: String, public val numbers: List<String>)

public interface ContactsSource {
    /**
     * The whole address book now, or null when there is no snapshot: no permission, or not
     * readable yet. Null changes nothing; an empty list means every number was removed.
     */
    public suspend fun contacts(): List<McdContact>?
    /** ISO 3166 region for numbers written without a country code, e.g. from the SIM. */
    public fun defaultRegion(): String
}
```

- `id` is the app's own stable identifier (Android `ContactsContract` lookup key, iOS
  `CNContact.identifier`). Every state and event names contacts by it, never by number, so the UI
  never handles a number the facade derived, and an event logged by mistake carries no number.
- The facade canonicalizes with the pinned libphonenumber release, deduplicates, and maps one E.164
  back to every contact that holds it.
- A number that leaves the book before its introduction completes is removed: no more syncs, and a
  `drop` if it deposited (guide 05, "Removing a contact"). After a connection, removal stays local
  (architecture 5.4).

### 4.3 Contact card

```kotlin
/** What a connected peer receives: the same shape as the Paths L2 card, reduced to fit. */
public class ContactCard(public val wallet: String, public val ext: Map<String, String> = emptyMap())

public fun interface ContactCardSource {
    /** This user's card. Stable across calls. */
    public suspend fun ownCard(): ContactCard
}
```

Decided (D5): the connection value is whisper-connect's `L2Profile` JSON, the card Paths already
exchanges, carrying only `wallet` and, if needed, `ext` (`{"wallet":"0x…"}`, about 53 octets).
`aboutMe`, `interests` and `links` are never sent here: the envelope holds at most 180 octets of
value (docs/02 section 5), and a contact already knows who you are.

- The facade encodes the card and refuses one whose JSON exceeds 180 octets, so an oversized
  `ext` fails at the sender, not as a silent failed open at every peer.
- On receipt it decodes with unknown keys ignored, as `L2Profile` decoders do, so later fields do
  not break older apps. A value that does not decode, or has no `wallet`, counts as a failed open.
- `wallet` is the app's wallet address (D1), as in Paths' L2 card. A connected contact can
  therefore look up that wallet's on-chain history, which the opt-in copy should make clear.
- The envelope pads every value to the same size, so the card's length is not visible.

### 4.4 Wallet signer

```kotlin
public interface WalletSigner {
    /** EIP-55 address of an externally owned account. */
    public val address: String
    /** EIP-191 `personal_sign` of [message]: 65 octets `r || s || v`, hex, `v` 27 or 28. */
    public suspend fun signPersonal(message: String): String
}
```

Decided (D1): the app's own wallet, the one it already signs into trust-relay with. The facade
runs its own two refresh families for that wallet (the wallet profile, and the pairwise
`mcd-directory` profile, which needs its own SIWE with that audience), so it never touches the
app's session. Consequences:

- The facade generates no wallet key, and the harnesses' secp256k1 and Keccak code stays in the
  harnesses.
- If the wallet already has a live phone record at trust-relay, the pairwise session mints at once
  and `optIn()` skips `POST /v1/verify/phone`, so onboarding may need no SMS beyond the grant's.
- The phone record and the 5-wallet cohort belong to the app's wallet, used by more than MCD. So
  `deleteMyData()` does not unbind the wallet from the number (section 9.5).
- The signer must be an externally owned account: trust-relay verifies SIWE by `ecrecover`, and
  ERC-1271 smart accounts are a later trust-relay phase.

### 4.5 Storage

The facade keeps three sealed records: the seed, its state, and its session refresh tokens (kept
apart so that no state snapshot can roll a refresh token back). Defaults:

| | Android (`McdAndroid`) | iOS |
|---|---|---|
| Seed | `SeedVault` with `KeystoreWrappingKey` (StrongBox where present) and `NoBackupFileStore` | `SeedVault` with `SecureEnclaveSealingKey` and `KeychainBlobStore` |
| State and sessions | AES-256-GCM under a Keystore key, in `noBackupFilesDir` | Sealed under the Secure Enclave key, in `Application Support/MCD/`, excluded from backup |
| Backup | Never: `noBackupFilesDir` | Never: `isExcludedFromBackup`, `ThisDeviceOnly` |

**Must:** the app does not move these into a database, the Keychain under other attributes, or
any backed-up location. The introduction state holds peers' connection material, and the seed
derives every index (architecture 5.4). Overriding the storage is possible for tests; the
integration guide will say what an override must guarantee (atomic replace, no backup, sealing).

#### Storage protection, a user setting (D4)

Decided: the user chooses, and the default favours fast discovery.

```kotlin
public enum class StorageProtection {
    /** Default. Readable after the first unlock since boot, so background rounds run while locked. */
    BACKGROUND,
    /** Sealed whenever the phone is locked. Rounds run only while the app is in use. */
    LOCKED,
}
```

| | `BACKGROUND` (default) | `LOCKED` |
|---|---|---|
| iOS seed key and Keychain item | `AfterFirstUnlockThisDeviceOnly` | `WhenUnlockedThisDeviceOnly`, as the harness today |
| iOS state and sessions | `completeUntilFirstUserAuthentication` | `complete` |
| Android Keystore keys | No unlock requirement, as the harness today | `setUnlockedDeviceRequired(true)` |
| Background round | Runs when the OS schedules it | Finds the data sealed, reschedules and exits. The work waits for `onForeground()` |
| Match latency | About a day per side | About a day per side **that opens the app** |
| Phone seized while on, after its first unlock | Seed and state can be extracted by forensic tools | They cannot |

Suggested copy, the app's to adapt:

- **Background discovery** (on): "Nodle checks once a day for contacts who also use Nodle, even
  while your phone is locked. Matches arrive faster."
- Off: "Keep discovery data sealed whenever your phone is locked. This protects it if your phone is
  taken while switched on, but Nodle only checks while you're using the app, so matches take longer."

`setStorageProtection` re-seals in place while the device is unlocked. A Secure Enclave key's
accessibility is fixed when it is created, so the switch creates a new key, re-seals the seed,
state and sessions under it, writes them, and only then deletes the old key: a crash part-way
leaves the old, complete set. Android does the same with a new Keystore key. Nothing else in the
facade depends on the mode.

The `BACKGROUND` default relaxes architecture 5.4's promise that the hardware-sealed seed stays
out of forensic images, for users who keep it. That default needs the security sign-off before the
first release, and architecture 5.4 should then say so.

### 4.6 Fleet signals (optional)

```kotlin
public interface FleetSignalReporter {
    public suspend fun report(signals: FleetSignals)
}

public class FleetSignals(
    public val failedOpens: Long,
    public val viewMismatches: Long,
    public val unresolvable: Long,
    public val phoneMetadataMismatch: Boolean,
)
```

Counts since the last successful report, at most once a day. Architecture 5.4 requires a report to
travel apart from the identified L1 path and at a randomised time, like `sync`, so the facade never
calls `report` from the round: it queues the counts and calls `report` at its own uniformly random
moment, in a separate background run (section 8.1), never in a run that also talks to the
directory or trust-relay. The app's channel must likewise use its own connection, not one shared
with L1 traffic. The facade clears the counts only when `report` returns, as
`Introduction.reportFailedOpens` does today. A report must
carry no account, device or installation identifier and no running total, or the count becomes
one (architecture 5.4). The apps' own analytics do not qualify: both
send Firebase Analytics, Crashlytics and Amplitude events, which carry an installation id, and
the Android app sets the Crashlytics user id to the user's Nodle key and an Amplitude user id.

Decided (D6): **no reporter at launch.** The counts accumulate on the device, capped, and are never
sent. A later release can add a small counts-only endpoint (unauthenticated, rate-limited, or
paid with a Privacy Pass token) and pass a reporter, with no change to the facade.

## 5. Configuration

```kotlin
public class McdConfig(
    public val trustRelayUrl: String,
    public val siweDomain: String,
    public val siweUri: String,
    public val siweChainId: Long,
    public val artifactsUrl: String,
    public val manifestKeyHex: String,
    public val rendezvousUrl: String,
    public val issuerName: String,
    public val originInfo: String,
) {
    public companion object {
        public val PRODUCTION: McdConfig
    }
}
```

| Field | `PRODUCTION` | Source |
|---|---|---|
| `trustRelayUrl` | `https://trust-relay.nodle.com` | trust-relay in production |
| SIWE domain, URI, chain | `nodle.com`, `https://nodle.com`, `324` | trust-relay `[auth]` in production |
| `artifactsUrl` | `https://storage.googleapis.com/nodle-network-production-mcd-l1-artifacts/l1/production/` (published bucket layout) | The production L1 deployment |
| `manifestKeyHex` | `d5f57939b6b49676887c66be764615f0df2113d6bb354f864f689941bc124989` | The pinned manifest key of the production L1 deployment |
| `rendezvousUrl` | `https://rendezvous.nodle.com` | Architecture 9.1 |
| `issuerName`, `originInfo` | `trust-relay.nodle.com`, `rendezvous.nodle.com` | Architecture 5.2, the `TokenChallenge` |

The L1 API endpoint is not configured: it comes from the signed manifest's `api_endpoint`. Every
URL must be HTTPS. The facade refuses another scheme except in a debug build pointed at a local
stack.

Introductions are automatic (decided, D2): once the user has opted in, every contact L1 resolves
gets an introduction, as both harnesses do. There is no per-contact "introduce" call. The opt-in
screen is where the user consents to that, so its copy must say so.

## 6. State and events

State is the source of truth. Events are hints for things worth reacting to now; an app that was
not listening, for example because the round ran in the background, finds the same facts in the
state on its next launch.

### 6.1 State

```kotlin
public data class McdState(
    val enrollment: EnrollmentStatus,
    val discovery: DiscoveryStatus,
    /** By the app's contact id. Contacts with no usable number are absent. */
    val contacts: Map<String, ContactDiscovery>,
    val attention: List<ActionRequired>,
)

public sealed interface EnrollmentStatus {
    public object NotOptedIn : EnrollmentStatus
    public object VerifyingPhone : EnrollmentStatus
    public object Enrolling : EnrollmentStatus
    /** Enrolled. The own record is not in a published directory yet: no introductions until it is. */
    public class AwaitingDirectory(public val enrolledAtMillis: Long) : EnrollmentStatus
    public class Active(public val generation: Long) : EnrollmentStatus
    /** The own record is missing, stale or substituted in the current directory. Deposits stop. */
    public class Paused(public val reason: PauseReason) : EnrollmentStatus
    public object Deleting : EnrollmentStatus
}

public data class DiscoveryStatus(
    val evaluated: Int,
    val pending: Int,
    val quotaRemainingToday: Long?,
    val quotaResetsAtMillis: Long?,
    val tokensRemaining: Int,
    val phoneMetadataMismatch: Boolean,
    val lastRoundDay: Long?,
)

/** One entry per distinct canonical number the contact holds. */
public class ContactDiscovery(public val matches: List<Match>)

/**
 * One canonical number's discovery. [matchId] is an opaque random id the facade assigns to the
 * number and keeps, never derived from it. A number two contacts share has one [matchId], listed
 * under both contacts.
 */
public class Match(public val matchId: String, public val status: ContactStatus)

public sealed interface ContactStatus {
    /** Waiting for today's or a later day's L1 quota. */
    public object Checking : ContactStatus
    public object NotOnNodle : ContactStatus
    /** On Nodle. Its introduction starts in a later session (section 8.1). */
    public object OnNodle : ContactStatus
    /** Depositing daily until the peer answers, up to 90 days. */
    public class Introducing(public val sinceDay: Long) : ContactStatus
    /** The peer's envelope opened. [left] once both sides have confirmed and left the store. */
    public class Connected(public val card: ContactCard, public val left: Boolean) : ContactStatus
    /** 90 days with no answer. Retried after the next monthly re-check. */
    public object NoAnswer : ContactStatus
    /** Listed in the directory but its key cannot be used (docs/02 section 1). */
    public object Unavailable : ContactStatus
}
```

| UI concept (task list) | Where it is |
|---|---|
| Enrollment status | `enrollment` |
| Matches found | a `Match` whose status is `OnNodle`, plus `McdEvent.MatchesFound` |
| Introduction pending | `ContactStatus.Introducing` |
| Connected | `ContactStatus.Connected`, plus `McdEvent.Connected` |
| Left | `Connected.left == true` |
| Quota or rate-limited | `discovery.quotaRemainingToday`, `discovery.tokensRemaining`, `McdEvent.QuotaExhausted`, `McdEvent.RateLimited` |
| Metadata mismatch | `discovery.phoneMetadataMismatch`, reported through fleet signals |
| Errors that need user action | `attention`, plus `McdEvent.ActionRequired` |

`AwaitingDirectory` matters for copy: the builder publishes once a day (normally ~04:00 UTC in
production), so a user who enrolled today has no introductions until the next publish carries
their record — not until the 2–15 minute first-sync window after an L1 match. The self-check
moves them to `Active`.

### 6.2 Events

```kotlin
public sealed interface McdEvent {
    /** Each match id with the contact ids that hold its number. */
    public class MatchesFound(public val matches: Map<String, List<String>>) : McdEvent
    public class Connected(public val matchId: String, public val contactIds: List<String>, public val card: ContactCard) : McdEvent
    public class QuotaExhausted(public val pending: Int, public val resetsAtMillis: Long) : McdEvent
    public class TokensExhausted(public val deferred: Int, public val resetsAtMillis: Long?) : McdEvent
    public class RateLimited(public val operation: Operation, public val retryAfterMillis: Long?) : McdEvent
    public class ActionRequired(public val action: ActionRequired) : McdEvent
    public class RoundCompleted(public val summary: RoundSummary) : McdEvent
}

public sealed interface ActionRequired {
    /** The number is enrolled by another install. Re-rooting disconnects it there. */
    public object ConfirmReroot : ActionRequired
    /** trust-relay's 5-wallet cap for this number is full (`phone_cohort_full`): revokeOtherDevices(). */
    public object TooManyDevices : ActionRequired
    /** The phone record expired or was revoked (`phone_unverified`): call verifyPhoneAgain(). */
    public object VerifyPhoneAgain : ActionRequired
    /** The seed or state no longer opens on this device. Only reset() recovers. */
    public object ResetRequired : ActionRequired
    /** trust-relay blocked this number or wallet. Nothing the user can do in the app. */
    public object Blocked : ActionRequired
}
```

Matches are per number because a contact with two numbers can match two different people, and the
state must keep both results when the app missed the events. A UI that shows one row per contact
can summarise its matches, but `introduce` and `cancelIntroduction` act on one `matchId`.

`Connected` carries the connection material, which is personal data about the peer. The app must
not log it, and should store it where it stores XMTP identities, never in analytics.

## 7. User actions

| Call | Preconditions | What it does | Typical failures |
|---|---|---|---|
| `optIn()` | `NotOptedIn` | Section 9.1: SIWE session, phone verification, `k_log` label, root grant, enrollment, own number evaluated | `PhoneVerificationCancelled`, `RateLimited`, `TooManyDevices`, `ConfirmReroot`, network |
| `confirmReroot()` | `ConfirmReroot` pending | Section 9.4 | `RateLimited` (one re-root a day per number) |
| `cancelIntroduction(matchId)` | That match is `Introducing` | `Introduction.remove()`: stop and `drop` if deposited. The number is also excluded from later automatic introductions until the user undoes it | Never fails for the user: a failed `drop` is retried by later rounds |
| `deleteMyData()` | Anything but `NotOptedIn` | Section 9.5 | `PhoneVerificationCancelled`, `RateLimited` (one delete a day per number) |

Every call is safe to repeat after a crash or a cancellation: state is saved after each step, and
the next call resumes from what was saved.

### 7.1 Recovery

Each `ActionRequired` that the user can resolve has its own call, so the app never touches the
facade's storage or protocol state to recover.

| `ActionRequired` | Call | What it does |
|---|---|---|
| `ConfirmReroot` | `confirmReroot()` | Section 9.4 |
| `VerifyPhoneAgain` | `verifyPhoneAgain()` | Asks for `freshCredential(VERIFY_NUMBER)` and calls `POST /v1/verify/phone` again with the same wallet. The enrollment is untouched, so no grant and no re-root. Fails with `NumberChanged` if Firebase returns another number: the user must delete and opt in again |
| `TooManyDevices` | `revokeOtherDevices()` | The app first warns that every other wallet verified with this number loses it. Then asks for `freshCredential(VERIFY_NUMBER)` and calls `POST /v1/verify/phone/revoke` (TOKEN-SPEC 9.1), and retries the operation that hit the cap |
| `ResetRequired` | `reset()` | Deletes the facade's local records (seed, state, sessions, keeping only failed drops as in 9.5) and returns to `NotOptedIn`. Nothing on a server changes: the next `optIn()` finds the number enrolled and goes through `ConfirmReroot` |
| `Blocked` | None | An operator decision. The app shows that discovery is unavailable |

## 8. Background work

### 8.1 What a round is

`runDailyRound()` is the daily cadence (guide 05, "Cadence"): read contacts, refresh the directory,
evaluate within the quota, self-check, look up, replenish tokens, step every due introduction, and
queue the fleet-signal report. Sections 9.2 and 9.3 draw it. Its contract:

- **At most one introduction step per introduction per UTC day**, whether the round runs in the
  background, in the foreground, or both. A step is one `sync`, plus the single retry of a lost
  response 2 s plus 0–500 ms later with a fresh envelope and token (guide 05 rule 9), which the
  limit explicitly allows. Each `sync` costs a token from a weekly allotment, so the facade records
  the day of each introduction's last step and skips it. A second round on the same day still runs
  the token-free work: pending `drop`s and the 90-day cap.
- **Token-free work first**, then introductions in progress, then unmatched re-assertions, as the
  iOS harness orders them. Running out of tokens stops only the steps that need one.
- **Checkpointed.** State is saved after every step and before every `drop`, so a round killed by
  the OS resumes where it stopped on the next run.
- **Cancellable.** Cancelling the coroutine or the Swift `Task` stops the round between steps. A
  `drop` in flight is already persisted as pending.
- **No `sync` shares the session of the lookup that produced its `idx`** (rule 7, architecture
  7.2 item 7). A calendar day alone does not separate sessions: a lookup at 23:59 and a round at
  00:01 would deposit minutes later, possibly over the same connection. So the facade keeps three
  gates, on both platforms:
  1. **Session.** Every round and every foreground refresh is a session with its own random id.
     A new introduction records the session that created it and is never stepped in that session,
     as the iOS harness's per-launch session id does today.
  2. **Delay.** A new introduction is first due at its creation time plus a uniformly random delay
     of **2–15 minutes**, so its first `sync` is in a later session, never in the lookup's own
     request sequence. (The minutes window, rather than a longer delay, is an intentional
     pre-OHTTP UX trade.)
  3. **Connection.** L1 and trust-relay traffic and rendezvous traffic use separate HTTP clients
     with separate connection pools, so a `sync` never rides a connection an identified request used.
- **The fleet-signal report runs in its own background run** at a uniformly random time of the
  next UTC day, separate from the round, and does nothing else (section 4.6).
- **The next run is a uniformly random second of the next UTC day** (rule 8), which the facade
  computes (`nextRoundAtMillis()`), so the app never picks a fixed time.
- `onForeground()` refreshes the contacts and, if today's round has not run, runs it. The session
  and delay gates above still apply, so a foreground round never steps an introduction its own
  lookups created. Match latency
  is about one cadence, so a user who opens the app daily gets their matches without waiting for
  the OS to schedule background work.
- **Test timing.** For end-to-end tests on production, a test cadence replaces the 1–2 day delay
  and the one step a day with a step every 30 seconds, still never in the lookup's own session. No
  release artifact contains it: on Android it is `TestTiming` in the debug-only `mcd-testing`
  module, behind a small `Cadence` interface in `mcd` whose default is the daily cadence. On iOS it
  is `MCDConfig.testTiming`, compiled only with `DEBUG`. It also applies only in a debug build
  verified on one of its test numbers (integration guide, section 9.1).

### 8.2 Android

`mcd-android` ships `McdRoundWorker`, a `CoroutineWorker`, and `McdScheduler`:

```kotlin
class NodleApp : Application(), McdHost {
    override val mcdClient: McdClient by lazy { McdAndroid.create(this, McdConfig.PRODUCTION, ...) }
    override fun onCreate() {
        super.onCreate()
        McdScheduler.ensureScheduled(this)
    }
}
```

- Unique one-time work, `REPLACE`, requiring a connected network, delayed to the facade's next run
  time. The worker reschedules itself, as `DailyRoundWorker` does.
- The worker finds the client through the `Application` implementing `McdHost`, so it shares the
  process's one client and its lock.
- No foreground service and no exact alarm: a day's slack is within the cadence's budget.

### 8.3 iOS

```swift
// In application(_:didFinishLaunchingWithOptions:), before it returns
MCDBackground.register(identifier: "com.nodle.cash.mcd.round") { appClient }
MCDBackground.schedule()
```

- A `BGProcessingTaskRequest` with `requiresNetworkConnectivity = true` and `earliestBeginDate` set
  to the facade's next run time. The identifier goes in `BGTaskSchedulerPermittedIdentifiers`, and
  the app needs the `processing` background mode.
- The task's expiration handler cancels the round's `Task`, and the handler always schedules the
  next request, whether the round finished or not.
- iOS runs processing tasks when it chooses, usually overnight while charging and often while
  locked. Under `BACKGROUND` protection the data opens then. Under `LOCKED` the task finds it
  sealed (`isProtectedDataAvailable` is false), reschedules and exits (section 4.5).
- `onForeground()` on every `sceneDidBecomeActive` covers the days the OS does not run the task.

## 9. Sequences

### 9.1 Onboarding

```mermaid
sequenceDiagram
    participant UI as App UI
    participant C as McdClient
    participant FB as Firebase
    participant TR as trust-relay
    participant AR as Artifacts bucket
    participant D as Directory API

    UI->>C: optIn()
    C->>TR: SIWE sessions signed by the app's wallet, wallet profile and pairwise mcd-directory
    opt pairwise session refused with phone_unverified
        C->>UI: freshCredential(VERIFY_NUMBER)
        UI->>FB: SMS sign-in, the app's own screen
        FB-->>UI: ID token 1 and E.164
        UI-->>C: PhoneCredential
        C->>TR: challenge, then POST /v1/verify/phone with ID token 1
        C->>TR: pairwise mcd-directory session again
    end
    C->>AR: manifest, verified against the pinned key
    C->>D: evaluate own number under k_log, the label, 1 quota unit
    C->>UI: freshCredential(ENROLL)
    UI->>FB: forced refresh inside the 300 s window, else a new SMS sign-in
    FB-->>UI: ID token 2
    UI-->>C: PhoneCredential
    C->>TR: enrollment grant, kind root, key commitment
    C->>C: check the grant's phone_number is the own number
    C->>D: POST /v1/enroll, generation 0
    alt number already enrolled elsewhere
        D-->>C: 409 kind_mismatch
        C-->>UI: ActionRequired ConfirmReroot, see 9.4
    else enrolled
        D-->>C: 201
        C->>D: evaluate own number under k_epoch, 1 quota unit
        C-->>UI: AwaitingDirectory, until the next directory publish carries the record
        C->>C: schedule the daily round
    end
```

Two evaluations go to the own number on day one: two of five at the unattested tier, which is why
the app's existing attestation matters (D3). The `VERIFY_NUMBER` step is skipped when the wallet
already has a live phone record (section 4.4).

### 9.2 Daily L1 round

```mermaid
sequenceDiagram
    participant OS as WorkManager or BGTaskScheduler
    participant C as McdClient
    participant CS as ContactsSource
    participant AR as Artifacts bucket
    participant D as Directory API
    participant TR as trust-relay

    OS->>C: runDailyRound()
    C->>CS: contacts()
    C->>C: canonicalize, plan new numbers, remove numbers that left the book
    C->>AR: manifest, filter partitions, key-table partitions
    C->>C: verify signature, chain and partition hashes
    opt new k_epoch
        C->>C: re-queue every evaluated number, own number first
    end
    opt phone metadata version differs
        C->>C: proceed, set phoneMetadataMismatch, count it for the report
    end
    C->>D: evaluate pending numbers, own first, within remaining quota
    D-->>C: outputs and remaining, or 429 with remaining
    C->>C: self-check the own record in this manifest
    alt own record matches
        C->>C: keep this manifest's view in memory, Active
    else missing, stale or substituted
        C->>C: no view, so no deposits today, AwaitingDirectory or Paused
    end
    C->>C: look up every evaluated contact, trial decryption, no network
    C->>C: new matches get an introduction, never stepped in this session, due one to two days later
    C-->>OS: MatchesFound, QuotaExhausted when pending remain
    C->>TR: Privacy Pass batch, once per issuer key
    C->>C: L2 steps on separate connections, only introductions from earlier sessions, see 9.3
    C->>C: queue fleet signals for their own random run, schedule a random second of the next UTC day
```

### 9.3 L2 introduction and leave

Two phones, A and B, each with the other in their book. Each `sync` replaces the caller's side and
returns the peer's, and each costs one token. Days are UTC days, and each phone syncs at its own
random time.

```mermaid
sequenceDiagram
    participant A as Phone A
    participant R as Rendezvous
    participant B as Phone B

    Note over A,B: Day 1
    A->>R: sync idx, envelope ack 0
    R-->>A: B side empty
    B->>R: sync idx, envelope ack 0
    R-->>B: A envelope
    B->>B: opens it, has A's connection material, Connected event
    Note over A,B: Day 2
    A->>R: sync idx, envelope ack 0
    R-->>A: B envelope ack 0
    A->>A: opens it, Connected event
    B->>R: sync idx, envelope ack 1
    R-->>B: A envelope ack 0
    B->>B: own ack now stored
    Note over A,B: Day 3
    A->>R: sync idx, envelope ack 1
    R-->>A: B envelope ack 1
    A->>A: first sighting of the peer ack, but A's own ack was not stored before this sync, so stay
    B->>R: sync idx, envelope ack 1
    R-->>B: A envelope ack 1
    B->>B: first sighting with own ack stored, persist state, then leave
    B->>R: drop idx, no token
    Note over A,B: Day 4
    A->>R: sync idx, envelope ack 1
    R-->>A: B side empty after having seen B's ack
    A->>A: persist state, then leave
    A->>R: drop idx, no token
```

The facade adds the rules the diagram leaves out:

- A lost response is retried once, 2 s plus 0–500 ms later, with a fresh envelope and token.
- An empty peer side alone is never a reason to leave. Unanswered deposits stop and `drop` after 90
  days (`NoAnswer`).
- No `sync` without a view from a matching self-check in this manifest. Without one, only `drop`s
  and the cap run.
- Every envelope that opens to nothing usable is counted as a failed open.

### 9.4 Re-root

A number enrolled by another install, for example after a reinstall: the seed never leaves the
device except by direct transfer, so a new install has new keys.

```mermaid
sequenceDiagram
    participant UI as App UI
    participant C as McdClient
    participant FB as Firebase
    participant TR as trust-relay
    participant D as Directory API

    C-->>UI: ActionRequired ConfirmReroot
    UI->>UI: explain that the other install stops discovering
    UI->>C: confirmReroot()
    C->>UI: freshCredential(REROOT)
    UI->>FB: sign-in, or a forced refresh inside the window
    FB-->>UI: ID token
    UI-->>C: PhoneCredential
    C->>TR: enrollment grant, kind reroot, new key commitment
    alt more than one re-root today for this number
        TR-->>C: 429 rate_limited
        C-->>UI: RateLimited with retry time
    else granted
        TR-->>C: grant
        C->>D: POST /v1/enroll/head with the grant
        D-->>C: head generation and prev
        C->>D: POST /v1/enroll, kind reroot, at the head generation
        D-->>C: 201
        C-->>UI: AwaitingDirectory
    end
```

The new generation is a new `idx` with every contact, so each contact re-introduces itself after
its next directory refresh. The other install's self-check then fails (`Paused`), and it stops
depositing.

### 9.5 Delete my data

```mermaid
sequenceDiagram
    participant UI as App UI
    participant C as McdClient
    participant TR as trust-relay
    participant R as Rendezvous
    participant D as Directory API

    UI->>C: deleteMyData()
    C->>UI: freshCredential(DELETE)
    UI-->>C: PhoneCredential
    C->>TR: enrollment grant, kind delete, no key commitment
    C->>C: check the grant's phone_number is the own number
    loop every introduction that may have a deposit
        C->>C: persist the drop as pending
        C->>R: drop idx, no token
    end
    C->>D: POST /v1/enroll/delete
    D-->>C: 204
    C->>C: delete the seed, outputs, introductions, tokens and sessions
    C->>C: keep only the idx and side of drops that failed, until they succeed or 7 days pass
    C-->>UI: NotOptedIn
```

- The directory answers `204` whether or not the number was enrolled. The record disappears from
  the published filter at the next daily build, so the copy should say "within a day".
- A failed `drop` keeps only the opaque `(idx, side)`, which needs no key to retry, until it
  succeeds or the rendezvous's 7-day TTL has removed the record anyway. The Android harness keeps
  the old key index for this instead; the facade needs neither the key nor the peer's number.
- The wallet stays bound to the number at trust-relay. It is the app's wallet (D1), and its phone
  record serves more than MCD, so unbinding it (`DELETE /v1/verify/phone`) is the app's account
  deletion, not MCD's.

## 10. Errors

Errors carry a reason code and never a number, token, `idx` or response body, as the libraries do
today. Their categories:

| Category | Examples | Who acts |
|---|---|---|
| User action needed | `ConfirmReroot`, `TooManyDevices`, `VerifyPhoneAgain`, `ResetRequired`, `Blocked` | The user, through the app's UI |
| Limits | `QuotaExhausted` (L1 daily), `TokensExhausted` (weekly allotment), `RateLimited` (re-root and delete, one a day) | Nobody: the facade resumes later. The UI may say when |
| Cancelled | `PhoneVerificationCancelled`, coroutine or `Task` cancellation | Nobody |
| Transient | Network, `503`, a lost `sync` response | Nobody: retried by the next round |
| Integrity | Manifest signature or chain, a misbehaving directory proof, `SUBSTITUTED` self-check | Nobody in the app. Counted and reported. Discovery pauses |
| Integration bug | Bad configuration, non-HTTPS URL, a contact card over 180 octets | The app developer |

The integration guide carries the full catalogue: every trust-relay, directory and rendezvous
reason code, what the facade does with it, and what the user should see.

## 11. Logging and privacy rules the facade keeps

- Nothing in the facade logs. It exposes no logger hook that could receive protocol values.
- `toString()` and `description` of every state type that holds a number, a token, connection
  material or key material print a placeholder, as the harness types do.
- The app must never log, report or send to analytics: E.164 numbers, raw contact numbers, contact
  ids paired with discovery results, ID tokens, JWTs, grants, refresh tokens, Privacy Pass tokens,
  contact cards, or anything from the facade's storage. The integration guide repeats this
  with the AGENTS.md "Never log" table.
- The facade never sends a contact's number anywhere. Only its blinded OPRF input leaves the
  device.

## 12. What changes in the code

### 12.1 Libraries

| Piece | From | To |
|---|---|---|
| Orchestration | `Harness.kt`, `HarnessEngine.swift` | `McdClient` core in `mcd` and `MCD` |
| State model and rules | `state/StateStore.kt`, `state/Rules.kt`, `HarnessStore.swift` | Library internals, one schema per platform, versioned |
| trust-relay client (SIWE, refresh, phone, grants, cohort revoke) | `trustrelay/TrustRelayClient.kt`, `TrustRelay.swift` | Library internals |
| SIWE message | `wallet/Siwe` in `Wallet.kt`, `Wallet.swift` | Library internals. The harnesses keep their throwaway wallets and implement `WalletSigner` with them |
| Privacy Pass minting on iOS | `TokenWallet.swift`, `PrivacyPass.swift`, `IssuerDirectory.swift` in the harness | `MCD`, gated on trust-relay's redemption vectors as Kotlin's is, choosing the newest key whose `not-before` has passed and requiring the request URI on the issuer's origin |
| Daily scheduling | `work/DailyRound.kt`, `HarnessModel.swift` | `McdRoundWorker` and `McdScheduler` in `mcd-android`, `MCDBackground` in `MCD` |

New dependencies, each added with the code that needs it:

| Platform | Dependency | Why |
|---|---|---|
| Kotlin `mcd` | `kotlinx-coroutines-core` | `StateFlow`, `SharedFlow`, `suspend` |
| Kotlin `mcd-android` | `androidx.work:work-runtime-ktx` | The round worker |
| Swift `MCD` | `swift-crypto` (`_CryptoExtras`) | Blind RSA for Privacy Pass, already in the harness |

### 12.2 Harnesses

Both harnesses keep their screens and their metrics, and replace their orchestration with the
facade: their `PhoneAuth` / `FirebasePhoneSignIn` become `PhoneVerifier`s, their contact pickers
`ContactsSource`s, and their round workers the facade's. Their existing checks (the Android harness
JVM tests, the iOS harness package tests, the device runs) then exercise the facade. Tests that
covered harness rules move with the rules into the libraries.

### 12.3 Known library findings the facade inherits

Known limitations that touch this code path. None blocks the facade; each is fixed in the
library, where the facade picks it up.

| Finding | Effect on an app | Plan |
|---|---|---|
| A request that never left the device counts as a lost response | Offline phones spend two tokens per pair per day | Fix in the transports, then nothing changes in the facade |
| Manifest rollback protection is weak | A stale manifest can be served to a resyncing client | Fix in `DirectoryClient` / `L1Client` |
| One SMS code authorizes a delete and a new root | Accepted by the design | None. Section 4.1 relies on the same behaviour |

## 13. Decisions for this review

Numbered D1 to D8 here. They are unrelated to the architecture's D4, the match-then-leave rule.

| # | Decision | Options | Recommendation |
|---|---|---|---|
| D1 | Whose wallet signs SIWE | **Decided: the app's own wallet**, through a required `WalletSigner` | Section 4.4 |
| D2 | Introductions automatic or on request | **Decided: automatic once the user has opted in** | Section 5. Opt-in copy carries the consent |
| D3 | Platform attestation | **Decided: unchanged, the app's existing attestation** of the same wallet sets the tier | No facade hook |
| D4 | Seed and state readable while locked | **Decided: a user setting, `StorageProtection`, defaulting to `BACKGROUND`** | Section 4.5. The default needs a security sign-off before the first release |
| D5 | Connection value format | **Decided: the Paths L2 card** (`L2Profile` JSON) with `wallet` and optional `ext` only, at most 180 octets | Section 4.3 |
| D6 | Fleet signals channel | **Decided: none at launch.** Counts stay on the device. The apps' analytics are tied to the account and do not qualify | Section 4.6 |
| D7 | Maven repository | **Decided: private first, on GitHub Packages**, with the door open to maven.nodle.io, where NodleSDK and `groupinvite-kit` already come from | The app developers and CI already need GitHub credentials for the iOS package, so one identity serves both platforms. GitHub Packages needs a classic token with `read:packages`. Moving to maven.nodle.io later is a republish of the same coordinates |
| D8 | How iOS consumes `MCD` | (a) SwiftPM from a root `Package.swift` here. (b) SwiftPM from a separate mirror repository, pushed on release. (c) A podspec, used with `:git` and `:tag`. (d) A prebuilt XCFramework | **(a), with the app moving its own libsodium to SwiftPM.** The iOS app links the `Sodium` 0.9.1 pod, which vendors libsodium 1.0.18 built with `SODIUM_LIBRARY_MINIMAL`: the minimal build has no ristretto255 (the same gap as ionspin's Android build), so `MCD` cannot share it, and a second static libsodium beside it risks duplicate or mixed symbols. Replacing the pod with swift-sodium 0.12.0 from SwiftPM, which `MCD` already uses, leaves one full libsodium in the app. To be confirmed by building the app with both |

## 14. Distribution, briefly

Detailed in [03 — Releases and versioning](03-releases.md). One tag `vX.Y.Z` releases both platforms at the same version:

- **Android:** `com.nodle.mcd:mcd` (JVM) and `com.nodle.mcd:mcd-android` (AAR), published by a
  release workflow on the tag to GitHub Packages (D7). The AAR carries the libsodium full
  build for every ABI.
- **iOS:** SwiftPM product `MCD` from the root `Package.swift` at the same tag (D8). The iOS app
  uses CocoaPods; an SPM package sits beside the Pods in the same project. Its `Sodium` pod must
  move to SwiftPM's swift-sodium 0.12.0 at the same time, so the app carries one full libsodium.
- **Versioning:** semver on the public API of the facade. A change to any frozen format is not a
  client version question: it needs a new suite or wire version under the KAT gate.

## 15. Testing hooks

- Every provider is an interface, so the facade runs in JVM and `swift test` against fakes: an
  in-memory storage, a fixed clock, a scripted phone verifier, a fake transport serving the KAT
  corpus's manifests and a scripted rendezvous.
- The libraries' existing fakes (the l1-kat end-to-end directory, the rendezvous fakes in the
  introduction tests) back those tests.
- A `testing` artifact with these fakes is worth shipping to the app teams for their own UI tests.
  The integration guide covers testing against production with Firebase test numbers, their
  limits, and the local stack.
