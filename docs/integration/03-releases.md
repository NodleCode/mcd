# 03 — Releases and versioning

How the client libraries reach the apps, how to cut a release, and what a version number promises.
Decisions D7 (Maven repository) and D8 (iOS consumption) in [01-api-design.md](01-api-design.md)
section 13 set the shape.

## 1. What one release is

One tag, `vX.Y.Z` on a commit of `main`, releases both platforms at version `X.Y.Z`.

| Platform | What the app depends on | Where it comes from |
|---|---|---|
| Android | `com.nodle.mcd:mcd-android:X.Y.Z` (AAR), which brings `com.nodle.mcd:mcd:X.Y.Z` (JVM jar). For debug builds only, `com.nodle.mcd:mcd-testing:X.Y.Z` (JVM jar, test timing) | GitHub Packages, `https://maven.pkg.github.com/NodleCode/mcd`, published by [`release.yml`](../../.github/workflows/release.yml) |
| iOS | SwiftPM product `MCD`, from this repository at tag `vX.Y.Z` | The root [`Package.swift`](../../Package.swift). The tag is the release: nothing is uploaded |

- The AAR carries a full libsodium 1.0.22 for `arm64-v8a`, `armeabi-v7a`, `x86` and `x86_64`
  (`clients/kotlin/README.md`, "libsodium on Android").
- Every artifact comes with a sources jar. There is no javadoc jar.
- `mcd-testing` holds the faster test cadence (integration guide, section 9.1) and nothing else.
  Apps add it with `debugImplementation`, so no release build carries it. `mcd` and `mcd-android`
  have none of that logic, only the `Cadence` interface with the daily cadence as its default.
  On iOS the same code is compiled only with `DEBUG`, so a Release build of `MCD` has none of it.
- SwiftPM reads a manifest only at a repository's root, so the root `Package.swift` mirrors
  `clients/swift/Package.swift`, with the `MCD` target's sources at `clients/swift/Sources/MCD`.
  `clients/swift/scripts/check-root-manifest.sh` fails `swift.yml` and the release when the two
  disagree on platforms, dependencies or products. Development and tests stay in `clients/swift`.

## 2. Versioning

- **Semver on the facade's public API**: `McdClient` / `MCDClient`, its providers, state, events and
  configuration, and the public building blocks beside them.
  - Patch: fixes, no API change.
  - Minor: additions an app can ignore.
  - Major: anything an app must change for. Before 1.0.0, a minor may break the API, as semver
    allows; the first release the apps ship in production should be 1.0.0.
- **The on-device state is forward-only.** A release reads every state an earlier release wrote,
  and migrates it. Downgrading an installed app to an older library is unsupported, so the app must
  not ship a rollback that lowers the MCD version without a reset.
- **Frozen formats never change with a client version.** Derivations, the envelope, the payload,
  the manifest and the rendezvous wire are frozen by the known-answer corpus
  ([`harness/vectors/README.md`](../../harness/vectors/README.md)). A change to one is a new suite
  or wire version, specified and reviewed first, and every client version reads what the services
  serve. A client release may add a suite. It never alters one.
- **Both platforms share a number, not a changelog.** A release can change only one of them; the
  other publishes the same version unchanged, so an app pairs iOS `X.Y.Z` with Android `X.Y.Z` and
  knows they agree on everything a peer can see (token batch, card format, gates).
- **A published version never changes.** The workflow refuses a version GitHub Packages already
  holds. Fixing a bad release means a new version.

## 3. Cutting a release

Who: a maintainer with write access to this repository. The tag push is the release, so treat it as
a merge to production.

1. `main` is green: `ci.yml` (Kotlin client, Android harness) and `swift.yml` (client, iOS
   Simulator) on the commit you will tag.
2. Optional dry run, recommended before the first release and after build changes:

   ```bash
   gh workflow run release.yml -R NodleCode/mcd -f version=X.Y.Z
   ```

   It runs every check, publishes to a directory, checks the AAR has libsodium for every ABI, and
   keeps the directory as the workflow artifact `mcd-X.Y.Z-dry-run` for 7 days. Nothing reaches
   GitHub Packages.
3. Tag the commit on `main` and push the tag:

   ```bash
   git tag -a vX.Y.Z -m "MCD clients X.Y.Z" <commit-on-main>
   ```

   ```bash
   git push origin vX.Y.Z
   ```

4. `release.yml` then:
   - refuses a tag that is not on `main`;
   - runs the Kotlin checks (every corpus, coverage, the Android module with its libsodium build)
     and the Swift checks (corpora, coverage, the root manifest guard, the root package for macOS
     and for iOS devices);
   - refuses a version either module already has on GitHub Packages;
   - publishes both modules.
5. Write the release notes: `gh release create vX.Y.Z --verify-tag --generate-notes`, then edit
   them to say what changed for an app, per platform.
6. If the publish job failed after one module went up, delete that version in the package's
   settings on GitHub, then re-run the job. Never move a tag that an app may already have resolved;
   cut the next patch instead.

## 4. Consuming a release

### Android

GitHub Packages needs authentication even to read. Every developer machine and the app's CI need a
credential:

| Where | Credential |
|---|---|
| A developer machine | A classic personal access token with `read:packages`. From 0.3.2 the packages are public, so any GitHub account's token reads them. Fine-grained tokens do not work with the Maven registry |
| The app's CI | A classic token with `read:packages`, stored as a CI secret. Maven packages on GitHub take their permissions from the repository that published them, so another repository's own `GITHUB_TOKEN` cannot be relied on to read them |

```kotlin
// settings.gradle.kts
dependencyResolutionManagement {
    repositories {
        maven {
            // NodleCode/*: 0.3.2 and later come from NodleCode/mcd, earlier versions from the
            // repository that published them.
            url = uri("https://maven.pkg.github.com/NodleCode/*")
            credentials {
                username = providers.gradleProperty("gpr.user").orElse(providers.environmentVariable("GITHUB_ACTOR")).get()
                password = providers.gradleProperty("gpr.key").orElse(providers.environmentVariable("GITHUB_TOKEN")).get()
            }
            content { includeGroup("com.nodle.mcd") }
        }
        // ...the app's other repositories
    }
}
```

```kotlin
// app/build.gradle.kts
dependencies {
    implementation("com.nodle.mcd:mcd-android:X.Y.Z")
    // Test timing for the reserved test numbers: debug builds only (integration guide, 9.1).
    debugImplementation("com.nodle.mcd:mcd-testing:X.Y.Z")
}

android {
    packaging {
        // mcd-android's full libsodium over the minimal one in ionspin's AAR, which has no
        // ristretto255.
        jniLibs.pickFirsts += "lib/*/libsodium.so"
    }
}
```

- `gpr.user` and `gpr.key` go in `~/.gradle/gradle.properties`, never in the app's repository.
- **Read Gradle module metadata from this repository.** `mcd` depends on ionspin's multiplatform
  libsodium binding, and only the `.module` file lets Gradle pick its Android variant; its POM names
  the JVM one. Do not copy the `metadataSources { mavenPom() }` block that the Android app's
  maven.nodle.io repository uses.
- `pickFirsts` does not say which copy wins. Check the APK, as the Android harness's
  `checkReleaseLibsodium` task does (`harness/android-harness/app/build.gradle.kts`): every ABI's
  `libsodium.so` must export the ristretto255 functions.
- `libphonenumber` is pinned with `strictly 9.0.43`: an app that needs another release fails its
  build rather than canonicalizing numbers differently from the directory.

### iOS

- Add the package in Xcode: *File → Add Package Dependencies*,
  `https://github.com/NodleCode/mcd.git`, *Exact Version* `X.Y.Z`, product `MCD`.
  An SPM package sits beside the CocoaPods workspace in the same project.
- The repository is public: Xcode and the app's CI resolve the package without GitHub credentials.
  Versions before 0.3.2 were tagged in an earlier repository, so move to `0.3.2` together with the URL.
- **The iOS app must replace its `Sodium` pod.** It links `Sodium` 0.9.1, a minimal libsodium
  1.0.18 without ristretto255, and `MCD` brings swift-sodium 0.12.0 (a full libsodium 1.0.22)
  through SwiftPM. Two static libsodium copies in one binary can clash or mix at link time. Remove
  `pod 'Sodium'` and add swift-sodium 0.12.0 through SwiftPM, which the app's own Sodium calls then
  use too (D8). Build the app once with both before relying on it.

## 5. Release notes

### 0.3.2

- **The first release from this repository, under Apache-2.0.** The client code is the same as
  0.3.1. The packages' metadata now names the Apache License 2.0, and the packages and the Swift tag
  now come from `NodleCode/mcd`.
- **Upgrade:** no API change. Android: set the Maven repository to
  `https://maven.pkg.github.com/NodleCode/*` and bump to `0.3.2`. iOS: set the package URL to
  `https://github.com/NodleCode/mcd.git` and bump to `0.3.2`.

### 0.2.1

- **Android saves are fast again.** 0.2.0 sealed the state directly under a Keystore key, so every
  save streamed the whole record (about 530 KB with 500 contacts and 512 tokens) through secure
  hardware, which takes seconds on StrongBox. The state, sessions and tokens are now sealed in
  software under a data key the Keystore key wraps, and held tokens are a record of their own that a
  spend no longer rewrites. On a Galaxy S24 (StrongBox) a save went from about 14 s to about 1 ms.
- **Upgrade:** no API change; bump to `0.2.1` on both platforms. The first launch rewrites the
  stored records once (on a StrongBox device that first read takes as long as one old save). iOS is
  unchanged: its saves never used the Secure Enclave per byte.

## 6. Later: maven.nodle.io

D7 keeps the door open to the public maven.nodle.io bucket, where NodleSDK and `groupinvite-kit`
already come from. Moving there means:

1. A publish job writing the same coordinates to the bucket, as Nodle's other Android
   SDKs do, through the workload identity the infrastructure already grants it.
2. Republishing the versions the apps use, unchanged.
3. The apps swapping the repository URL and dropping the credential. Their dependency lines stay.

The artifacts are then readable by anyone, which is the decision D7 deferred.
