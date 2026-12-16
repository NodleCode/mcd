# Mutual Contact Discovery — Development Standards

Authoritative reference for AI agents and humans working on `mutual-contact-discovery` (MCD).
Read it before every task. Trust these instructions, and only search if they are incomplete or
wrong.

## Project overview

MCD is Nodle's private contact discovery: find which of your contacts are registered, and connect
with them, without the service seeing your address book. Two layers:

- **L1, directory.** An OPRF-encoded directory (VOPRF, RFC 9497, over ristretto255) published as a
  partitioned cuckoo filter with a signed manifest.
- **L2, rendezvous.** Sealed envelopes at a 32-byte `idx` derived by static-static ECDH, stored on
  whisper-connect's rendezvous (`sync` and `drop`), paid for with Privacy Pass tokens from
  trust-relay.

The docs are the source of truth. Read them before changing code:

- [`docs/00-architecture.md`](docs/00-architecture.md): threat model and design. Section 5.2 holds
  the frozen rendezvous `v1` wire.
- [`docs/01-implementation-stack.md`](docs/01-implementation-stack.md): language, crates and the KAT
  gate (section 2).
- [`docs/02-wire-formats.md`](docs/02-wire-formats.md): L2 byte layout (derivations, payload,
  envelope).
- [`docs/03-l1-artifact-formats.md`](docs/03-l1-artifact-formats.md): L1 byte layout (OPRF input,
  filter, key table, manifest).
- [`docs/04-deployment.md`](docs/04-deployment.md): images, environment variables, secrets and
  database grants. The L1 Terraform consumes it, so its names are stable.
- [`docs/guide/`](docs/guide/README.md): plain-language walkthrough. The architecture wins where
  they disagree.

## Build, test, run

```bash
cargo build
cargo test
cargo clippy --all-targets --all-features -- -D warnings   # before considering a task done
cargo fmt --all --check                                     # before considering a task done
cargo llvm-cov --workspace --all-features --ignore-filename-regex 'main\.rs$' --summary-only
```

CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs all of these on every PR and
fails under 80% line or region coverage, or under 95% for `mcd-core` alone. `main.rs` files are
excluded from coverage, so keep them thin and put logic in library modules. The same workflow
builds the images, checks the canonicalization corpus and tests the Kotlin client and the Android
harness. [`swift.yml`](.github/workflows/swift.yml) tests the Swift client on macOS and an iOS
Simulator, and [`ios-harness.yml`](.github/workflows/ios-harness.yml) tests and builds the iOS harness.
[`release.yml`](.github/workflows/release.yml) publishes the client libraries on a `vX.Y.Z` tag
([`docs/integration/03-releases.md`](docs/integration/03-releases.md)).

## Layout

```text
Cargo.toml              # workspace root
crates/mcd-core/        # library: derivations and codecs. Normative for every frozen format
builder/                # binary mcd-builder: user table -> L1 artifacts + manifest
directory/              # binary mcd-directory: L1 VOPRF service, axum + tokio
harness/vectors/        # frozen known-answer corpus, generated from mcd-core
harness/sim/            # binary mcd-sim: N synthetic users end to end, L1 and rendezvous v1
harness/canon/          # JVM generator of the canonicalization corpus (pinned libphonenumber)
harness/l2-staging/     # JVM CLI: scripted L1/L2 checks against a deployed stack
harness/android-harness/, harness/ios-harness/, harness/ios-harness-app/   # device harness apps
clients/kotlin/         # Kotlin client library (JVM core + Android module)
clients/swift/          # Swift client library (iOS, macOS)
Package.swift           # the Swift client for apps, by tag; mirrors clients/swift/Package.swift
docs/                   # design documents
```

There is no `rendezvous/` here: L2 extends whisper-connect's.

## Rules

- **The KAT gate.** `mcd-core` is the normative implementation. Never change a frozen value in
  place: read [`harness/vectors/README.md`](harness/vectors/README.md) before touching any format.
  A byte layout is specified in `docs/` and reviewed before code or vectors for it exist.
- **No protocol logic in binaries.** Derivations and codecs live in `mcd-core`, so the vectors cover
  what the services run.
- **Every crate** sets `publish = false` and `license = "Apache-2.0"` through `[workspace.package]`.
  New source files need no per-file header: [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE) cover the
  tree.
- **Dependencies.** Do not add a crate until the code that needs it exists. Prefer the approved
  table below. Anything else needs a reason in the PR.
- **Errors.** `thiserror` enums once errors exist. Reserve `unwrap`/`expect` for provable
  invariants (with a comment) and tests.
- **Secrets.** Constant-time comparison for anything secret. Validate and bound all external input.
- **Tests.** Unit tests in `#[cfg(test)] mod tests`, named `test_<description>`. Property tests
  (`proptest`) for artifact round-trips.

### Never log

The privacy argument holds only if these never reach a log line, span, metric label, trace or
error report, at any level, including debug and panic paths (architecture section 7.2):

| Value | Why |
|---|---|
| `idx` and anything derived from it | The access log is unavoidable, so the index is what must be absent. A separate log is not enough: timestamps rejoin them |
| Redeemed Privacy Pass token, its nonce, its `token_key_id` | The spent-token store holds the nonce, which turns two logs into one join. The key id narrows the anonymity set to an issuance epoch |
| E.164 phone numbers, canonical or raw | The thing L1 exists to hide |
| Bearer tokens and JWTs | Account identity |
| Discovery keys, and any private key material | Private keys are secrets. A public discovery key beside a request shows which contact the caller resolved |

`idx` also never appears in a URL (item 1 there). Item 8 asks CI to assert the log rule against the
running service, as the KAT corpus does for formats.

## Approved crates

From stack doc section 3. Add each one with the code that needs it.

| Need | Crate | Notes |
|---|---|---|
| VOPRF (RFC 9497) | `voprf` | `alloc` for batching. `danger` not needed in phase 0 or 1 |
| ristretto255 | `curve25519-dalek` 4 | Transitive via `voprf` |
| AEAD | `chacha20poly1305` | Key-table records use a fixed nonce, deliberately |
| KDF / hash | `hkdf`, `sha2` | |
| Manifest signature | `ed25519-dalek` 2 | Ed25519 over the L1 manifest. Same dalek family as `curve25519-dalek` |
| Privacy Pass redemption (L2) | `rsa` (RustCrypto) | Not a Privacy Pass crate. Token type 0x0002 is publicly verifiable |
| Service | `axum` + `tokio` | Same shape as whisper-connect's rendezvous |
| Property tests | `proptest` | Artifact round-trips |

No `phonenumber` crate: the backend never parses a phone number (stack doc section 5).
User trust comes from trust-relay (`trust-auth` for L1 JWTs, Privacy Pass for L2). Implement no
identity verification here.
