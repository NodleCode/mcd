# End-to-end driver

Scripted end-to-end checks against a deployed stack, built on `clients/kotlin`: L2 by default, L1
with `--l1` ([below](#l1-checks---l1)). The directory is still named `l2-staging`, after the
environment it was written for.

The scripted half of the L2 end-to-end checks:
two JVM clients built on `clients/kotlin` play an introduction against the rendezvous with real
Privacy Pass tokens from trust-relay. The two-phone run below covers the rest.

The stack to run against is production ([below](#endpoints)), where the L1 and L2 checks pass.

## What it checks

| # | Check | How |
|---|---|---|
| 1 | Introduce, then both leave by different branches, store empty afterwards | Two `Introduction`s on one fresh pair, stepped a day at a time on the clients' own clocks (the day is inside the sealed payload, so the rendezvous never sees it). The second leaver's last `sync` reads the first's side empty; then one probe on the first leaver's side reads the second's side empty and drops itself (a read writes the other side, so one probe is all that inspects an untouched side) |
| 2 | A fresh token per `sync`, a replayed token refused, `drop` without a token | Every accepted `sync` carried a distinct token. A redeemed token re-sent on another `idx` and on its own request must answer `401 token spent`. Every `drop` went without `Authorization` and answered `204` |
| 3 | The retry after a lost `sync` response | The transport writes one `sync` in full over a raw TLS socket and closes it unread. The client must retry once, after its 2 s wait plus up to 500 ms of jitter, with a fresh envelope and token, and the peer's next `sync` must read exactly the retry's envelope. Re-sending the cut token then tells whether the cut request had reached the store |
| 5 | No `idx` or nonce in the rendezvous's logs, spans or metrics | After a wait, every token, nonce, `idx` and envelope sent is searched for, as hex in either case and base64 or base64url at every alignment, in Cloud Logging (`gcloud logging read`), Cloud Trace and Cloud Monitoring time-series labels over the run's window. Read-only |
| 6 | The `Authorization: PrivateToken token=...` spelling | The client's header must be `PrivateToken token=<base64url, unpadded>` and accepted. The quoted and lower-case-scheme RFC 9577 variants are accepted too, a missing header or a `Bearer` scheme answers `401 token required` |

Check 4 runs on its own, with `--check4` (below): it empties the shared deposit store, so run it
only on a non-production stack of your own. Never run it against production.

## Run it

Needs JDK 21, and `gcloud` signed in with read access to logs, traces and metrics in the stack's
project (check 5 only; `--skip-telemetry` skips it).

```bash
export MCD_FIREBASE_API_KEY=...       # the Firebase project's web API key (the Nodle App's project)
export MCD_FIREBASE_TEST_PHONE=...    # a number listed under Authentication, Phone, test phone numbers
export MCD_FIREBASE_TEST_CODE=...     # its fixed code
./gradlew installDist && ./build/install/mcd-l2-staging/bin/mcd-l2-staging
```

**Only a Firebase test phone number**: it gets no SMS and takes its fixed code. Never a real number.
The driver signs in its own throwaway wallet (SIWE, through the Android harness's `Wallet`, compiled
from there, and the library's `TrustRelayClient`), verifies the number, mints 24 tokens, and runs the checks.
The wallet is saved owner-only at `MCD_WALLET_FILE` (default `~/.mcd-l2-staging/wallet.key`) and reused:
trust-relay allows 5 live wallets per number (`phone_cohort_full`), and re-verifying the same wallet
takes no new slot. Use a test number of the driver's own (`+1 650 555 0142` is the driver's), so
its wallets never crowd anyone else's.

### Endpoints

The remaining defaults in `Config.kt` name a former staging stack, so set every endpoint. Production:

| Variable | Production value |
|---|---|
| `MCD_RENDEZVOUS_URL` | `https://rendezvous.nodle.com` |
| `MCD_TRUST_RELAY_URL` | `https://trust-relay.nodle.com` |
| `MCD_SIWE_DOMAIN`, `MCD_SIWE_URI`, `MCD_SIWE_CHAIN_ID` | `nodle.com`, `https://nodle.com`, `324` |
| `MCD_EXPECTED_DIGEST` | `38ccd0ea72e1da2e72845678e259d1167ac6e4b6362f0487cf5f8736498a0b47` (the production rendezvous's `privacy_pass_challenge_digests`) |
| `MCD_GCP_PROJECT` | the production GCP project, `PROJECT` |
| `MCD_ARTIFACTS_URL` | `https://storage.googleapis.com/nodle-network-production-mcd-l1-artifacts/l1/production` |
| `MCD_MANIFEST_KEY` | `d5f57939b6b49676887c66be764615f0df2113d6bb354f864f689941bc124989` |
| `MCD_BUILD_CMD` | `gcloud run jobs execute mcd-builder --project PROJECT --region REGION --wait` |
| `MCD_WALLET_FILE` | a production wallet of its own, for example `~/.mcd-l1-production/wallet.key` |

The driver takes the `TokenChallenge` hosts from the two URLs. The device harnesses do not, so set
them too:

| Harness field | Production value |
|---|---|
| Android `artifactsArePublished`, iOS `artifactLayout` | `true`, `published` (the bucket's `partitions/{sha256}.bin` names) |
| `issuerName` | `trust-relay.nodle.com` |
| `originInfo` | `rendezvous.nodle.com` |

It prints a Markdown report and writes it to `MCD_RESULTS` (default `build/l2-staging-results.md`),
and exits non-zero if any check fails. It never prints a token, nonce, key, `idx`, envelope or the
test number. Pairs use fictional numbers (`+1 415 555 01xx`, `+44 7700 900xxx`), and every check drops
what it deposited.

## Check 4: flush mid-introduction

`--check4` runs two pairs up to the points below, runs `MCD_FLUSH_CMD` once,
and checks their predictions:

| Pair | Flushed | Expected |
|---|---|---|
| M | after day 0, before either side stored an `ack` | Re-asserts, then leaves by both branches a day later than without the flush |
| L | after day 1, once B's `ack` is stored | B leaves on first ack; A never sees B's `ack` and re-asserts alone (stranded until the 90-day cap) with B's material opened. The driver watches three days, then removes A |

The store is VPC-only. One way to flush it is a one-off Cloud Run job on the rendezvous's network and
service account (image `redis:7.2-alpine`) that unlinks only the `wc:v1:pair:*` keys of the deposit
Redis and prints counts, never keys; the v0 slots and the separate spent-token Valkey are untouched.
Delete the job afterwards.

```bash
MCD_FLUSH_CMD="gcloud run jobs execute mcd-check4-flush --project <project> --region <region> --wait" \
  ./build/install/mcd-l2-staging/bin/mcd-l2-staging --check4
```

## L1 checks (`--l1`)

Checks against the builder, directory and trust-relay. The own number is the Firebase test number
(same variables as above); contacts are fictional (`+1 415 555 0100` to `0111`).

| # | Check | How |
|---|---|---|
| 1 | A builder publication a client verifies, and a second that chains | Runs `MCD_BUILD_CMD` (default: execute the `mcd-builder` job and wait), verifies the manifest against the pinned key (`MCD_MANIFEST_KEY`) and every partition against it. At the end a second run must verify as the direct successor of the first |
| 2 | Own number first, DLEQ verified | The pairwise session (`aud` `mcd-directory`, `mcd:oprf` in scope, read from the JWT's claims, never printed), then the own number first and two contacts. The client verifies every batch's proof against the manifest's `oprf_public_key` before using an output |
| 3 | Up to the tier limit, then `429` with `remaining` | After the label, ten contacts: the first `429` must state a smaller `remaining`, the client must retry once at exactly that count and stop at 0, and a later ask must answer `429` with `remaining` 0 |
| 4 | Root, rotate, re-root, then the key resolves | The `k_log` label (proof against `log_public_key`), a root with a real root grant, a rotation to the seed's next keys, then a re-root grant for a new seed, `POST /v1/enroll/head` and the re-root. After the second build, the own number must resolve to the re-rooted key and generation |
| 4c | Delete | A `delete` grant (no key commitment), `POST /v1/enroll/delete` answering `204`, the same grant refused again, then a third build that chains and leaves the own number out (`NotMember`) |
| 5 | Nothing sensitive in the directory's telemetry | As check 5 above, on `mcd-directory`: every number in five spellings, the bearer and grants as sent, OPRF outputs, the label, discovery and enrollment keys, and every blinded and evaluated element |

```bash
./build/install/mcd-l2-staging/bin/mcd-l2-staging --l1
```

- **Once per UTC day per test number.** It spends the number's whole `mcd:oprf` allowance (5 on the
  unattested tier).
- **Root is repeatable** because each run ends by deleting the number's enrollment. A run that dies
  before the delete leaves the chain, and the next run reports the root as refused. trust-relay
  allows one `reroot` and one `delete` grant per number per UTC day.
- Each run publishes three epochs, as three daily builds would.

## Two-phone run

The device half: checks 1, 2 and 6 again, on hardware, each phone running
[`../android-harness`](../android-harness). It passes on two Android devices (a phone and a tablet).
An iOS hardware run and a cross-platform introduction have not been done.

It runs against production, with the endpoints above set in each app, two Firebase test
numbers of its own (never your own numbers: both end up in each other's contacts and in the
directory), and these steps on each phone:

1. Sign in, verify the phone with its test number, refresh the directory, enroll the root.
2. Wait for the next scheduled builder run (daily 04:00 UTC,
   [docs/04-deployment.md](../../docs/04-deployment.md)) to publish a manifest that holds both
   enrollments, then refresh the directory on both phones. Until then a lookup answers
   not-a-member, and neither client sends a `sync` before it finds its own enrolled key in the
   current manifest.
3. Add the other phone's test number as a contact, evaluate today (own number first), look up. Each
   phone must find the other.
4. Mint tokens.
5. From the **next UTC day**, run one introductions round on each phone per UTC day, in a fixed
   order. An introduction is not due on the day of its lookup.
6. Expect, as in the driver's check 1: the two sides deposit and open each other's envelopes, then
   one **leaves on the first ack** and the other **leaves after the peer left**.
7. Note each round's outcome and token count from the harness's on-screen log (it shows counts only).

Check 5 stays the driver's: a phone's `idx` and nonces never leave it, so there is nothing to
search the rendezvous's telemetry for.

Never paste a token, nonce, `idx`, bearer or grant into an issue, and never screenshot the
credentials screen.
