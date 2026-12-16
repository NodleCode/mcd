# 04 — Deploying L1

**Status: the contract between this repository and the L1 Terraform** in the infrastructure
repository. It lists every image,
environment variable, secret and database grant the L1 services need. Names here are stable: a
rename is a breaking change to the infra repository, so it lands there first.

Out of scope: the Terraform itself, the key-transparency log, production sizing.

## 1. Images

One [`Dockerfile`](../Dockerfile) at the repository root, one target per service:

| Target | Binary | Runs as | Port |
|---|---|---|---|
| `directory` | `mcd-directory` | Cloud Run service | 8080 (`MCD_LISTEN`) |
| `builder` | `mcd-builder publish` | Cloud Run job, one task, no parallelism | none |

```bash
docker build --ssh default --target directory -t mcd-directory .
docker build --ssh default --target builder -t mcd-builder .
```

The build fetches `NodleCode/trust-relay`, a private git dependency, over SSH, so `--ssh` must
forward an agent holding a key that can read it (CI uses the read-only `TRUST_RELAY_DEPLOY_KEY`).
Neither the key nor the source reaches the final image: it is `distroless/cc-debian12:nonroot`
with the one binary, no shell, running as uid 65532.

CI builds every target on each pull request and pushes nothing. Production images are built
from a `main` commit with these commands (plus `--platform linux/amd64`), pushed to an Artifact
Registry repository, and pinned by digest in the infra repository's Terraform variables, which
name the commit. No release workflow builds them yet.

## 2. The OPRF seed

L1 has one secret seed (architecture section 7, [`03`](03-l1-artifact-formats.md) section 1).
Both OPRF keys derive from it: `k_epoch` from the seed and `MCD_KEY_EPOCH`, and `k_log` from the
seed alone. So:

- **Rotating `k_epoch` means changing `MCD_KEY_EPOCH`, never the seed.** Every enrollment stores
  the number's output for the directory's key epoch and the next three (`03` section 7.4), so a
  move needs no numbers:
  1. Set the builder's `MCD_KEY_EPOCH` to the new epoch and `MCD_OPRF_PUBLIC_KEY_HEX` to its key,
     which the directory logs at startup (section 3).
  2. Set the directory's `MCD_KEY_EPOCH` to the same epoch, and run a build straight after. Until
     that build publishes, the latest manifest still advertises the old key, so clients' proofs
     from the moved directory fail against it. Keep the gap short.

  Users whose stored outputs stop short of the new epoch are left out of builds, and counted,
  until they enroll again. A move of at most 3 epochs past where the directory stood when they last
  enrolled leaves nobody out.
- **The seed never changes.** `k_log` keys every enrollment label (`03` section 7.1), so a new seed
  would orphan every enrollment chain.
- **Only the directory holds it.** The builder reads stored outputs and takes the two public keys
  as configuration (section 5).

Store it in Secret Manager as 64 lowercase hex characters and mount it as an environment variable
on the directory only.

## 3. `mcd-directory`

| Variable | Kind | Required | Meaning |
|---|---|---|---|
| `MCD_OPRF_SEED_HEX` | **secret** | yes | The OPRF seed, 64 hex characters (section 2) |
| `MCD_DATABASE_URL` | **secret** | yes | PostgreSQL URL for the user table. Carries the password (section 4) |
| `MCD_KEY_EPOCH` | plain | yes | The `k_epoch` generation the directory evaluates under, a `u32` |
| `MCD_TOKEN_ISSUERS` | plain | yes | Comma-separated trusted `iss` values for trust-relay access tokens |
| `MCD_GRANT_ISSUERS` | plain | no | Comma-separated trusted `iss` values for enrollment grants. Defaults to `MCD_TOKEN_ISSUERS` |
| `MCD_JWKS_URL` | plain | yes | trust-relay's JWKS, for access tokens and enrollment grants |
| `MCD_TRUST_RELAY_INTERNAL_URL` | plain | yes | trust-relay's internal base URL, for `POST /v1/auth/quota/consume` |
| `MCD_TRUST_RELAY_PUBLIC_URL` | plain | yes | trust-relay's public base URL, for `GET /v1/auth/quota` after a refused consume whose `429` body has no `remaining`. trust-relay `v2.2.0` sends none. `v2.3.0` and later do, so against those the fallback never fires, but the directory still requires the variable |
| `MCD_TRUST_RELAY_ID_TOKEN` | plain | **yes on Cloud Run** | `metadata`: send `X-Serverless-Authorization: Bearer <ID token>` on every quota consume, with the ID token from the metadata server and audience `MCD_TRUST_RELAY_INTERNAL_URL`. `off` (the default) sends none, for tests and local runs only. trust-relay-internal enforces Cloud Run IAM, so with `off` every consume is refused |
| `GCE_METADATA_HOST` | plain | no | The metadata server for the ID token. Default `metadata.google.internal`. Set it only to run outside Google Cloud |
| `MCD_DATABASE_MAX_CONNECTIONS` | plain | no | Pool size per instance. Default `10`. Keep instances times this under the Cloud SQL tier's limit |
| `MCD_LISTEN` | plain | no | Listen address. Default `0.0.0.0:8080` |
| `RUST_LOG` | plain | no | `tracing` filter. Default `info` |

**Calling trust-relay-internal.** It serves `/v1/ops/phone/*` too, so it requires Cloud Run IAM.
The directory's service account needs `roles/run.invoker` on it, and the directory needs Direct
VPC egress for all traffic. That role reaches `/v1/ops/phone/*` as well as the quota consume: a
known limitation, since Cloud Run IAM cannot grant one path and not another.
The ID token rides in `X-Serverless-Authorization`, so the caller's `Authorization` header
still reaches trust-relay, which verifies it. The token is replaced 5 minutes before its `exp`. If that refresh fails, the cached token is still sent until 30 seconds
before `exp`. With no usable token the request gets `503` within 5 seconds, and no consume is
ever sent unauthenticated. After a failed fetch, the directory waits 5 seconds before trying the
metadata server again, so an outage fails requests at once rather than queueing them.

The trust-relay URLs are not secret, but they are environment-specific, so they come from the
environment like everything else.

At startup the service logs its public keys: `k_log`'s and `k_epoch`'s for its key epoch and the
next three, as `public_keys="log=<hex> epoch<N>=<hex> ..."` on the `listening` line. They are
public, and the builder takes two of them as configuration (section 5).

At startup the service connects to the database and applies any pending migration, holding the
migrator's advisory lock, so several instances starting at once is safe. The first connection is
retried with backoff for about 30 seconds, since a cold instance's Cloud SQL socket can take
longer than one 5-second attempt to authorize. It exits non-zero if the database is still
unreachable after that, or if a variable is missing or malformed, naming the variable and never
its value. Allow for the retry in the startup probe. It shuts down gracefully on `SIGTERM`.

**Logging.** No log line, at any level, carries an E.164 number, a bearer token, a grant, a
discovery or enrollment key, or an OPRF element (AGENTS.md, "Never log"). Database errors are
logged by class only (`io`, `pool_timed_out` and so on), because a driver message can quote a row.
`directory/tests/logs.rs` asserts this at `TRACE`.

## 4. The user table

Cloud SQL for PostgreSQL. The schema is in [`directory/migrations/`](../directory/migrations/) and
the directory applies it:

| Table | Key | Holds |
|---|---|---|
| `enrollments` | `(label, generation)` | Every generation of every number's enrollment chain, under its `k_log` label: the signed link and the signature. Never updated |
| `oprf_outputs` | `(label, key_epoch)` | The number's `k_epoch` output for the directory's key epoch and the next three, rewritten on every accepted enrollment |
| `spent_grants` | `jti` | Single-use enrollment grants until their `exp`, swept after it. The rest of a grant, which carries the number, is never stored |

**No number is stored** (`03` section 7.4). The directory uses the number in each
request to compute the label and the outputs, then discards it. An append is an insert that loses
on the primary key, which is the compare-and-set between two concurrent enrollments of one number.
The chain row and its outputs are written in one transaction.

**Connecting.** Use the Cloud SQL Unix socket that Cloud Run mounts, so no TLS configuration or
public IP is involved:

```text
postgres://USER:PASSWORD@localhost/DATABASE?host=/cloudsql/PROJECT:REGION:INSTANCE
```

**Grants.** The directory's role owns the schema, because it runs the migrations. The builder
gets a separate read-only role with `SELECT` on only the six columns it reads
(`enrollments.label`, `discovery_key` and `generation`, `oprf_outputs.label`, `key_epoch` and
`out`): it never writes, and it never needs `spent_grants`. In the infra repository the `mcd-l1-db-setup` job creates that
role in SQL, with no memberships, because a Cloud SQL API user would be a member of
`cloudsqlsuperuser`.

A copy of the tables without the seed holds no numbers, but it is more than the published
artifacts. It holds discovery keys in the clear, and the stored outputs open and link each user's
key-table record in every build under a stored key epoch (`03` section 7.4). With the seed, which
the running directory holds, every number in a region can be tried against the labels in about a
CPU-week. So keep backups, exports and query
access restricted. Answering "is this number enrolled?" needs a tool that holds the seed, not SQL.

**Migration `20261130000001`** drops the old number-keyed `enrollments` table and recreates it.
It carries nothing over: the old rows hold the numbers it exists to remove. Dropping the table
also drops every grant on it,
so after the directory has applied a migration that recreates a table, and before the builder runs
again, restore the builder's grants by running the `mcd-l1-db-setup` job, which is idempotent.
Otherwise the builder's snapshot fails with permission denied.

## 5. `mcd-builder publish`

One run reads the user table, builds both artifacts and the signed manifest, and publishes them
(section 6). Schedule it with Cloud Scheduler. Run one task at a time: a second concurrent run
fails with a conflict rather than publishing (section 6), but it wastes a build.

| Variable | Kind | Required | Meaning |
|---|---|---|---|
| `MCD_MANIFEST_SIGNING_KEY_HEX` | **secret** | yes | The manifest's Ed25519 signing key: the 32-octet seed, 64 hex characters. Clients pin its public key |
| `MCD_DATABASE_URL` | **secret** | yes | PostgreSQL URL with the builder's read-only role (section 4) |
| `MCD_KEY_EPOCH` | plain | yes | The key epoch the build publishes under: the stored outputs it reads, and the `k_epoch` the manifest advertises. Equal to the directory's, except during a key-epoch move (section 2) |
| `MCD_OPRF_PUBLIC_KEY_HEX` | plain | yes | `k_epoch`'s public key for `MCD_KEY_EPOCH`, 64 hex characters, copied into the manifest as `oprf_public_key`. The directory logs it at startup (section 3). A wrong value publishes a manifest whose proofs no client can verify |
| `MCD_LOG_PUBLIC_KEY_HEX` | plain | yes | `k_log`'s public key, copied into the manifest as `log_public_key`. It never changes. The directory logs it at startup |
| `MCD_API_ENDPOINT` | plain | yes | The directory's public base URL, which the manifest advertises (architecture section 9.1) |
| `MCD_PHONE_METADATA_VERSION` | plain | yes | The libphonenumber metadata version clients canonicalize with, advertised in the manifest. Production uses the corpus's release, `9.0.43`, and moves it only after both clients ship the new one (`docs/03` section 5). A run with it unset or blank refuses to publish |
| `MCD_GCS_BUCKET` | plain | yes | The public bucket the artifacts go to |
| `MCD_GCS_PREFIX` | plain | no | Object prefix inside the bucket, for example `l1/production`. Default: the bucket root |
| `MCD_GCS_ENDPOINT` | plain | no | The Cloud Storage base URL. Default `https://storage.googleapis.com`. Set it only to publish to an emulator |
| `GCE_METADATA_HOST` | plain | no | The metadata server the access token comes from. Default `metadata.google.internal`. Set it only to run outside Google Cloud |

The job's service account needs `roles/storage.objectAdmin` on the bucket (it reads the latest
manifest, creates objects and replaces the latest manifest). The bucket itself grants
`roles/storage.objectViewer` to `allUsers`, since clients download anonymously (architecture
section 4.2).

The run exits non-zero with a one-line reason naming an object, an HTTP status or a variable,
never a number, a key or the token. On success it prints one line: the epoch, the user count, how
many users it skipped because their stored outputs stop before `MCD_KEY_EPOCH`, the capacity and
the partition count. A non-zero skip count is expected only after a key-epoch move.

**The first run** finds no latest manifest and publishes epoch 1 with an all-zero
`prev_manifest_hash`. Every later run verifies the latest manifest with its own signing key and
publishes the next epoch chained to it. So **changing the signing key stops publication** until
the latest manifest is removed by hand, which restarts the chain at epoch 1. Clients pin the key,
so that is a client release anyway. A restart reuses epoch numbers the old chain already sealed
key-table records under, which breaks the one-seal-per-key argument of `03` section 3. This is an
open limitation.

## 6. Published layout

Under `gs://MCD_GCS_BUCKET/MCD_GCS_PREFIX/`:

| Object | Content | `Cache-Control` |
|---|---|---|
| `manifest.bin` | The latest signed manifest ([`03`](03-l1-artifact-formats.md) section 5) | `no-cache` |
| `manifests/{epoch}.bin` | Every epoch's manifest, decimal epoch, for auditors walking `prev_manifest_hash` | `public, max-age=86400` |
| `partitions/{sha256}.bin` | Every filter and key-table partition, named by the lowercase hex SHA-256 the manifest lists | `public, max-age=86400` |

**A client** fetches `manifest.bin`, verifies it against the pinned key, then fetches each
partition by the hash the manifest lists, filter first (architecture section 4.2), and checks each
against that hash. `no-cache` lets it revalidate the manifest with its ETag instead of
downloading it again.

**Order.** A run writes the partitions, then `manifest.bin`, then `manifests/{epoch}.bin`, so no
reader sees a manifest whose partitions are missing. The latest manifest is replaced only if its
GCS generation is still the one the run read and chained from (`ifGenerationMatch`). Two runs
therefore cannot both publish an epoch: the second fails with a conflict and publishes nothing,
its archive included.

**Archives.** Only the run that won `manifest.bin` for an epoch writes `manifests/{epoch}.bin`,
and only if it is absent, so an archive always holds the committed manifest and is never
replaced. A run that stopped between the two writes leaves the archive missing, and the next run
backfills it from the `manifest.bin` it chains from.

**Retries and rewrites.** Every run writes every partition its manifest lists, including ones an
earlier epoch already published. The name is the content's hash, so a rewrite carries identical
bytes and a reader mid-download sees no change. What it renews is the object's age, which keeps
the lifecycle rule below from deleting a partition the latest manifest still lists.

**Retention is required, not optional.** Superseded partitions and manifests stay readable until
deleted, and architecture section 7.1 requires that they do not stay reachable: an old artifact
still answers who was registered then. The infra repository closes this with a lifecycle rule
that deletes `partitions/` and `manifests/` objects a fixed time after creation (`age` condition).
Pick the age above the longest gap between successful runs plus a grace period for clients
mid-download: each run renews the partitions it lists, so only superseded ones age out.
Production runs the builder daily at 04:00 UTC (`builder_schedule = "0 4 * * *"`) and deletes
after 7 days. For a rare
debug window, trigger one publish with `gcloud run jobs execute mcd-builder` rather than changing
the schedule. The client 2–15 minute first-sync delay is a separate clock (after an L1 match) and
must not drive the builder period.
`manifests/` may be kept longer for auditors only if they move out of the public bucket.

**Caches.** Deleting an object does not evict a cached copy, so `max-age` bounds how long a shared
cache can keep serving one after the lifecycle rule removes it: one day for partitions and
archives. The effective retention is the lifecycle age plus that day. Revalidating a
content-addressed partition after a day costs a 304, not a download. If Cloud CDN arrives
(architecture section 9.1), its cache mode must honour these headers, or a deletion must be
followed by an invalidation of the same prefix.
