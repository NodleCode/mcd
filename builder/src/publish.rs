//! Deployed mode: read one snapshot of the user table, build, and publish to GCS.
//!
//! The object layout is `docs/04-deployment.md` section 6. Partitions are content-addressed and
//! written first, then the latest manifest, so a reader never sees a manifest whose partitions
//! are missing. The latest manifest is replaced only if it is still the one this run chained
//! from, so two runs cannot both publish the same epoch, and only the winner then writes that
//! epoch's archive. A partition is rewritten every run it is listed in, always with the same
//! bytes, so its age tracks its last use for the lifecycle rule.
//!
//! Nothing here logs or returns a number, a key or the access token. Errors name objects and
//! HTTP statuses.

use std::time::Duration;

use ed25519_dalek::SigningKey;
use mcd_core::l1::manifest::Manifest;
use sha2::{Digest, Sha256};

use mcd_core::l1::key_table::{self, Entry};
use mcd_core::l1::oprf::OprfOutput;

use crate::{BuildError, Config, PublicKeys, build_from_outputs};

/// Partitions and per-epoch manifests never change once written, but a cache must not outlive
/// their deletion by more than a day (architecture section 7.1, `docs/04-deployment.md`
/// section 6). Revalidating a content-addressed object after that costs a 304.
pub const CACHE_ARTIFACT: &str = "public, max-age=86400";
/// The latest manifest changes every run, so readers revalidate it.
pub const CACHE_LATEST: &str = "no-cache";

const GCS_ENDPOINT: &str = "https://storage.googleapis.com";
const METADATA_HOST: &str = "metadata.google.internal";

#[derive(Debug, thiserror::Error)]
pub enum PublishError {
    #[error("{0} is not set")]
    Missing(&'static str),
    #[error("{0} is malformed")]
    Malformed(&'static str),
    #[error("user table: {0}")]
    Database(&'static str),
    #[error("user table row {0} is malformed")]
    Row(usize),
    #[error("access token: {0}")]
    Token(String),
    #[error("{object}: {reason}")]
    Storage { object: String, reason: String },
    #[error("previous manifest: {0}")]
    PrevManifest(mcd_core::l1::Error),
    #[error("{0} changed during the run: another build published first")]
    Conflict(String),
    #[error(transparent)]
    Build(#[from] BuildError),
}

/// The class of a database error, never its message: a driver message can quote a row.
fn db(e: sqlx::Error) -> PublishError {
    PublishError::Database(match e {
        sqlx::Error::Configuration(_) => "configuration",
        sqlx::Error::Database(_) => "database",
        sqlx::Error::Io(_) => "io",
        sqlx::Error::Tls(_) => "tls",
        sqlx::Error::PoolTimedOut => "pool timed out",
        _ => "other",
    })
}

/// One state of the user table, as the builder publishes it.
pub struct Snapshot {
    pub entries: Vec<Entry>,
    /// `outs[i]` is entry `i`'s `k_epoch` output for the snapshot's key epoch.
    pub outs: Vec<OprfOutput>,
    /// Users whose stored outputs stop before that key epoch. They are left out until they enroll
    /// again (`docs/03` section 7.4).
    pub skipped: usize,
}

/// Reads every label's highest generation and its stored output for `key_epoch`, in one
/// `REPEATABLE READ` snapshot, so both artifacts come from one state of the table (architecture
/// section 4.4, artifact skew). No number is read: the table holds none.
pub async fn snapshot(pool: &sqlx::PgPool, key_epoch: u32) -> Result<Snapshot, PublishError> {
    let mut tx = pool.begin().await.map_err(db)?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    let rows: Vec<(Vec<u8>, i64, Option<Vec<u8>>)> = sqlx::query_as(
        "SELECT h.discovery_key, h.generation, o.out FROM \
           (SELECT DISTINCT ON (label) label, discovery_key, generation \
            FROM enrollments ORDER BY label, generation DESC) h \
         LEFT JOIN oprf_outputs o ON o.label = h.label AND o.key_epoch = $1",
    )
    .bind(i64::from(key_epoch))
    .fetch_all(&mut *tx)
    .await
    .map_err(db)?;
    tx.commit().await.map_err(db)?;
    let mut snap = Snapshot {
        entries: Vec::with_capacity(rows.len()),
        outs: Vec::with_capacity(rows.len()),
        skipped: 0,
    };
    for (row, (key, generation, out)) in rows.into_iter().enumerate() {
        let Some(out) = out else {
            snap.skipped += 1;
            continue;
        };
        snap.entries.push(Entry {
            pubkey: key.try_into().map_err(|_| PublishError::Row(row))?,
            generation: u32::try_from(generation).map_err(|_| PublishError::Row(row))?,
        });
        snap.outs.push(OprfOutput(
            out.try_into().map_err(|_| PublishError::Row(row))?,
        ));
    }
    Ok(snap)
}

/// Where the access token comes from.
#[derive(Clone)]
pub enum TokenSource {
    /// The metadata server at this base URL (`http://metadata.google.internal` on Cloud Run).
    Metadata(String),
    /// A token supplied directly. Tests only.
    Static(String),
}

/// A minimal GCS JSON API client: read one object, write one object with a precondition.
pub struct Gcs {
    http: reqwest::Client,
    endpoint: String,
    bucket: String,
    token: String,
}

/// An object read back, with the generation a precondition can name.
#[derive(Debug, PartialEq, Eq)]
pub struct Object {
    pub bytes: Vec<u8>,
    pub generation: i64,
}

/// What a conditional write found.
#[derive(Debug, PartialEq, Eq)]
pub enum Written {
    Created,
    /// The precondition failed: the object exists (or moved on).
    PreconditionFailed,
}

/// Percent-encodes an object name for a URL path segment.
fn encode_name(name: &str) -> String {
    name.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

impl Gcs {
    /// Fetches an access token from `source` and returns a client for `bucket` at `endpoint`.
    pub async fn connect(
        endpoint: &str,
        bucket: &str,
        source: TokenSource,
    ) -> Result<Self, PublishError> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(120))
            .connect_timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| PublishError::Token(e.to_string()))?;
        let token = match source {
            TokenSource::Static(t) => t,
            TokenSource::Metadata(base) => {
                #[derive(serde::Deserialize)]
                struct Token {
                    access_token: String,
                }
                let url = format!(
                    "{}/computeMetadata/v1/instance/service-accounts/default/token",
                    base.trim_end_matches('/')
                );
                let resp = http
                    .get(url)
                    .header("Metadata-Flavor", "Google")
                    .send()
                    .await
                    .map_err(|e| PublishError::Token(e.without_url().to_string()))?;
                if !resp.status().is_success() {
                    return Err(PublishError::Token(format!(
                        "metadata server returned {}",
                        resp.status()
                    )));
                }
                resp.json::<Token>()
                    .await
                    .map_err(|_| PublishError::Token("malformed metadata response".into()))?
                    .access_token
            }
        };
        Ok(Self {
            http,
            endpoint: endpoint.trim_end_matches('/').to_owned(),
            bucket: bucket.to_owned(),
            token,
        })
    }

    fn storage(object: &str, reason: impl Into<String>) -> PublishError {
        PublishError::Storage {
            object: object.to_owned(),
            reason: reason.into(),
        }
    }

    /// Reads an object, or `None` if it does not exist.
    pub async fn get(&self, name: &str) -> Result<Option<Object>, PublishError> {
        let url = format!(
            "{}/storage/v1/b/{}/o/{}?alt=media",
            self.endpoint,
            encode_name(&self.bucket),
            encode_name(name)
        );
        let resp = self
            .http
            .get(url)
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|e| Self::storage(name, e.without_url().to_string()))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(Self::storage(
                name,
                format!("read returned {}", resp.status()),
            ));
        }
        let generation = resp
            .headers()
            .get("x-goog-generation")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| Self::storage(name, "read returned no generation"))?;
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| Self::storage(name, e.without_url().to_string()))?;
        Ok(Some(Object {
            bytes: bytes.to_vec(),
            generation,
        }))
    }

    /// Writes an object if its live generation is `if_generation` (`0`: it must not exist), or
    /// unconditionally when `if_generation` is `None`.
    pub async fn put(
        &self,
        name: &str,
        bytes: &[u8],
        cache_control: &str,
        if_generation: Option<i64>,
    ) -> Result<Written, PublishError> {
        let mut url = format!(
            "{}/upload/storage/v1/b/{}/o?uploadType=multipart",
            self.endpoint,
            encode_name(&self.bucket)
        );
        if let Some(g) = if_generation {
            url.push_str(&format!("&ifGenerationMatch={g}"));
        }
        let mut boundary = [0u8; 16];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut boundary);
        let boundary = format!("mcd-{}", hex_lower(&boundary));
        let meta = serde_json::json!({
            "name": name,
            "cacheControl": cache_control,
            "contentType": "application/octet-stream",
        });
        let mut body = Vec::with_capacity(bytes.len() + 512);
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{meta}\r\n\
                 --{boundary}\r\nContent-Type: application/octet-stream\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(bytes);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let resp = self
            .http
            .post(url)
            .bearer_auth(&self.token)
            .header(
                reqwest::header::CONTENT_TYPE,
                format!("multipart/related; boundary={boundary}"),
            )
            .body(body)
            .send()
            .await
            .map_err(|e| Self::storage(name, e.without_url().to_string()))?;
        match resp.status() {
            s if s.is_success() => Ok(Written::Created),
            reqwest::StatusCode::PRECONDITION_FAILED => Ok(Written::PreconditionFailed),
            s => Err(Self::storage(name, format!("write returned {s}"))),
        }
    }
}

fn hex_lower(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Object names under a prefix (`docs/04-deployment.md` section 6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    prefix: String,
}

impl Layout {
    /// `prefix` may be empty. A trailing `/` is added when missing.
    pub fn new(prefix: &str) -> Self {
        let p = prefix.trim_start_matches('/');
        let prefix = if p.is_empty() || p.ends_with('/') {
            p.to_owned()
        } else {
            format!("{p}/")
        };
        Self { prefix }
    }

    pub fn latest(&self) -> String {
        format!("{}manifest.bin", self.prefix)
    }

    pub fn epoch_manifest(&self, epoch: u64) -> String {
        format!("{}manifests/{epoch}.bin", self.prefix)
    }

    pub fn partition(&self, bytes: &[u8]) -> String {
        format!(
            "{}partitions/{}.bin",
            self.prefix,
            hex_lower(&Sha256::digest(bytes))
        )
    }
}

/// Everything a deployed run needs besides the database pool and the storage client.
pub struct Publication {
    /// The manifest's `oprf_public_key` (for `key_epoch`) and `log_public_key`. A deployed build
    /// holds no seed (`docs/03` section 7.4).
    pub public_keys: PublicKeys,
    pub signing_key: SigningKey,
    pub key_epoch: u32,
    pub api_endpoint: String,
    pub phone_metadata_version: String,
    pub layout: Layout,
}

/// What a run published, for its one summary line.
#[derive(Debug, Clone, PartialEq)]
pub struct Published {
    pub epoch: u64,
    pub users: usize,
    /// Users left out because their stored outputs stop before the build's key epoch.
    pub skipped: usize,
    pub log2_m: u8,
    pub partitions: usize,
}

/// Chains from the latest manifest, builds from one snapshot, and publishes, manifest last.
pub async fn publish(
    pool: &sqlx::PgPool,
    gcs: &Gcs,
    p: &Publication,
) -> Result<Published, PublishError> {
    let latest_name = p.layout.latest();
    let vk = p.signing_key.verifying_key();
    let (epoch, prev_hash, latest_generation) = match gcs.get(&latest_name).await? {
        None => (1, [0u8; 32], 0),
        Some(obj) => {
            let prev = Manifest::verify(&obj.bytes, &vk).map_err(PublishError::PrevManifest)?;
            let hash = prev.body_hash().map_err(PublishError::PrevManifest)?;
            // Backfills the archive if the run that published `prev` stopped before writing it.
            archive(gcs, &p.layout, prev.epoch, &obj.bytes).await?;
            (prev.epoch + 1, hash, obj.generation)
        }
    };
    let snap = snapshot(pool, p.key_epoch).await?;
    let skipped = snap.skipped;
    let mut cfg = Config::new(epoch, prev_hash, p.key_epoch);
    cfg.api_endpoint = p.api_endpoint.clone();
    cfg.phone_metadata_version = p.phone_metadata_version.clone();
    let (keys, key) = (p.public_keys, p.signing_key.clone());
    let art = tokio::task::spawn_blocking(move || {
        build_from_outputs(
            &snap.entries,
            &snap.outs,
            &keys,
            &key,
            &cfg,
            &mut rand_core::OsRng,
        )
    })
    .await
    .map_err(|_| PublishError::Storage {
        object: "build".into(),
        reason: "build task panicked".into(),
    })??;

    let parts = art
        .filter_partitions
        .iter()
        .chain(&art.key_table_partitions);
    for part in parts.clone() {
        // Unconditional: the name is the content's hash, so a rewrite carries identical bytes and
        // only renews the object's age, which the bucket's lifecycle rule deletes by.
        gcs.put(&p.layout.partition(part), part, CACHE_ARTIFACT, None)
            .await?;
    }
    if gcs
        .put(
            &latest_name,
            &art.manifest,
            CACHE_LATEST,
            Some(latest_generation),
        )
        .await?
        == Written::PreconditionFailed
    {
        return Err(PublishError::Conflict(latest_name));
    }
    archive(gcs, &p.layout, epoch, &art.manifest).await?;
    Ok(Published {
        epoch,
        users: art.stats.users,
        skipped,
        log2_m: art.stats.log2_m,
        partitions: parts.count(),
    })
}

/// Writes `manifests/{epoch}.bin` unless it exists. Only the run that won `manifest.bin` for an
/// epoch, or a later run backfilling from it, writes that epoch's archive, so an existing archive
/// already holds the committed bytes and is never replaced.
async fn archive(
    gcs: &Gcs,
    layout: &Layout,
    epoch: u64,
    manifest: &[u8],
) -> Result<(), PublishError> {
    gcs.put(
        &layout.epoch_manifest(epoch),
        manifest,
        CACHE_ARTIFACT,
        Some(0),
    )
    .await
    .map(|_| ())
}

fn hex32(v: &str, name: &'static str) -> Result<[u8; 32], PublishError> {
    crate::cli::hex32(v).ok_or(PublishError::Malformed(name))
}

/// A ristretto255 public key from 64 hex characters, refused unless canonical and not the
/// identity, so a mistyped key fails the run instead of publishing a manifest no client verifies.
fn public_key(v: &str, name: &'static str) -> Result<[u8; 32], PublishError> {
    let k = hex32(v, name)?;
    key_table::validate_pubkey(&k).map_err(|_| PublishError::Malformed(name))?;
    Ok(k)
}

/// Runs a deployed build from `MCD_*` variables read through `get` (`docs/04-deployment.md`
/// section 5). Returns a one-line summary with no secret or user data.
pub async fn run_from_env(get: impl Fn(&str) -> Option<String>) -> Result<String, PublishError> {
    // Blank counts as unset, so no manifest goes out without a deliberate
    // `phone_metadata_version` (docs/03 section 5).
    let req = |k: &'static str| {
        get(k)
            .filter(|v| !v.trim().is_empty())
            .ok_or(PublishError::Missing(k))
    };
    let p = Publication {
        public_keys: PublicKeys {
            oprf: public_key(&req("MCD_OPRF_PUBLIC_KEY_HEX")?, "MCD_OPRF_PUBLIC_KEY_HEX")?,
            log: public_key(&req("MCD_LOG_PUBLIC_KEY_HEX")?, "MCD_LOG_PUBLIC_KEY_HEX")?,
        },
        signing_key: SigningKey::from_bytes(&hex32(
            &req("MCD_MANIFEST_SIGNING_KEY_HEX")?,
            "MCD_MANIFEST_SIGNING_KEY_HEX",
        )?),
        key_epoch: req("MCD_KEY_EPOCH")?
            .parse()
            .map_err(|_| PublishError::Malformed("MCD_KEY_EPOCH"))?,
        api_endpoint: req("MCD_API_ENDPOINT")?,
        phone_metadata_version: req("MCD_PHONE_METADATA_VERSION")?,
        layout: Layout::new(&get("MCD_GCS_PREFIX").unwrap_or_default()),
    };
    let bucket = req("MCD_GCS_BUCKET")?;
    let database_url = req("MCD_DATABASE_URL")?;
    let endpoint = get("MCD_GCS_ENDPOINT").unwrap_or_else(|| GCS_ENDPOINT.into());
    let metadata = format!(
        "http://{}",
        get("GCE_METADATA_HOST").unwrap_or_else(|| METADATA_HOST.into())
    );

    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(10))
        .connect(&database_url)
        .await
        .map_err(db)?;
    let gcs = Gcs::connect(&endpoint, &bucket, TokenSource::Metadata(metadata)).await?;
    let r = publish(&pool, &gcs, &p).await?;
    Ok(format!(
        "epoch {}: {} users, {} skipped (outputs stop before key epoch {}), 2^{} buckets, {} partitions",
        r.epoch, r.users, r.skipped, p.key_epoch, r.log2_m, r.partitions
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_layout_normalises_the_prefix() {
        assert_eq!(Layout::new("").latest(), "manifest.bin");
        assert_eq!(Layout::new("l1").latest(), "l1/manifest.bin");
        assert_eq!(
            Layout::new("/l1/v1/").epoch_manifest(7),
            "l1/v1/manifests/7.bin"
        );
        assert_eq!(
            Layout::new("x").partition(b""),
            "x/partitions/e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855.bin"
        );
    }

    #[test]
    fn test_encode_name_escapes_separators() {
        assert_eq!(encode_name("l1/manifest.bin"), "l1%2Fmanifest.bin");
        assert_eq!(encode_name("a b+c"), "a%20b%2Bc");
    }

    #[tokio::test]
    async fn test_run_from_env_names_the_variable_never_the_value() {
        let env = |over: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                over.iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| v.to_string())
                    .or_else(|| match k {
                        "MCD_MANIFEST_SIGNING_KEY_HEX" => Some("0a".repeat(32)),
                        // The ristretto255 basepoint: a valid public key.
                        "MCD_OPRF_PUBLIC_KEY_HEX" | "MCD_LOG_PUBLIC_KEY_HEX" => Some(
                            "e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76"
                                .into(),
                        ),
                        "MCD_KEY_EPOCH" => Some("0".into()),
                        "MCD_API_ENDPOINT" => Some("https://l1.test".into()),
                        "MCD_PHONE_METADATA_VERSION" => Some("9.0.43".into()),
                        "MCD_GCS_BUCKET" => Some("b".into()),
                        "MCD_DATABASE_URL" => Some("postgres://u:hunter2@127.0.0.1:1/db".into()),
                        _ => None,
                    })
            }
        };
        let e = run_from_env(env(&[("MCD_OPRF_PUBLIC_KEY_HEX", "zz")]))
            .await
            .unwrap_err();
        assert_eq!(e.to_string(), "MCD_OPRF_PUBLIC_KEY_HEX is malformed");
        // 64 hex characters, but the identity: no client could verify a proof against it.
        const IDENTITY: &str = "0000000000000000000000000000000000000000000000000000000000000000";
        let e = run_from_env(env(&[("MCD_LOG_PUBLIC_KEY_HEX", IDENTITY)]))
            .await
            .unwrap_err();
        assert_eq!(e.to_string(), "MCD_LOG_PUBLIC_KEY_HEX is malformed");
        let e = run_from_env(env(&[("MCD_OPRF_PUBLIC_KEY_HEX", "")]))
            .await
            .unwrap_err();
        assert_eq!(e.to_string(), "MCD_OPRF_PUBLIC_KEY_HEX is not set");
        let e = run_from_env(env(&[("MCD_KEY_EPOCH", "x")]))
            .await
            .unwrap_err();
        assert_eq!(e.to_string(), "MCD_KEY_EPOCH is malformed");
        let e = run_from_env(env(&[("MCD_GCS_BUCKET", "")]))
            .await
            .unwrap_err();
        assert_eq!(e.to_string(), "MCD_GCS_BUCKET is not set");
        const BLANK: [&[(&str, &str)]; 2] = [
            &[("MCD_PHONE_METADATA_VERSION", "")],
            &[("MCD_PHONE_METADATA_VERSION", " ")],
        ];
        for over in BLANK {
            let e = run_from_env(env(over)).await.unwrap_err();
            assert_eq!(e.to_string(), "MCD_PHONE_METADATA_VERSION is not set");
        }
        let e = run_from_env(env(&[])).await.unwrap_err();
        assert!(matches!(e, PublishError::Database(_)), "{e}");
        assert!(!e.to_string().contains("hunter2"));
    }
}
