//! Deployed mode end to end: a seeded Postgres in, a mock GCS out, and the published objects read
//! back the way a client reads them (latest manifest, then partitions by hash) and checked with
//! the `mcd-core` reader.
//!
//! Needs `MCD_TEST_DATABASE_URL` (skipped locally without it, required under CI). Each test
//! works in a fresh schema migrated with the directory's own migrations.

mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use common::*;
use mcd_builder::publish::{
    CACHE_ARTIFACT, CACHE_LATEST, Gcs, Layout, Publication, PublishError, TokenSource, Written,
    publish,
};
use mcd_core::l1::enroll;
use mcd_core::l1::key_table::Entry;
use mcd_core::l1::manifest::Manifest;
use mcd_core::l1::oprf;
use mcd_core::l1::reader::{Directory, Lookup};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

const TOKEN: &str = "test-access-token";
const BUCKET: &str = "mcd-l1-test";

#[derive(Clone)]
struct Stored {
    bytes: Vec<u8>,
    generation: i64,
    cache_control: String,
}

#[derive(Default)]
struct Mock {
    objects: HashMap<String, Stored>,
    next_generation: i64,
    /// Simulates another builder: the latest manifest moves on right after this run reads it.
    move_latest_after_read: bool,
}

type Shared = Arc<Mutex<Mock>>;

fn authorized(h: &HeaderMap) -> bool {
    h.get("authorization").and_then(|v| v.to_str().ok()) == Some(&format!("Bearer {TOKEN}"))
}

async fn token(h: HeaderMap) -> Response {
    if h.get("metadata-flavor").and_then(|v| v.to_str().ok()) != Some("Google") {
        return StatusCode::FORBIDDEN.into_response();
    }
    axum::Json(serde_json::json!({"access_token": TOKEN, "expires_in": 3599})).into_response()
}

async fn read(
    State(m): State<Shared>,
    Path((bucket, name)): Path<(String, String)>,
    h: HeaderMap,
) -> Response {
    if !authorized(&h) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if bucket != BUCKET {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let mut m = m.lock().unwrap();
    let Some(o) = m.objects.get(&name).cloned() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if m.move_latest_after_read && name.ends_with("manifest.bin") && !name.contains("manifests/") {
        m.next_generation += 1;
        let g = m.next_generation;
        m.objects.get_mut(&name).unwrap().generation = g;
    }
    ([("x-goog-generation", o.generation.to_string())], o.bytes).into_response()
}

/// Parses a `multipart/related` upload into its JSON metadata and media.
fn parts(h: &HeaderMap, body: &[u8]) -> (serde_json::Value, Vec<u8>) {
    let ct = h.get("content-type").unwrap().to_str().unwrap();
    let boundary = ct.split("boundary=").nth(1).unwrap();
    let find = |hay: &[u8], needle: &[u8], from: usize| {
        hay[from..]
            .windows(needle.len())
            .position(|w| w == needle)
            .map(|p| p + from)
            .unwrap()
    };
    let meta_start = find(body, b"\r\n\r\n", 0) + 4;
    let sep = format!("\r\n--{boundary}");
    let meta_end = find(body, sep.as_bytes(), meta_start);
    let media_start = find(body, b"\r\n\r\n", meta_end) + 4;
    let end = format!("\r\n--{boundary}--\r\n");
    let media_end = body.len() - end.len();
    assert_eq!(&body[media_end..], end.as_bytes());
    (
        serde_json::from_slice(&body[meta_start..meta_end]).unwrap(),
        body[media_start..media_end].to_vec(),
    )
}

async fn upload(
    State(m): State<Shared>,
    Path(bucket): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    h: HeaderMap,
    body: Bytes,
) -> Response {
    if !authorized(&h) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if bucket != BUCKET {
        return StatusCode::NOT_FOUND.into_response();
    }
    assert_eq!(q.get("uploadType").map(String::as_str), Some("multipart"));
    let (meta, bytes) = parts(&h, &body);
    let name = meta["name"].as_str().unwrap().to_owned();
    let mut m = m.lock().unwrap();
    if let Some(want) = q.get("ifGenerationMatch") {
        let live = m.objects.get(&name).map_or(0, |o| o.generation);
        if want.parse::<i64>().unwrap() != live {
            return StatusCode::PRECONDITION_FAILED.into_response();
        }
    }
    m.next_generation += 1;
    let generation = m.next_generation;
    m.objects.insert(
        name,
        Stored {
            bytes,
            generation,
            cache_control: meta["cacheControl"].as_str().unwrap().to_owned(),
        },
    );
    StatusCode::OK.into_response()
}

async fn mock() -> (String, Shared) {
    let state: Shared = Arc::default();
    let app = Router::new()
        .route(
            "/computeMetadata/v1/instance/service-accounts/default/token",
            get(token),
        )
        .route("/storage/v1/b/{bucket}/o/{*name}", get(read))
        .route("/upload/storage/v1/b/{bucket}/o", post(upload))
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, state)
}

async fn gcs(url: &str) -> Gcs {
    Gcs::connect(url, BUCKET, TokenSource::Metadata(url.to_owned()))
        .await
        .unwrap()
}

/// A pool on a fresh schema with the directory's migrations, or `None` without a test database.
async fn fresh_pool() -> Option<sqlx::PgPool> {
    let Ok(url) = std::env::var("MCD_TEST_DATABASE_URL") else {
        assert!(
            std::env::var_os("CI").is_none(),
            "CI must set MCD_TEST_DATABASE_URL"
        );
        eprintln!("MCD_TEST_DATABASE_URL is not set: skipping");
        return None;
    };
    // Tests in one process run in parallel, and a clock can repeat, so a counter tells them apart.
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let schema = format!(
        "b_{}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    );
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .unwrap();
    sqlx::query(&format!("CREATE SCHEMA {schema}"))
        .execute(&admin)
        .await
        .unwrap();
    let opts: PgConnectOptions = url.parse().unwrap();
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(opts.options([("search_path", schema.as_str())]))
        .await
        .unwrap();
    sqlx::migrate!("../directory/migrations")
        .run(&pool)
        .await
        .unwrap();
    Some(pool)
}

/// Inserts one enrollment row the way the directory does. The chain fields the builder ignores
/// are filler: only `e164`, `discovery_key` and `generation` reach the artifacts.
async fn enroll(pool: &sqlx::PgPool, e164: &str, generation: u32, key: [u8; 32]) {
    enroll_for(pool, e164, generation, key, 0..=3).await;
}

/// [`enroll`] with outputs for `epochs`, as a directory at the first of them stores them.
async fn enroll_for(
    pool: &sqlx::PgPool,
    e164: &str,
    generation: u32,
    key: [u8; 32],
    epochs: std::ops::RangeInclusive<u32>,
) {
    let label = enroll::log_label(&oprf::log_server(&OPRF_SEED).unwrap(), e164).unwrap();
    sqlx::query(
        "INSERT INTO enrollments (label, generation, suite, kind, prev, discovery_key, enroll_key, sig) \
         VALUES ($1, $2, 1, 1, $3, $4, $3, $5)",
    )
    .bind(&label[..])
    .bind(i64::from(generation))
    .bind(&[0u8; 32][..])
    .bind(&key[..])
    .bind(&[0u8; 64][..])
    .execute(pool)
    .await
    .unwrap();
    for e in epochs {
        let out = oprf::evaluate(&oprf::epoch_server(&OPRF_SEED, e).unwrap(), e164).unwrap();
        sqlx::query(
            "INSERT INTO oprf_outputs (label, key_epoch, out) VALUES ($1, $2, $3) \
             ON CONFLICT (label, key_epoch) DO UPDATE SET out = EXCLUDED.out",
        )
        .bind(&label[..])
        .bind(i64::from(e))
        .bind(&out.0[..])
        .execute(pool)
        .await
        .unwrap();
    }
}

fn publication(prefix: &str) -> Publication {
    Publication {
        public_keys: public_keys(),
        signing_key: signing_key(),
        key_epoch: 0,
        api_endpoint: "https://l1.example.test".into(),
        phone_metadata_version: "9.0.43".into(),
        layout: Layout::new(prefix),
    }
}

/// Reads the published directory as a client does: the latest manifest, then its partitions.
fn fetch(m: &Shared, layout: &Layout) -> (Manifest, Directory) {
    let m = m.lock().unwrap();
    let latest = m.objects[&layout.latest()].clone();
    assert_eq!(latest.cache_control, CACHE_LATEST);
    let manifest = Manifest::verify(&latest.bytes, &signing_key().verifying_key()).unwrap();
    let get = |hashes: &[[u8; 32]]| -> Vec<Vec<u8>> {
        hashes
            .iter()
            .map(|h| {
                let name = format!("{}partitions/{}.bin", prefix_of(layout), hex::encode(h));
                let o = &m.objects[&name];
                assert_eq!(o.cache_control, CACHE_ARTIFACT);
                o.bytes.clone()
            })
            .collect()
    };
    let d = Directory::open(
        &latest.bytes,
        &signing_key().verifying_key(),
        get(&manifest.filter.partition_hashes),
        get(&manifest.key_table.partition_hashes),
    )
    .unwrap();
    (manifest, d)
}

fn prefix_of(layout: &Layout) -> String {
    layout.latest().trim_end_matches("manifest.bin").to_owned()
}

fn lookup(d: &Directory, e164: &str) -> Lookup {
    lookup_at(d, e164, 0)
}

fn lookup_at(d: &Directory, e164: &str, key_epoch: u32) -> Lookup {
    let server = oprf::epoch_server(&OPRF_SEED, key_epoch).unwrap();
    d.lookup(&oprf::evaluate(&server, e164).unwrap())
}

#[tokio::test]
async fn test_publish_skips_and_counts_users_whose_outputs_stop_short() {
    let Some(pool) = fresh_pool().await else {
        return;
    };
    let (url, m) = mock().await;
    let gcs = gcs(&url).await;
    // The builder moves to key epoch 4. Three users enrolled under a directory at key epoch 0,
    // so their outputs stop at 3. Two enrolled since at key epoch 1, so theirs reach 4.
    let mut p = publication("moved");
    p.key_epoch = 4;
    p.public_keys = mcd_builder::PublicKeys::from_seed(&OPRF_SEED, 4).unwrap();
    let users = synthetic_users(5, 21);
    for (i, u) in users.iter().enumerate() {
        let epochs = if i < 3 { 0..=3 } else { 1..=4 };
        enroll_for(&pool, &u.e164, 0, u.pubkey, epochs).await;
    }
    let r = publish(&pool, &gcs, &p).await.unwrap();
    assert_eq!((r.users, r.skipped), (2, 3));
    let (manifest, d) = fetch(&m, &p.layout);
    assert_eq!(manifest.key_epoch, 4);
    for u in &users[3..] {
        assert_eq!(
            lookup_at(&d, &u.e164, 4),
            Lookup::Resolved(Entry {
                pubkey: u.pubkey,
                generation: 0
            })
        );
    }
    // Left out, never published under an older key epoch's output.
    for u in &users[..3] {
        assert_eq!(lookup_at(&d, &u.e164, 4), Lookup::NotMember);
        assert_eq!(lookup_at(&d, &u.e164, 3), Lookup::NotMember);
    }
}

#[tokio::test]
async fn test_publish_from_postgres_resolves_every_latest_generation_and_chains() {
    let Some(pool) = fresh_pool().await else {
        return;
    };
    let (url, m) = mock().await;
    let gcs = gcs(&url).await;
    let p = publication("l1/staging");

    // 40 numbers, every fifth with older generations the builder must skip.
    let mut r = rng(7);
    let users = synthetic_users(40, 9);
    for (i, u) in users.iter().enumerate() {
        if i % 5 == 0 {
            enroll(&pool, &u.e164, 0, pubkey(&mut r)).await;
            enroll(&pool, &u.e164, 1, pubkey(&mut r)).await;
        }
    }
    let mut latest = HashMap::new();
    for (i, u) in users.iter().enumerate() {
        let generation = if i % 5 == 0 { 2 } else { 0 };
        enroll(&pool, &u.e164, generation, u.pubkey).await;
        latest.insert(u.e164.clone(), (u.pubkey, generation));
    }

    let first = publish(&pool, &gcs, &p).await.unwrap();
    assert_eq!((first.epoch, first.users), (1, 40));
    let (m1, d) = fetch(&m, &p.layout);
    assert_eq!(m1.epoch, 1);
    for (e164, (pubkey, generation)) in &latest {
        assert_eq!(
            lookup(&d, e164),
            Lookup::Resolved(Entry {
                pubkey: *pubkey,
                generation: *generation
            })
        );
    }
    for e164 in non_members(50) {
        assert_eq!(lookup(&d, &e164), Lookup::NotMember);
    }

    // A rotation, then the next run: epoch 2 chains from epoch 1 and carries the new key.
    let rotated = pubkey(&mut r);
    enroll(&pool, &users[1].e164, 1, rotated).await;
    let second = publish(&pool, &gcs, &p).await.unwrap();
    assert_eq!(second.epoch, 2);
    let (m2, d) = fetch(&m, &p.layout);
    m2.check_successor_of(&m1).unwrap();
    assert_eq!(
        lookup(&d, &users[1].e164),
        Lookup::Resolved(Entry {
            pubkey: rotated,
            generation: 1
        })
    );
    let g = m.lock().unwrap();
    // Every partition epoch 2 lists was written by its run, even one epoch 1 already published,
    // so the lifecycle rule's age counts from its last use.
    let epoch_1_written = g.objects[&p.layout.epoch_manifest(1)].generation;
    let prefix = prefix_of(&p.layout);
    for h in m2
        .filter
        .partition_hashes
        .iter()
        .chain(&m2.key_table.partition_hashes)
    {
        let o = &g.objects[&format!("{prefix}partitions/{}.bin", hex::encode(h))];
        assert!(o.generation > epoch_1_written);
    }
    for epoch in [1, 2] {
        let o = &g.objects[&p.layout.epoch_manifest(epoch)];
        assert_eq!(o.cache_control, CACHE_ARTIFACT);
        assert_eq!(
            Manifest::verify(&o.bytes, &signing_key().verifying_key())
                .unwrap()
                .epoch,
            epoch
        );
    }
}

#[tokio::test]
async fn test_publish_refuses_when_another_run_moved_the_latest_manifest() {
    let Some(pool) = fresh_pool().await else {
        return;
    };
    let (url, m) = mock().await;
    let gcs = gcs(&url).await;
    let p = publication("");
    enroll(&pool, "+14155550100", 0, pubkey(&mut rng(1))).await;
    publish(&pool, &gcs, &p).await.unwrap();
    let before = m.lock().unwrap().objects[&p.layout.latest()].bytes.clone();

    m.lock().unwrap().move_latest_after_read = true;
    let e = publish(&pool, &gcs, &p).await.unwrap_err();
    assert!(
        matches!(e, PublishError::Conflict(ref n) if n == "manifest.bin"),
        "{e}"
    );
    let g = m.lock().unwrap();
    assert_eq!(g.objects[&p.layout.latest()].bytes, before);
    // The losing run wrote no archive, and the winner's is untouched.
    assert!(!g.objects.contains_key(&p.layout.epoch_manifest(2)));
    assert_eq!(g.objects[&p.layout.epoch_manifest(1)].bytes, before);
}

#[tokio::test]
async fn test_publish_backfills_a_missing_archive_and_never_replaces_one() {
    let Some(pool) = fresh_pool().await else {
        return;
    };
    let (url, m) = mock().await;
    let gcs = gcs(&url).await;
    let p = publication("");
    enroll(&pool, "+14155550100", 0, pubkey(&mut rng(1))).await;
    publish(&pool, &gcs, &p).await.unwrap();
    let first = m.lock().unwrap().objects[&p.layout.latest()].bytes.clone();

    // As if the epoch-1 run stopped between manifest.bin and its archive.
    m.lock()
        .unwrap()
        .objects
        .remove(&p.layout.epoch_manifest(1));
    publish(&pool, &gcs, &p).await.unwrap();
    assert_eq!(
        m.lock().unwrap().objects[&p.layout.epoch_manifest(1)].bytes,
        first
    );

    // An existing archive keeps its bytes when a later run backfills the same epoch.
    let archive_2 = m.lock().unwrap().objects[&p.layout.epoch_manifest(2)].generation;
    publish(&pool, &gcs, &p).await.unwrap();
    assert_eq!(
        m.lock().unwrap().objects[&p.layout.epoch_manifest(2)].generation,
        archive_2
    );
}

#[tokio::test]
async fn test_publish_refuses_a_latest_manifest_signed_by_another_key() {
    let Some(pool) = fresh_pool().await else {
        return;
    };
    let (url, _m) = mock().await;
    let gcs = gcs(&url).await;
    let mut other = publication("x");
    other.signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x33; 32]);
    publish(&pool, &gcs, &other).await.unwrap();
    let e = publish(&pool, &gcs, &publication("x")).await.unwrap_err();
    assert!(matches!(e, PublishError::PrevManifest(_)), "{e}");
}

#[tokio::test]
async fn test_storage_client_preconditions_and_errors() {
    let (url, _m) = mock().await;
    let gcs = gcs(&url).await;
    assert_eq!(gcs.get("a/b").await.unwrap(), None);
    assert_eq!(
        gcs.put("a/b", b"1", CACHE_LATEST, Some(0)).await.unwrap(),
        Written::Created
    );
    let o = gcs.get("a/b").await.unwrap().unwrap();
    assert_eq!(o.bytes, b"1");
    assert_eq!(
        gcs.put("a/b", b"2", CACHE_LATEST, Some(0)).await.unwrap(),
        Written::PreconditionFailed
    );
    assert_eq!(
        gcs.put("a/b", b"2", CACHE_LATEST, Some(o.generation))
            .await
            .unwrap(),
        Written::Created
    );
    assert_eq!(
        gcs.put("a/b", b"3", CACHE_LATEST, None).await.unwrap(),
        Written::Created
    );

    let wrong_bucket = Gcs::connect(&url, "other", TokenSource::Static(TOKEN.into()))
        .await
        .unwrap();
    let e = wrong_bucket.get("a").await.unwrap_err().to_string();
    assert_eq!(e, "a: read returned 500 Internal Server Error");
    let e = wrong_bucket.put("a", b"", CACHE_LATEST, None).await;
    assert_eq!(
        e.unwrap_err().to_string(),
        "a: write returned 404 Not Found"
    );

    // The token never appears in an error, even when it is refused.
    let bad = Gcs::connect(&url, BUCKET, TokenSource::Static("hunter2".into()))
        .await
        .unwrap();
    let e = bad.get("a").await.unwrap_err().to_string();
    assert!(e.contains("401") && !e.contains("hunter2"), "{e}");
    let e = Gcs::connect(&url, BUCKET, TokenSource::Metadata(format!("{url}/nope")))
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(
        e.starts_with("access token: metadata server returned 404"),
        "{e}"
    );
    assert!(
        Gcs::connect(
            "http://127.0.0.1:1",
            BUCKET,
            TokenSource::Metadata("http://127.0.0.1:1".into())
        )
        .await
        .is_err()
    );
}
