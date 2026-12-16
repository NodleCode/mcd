//! One behaviour suite, run against `MemoryStore` and `PostgresStore`.
//!
//! The Postgres half needs `MCD_TEST_DATABASE_URL`. Without it the half is skipped locally, and
//! fails under CI, which provides a database (`.github/workflows/ci.yml`). Each test works in a
//! fresh schema, so runs never see each other's rows.

use std::sync::Arc;

use mcd_core::l1::enroll::{Kind, Link};
use mcd_directory::store::{Label, MIGRATOR, MemoryStore, PostgresStore, Record, UserStore};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

fn rec(generation: u32, kind: Kind) -> Record {
    Record {
        link: Link {
            suite: 1,
            kind,
            generation,
            prev: [generation as u8; 32],
            discovery_key: [0x10u8.wrapping_add(generation as u8); 32],
            enroll_key: [0x20u8.wrapping_add(generation as u8); 32],
        },
        sig: [0x30u8.wrapping_add(generation as u8); 64],
    }
}

/// Outputs for key epochs 4 to 7, distinguishable by `tag`.
fn outs(tag: u8) -> Vec<(u32, [u8; 64])> {
    (4..8).map(|e| (e, [tag ^ e as u8; 64])).collect()
}

async fn suite<S: UserStore>(s: Arc<S>) {
    const A: Label = [0xa1; 32];
    const B: Label = [0xb2; 32];

    // Compare-and-set on the current generation.
    assert!(s.current(&A).await.unwrap().is_none());
    assert!(
        !s.append(&A, Some(&rec(0, Kind::Root)), rec(1, Kind::Rotate), outs(0))
            .await
            .unwrap()
    );
    assert!(
        !s.append(&A, None, rec(1, Kind::Root), outs(0))
            .await
            .unwrap()
    );
    let root = rec(0, Kind::Root);
    assert!(s.append(&A, None, root, outs(0)).await.unwrap());
    assert_eq!(s.current(&A).await.unwrap(), Some(root));
    assert!(
        !s.append(&A, None, rec(0, Kind::Root), outs(0))
            .await
            .unwrap()
    );
    assert!(
        !s.append(
            &A,
            Some(&rec(5, Kind::Rotate)),
            rec(6, Kind::Rotate),
            outs(0)
        )
        .await
        .unwrap()
    );
    assert!(
        !s.append(&A, Some(&rec(0, Kind::Root)), rec(2, Kind::Rotate), outs(0))
            .await
            .unwrap()
    );
    let rot = rec(1, Kind::Rotate);
    assert!(s.append(&A, Some(&root), rot, outs(0)).await.unwrap());
    assert!(
        !s.append(&A, Some(&rec(0, Kind::Root)), rec(1, Kind::Reroot), outs(0))
            .await
            .unwrap()
    );
    assert_eq!(s.current(&A).await.unwrap(), Some(rot));
    assert!(
        !s.append(
            &A,
            Some(&rec(u32::MAX, Kind::Rotate)),
            rec(0, Kind::Root),
            outs(0)
        )
        .await
        .unwrap()
    );

    // Numbers are independent.
    assert!(s.current(&B).await.unwrap().is_none());
    assert!(
        s.append(&B, None, rec(0, Kind::Root), outs(0))
            .await
            .unwrap()
    );
    assert_eq!(s.current(&A).await.unwrap().unwrap().link.generation, 1);

    // Of several racing appends of the same next generation, exactly one wins.
    let wins = futures(8, |i| {
        let s = s.clone();
        async move {
            let mut r = rec(2, Kind::Rotate);
            r.sig[0] = i as u8;
            s.append(&A, Some(&rec(1, Kind::Rotate)), r, outs(0))
                .await
                .unwrap()
        }
    })
    .await;
    assert_eq!(wins.iter().filter(|w| **w).count(), 1);

    // A grant is single use until its `exp`, then forgotten.
    assert!(s.spend_grant("jti-1", 100, 50).await.unwrap());
    assert!(!s.spend_grant("jti-1", 100, 99).await.unwrap());
    assert!(s.spend_grant("jti-2", 100, 99).await.unwrap());
    assert!(s.spend_grant("jti-1", 200, 100).await.unwrap());
    assert!(!s.spend_grant("jti-1", 200, 150).await.unwrap());
    let wins = futures(8, |_| {
        let s = s.clone();
        async move { s.spend_grant("jti-3", 300, 200).await.unwrap() }
    })
    .await;
    assert_eq!(wins.iter().filter(|w| **w).count(), 1);

    // Deleting removes the label's whole chain, leaves others alone, and is idempotent.
    s.delete(&A).await.unwrap();
    assert!(s.current(&A).await.unwrap().is_none());
    assert!(s.current(&B).await.unwrap().is_some());
    s.delete(&A).await.unwrap();
    assert!(
        !s.append(&A, Some(&rec(0, Kind::Root)), rec(1, Kind::Rotate), outs(0))
            .await
            .unwrap()
    );
    // A new root after the delete. A rotation validated against the deleted chain's root names
    // generation 0, which exists again, but not the record it signed over, so it loses.
    let mut new_root = rec(0, Kind::Root);
    new_root.sig = [0x99; 64];
    assert!(s.append(&A, None, new_root, outs(0)).await.unwrap());
    assert!(
        !s.append(&A, Some(&rec(0, Kind::Root)), rec(1, Kind::Rotate), outs(0))
            .await
            .unwrap()
    );
    assert!(
        s.append(&A, Some(&new_root), rec(1, Kind::Rotate), outs(0))
            .await
            .unwrap()
    );

    // A delete racing a rotation always ends with nothing: either the rotation finds its
    // `expected` gone, or the delete sees the rotation's row.
    for i in 0..10u8 {
        let l: Label = [0xc0 ^ i; 32];
        assert!(
            s.append(&l, None, rec(0, Kind::Root), outs(0))
                .await
                .unwrap()
        );
        let (a, d) = (s.clone(), s.clone());
        let rotate = tokio::spawn(async move {
            a.append(&l, Some(&rec(0, Kind::Root)), rec(1, Kind::Rotate), outs(0))
                .await
                .unwrap()
        });
        let delete = tokio::spawn(async move { d.delete(&l).await.unwrap() });
        rotate.await.unwrap();
        delete.await.unwrap();
        assert!(s.current(&l).await.unwrap().is_none(), "round {i}");
    }
}

async fn futures<F, Fut>(n: usize, f: F) -> Vec<bool>
where
    F: Fn(usize) -> Fut,
    Fut: std::future::Future<Output = bool> + Send + 'static,
{
    let handles: Vec<_> = (0..n).map(|i| tokio::spawn(f(i))).collect();
    let mut out = Vec::with_capacity(n);
    for h in handles {
        out.push(h.await.unwrap());
    }
    out
}

/// A pool on a fresh, migrated schema, or `None` when no test database is configured.
async fn fresh_pool() -> Option<sqlx::PgPool> {
    let Ok(url) = std::env::var("MCD_TEST_DATABASE_URL") else {
        assert!(
            std::env::var_os("CI").is_none(),
            "CI must set MCD_TEST_DATABASE_URL"
        );
        eprintln!("MCD_TEST_DATABASE_URL is not set: skipping the PostgresStore half");
        return None;
    };
    // Tests in one process run in parallel, and a clock can repeat, so a counter tells them apart.
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let schema = format!(
        "t_{}_{}_{}",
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
        .max_connections(8)
        .connect_with(opts.options([("search_path", schema.as_str())]))
        .await
        .unwrap();
    MIGRATOR.run(&pool).await.unwrap();
    Some(pool)
}

#[tokio::test]
async fn test_memory_store_passes_the_suite() {
    suite(Arc::new(MemoryStore::default())).await;
}

#[tokio::test]
async fn test_postgres_store_passes_the_suite() {
    let Some(pool) = fresh_pool().await else {
        return;
    };
    suite(Arc::new(PostgresStore::new(pool))).await;
}

#[tokio::test]
async fn test_postgres_store_refuses_a_hand_edited_row() {
    let Some(pool) = fresh_pool().await else {
        return;
    };
    sqlx::query(
        "INSERT INTO enrollments (label, generation, suite, kind, prev, discovery_key, enroll_key, sig) \
         VALUES ($1, 0, 1, 9, $1, $1, $1, $2)",
    )
    .bind(&[0u8; 32][..])
    .bind(&[0u8; 64][..])
    .execute(&pool)
    .await
    .unwrap();
    let s = PostgresStore::new(pool);
    assert!(s.current(&[0u8; 32]).await.is_err());
}

#[tokio::test]
async fn test_memory_store_keeps_outputs_only_with_a_winning_append() {
    let s = MemoryStore::default();
    let a: Label = [0xa1; 32];
    assert!(
        s.append(&a, None, rec(0, Kind::Root), outs(1))
            .await
            .unwrap()
    );
    assert!(
        !s.append(&a, None, rec(0, Kind::Root), outs(2))
            .await
            .unwrap()
    );
    assert_eq!(s.output(&a, 4), Some([1 ^ 4; 64]));
    assert!(
        s.append(&a, Some(&rec(0, Kind::Root)), rec(1, Kind::Rotate), outs(3))
            .await
            .unwrap()
    );
    assert_eq!(s.output(&a, 7), Some([3 ^ 7; 64]));
    assert_eq!(s.output(&a, 8), None);
}

#[tokio::test]
async fn test_postgres_store_keeps_outputs_only_with_a_winning_append() {
    let Some(pool) = fresh_pool().await else {
        return;
    };
    let s = PostgresStore::new(pool.clone());
    let a: Label = [0xa1; 32];
    let stored = |epoch: i64| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, Vec<u8>>(
                "SELECT out FROM oprf_outputs WHERE label = $1 AND key_epoch = $2",
            )
            .bind(&a[..])
            .bind(epoch)
            .fetch_optional(&pool)
            .await
            .unwrap()
        }
    };
    assert!(
        s.append(&a, None, rec(0, Kind::Root), outs(1))
            .await
            .unwrap()
    );
    // A losing append writes no outputs: the transaction stops before them.
    assert!(
        !s.append(&a, None, rec(0, Kind::Root), outs(2))
            .await
            .unwrap()
    );
    assert_eq!(stored(4).await, Some(vec![1 ^ 4; 64]));
    // The next generation replaces them, as a rotation carrying the number does.
    assert!(
        s.append(&a, Some(&rec(0, Kind::Root)), rec(1, Kind::Rotate), outs(3))
            .await
            .unwrap()
    );
    assert_eq!(stored(7).await, Some(vec![3 ^ 7; 64]));
    assert_eq!(stored(8).await, None);
}

#[tokio::test]
async fn test_postgres_store_connect_migrates_and_reports_failure() {
    let Ok(url) = std::env::var("MCD_TEST_DATABASE_URL") else {
        return;
    };
    // Migrating twice is a no-op: a second instance starting is the normal case.
    PostgresStore::connect(&url, 2).await.unwrap();
    PostgresStore::connect(&url, 2).await.unwrap();
    // Nothing listens on port 1: the store retries for its budget, then gives up.
    let t = std::time::Instant::now();
    assert!(
        PostgresStore::connect_within(
            "postgres://nobody@127.0.0.1:1/none",
            1,
            std::time::Duration::from_secs(1)
        )
        .await
        .is_err()
    );
    assert!(
        t.elapsed() >= std::time::Duration::from_millis(700),
        "it retried"
    );
    // A malformed URL is not retried.
    let t = std::time::Instant::now();
    assert!(
        PostgresStore::connect_within(
            "postgres://u@h:port/db",
            1,
            std::time::Duration::from_secs(10)
        )
        .await
        .is_err()
    );
    assert!(t.elapsed() < std::time::Duration::from_secs(1));
}

/// A cold start as staging saw it: the socket accepts, but the first connection stalls past the
/// 5 s attempt limit, as a Cloud SQL socket can while its connector authorizes. Success needs a
/// second attempt, through a proxy to the test database.
#[tokio::test]
async fn test_postgres_store_connect_recovers_after_an_attempt_times_out() {
    let Ok(url) = std::env::var("MCD_TEST_DATABASE_URL") else {
        return;
    };
    let opts: PgConnectOptions = url.parse().unwrap();
    let upstream = format!("{}:{}", opts.get_host(), opts.get_port());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = accepted.clone();
    tokio::spawn(async move {
        loop {
            let (mut client, _) = listener.accept().await.unwrap();
            let n = seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let upstream = upstream.clone();
            tokio::spawn(async move {
                if n == 0 {
                    // Hold the first connection silent beyond the attempt's acquire timeout.
                    tokio::time::sleep(std::time::Duration::from_secs(7)).await;
                    return;
                }
                let mut db = tokio::net::TcpStream::connect(upstream).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut db).await;
            });
        }
    });
    // Same credentials and database, only the address moved to the proxy.
    let through_proxy = opts.host("127.0.0.1").port(port);
    let t = std::time::Instant::now();
    PostgresStore::connect_options_within(through_proxy, 1, std::time::Duration::from_secs(20))
        .await
        .unwrap();
    assert!(
        t.elapsed() >= std::time::Duration::from_secs(5),
        "the first attempt timed out"
    );
    assert!(
        accepted.load(std::sync::atomic::Ordering::SeqCst) >= 2,
        "a later attempt connected"
    );
}

#[test]
fn test_cloud_sql_socket_url_parses() {
    // The form docs/04-deployment.md section 4 gives the infra repository.
    let o: PgConnectOptions = "postgres://mcd:pw@localhost/mcd?host=/cloudsql/p:europe-west1:i"
        .parse()
        .unwrap();
    assert_eq!(
        o.get_socket().map(|p| p.to_str().unwrap()),
        Some("/cloudsql/p:europe-west1:i")
    );
    assert_eq!(o.get_database(), Some("mcd"));
}

#[tokio::test]
async fn test_postgres_spend_sweeps_a_bounded_batch_of_expired_grants() {
    let Some(pool) = fresh_pool().await else {
        return;
    };
    let s = PostgresStore::new(pool.clone());
    for i in 0..150 {
        assert!(s.spend_grant(&format!("old-{i}"), 10, 0).await.unwrap());
    }
    let count = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM spent_grants")
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    assert_eq!(count().await, 150);
    // Each spend removes at most 100 expired rows and adds its own.
    assert!(s.spend_grant("new-1", 100, 20).await.unwrap());
    assert_eq!(count().await, 51);
    assert!(s.spend_grant("new-2", 100, 20).await.unwrap());
    assert_eq!(count().await, 2);
}

#[tokio::test]
async fn test_a_build_after_a_delete_leaves_the_user_out() {
    let Some(pool) = fresh_pool().await else {
        return;
    };
    let s = PostgresStore::new(pool.clone());
    let (kept, gone): (Label, Label) = ([0xa1; 32], [0xb2; 32]);
    // A valid discovery key, so the builder accepts the entry.
    let mut r = rec(0, Kind::Root);
    r.link.discovery_key =
        mcd_core::l1::oprf::public_key(&mcd_core::l1::oprf::log_server(&[7; 32]).unwrap());
    for l in [kept, gone] {
        assert!(s.append(&l, None, r, outs(l[0])).await.unwrap());
    }
    let snap = mcd_builder::publish::snapshot(&pool, 4).await.unwrap();
    assert_eq!((snap.entries.len(), snap.skipped), (2, 0));

    s.delete(&gone).await.unwrap();
    let snap = mcd_builder::publish::snapshot(&pool, 4).await.unwrap();
    assert_eq!((snap.entries.len(), snap.skipped), (1, 0));
    assert_eq!(snap.outs[0].0, [kept[0] ^ 4; 64]);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM oprf_outputs WHERE label = $1")
        .bind(&gone[..])
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
}
