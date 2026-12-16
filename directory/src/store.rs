//! The user table and the spent-grant set, behind a trait: [`PostgresStore`] in production,
//! [`MemoryStore`] in tests and local runs. Both pass the same behaviour suite
//! (`tests/store.rs`).
//!
//! Keyed by the `k_log` label, never the number, which nothing here stores (`docs/03` section
//! 7.4). A label is still derived from a number, so implementations never log one.

use std::collections::HashMap;
use std::future::Future;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use mcd_core::l1::enroll;

/// One generation of a label's enrollment chain: the signed link with its stored `prev`, and the
/// signature.
pub use mcd_core::l1::enroll::Record;

/// A number's `k_log` label (`docs/03` section 7.1).
pub type Label = [u8; 32];

/// `k_epoch` outputs to store with an appended generation, as `(key_epoch, out)`.
pub type Outputs = Vec<(u32, [u8; 64])>;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("user store unavailable")]
pub struct StoreError;

/// Storage the directory needs.
pub trait UserStore: Send + Sync + 'static {
    /// The current (highest) generation for a label.
    fn current(
        &self,
        label: &Label,
    ) -> impl Future<Output = Result<Option<Record>, StoreError>> + Send;

    /// Appends `record` iff the current record is exactly `expected` (`None`: no record yet),
    /// compared by generation and signature, and `record` is the next generation (0 after `None`,
    /// else `expected`'s plus 1), and with it
    /// stores `outputs`, replacing any already stored for those key epochs. Both happen or
    /// neither. Returns `false` when the precondition fails, which is how a concurrent write that
    /// won shows up. History is kept, since the chain is what auditors check.
    fn append(
        &self,
        label: &Label,
        expected: Option<&Record>,
        record: Record,
        outputs: Outputs,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Removes every generation and every stored output of `label`, in one step. Removing a
    /// label with no rows is not an error, so a caller cannot tell the two cases apart.
    fn delete(&self, label: &Label) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Marks a grant `jti` spent until `exp` (Unix seconds). Returns `false` if it already was.
    fn spend_grant(
        &self,
        jti: &str,
        exp: i64,
        now: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;
}

fn next_generation(expected: Option<&Record>) -> Option<u32> {
    expected.map_or(Some(0), |r| r.link.generation.checked_add(1))
}

/// In-memory store for tests and local runs.
#[derive(Default)]
pub struct MemoryStore {
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    chains: HashMap<Label, Vec<Record>>,
    outputs: HashMap<(Label, u32), [u8; 64]>,
    spent: HashMap<String, i64>,
}

impl MemoryStore {
    /// The whole chain for a label, oldest first.
    pub fn history(&self, label: &Label) -> Vec<Record> {
        self.lock().chains.get(label).cloned().unwrap_or_default()
    }

    /// The stored output for a label and key epoch.
    pub fn output(&self, label: &Label, key_epoch: u32) -> Option<[u8; 64]> {
        self.lock().outputs.get(&(*label, key_epoch)).copied()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        // A poisoned lock only means a test thread panicked mid-write; the map is still usable.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl UserStore for MemoryStore {
    fn current(
        &self,
        label: &Label,
    ) -> impl Future<Output = Result<Option<Record>, StoreError>> + Send {
        // Only the newest record is copied, under the lock.
        let r = self
            .lock()
            .chains
            .get(label)
            .and_then(|c| c.last().copied());
        async move { Ok(r) }
    }

    fn append(
        &self,
        label: &Label,
        expected: Option<&Record>,
        record: Record,
        outputs: Outputs,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        let mut g = self.lock();
        let chain = g.chains.entry(*label).or_default();
        let ok =
            chain.last() == expected && Some(record.link.generation) == next_generation(expected);
        if ok {
            chain.push(record);
            for (epoch, out) in outputs {
                g.outputs.insert((*label, epoch), out);
            }
        }
        async move { Ok(ok) }
    }

    fn delete(&self, label: &Label) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut g = self.lock();
        g.chains.remove(label);
        g.outputs.retain(|(l, _), _| l != label);
        async move { Ok(()) }
    }

    fn spend_grant(
        &self,
        jti: &str,
        exp: i64,
        now: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        let mut g = self.lock();
        g.spent.retain(|_, until| *until > now);
        let fresh = !g.spent.contains_key(jti);
        if fresh {
            g.spent.insert(jti.to_owned(), exp);
        }
        async move { Ok(fresh) }
    }
}

/// Expired grants one spend removes at most.
const SWEEP_BATCH: i64 = 100;

/// How long [`PostgresStore::connect`] keeps retrying the first connection.
pub const CONNECT_BUDGET: Duration = Duration::from_secs(30);

/// Embedded migrations for the user table. The builder reads the same schema.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// The user table on PostgreSQL (Cloud SQL in deployment). The schema is in `migrations/`:
/// `enrollments` keyed `(label, generation)`, `oprf_outputs` keyed `(label, key_epoch)` and
/// `spent_grants` keyed `jti`.
#[derive(Clone)]
pub struct PostgresStore {
    pool: sqlx::PgPool,
}

impl PostgresStore {
    /// Wraps a pool. Run [`MIGRATOR`] on it first ([`PostgresStore::connect`] does).
    pub fn new(pool: sqlx::PgPool) -> Self {
        Self { pool }
    }

    /// Connects, then applies any pending migration. Concurrent instances serialise on the
    /// migrator's advisory lock. The first connection is retried for [`CONNECT_BUDGET`]: on a cold
    /// start, the Cloud SQL socket can take longer than one attempt's 5 s to authorize.
    pub async fn connect(url: &str, max_connections: u32) -> Result<Self, StoreError> {
        Self::connect_within(url, max_connections, CONNECT_BUDGET).await
    }

    /// [`PostgresStore::connect`] with its retry budget given. Attempts start until `budget` has
    /// passed, with backoff from 250 ms doubling to 5 s, so the last one can run up to 5 s past
    /// it. A malformed URL fails at once, since retrying cannot fix it.
    pub async fn connect_within(
        url: &str,
        max_connections: u32,
        budget: Duration,
    ) -> Result<Self, StoreError> {
        let options = url
            .parse::<sqlx::postgres::PgConnectOptions>()
            .map_err(db_error)?;
        Self::connect_options_within(options, max_connections, budget).await
    }

    /// [`PostgresStore::connect_within`] from parsed options.
    pub async fn connect_options_within(
        options: sqlx::postgres::PgConnectOptions,
        max_connections: u32,
        budget: Duration,
    ) -> Result<Self, StoreError> {
        let deadline = Instant::now() + budget;
        let mut delay = Duration::from_millis(250);
        let pool = loop {
            let attempt = sqlx::postgres::PgPoolOptions::new()
                .max_connections(max_connections)
                .acquire_timeout(Duration::from_secs(5))
                .connect_with(options.clone())
                .await;
            match attempt {
                Ok(pool) => break pool,
                Err(e)
                    if !matches!(e, sqlx::Error::Configuration(_))
                        && Instant::now() + delay < deadline =>
                {
                    tracing::warn!(
                        error = error_class(&e),
                        "user store not reachable yet, retrying"
                    );
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(Duration::from_secs(5));
                }
                Err(e) => return Err(db_error(e)),
            }
        };
        MIGRATOR.run(&pool).await.map_err(|e| {
            tracing::error!(
                error = migrate_error_class(&e),
                "user store migration failed"
            );
            StoreError
        })?;
        Ok(Self::new(pool))
    }
}

/// Logs the class of a database error and nothing else: a driver message or a constraint detail
/// can quote the row. No row holds a number, but rows hold labels, discovery keys and OPRF
/// outputs, which never belong in a log either.
fn db_error(e: sqlx::Error) -> StoreError {
    tracing::error!(error = error_class(&e), "user store error");
    StoreError
}

fn error_class(e: &sqlx::Error) -> &'static str {
    match e {
        sqlx::Error::Configuration(_) => "configuration",
        sqlx::Error::Database(_) => "database",
        sqlx::Error::Io(_) => "io",
        sqlx::Error::Tls(_) => "tls",
        sqlx::Error::Protocol(_) => "protocol",
        sqlx::Error::PoolTimedOut => "pool_timed_out",
        sqlx::Error::PoolClosed => "pool_closed",
        sqlx::Error::ColumnDecode { .. } | sqlx::Error::Decode(_) => "decode",
        _ => "other",
    }
}

fn migrate_error_class(e: &sqlx::migrate::MigrateError) -> &'static str {
    match e {
        sqlx::migrate::MigrateError::Execute(e)
        | sqlx::migrate::MigrateError::ExecuteMigration(e, _) => error_class(e),
        _ => "migration",
    }
}

type Row = (i64, i16, i16, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

/// A stored row back to a record. Rows are written only by [`PostgresStore::append`], so a row
/// that fails here means the table was edited by hand.
fn decode(row: Row) -> Result<Record, StoreError> {
    let (generation, suite, kind, prev, discovery_key, enroll_key, sig) = row;
    let bad = || {
        tracing::error!(error = "decode", "user store row is malformed");
        StoreError
    };
    Ok(Record {
        link: enroll::Link {
            suite: u8::try_from(suite).map_err(|_| bad())?,
            kind: enroll::Kind::from_byte(u8::try_from(kind).map_err(|_| bad())?)
                .map_err(|_| bad())?,
            generation: u32::try_from(generation).map_err(|_| bad())?,
            prev: prev.try_into().map_err(|_| bad())?,
            discovery_key: discovery_key.try_into().map_err(|_| bad())?,
            enroll_key: enroll_key.try_into().map_err(|_| bad())?,
        },
        sig: sig.try_into().map_err(|_| bad())?,
    })
}

/// Serialises writes to one label for the rest of the transaction: appends and deletes take it,
/// reads do not. The key is the label's first 8 octets, so two labels share a lock only by a
/// 2^-64 coincidence, which costs a wait, never correctness.
async fn lock_label(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    label: &Label,
) -> Result<(), StoreError> {
    let key = i64::from_be_bytes(label[..8].try_into().expect("a label is 32 octets"));
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(key)
        .execute(&mut **tx)
        .await
        .map_err(db_error)?;
    Ok(())
}

impl UserStore for PostgresStore {
    async fn current(&self, label: &Label) -> Result<Option<Record>, StoreError> {
        let row: Option<Row> = sqlx::query_as(
            "SELECT generation, suite, kind, prev, discovery_key, enroll_key, sig \
             FROM enrollments WHERE label = $1 ORDER BY generation DESC LIMIT 1",
        )
        .bind(&label[..])
        .fetch_optional(&self.pool)
        .await
        .map_err(db_error)?;
        row.map(decode).transpose()
    }

    async fn append(
        &self,
        label: &Label,
        expected: Option<&Record>,
        record: Record,
        outputs: Outputs,
    ) -> Result<bool, StoreError> {
        let l = &record.link;
        if Some(l.generation) != next_generation(expected) {
            return Ok(false);
        }
        let mut tx = self.pool.begin().await.map_err(db_error)?;
        lock_label(&mut tx, label).await?;
        // Generations are contiguous and only `delete` removes rows, a whole label at a time under
        // the same lock, so `expected + 1` is free exactly when `expected` is current. The EXISTS
        // clause matches `expected`'s signature as well as its generation: after a delete and a new
        // root, a rotation validated against the old head finds generation 0 present but not the
        // record it signed over, and loses. The primary key settles a race between two appends.
        let done = sqlx::query(
            "INSERT INTO enrollments \
             (label, generation, suite, kind, prev, discovery_key, enroll_key, sig) \
             SELECT $1, $2, $3, $4, $5, $6, $7, $8 \
             WHERE $9::BIGINT IS NULL OR EXISTS \
               (SELECT 1 FROM enrollments WHERE label = $1 AND generation = $9 AND sig = $10) \
             ON CONFLICT (label, generation) DO NOTHING",
        )
        .bind(&label[..])
        .bind(i64::from(l.generation))
        .bind(i16::from(l.suite))
        .bind(i16::from(l.kind as u8))
        .bind(&l.prev[..])
        .bind(&l.discovery_key[..])
        .bind(&l.enroll_key[..])
        .bind(&record.sig[..])
        .bind(expected.map(|r| i64::from(r.link.generation)))
        .bind(expected.map(|r| r.sig.to_vec()))
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        if done.rows_affected() != 1 {
            return Ok(false);
        }
        for (epoch, out) in &outputs {
            sqlx::query(
                "INSERT INTO oprf_outputs (label, key_epoch, out) VALUES ($1, $2, $3) \
                 ON CONFLICT (label, key_epoch) DO UPDATE SET out = EXCLUDED.out",
            )
            .bind(&label[..])
            .bind(i64::from(*epoch))
            .bind(&out[..])
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
        }
        tx.commit().await.map_err(db_error)?;
        Ok(true)
    }

    async fn delete(&self, label: &Label) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(db_error)?;
        // After the lock, each DELETE's snapshot includes any append that committed first, so a
        // racing rotation cannot leave a later generation behind.
        lock_label(&mut tx, label).await?;
        for table in ["enrollments", "oprf_outputs"] {
            sqlx::query(&format!("DELETE FROM {table} WHERE label = $1"))
                .bind(&label[..])
                .execute(&mut *tx)
                .await
                .map_err(db_error)?;
        }
        tx.commit().await.map_err(db_error)
    }

    async fn spend_grant(&self, jti: &str, exp: i64, now: i64) -> Result<bool, StoreError> {
        // A grant past its `exp` is refused by the verifier, so its row is dead weight, and the
        // upsert treats one as absent. Each spend also sweeps a bounded batch of other expired
        // rows, skipping any a concurrent spend holds, so a backlog drains over a few requests
        // instead of stalling one. Each spend adds one row and removes up to `SWEEP_BATCH`, so
        // the table stays near the number of unexpired grants.
        let done = sqlx::query(
            "WITH swept AS (DELETE FROM spent_grants WHERE jti IN \
               (SELECT jti FROM spent_grants WHERE exp <= $3 AND jti <> $1 \
                LIMIT $4 FOR UPDATE SKIP LOCKED)) \
             INSERT INTO spent_grants (jti, exp) VALUES ($1, $2) \
             ON CONFLICT (jti) DO UPDATE SET exp = EXCLUDED.exp WHERE spent_grants.exp <= $3",
        )
        .bind(jti)
        .bind(exp)
        .bind(now)
        .bind(SWEEP_BATCH)
        .execute(&self.pool)
        .await
        .map_err(db_error)?;
        Ok(done.rows_affected() == 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_spent_grant_expires_after_exp() {
        let s = MemoryStore::default();
        assert!(s.spend_grant("j", 100, 50).await.unwrap());
        assert!(!s.spend_grant("j", 100, 99).await.unwrap());
        assert!(s.spend_grant("j", 200, 100).await.unwrap());
    }
}
