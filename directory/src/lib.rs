//! The L1 directory service: batched VOPRF evaluation for authorized callers, and discovery-key
//! enrollment (architecture sections 3, 4.1 and 8.1).
//!
//! Nothing here logs an E.164, a bearer, a grant, a discovery or enrollment key, a blinded or
//! evaluated element (AGENTS.md "Never log"). Log lines carry counts and outcome codes only.

pub mod config;
pub mod enroll;
pub mod error;
pub mod evaluate;
pub mod grant;
pub mod quota;
pub mod store;

use std::sync::Arc;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::{get, post};
use trust_auth::TokenVerifier;
use voprf::{Ristretto255, VoprfServer};

use crate::grant::GrantVerifier;
use crate::quota::QuotaClient;
use crate::store::UserStore;

/// The L1 audience (architecture section 8.1). trust-relay grants one scope list to every token,
/// so `nodle-backend` tokens carry `mcd:oprf` too: this check is what keeps them out.
pub const AUDIENCE: &str = "mcd-directory";

/// Largest batch one request may carry. It bounds the CPU of a request and is not an abuse
/// control (the quota is). 500 is the largest daily limit, so no caller can usefully send more.
pub const MAX_BATCH: usize = 500;

/// Request bodies are small: 500 base64url elements are about 22 KiB.
const MAX_BODY_BYTES: usize = 64 * 1024;

/// An HTTP client whose every request, from connecting to the end of the body, has a deadline.
pub fn http_client(timeout: std::time::Duration) -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(timeout)
        .connect_timeout(timeout.min(std::time::Duration::from_secs(2)))
        .build()
        // Fails only if the TLS backend cannot initialise, where `reqwest::Client::new` panics too.
        .expect("TLS backend initialises")
}

/// Unix seconds. Injected so tests can move time.
pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

pub fn system_clock() -> Clock {
    Arc::new(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64)
    })
}

pub struct AppState<S> {
    pub tokens: Arc<TokenVerifier>,
    pub grants: Arc<GrantVerifier>,
    pub quota: QuotaClient,
    /// `k_epoch`, which the artifacts are built under.
    pub oprf: Arc<VoprfServer<Ristretto255>>,
    /// `k_log`, which keys the enrollment label (docs/03 section 7). Never rotates.
    pub log: Arc<VoprfServer<Ristretto255>>,
    pub key_epoch: u32,
    /// `k_epoch` for `key_epoch` and the next [`OUTPUTS_AHEAD`], each with its key epoch. Every
    /// accepted enrollment stores the number's output under each (docs/03 section 7.4).
    pub ahead: Arc<Vec<(u32, VoprfServer<Ristretto255>)>>,
    pub max_batch: usize,
    pub store: Arc<S>,
    pub clock: Clock,
}

/// The OPRF public keys this instance serves under, as hex: `k_log`'s, then `k_epoch`'s for each
/// key epoch it stores outputs for. They are public (every manifest carries two of them), and the
/// builder takes them as configuration in place of the seed (`docs/04-deployment.md`).
pub fn public_keys_hex<S>(st: &AppState<S>) -> String {
    let hex = |s: &VoprfServer<Ristretto255>| {
        mcd_core::l1::oprf::public_key(s)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    let mut out = format!("log={}", hex(&st.log));
    for (epoch, server) in st.ahead.iter() {
        out.push_str(&format!(" epoch{epoch}={}", hex(server)));
    }
    out
}

/// Key epochs past the current one that an enrollment stores outputs for: K = 3.
pub const OUTPUTS_AHEAD: u32 = 3;

/// `k_epoch` servers for `key_epoch` through `key_epoch + OUTPUTS_AHEAD`, stopping at `u32::MAX`.
pub fn ahead_servers(
    seed: &[u8; 32],
    key_epoch: u32,
) -> Result<Vec<(u32, VoprfServer<Ristretto255>)>, mcd_core::l1::Error> {
    (0..=OUTPUTS_AHEAD)
        .filter_map(|i| key_epoch.checked_add(i))
        .map(|e| Ok((e, mcd_core::l1::oprf::epoch_server(seed, e)?)))
        .collect()
}

impl<S> Clone for AppState<S> {
    fn clone(&self) -> Self {
        Self {
            tokens: self.tokens.clone(),
            grants: self.grants.clone(),
            quota: self.quota.clone(),
            oprf: self.oprf.clone(),
            log: self.log.clone(),
            key_epoch: self.key_epoch,
            ahead: self.ahead.clone(),
            max_batch: self.max_batch,
            store: self.store.clone(),
            clock: self.clock.clone(),
        }
    }
}

pub fn router<S: UserStore>(state: AppState<S>) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/v1/evaluate", post(evaluate::evaluate::<S>))
        .route("/v1/enroll", post(enroll::enroll::<S>))
        .route("/v1/enroll/head", post(enroll::head::<S>))
        .route("/v1/enroll/delete", post(enroll::delete::<S>))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(state)
}
