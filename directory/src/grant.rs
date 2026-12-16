//! trust-relay's discovery-key enrollment grant (TOKEN-SPEC section 11). `trust-auth` verifies
//! access tokens only (it requires `typ: at+jwt`), so the grant is checked here against the same
//! JWKS, with the consumer checklist that section gives: signature, `typ`, `iss`, `aud`, `exp`
//! with no leeway. `kind`, `pk` and the spent `jti` are the caller's to check against the
//! operation and the request.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use tokio::sync::{Mutex, RwLock};

pub const TYP: &str = "mcd-enroll+jwt";
pub const AUDIENCE: &str = "mcd-enroll";

/// The claims a grant carries, exactly. `phone_number` is an E.164 and never formatted.
#[derive(Clone, Deserialize)]
pub struct Grant {
    pub jti: String,
    pub exp: i64,
    pub phone_number: String,
    /// The key commitment for `root` and `reroot`. Absent for `delete`, which commits to no key.
    /// An explicit `"pk": null` reads as absent, as trust-relay reads it (TOKEN-SPEC section 11):
    /// trust-relay never issues one, and a `root` or `reroot` grant without a commitment is
    /// refused either way.
    #[serde(default)]
    pub pk: Option<String>,
    pub kind: String,
}

impl core::fmt::Debug for Grant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Grant(..)")
    }
}

/// Why a grant was refused. Variants carry no claim values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GrantError {
    #[error("malformed grant header")]
    Header,
    #[error("grant typ is not mcd-enroll+jwt")]
    Typ,
    #[error("grant algorithm not allowed")]
    Algorithm,
    #[error("unknown grant signing key")]
    UnknownKey,
    #[error("grant does not verify")]
    Invalid,
    #[error("grant expired")]
    Expired,
    #[error("JWKS unavailable")]
    Jwks,
}

/// Refresh timing. Every refresh attempt, failed or not, is at least `min_refetch` apart, so
/// garbage grants cannot turn the service into a load generator against trust-relay.
#[derive(Debug, Clone, Copy)]
pub struct Timing {
    /// A refreshed key set is trusted this long. After it, even a known `kid` triggers a refresh,
    /// so a key trust-relay removes stops being accepted at the next successful refresh.
    pub ttl: Duration,
    /// While trust-relay is unreachable, known keys stay usable this long after their last
    /// successful refresh, then grants fail closed.
    pub max_stale: Duration,
    pub min_refetch: Duration,
    /// Deadline for one JWKS fetch, from connecting to the end of the body.
    pub fetch_timeout: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            ttl: Duration::from_secs(3600),
            max_stale: Duration::from_secs(24 * 3600),
            min_refetch: Duration::from_secs(30),
            fetch_timeout: Duration::from_secs(5),
        }
    }
}

pub enum JwksSource {
    Inline(String),
    Url(String),
}

pub struct GrantVerifier {
    source: JwksSource,
    issuers: Vec<String>,
    timing: Timing,
    http: reqwest::Client,
    keys: RwLock<Keys>,
    /// Held only by the one task refreshing. Others never wait on it.
    refresh: Mutex<()>,
}

#[derive(Default)]
struct Keys {
    by_kid: HashMap<String, DecodingKey>,
    /// Last successful refresh.
    fetched: Option<Instant>,
    /// Last refresh attempt, successful or not.
    attempted: Option<Instant>,
}

impl GrantVerifier {
    pub fn new(source: JwksSource, issuers: Vec<String>) -> Self {
        Self::with_timing(source, issuers, Timing::default())
    }

    pub fn with_timing(source: JwksSource, issuers: Vec<String>, timing: Timing) -> Self {
        Self {
            source,
            issuers,
            timing,
            http: crate::http_client(timing.fetch_timeout),
            keys: RwLock::new(Keys::default()),
            refresh: Mutex::new(()),
        }
    }

    /// Verifies a grant as of `now` (Unix seconds).
    pub async fn verify(&self, token: &str, now: i64) -> Result<Grant, GrantError> {
        let header = decode_header(token).map_err(|_| GrantError::Header)?;
        if header.typ.as_deref() != Some(TYP) {
            return Err(GrantError::Typ);
        }
        if !matches!(header.alg, Algorithm::EdDSA | Algorithm::ES256) {
            return Err(GrantError::Algorithm);
        }
        let kid = header.kid.ok_or(GrantError::Header)?;
        let key = self.key(&kid).await?;

        let mut v = Validation::new(header.alg);
        v.set_issuer(&self.issuers);
        v.set_audience(&[AUDIENCE]);
        v.set_required_spec_claims(&["exp", "iat", "iss", "aud"]);
        v.validate_nbf = false;
        v.leeway = 0;
        let grant = decode::<Grant>(token, &key, &v)
            .map_err(|_| GrantError::Invalid)?
            .claims;
        // jsonwebtoken accepts `exp == now`; TOKEN-SPEC rejects at `exp`.
        if now >= grant.exp {
            return Err(GrantError::Expired);
        }
        Ok(grant)
    }

    async fn key(&self, kid: &str) -> Result<DecodingKey, GrantError> {
        let t = self.timing;
        let (cached, fresh, usable_stale, throttled) = {
            let k = self.keys.read().await;
            let age = k.fetched.map(|f| f.elapsed());
            (
                k.by_kid.get(kid).cloned(),
                age.is_some_and(|a| a < t.ttl),
                age.is_some_and(|a| a < t.max_stale),
                k.attempted.is_some_and(|a| a.elapsed() < t.min_refetch),
            )
        };
        let fallback = || {
            cached
                .clone()
                .filter(|_| usable_stale)
                .ok_or(GrantError::UnknownKey)
        };
        if fresh && cached.is_some() {
            return fallback();
        }
        // Refresh: the key set is stale or the `kid` is unknown. One task at a time, and nobody
        // waits for it: the others use what is cached.
        if throttled {
            return fallback();
        }
        let Ok(_refreshing) = self.refresh.try_lock() else {
            return fallback();
        };
        // Recorded before the fetch, so a failing trust-relay is throttled too.
        self.keys.write().await.attempted = Some(Instant::now());
        match self.load().await {
            Ok(set) => {
                let mut k = self.keys.write().await;
                k.by_kid = set;
                k.fetched = Some(Instant::now());
                k.by_kid.get(kid).cloned().ok_or(GrantError::UnknownKey)
            }
            // Through an outage a known key stays usable until `max_stale`.
            Err(e) => fallback().map_err(|_| e),
        }
    }

    async fn load(&self) -> Result<HashMap<String, DecodingKey>, GrantError> {
        let json = match &self.source {
            JwksSource::Inline(s) => s.clone(),
            JwksSource::Url(u) => self
                .http
                .get(u)
                .send()
                .await
                .and_then(reqwest::Response::error_for_status)
                .map_err(|_| GrantError::Jwks)?
                .text()
                .await
                .map_err(|_| GrantError::Jwks)?,
        };
        let set: JwkSet = serde_json::from_str(&json).map_err(|_| GrantError::Jwks)?;
        Ok(set
            .keys
            .iter()
            .filter_map(|jwk| {
                let kid = jwk.common.key_id.clone()?;
                DecodingKey::from_jwk(jwk).ok().map(|k| (kid, k))
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::Router;
    use axum::routing::get;
    use jsonwebtoken::{EncodingKey, Header, encode};

    fn key() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[7u8; 32])
    }

    fn encoding_key() -> EncodingKey {
        use ed25519_dalek::pkcs8::EncodePrivateKey;
        EncodingKey::from_ed_der(key().to_pkcs8_der().unwrap().as_bytes())
    }

    fn public_x() -> String {
        use base64::Engine;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key().verifying_key().to_bytes())
    }

    fn jwks(kid: &str) -> String {
        serde_json::json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": kid, "alg": "EdDSA", "x": public_x()}]})
            .to_string()
    }

    fn grant(kid: &str, exp: i64) -> String {
        let mut h = Header::new(Algorithm::EdDSA);
        h.typ = Some(TYP.into());
        h.kid = Some(kid.into());
        let claims = serde_json::json!({"iss": "https://i.test", "aud": AUDIENCE, "jti": "j",
            "iat": exp - 300, "exp": exp, "phone_number": "+15550100", "pk": "p", "kind": "root"});
        encode(&h, &claims, &encoding_key()).unwrap()
    }

    async fn serve(body: String, hits: Arc<AtomicUsize>) -> String {
        let app = Router::new().route(
            "/jwks",
            get(move || {
                hits.fetch_add(1, Ordering::SeqCst);
                let body = body.clone();
                async move { body }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        format!("http://{addr}/jwks")
    }

    #[tokio::test]
    async fn test_fetches_jwks_by_url_and_rate_limits_unknown_kids() {
        let hits = Arc::new(AtomicUsize::new(0));
        let url = serve(jwks("k1"), hits.clone()).await;
        let v = GrantVerifier::new(JwksSource::Url(url), vec!["https://i.test".into()]);
        // jsonwebtoken also checks `exp` against the system clock, so it must be in the future.
        let exp = (crate::system_clock())() + 300;
        let g = v.verify(&grant("k1", exp), exp - 1).await.unwrap();
        assert_eq!((g.jti.as_str(), g.exp), ("j", exp));
        assert_eq!(format!("{g:?}"), "Grant(..)");
        assert_eq!(
            v.verify(&grant("k1", exp), exp).await.unwrap_err(),
            GrantError::Expired
        );
        assert_eq!(
            v.verify(&grant("k2", 1000), 1).await.unwrap_err(),
            GrantError::UnknownKey
        );
        assert_eq!(
            v.verify(&grant("k3", 1000), 1).await.unwrap_err(),
            GrantError::UnknownKey
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "unknown kids within 30 s do not refetch"
        );
    }

    #[tokio::test]
    async fn test_jwks_failures_and_wrong_issuer() {
        let v = GrantVerifier::new(JwksSource::Url("http://127.0.0.1:1/jwks".into()), vec![]);
        assert_eq!(
            v.verify(&grant("k1", 1000), 1).await.unwrap_err(),
            GrantError::Jwks
        );
        let v = GrantVerifier::new(JwksSource::Inline("{".into()), vec![]);
        assert_eq!(
            v.verify(&grant("k1", 1000), 1).await.unwrap_err(),
            GrantError::Jwks
        );
        let v = GrantVerifier::new(
            JwksSource::Inline(jwks("k1")),
            vec!["https://other.test".into()],
        );
        assert_eq!(
            v.verify(&grant("k1", 1000), 1).await.unwrap_err(),
            GrantError::Invalid
        );
        let mut h = Header::new(Algorithm::HS256);
        h.typ = Some(TYP.into());
        h.kid = Some("k1".into());
        let hs = encode(
            &h,
            &serde_json::json!({"exp": 9}),
            &EncodingKey::from_secret(b"s"),
        )
        .unwrap();
        assert_eq!(v.verify(&hs, 1).await.unwrap_err(), GrantError::Algorithm);
        let mut h = Header::new(Algorithm::EdDSA);
        h.typ = Some(TYP.into());
        let no_kid = encode(&h, &serde_json::json!({"exp": 9}), &encoding_key()).unwrap();
        assert_eq!(v.verify(&no_kid, 1).await.unwrap_err(), GrantError::Header);
    }

    /// A JWKS endpoint whose status and body the test changes as it goes.
    async fn serve_mut(
        state: Arc<std::sync::Mutex<(u16, String)>>,
        hits: Arc<AtomicUsize>,
    ) -> String {
        let app = Router::new().route(
            "/jwks",
            get(move || {
                hits.fetch_add(1, Ordering::SeqCst);
                let (status, body) = state.lock().unwrap().clone();
                async move { (axum::http::StatusCode::from_u16(status).unwrap(), body) }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        format!("http://{addr}/jwks")
    }

    fn timing(ttl: u64, max_stale: u64, min_refetch: u64) -> Timing {
        Timing {
            ttl: Duration::from_secs(ttl),
            max_stale: Duration::from_secs(max_stale),
            min_refetch: Duration::from_secs(min_refetch),
            fetch_timeout: Duration::from_millis(500),
        }
    }

    fn exp() -> i64 {
        (crate::system_clock())() + 300
    }

    #[tokio::test]
    async fn test_expired_cache_refreshes_and_drops_a_removed_key() {
        let state = Arc::new(std::sync::Mutex::new((200, jwks("k1"))));
        let hits = Arc::new(AtomicUsize::new(0));
        let url = serve_mut(state.clone(), hits.clone()).await;
        let v = GrantVerifier::with_timing(
            JwksSource::Url(url),
            vec!["https://i.test".into()],
            timing(0, 0, 0),
        );
        assert!(v.verify(&grant("k1", exp()), 0).await.is_ok());
        // trust-relay withdraws k1. A known kid still triggers a refresh once the set is stale.
        state.lock().unwrap().1 = jwks("k2");
        assert_eq!(
            v.verify(&grant("k1", exp()), 0).await.unwrap_err(),
            GrantError::UnknownKey
        );
        assert!(v.verify(&grant("k2", exp()), 0).await.is_ok());
        assert_eq!(hits.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn test_failed_refresh_is_throttled_and_stale_keys_are_bounded() {
        let state = Arc::new(std::sync::Mutex::new((500, String::new())));
        let hits = Arc::new(AtomicUsize::new(0));
        let url = serve_mut(state.clone(), hits.clone()).await;
        let v = GrantVerifier::new(JwksSource::Url(url.clone()), vec!["https://i.test".into()]);
        assert_eq!(
            v.verify(&grant("k1", exp()), 0).await.unwrap_err(),
            GrantError::Jwks
        );
        assert_eq!(
            v.verify(&grant("k1", exp()), 0).await.unwrap_err(),
            GrantError::UnknownKey
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "a failed fetch counts against the throttle"
        );

        // Through an outage a known key stays usable until max_stale, then grants fail closed.
        *state.lock().unwrap() = (200, jwks("k1"));
        let tolerant = GrantVerifier::with_timing(
            JwksSource::Url(url.clone()),
            vec!["https://i.test".into()],
            timing(0, 3600, 0),
        );
        let strict = GrantVerifier::with_timing(
            JwksSource::Url(url),
            vec!["https://i.test".into()],
            timing(0, 0, 0),
        );
        assert!(tolerant.verify(&grant("k1", exp()), 0).await.is_ok());
        assert!(strict.verify(&grant("k1", exp()), 0).await.is_ok());
        state.lock().unwrap().0 = 500;
        assert!(tolerant.verify(&grant("k1", exp()), 0).await.is_ok());
        assert_eq!(
            strict.verify(&grant("k1", exp()), 0).await.unwrap_err(),
            GrantError::Jwks
        );
    }

    #[tokio::test]
    async fn test_stalled_jwks_fetch_hits_its_deadline() {
        // Accepts connections and never answers.
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = l.accept().await {
                held.push(sock);
            }
        });
        let v = GrantVerifier::with_timing(
            JwksSource::Url(format!("http://{addr}/jwks")),
            vec!["https://i.test".into()],
            timing(3600, 3600, 0),
        );
        let started = Instant::now();
        assert_eq!(
            v.verify(&grant("k1", exp()), 0).await.unwrap_err(),
            GrantError::Jwks
        );
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
    }
}
