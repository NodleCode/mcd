//! Test harness: a trust-relay signing key and JWKS, token and grant minting, a mock trust-relay
//! quota API on localhost, and the directory router over a memory store.

#![allow(dead_code)] // Each test binary uses a different subset.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use ed25519_dalek::pkcs8::EncodePrivateKey;
use ed25519_dalek::{Signer, SigningKey};
use http_body_util::BodyExt;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use mcd_core::l1::enroll::{self, Kind, Link};
use mcd_directory::grant::{GrantVerifier, JwksSource};
use mcd_directory::quota::{IdToken, QuotaClient};
use mcd_directory::store::MemoryStore;
use mcd_directory::{AppState, Clock, MAX_BATCH};
use serde_json::{Value, json};
use tower::ServiceExt;
use trust_auth::{TokenVerifier, VerifierConfig};
use voprf::{Ristretto255, VoprfClient};

pub const ISSUER: &str = "https://trust-relay.test";
pub const KID: &str = "test-key";
pub const SEED: [u8; 32] = [9u8; 32];
pub const KEY_EPOCH: u32 = 4;
/// A fictional number (NANP 555-01xx), used to prove it never reaches a log.
pub const E164: &str = "+14155550123";

/// What the mock trust-relay does with a bearer.
#[derive(Clone, Debug)]
pub enum Caller {
    Remaining(u64),
    Refuse(u16, &'static str),
}

#[derive(Default)]
pub struct Relay {
    pub callers: HashMap<String, Caller>,
    /// `(bearer, amount)` per consume call, in order.
    pub consumed: Vec<(String, u64)>,
    /// Send `scope` and `remaining` in the 429 body, as trust-relay v2.3.0 and later do. Off by default:
    /// `v2.2.0`, which the environments run, sends neither.
    pub remaining_in_429: bool,
    /// `GET /v1/auth/quota` calls.
    pub status_calls: usize,
    /// `X-Serverless-Authorization` per consume call, in order.
    pub serverless_auth: Vec<Option<String>>,
    /// Seconds from now until the `exp` of each ID token the metadata endpoint issues.
    pub id_token_ttl: i64,
    /// The metadata endpoint answers 500.
    pub metadata_fails: bool,
    /// `audience` per metadata call, in order.
    pub id_token_audiences: Vec<String>,
}

pub type SharedRelay = Arc<Mutex<Relay>>;

pub struct Harness {
    pub app: Router,
    pub store: Arc<MemoryStore>,
    pub relay: SharedRelay,
    pub signer: SigningKey,
    pub now: Arc<Mutex<i64>>,
    /// The service clock at start. Real time, since jsonwebtoken also checks `exp` against it.
    pub t0: i64,
}

fn jwks(signer: &SigningKey) -> String {
    let x = B64.encode(signer.verifying_key().to_bytes());
    json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": KID, "use": "sig", "alg": "EdDSA", "x": x}]})
        .to_string()
}

fn sign(signer: &SigningKey, typ: &str, claims: &Value) -> String {
    let der = signer.to_pkcs8_der().expect("test key encodes");
    let mut header = Header::new(Algorithm::EdDSA);
    header.typ = Some(typ.into());
    header.kid = Some(KID.into());
    encode(&header, claims, &EncodingKey::from_ed_der(der.as_bytes())).expect("test token signs")
}

impl Harness {
    pub async fn new() -> Self {
        Self::build(false).await
    }

    /// The directory as deployed: every consume carries an ID token from the mock metadata
    /// server, which the mock relay also serves.
    pub async fn with_id_token() -> Self {
        Self::build(true).await
    }

    async fn build(id_token: bool) -> Self {
        let signer = SigningKey::from_bytes(&[42u8; 32]);
        let relay: SharedRelay = Arc::default();
        let relay_url = spawn_relay(relay.clone()).await;
        let store = Arc::new(MemoryStore::default());
        let t0 = (mcd_directory::system_clock())();
        let now = Arc::new(Mutex::new(t0));
        let clock_now = now.clone();
        let clock: Clock = Arc::new(move || *clock_now.lock().unwrap());
        let tokens = TokenVerifier::new(
            VerifierConfig::new(vec![ISSUER.to_string()], mcd_directory::AUDIENCE)
                .jwks_json(jwks(&signer)),
        )
        .unwrap();
        let state = AppState {
            tokens: Arc::new(tokens),
            grants: Arc::new(GrantVerifier::new(
                JwksSource::Inline(jwks(&signer)),
                vec![ISSUER.to_string()],
            )),
            quota: if id_token {
                QuotaClient::new(&relay_url, &relay_url)
                    .with_id_token(IdToken::from_metadata(&relay_url, &relay_url))
            } else {
                QuotaClient::new(&relay_url, &relay_url)
            },
            oprf: Arc::new(mcd_core::l1::oprf::epoch_server(&SEED, KEY_EPOCH).unwrap()),
            log: Arc::new(mcd_core::l1::oprf::log_server(&SEED).unwrap()),
            key_epoch: KEY_EPOCH,
            ahead: Arc::new(mcd_directory::ahead_servers(&SEED, KEY_EPOCH).unwrap()),
            max_batch: MAX_BATCH,
            store: store.clone(),
            clock,
        };
        Self {
            app: mcd_directory::router(state),
            store,
            relay,
            signer,
            now,
            t0,
        }
    }

    /// An access token for `aud` with `scope`. Real `exp`, since trust-auth reads the system clock.
    pub fn token(&self, aud: &str, scope: &str, ver: u32, sub: &str) -> String {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        sign(
            &self.signer,
            "at+jwt",
            &json!({"iss": ISSUER, "sub": sub, "aud": aud, "iat": now, "nbf": now,
                    "exp": now + 3600, "jti": format!("jti-{sub}"), "scope": scope, "ver": ver}),
        )
    }

    /// A phone-gated L1 token whose quota the mock relay holds at `caller`.
    pub fn caller(&self, name: &str, caller: Caller) -> String {
        let t = self.token(mcd_directory::AUDIENCE, "mcd:oprf ai:invoke", 2, name);
        self.relay.lock().unwrap().callers.insert(t.clone(), caller);
        t
    }

    /// A grant for `keys`, its `pk` the commitment to both public keys.
    pub fn grant(&self, jti: &str, phone: &str, keys: &Keys, kind: &str) -> String {
        self.grant_with(
            jti,
            phone,
            &keys.commitment(),
            kind,
            "mcd-enroll+jwt",
            self.t0 + 300,
        )
    }

    pub fn grant_with(
        &self,
        jti: &str,
        phone: &str,
        pk: &str,
        kind: &str,
        typ: &str,
        exp: i64,
    ) -> String {
        sign(
            &self.signer,
            typ,
            &json!({"iss": ISSUER, "aud": "mcd-enroll", "jti": jti, "iat": exp - 300, "exp": exp,
                    "phone_number": phone, "pk": pk, "kind": kind}),
        )
    }

    /// A `delete` grant: no `pk`, as trust-relay issues it.
    pub fn delete_grant(&self, jti: &str, phone: &str) -> String {
        self.delete_grant_with(jti, phone, None)
    }

    /// A `delete` grant with `extra` merged into its claims, to test what the service refuses.
    pub fn delete_grant_with(
        &self,
        jti: &str,
        phone: &str,
        extra: Option<(&str, Value)>,
    ) -> String {
        let exp = self.t0 + 300;
        let mut claims = json!({"iss": ISSUER, "aud": "mcd-enroll", "jti": jti, "iat": exp - 300,
                                "exp": exp, "phone_number": phone, "kind": "delete"});
        if let Some((k, v)) = extra {
            claims[k] = v;
        }
        sign(&self.signer, "mcd-enroll+jwt", &claims)
    }

    pub async fn post(
        &self,
        path: &str,
        bearer: Option<&str>,
        body: Value,
    ) -> (StatusCode, Value, HeaderMap) {
        let mut req = Request::post(path).header("content-type", "application/json");
        if let Some(b) = bearer {
            req = req.header("authorization", format!("Bearer {b}"));
        }
        let resp = self
            .app
            .clone()
            .oneshot(req.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let v = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, v, headers)
    }

    pub fn consumed(&self) -> Vec<u64> {
        self.relay
            .lock()
            .unwrap()
            .consumed
            .iter()
            .map(|(_, a)| *a)
            .collect()
    }
}

async fn spawn_relay(relay: SharedRelay) -> String {
    async fn consume(
        State(r): State<SharedRelay>,
        headers: HeaderMap,
        Json(body): Json<Value>,
    ) -> impl IntoResponse {
        let bearer = bearer(&headers);
        let amount = body["amount"].as_u64().unwrap_or(1);
        assert_eq!(body["scope"], "mcd:oprf");
        let mut g = r.lock().unwrap();
        g.consumed.push((bearer.clone(), amount));
        let remaining_in_429 = g.remaining_in_429;
        let serverless = headers
            .get("x-serverless-authorization")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        g.serverless_auth.push(serverless);
        match g.callers.get_mut(&bearer) {
            Some(Caller::Remaining(left)) if *left >= amount => {
                *left -= amount;
                (
                    StatusCode::OK,
                    Json(json!({"scope": "mcd:oprf", "remaining": *left, "limit": 500})),
                )
            }
            Some(Caller::Remaining(left)) => {
                let mut body = json!({"error": "quota_exceeded", "error_description": "quota exhausted for scope"});
                if remaining_in_429 {
                    body["scope"] = json!("mcd:oprf");
                    body["remaining"] = json!(*left);
                    body["limit"] = json!(500);
                    body["reset_at"] = json!(1_800_000_000);
                }
                (StatusCode::TOO_MANY_REQUESTS, Json(body))
            }
            Some(Caller::Refuse(status, code)) => (
                StatusCode::from_u16(*status).unwrap(),
                Json(json!({"error": code, "error_description": "refused"})),
            ),
            None => (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "invalid_token"})),
            ),
        }
    }
    async fn status(State(r): State<SharedRelay>, headers: HeaderMap) -> impl IntoResponse {
        let mut g = r.lock().unwrap();
        g.status_calls += 1;
        match g.callers.get(&bearer(&headers)) {
            Some(Caller::Remaining(left)) => (
                StatusCode::OK,
                Json(json!({"scopes": [
                    {"scope": "ai:invoke", "remaining": 7, "limit": 10},
                    {"scope": "mcd:oprf", "remaining": left, "limit": 10}]})),
            ),
            _ => (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "invalid_token"})),
            ),
        }
    }
    async fn identity(
        State(r): State<SharedRelay>,
        headers: HeaderMap,
        Query(q): Query<HashMap<String, String>>,
    ) -> impl IntoResponse {
        assert_eq!(headers.get("metadata-flavor").unwrap(), "Google");
        let mut g = r.lock().unwrap();
        g.id_token_audiences.push(q["audience"].clone());
        if g.metadata_fails {
            return (StatusCode::INTERNAL_SERVER_ERROR, String::new());
        }
        let n = g.id_token_audiences.len();
        let exp = (mcd_directory::system_clock())() + g.id_token_ttl;
        let payload = B64.encode(json!({"aud": q["audience"], "exp": exp}).to_string());
        (StatusCode::OK, format!("e30.{payload}.sig{n}"))
    }
    fn bearer(h: &HeaderMap) -> String {
        h.get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or_default()
            .to_string()
    }
    let app = Router::new()
        .route("/v1/auth/quota/consume", post(consume))
        .route("/v1/auth/quota", get(status))
        .route(
            "/computeMetadata/v1/instance/service-accounts/default/identity",
            get(identity),
        )
        .with_state(relay);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

/// Blinds `numbers` as a client would. Returns the client states and the request elements.
pub fn blind(numbers: &[&str]) -> (Vec<VoprfClient<Ristretto255>>, Vec<String>) {
    let mut rng = rand_core::OsRng;
    numbers
        .iter()
        .map(|n| {
            let input = mcd_core::l1::oprf::oprf_input(n).unwrap();
            let b = VoprfClient::<Ristretto255>::blind(&input, &mut rng).unwrap();
            (b.state, B64.encode(b.message.serialize()))
        })
        .unzip()
}

/// A user's discovery and enrollment keys for one generation.
pub struct Keys {
    pub discovery: [u8; 32],
    pub enroll: SigningKey,
}

impl Keys {
    pub fn new(seed: u8) -> Self {
        let x = curve25519_scalar(seed);
        Self {
            discovery: mcd_core::l2::derive::PrivateKey::from_bytes(x)
                .unwrap()
                .public_key(),
            enroll: SigningKey::from_bytes(&[seed.wrapping_add(100); 32]),
        }
    }

    pub fn enroll_pub(&self) -> [u8; 32] {
        self.enroll.verifying_key().to_bytes()
    }

    /// The grant `pk` a client sends for these keys.
    pub fn commitment(&self) -> String {
        B64.encode(enroll::grant_commitment(
            1,
            &self.discovery,
            &self.enroll_pub(),
        ))
    }
}

fn curve25519_scalar(seed: u8) -> [u8; 32] {
    let mut x = [seed; 32];
    x[31] &= 0x0f; // keep it below the group order, so it is a canonical scalar
    x
}

/// The `k_log` label for `phone`, as a client gets it from one `key: "log"` evaluation.
pub fn label(phone: &str) -> [u8; 32] {
    enroll::log_label(&mcd_core::l1::oprf::log_server(&SEED).unwrap(), phone).unwrap()
}

impl Harness {
    /// The chain the store holds for `phone`, under its label.
    pub fn history(&self, phone: &str) -> Vec<mcd_directory::store::Record> {
        self.store.history(&label(phone))
    }

    /// An enrollment request body for `keys` at `generation`, signed by `signer`, extending the
    /// number's current chain as the service holds it.
    pub fn enroll_body(
        &self,
        kind: &str,
        phone: &str,
        generation: u32,
        keys: &Keys,
        signer: &SigningKey,
        grant: Option<String>,
    ) -> Value {
        let history = self.history(phone);
        let prev = enroll::next_prev(&label(phone), history.last());
        self.enroll_body_with_prev(kind, phone, generation, keys, signer, grant, prev)
    }

    #[allow(clippy::too_many_arguments)] // mirrors the signed fields one to one
    pub fn enroll_body_with_prev(
        &self,
        kind: &str,
        phone: &str,
        generation: u32,
        keys: &Keys,
        signer: &SigningKey,
        grant: Option<String>,
        prev: [u8; 32],
    ) -> Value {
        let k = match kind {
            "root" => Kind::Root,
            "reroot" => Kind::Reroot,
            _ => Kind::Rotate,
        };
        let link = Link {
            suite: 1,
            kind: k,
            generation,
            prev,
            discovery_key: keys.discovery,
            enroll_key: keys.enroll_pub(),
        };
        let msg = enroll::message(&label(phone), &link);
        let sig = signer.sign(&msg).to_bytes();
        let mut body = json!({
            "kind": kind, "phoneNumber": phone, "generation": generation, "suite": 1,
            "discoveryKey": B64.encode(keys.discovery), "enrollKey": B64.encode(keys.enroll_pub()),
            "signature": B64.encode(sig),
        });
        if let Some(g) = grant {
            body["grant"] = json!(g);
        }
        body
    }
}
