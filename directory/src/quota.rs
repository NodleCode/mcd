//! trust-relay's quota API (TOKEN-SPEC section 5). The caller's bearer is forwarded unchanged:
//! trust-relay authenticates the user token, not this service.

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde::Deserialize;

/// The L1 scope (architecture section 8.1).
pub const SCOPE: &str = "mcd:oprf";

/// What a consume call decided. `Refused` carries trust-relay's status and `error` code so a
/// `403 phone_unverified`, `phone_blocked` or `wallet_blocked` reaches the client as sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Consumed {
    Ok { remaining: u64 },
    Exceeded { remaining: Option<u64> },
    Refused { status: u16, error: String },
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("trust-relay quota call failed")]
pub struct QuotaError;

#[derive(Clone)]
pub struct QuotaClient {
    http: reqwest::Client,
    consume_url: String,
    status_url: String,
    id_token: Option<Arc<IdToken>>,
}

/// A Google-signed ID token for trust-relay-internal, which enforces Cloud Run IAM
/// (`roles/run.invoker`). It goes in `X-Serverless-Authorization`, so the user's `Authorization`
/// still reaches trust-relay. Fetched from the metadata server and cached until shortly before
/// its `exp`. Never logged.
pub struct IdToken {
    http: reqwest::Client,
    url: String,
    audience: String,
    state: tokio::sync::Mutex<TokenState>,
}

#[derive(Default)]
struct TokenState {
    /// The token and its `exp`.
    cached: Option<(String, i64)>,
    /// When the last fetch failed, so a metadata outage fails requests at once instead of
    /// queueing a fetch per request.
    failed_at: Option<std::time::Instant>,
}

/// Seconds before `exp` at which a cached ID token is replaced. Google issues them for an hour.
const ID_TOKEN_MARGIN: i64 = 300;
/// While a refresh keeps failing, a cached token is still sent until this close to its `exp`.
const ID_TOKEN_MIN_LEFT: i64 = 30;
/// The bound on getting a token, waiting for the lock included.
const ID_TOKEN_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);
/// After a failed fetch, no new fetch starts for this long.
const ID_TOKEN_RETRY_AFTER: std::time::Duration = std::time::Duration::from_secs(5);

impl IdToken {
    /// A token for `audience` from the metadata server at `metadata_base`
    /// (`http://metadata.google.internal` on Cloud Run).
    pub fn from_metadata(metadata_base: &str, audience: &str) -> Self {
        Self {
            http: crate::http_client(ID_TOKEN_DEADLINE),
            url: format!(
                "{}/computeMetadata/v1/instance/service-accounts/default/identity",
                metadata_base.trim_end_matches('/')
            ),
            audience: audience.trim_end_matches('/').to_owned(),
            state: tokio::sync::Mutex::new(TokenState::default()),
        }
    }

    /// The cached token, or a fresh one, within [`ID_TOKEN_DEADLINE`] from the call. Holding the
    /// lock across the fetch makes concurrent requests share one refresh.
    async fn get(&self) -> Result<String, QuotaError> {
        tokio::time::timeout(ID_TOKEN_DEADLINE, self.get_locked())
            .await
            .map_err(|_| QuotaError)?
    }

    async fn get_locked(&self) -> Result<String, QuotaError> {
        let now = (crate::system_clock())();
        let mut st = self.state.lock().await;
        let usable = st
            .cached
            .as_ref()
            .filter(|(_, exp)| now < exp - ID_TOKEN_MIN_LEFT)
            .map(|(t, _)| t.clone());
        if let Some((token, exp)) = &st.cached {
            if now < exp - ID_TOKEN_MARGIN {
                return Ok(token.clone());
            }
        }
        if st
            .failed_at
            .is_some_and(|t| t.elapsed() < ID_TOKEN_RETRY_AFTER)
        {
            return usable.ok_or(QuotaError);
        }
        match self.fetch().await {
            Ok((token, exp)) => {
                st.cached = Some((token.clone(), exp));
                st.failed_at = None;
                Ok(token)
            }
            Err(e) => {
                st.failed_at = Some(std::time::Instant::now());
                usable.ok_or(e)
            }
        }
    }

    async fn fetch(&self) -> Result<(String, i64), QuotaError> {
        let token = self
            .http
            .get(&self.url)
            .query(&[("audience", self.audience.as_str())])
            .header("Metadata-Flavor", "Google")
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|_| QuotaError)?
            .text()
            .await
            .map_err(|_| QuotaError)?;
        let token = token.trim().to_owned();
        let exp = jwt_exp(&token).ok_or(QuotaError)?;
        Ok((token, exp))
    }
}

/// The `exp` claim of a JWT, read without verifying it: the metadata server is the issuer we
/// trust, and only the expiry matters here.
fn jwt_exp(token: &str) -> Option<i64> {
    #[derive(Deserialize)]
    struct Claims {
        exp: i64,
    }
    let payload = token.split('.').nth(1)?;
    serde_json::from_slice::<Claims>(&B64.decode(payload).ok()?)
        .ok()
        .map(|c| c.exp)
}

#[derive(Deserialize)]
struct Status {
    scope: String,
    remaining: u64,
}

#[derive(Deserialize)]
struct StatusList {
    scopes: Vec<Status>,
}

#[derive(Deserialize)]
struct ErrorBody {
    error: String,
}

/// A `429 quota_exceeded` body. trust-relay v2.3.0 and later send `scope` and `remaining`. A trust-relay
/// older than that (`v2.2.0`, which staging and production run today) sends neither.
#[derive(Deserialize)]
struct ExceededBody {
    scope: Option<String>,
    remaining: Option<u64>,
}

impl QuotaClient {
    /// `internal_base` serves `POST /v1/auth/quota/consume`. `public_base` serves
    /// `GET /v1/auth/quota`, which trust-relay exposes on its public deploy only.
    pub fn new(internal_base: &str, public_base: &str) -> Self {
        Self {
            // A stalled trust-relay ends in 503, never a request left pending.
            http: crate::http_client(std::time::Duration::from_secs(5)),
            consume_url: format!(
                "{}/v1/auth/quota/consume",
                internal_base.trim_end_matches('/')
            ),
            status_url: format!("{}/v1/auth/quota", public_base.trim_end_matches('/')),
            id_token: None,
        }
    }

    /// Sends `id_token` in `X-Serverless-Authorization` on every consume.
    pub fn with_id_token(mut self, id_token: IdToken) -> Self {
        self.id_token = Some(Arc::new(id_token));
        self
    }

    /// Charges `amount` units of `mcd:oprf`, all or nothing.
    pub async fn consume(&self, bearer: &str, amount: u64) -> Result<Consumed, QuotaError> {
        let mut req = self
            .http
            .post(&self.consume_url)
            .bearer_auth(bearer)
            .json(&serde_json::json!({ "scope": SCOPE, "amount": amount }));
        // Without the ID token Google's front end refuses the call, so a failed fetch is a 503,
        // never an unauthenticated attempt.
        if let Some(id) = &self.id_token {
            req = req.header(
                "X-Serverless-Authorization",
                format!("Bearer {}", id.get().await?),
            );
        }
        let resp = req.send().await.map_err(|_| QuotaError)?;
        let status = resp.status().as_u16();
        match status {
            200 => {
                let s: Status = resp.json().await.map_err(|_| QuotaError)?;
                Ok(Consumed::Ok {
                    remaining: s.remaining,
                })
            }
            429 => {
                let body = resp.json::<ExceededBody>().await.ok();
                let reported = body
                    .filter(|b| b.scope.as_deref().is_none_or(|s| s == SCOPE))
                    .and_then(|b| b.remaining);
                // An older trust-relay reports no count, so ask for it. A failure there still
                // leaves the request refused; the client just learns less.
                let remaining = match reported {
                    Some(r) => Some(r),
                    None => self.remaining(bearer).await.ok(),
                };
                Ok(Consumed::Exceeded { remaining })
            }
            401 | 403 => {
                let error = resp
                    .json::<ErrorBody>()
                    .await
                    .map(|b| b.error)
                    .unwrap_or_else(|_| "forbidden".into());
                Ok(Consumed::Refused { status, error })
            }
            _ => Err(QuotaError),
        }
    }

    async fn remaining(&self, bearer: &str) -> Result<u64, QuotaError> {
        let list: StatusList = self
            .http
            .get(&self.status_url)
            .bearer_auth(bearer)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|_| QuotaError)?
            .json()
            .await
            .map_err(|_| QuotaError)?;
        list.scopes
            .into_iter()
            .find(|s| s.scope == SCOPE)
            .map(|s| s.remaining)
            .ok_or(QuotaError)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_jwt_exp_reads_the_claim_and_rejects_garbage() {
        let payload = B64.encode(br#"{"exp":1800000000,"aud":"x"}"#);
        assert_eq!(jwt_exp(&format!("h.{payload}.s")), Some(1_800_000_000));
        assert_eq!(jwt_exp("no-dots"), None);
        assert_eq!(jwt_exp("h.!!!.s"), None);
        assert_eq!(jwt_exp(&format!("h.{}.s", B64.encode(b"{}"))), None);
    }
}
