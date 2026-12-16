//! `POST /v1/evaluate`: a batch of blinded elements in, the evaluated elements and one batched
//! DLEQ proof out (RFC 9497 VOPRF over ristretto255-SHA512), charged one quota unit per element
//! before any evaluation (architecture section 8.1).

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde::{Deserialize, Serialize};
use trust_auth::axum_ext::bearer_token;
use voprf::BlindedElement;

use crate::AppState;
use crate::error::ApiError;
use crate::quota::{Consumed, SCOPE};
use crate::store::UserStore;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvaluateRequest {
    pub blinded_elements: Vec<String>,
    /// Which key evaluates: `epoch` (default) for address-book lookups, `log` for the client's
    /// own enrollment label (docs/03 section 7). Both are charged alike, since a `k_log` oracle
    /// tests membership in the log just as `k_epoch` tests it in the artifacts.
    #[serde(default)]
    pub key: Key,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Key {
    #[default]
    Epoch,
    Log,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvaluateResponse {
    /// The key used. The client verifies the proof against that key's public half from the signed
    /// manifest (`oprf_public_key` for `epoch`, `log_public_key` for `log`), never one the service
    /// hands it.
    pub key: Key,
    /// The `k_epoch` in use, which selects the manifest when `key` is `epoch`.
    pub key_epoch: u32,
    pub evaluated_elements: Vec<String>,
    pub proof: String,
    /// Units left today after this batch.
    pub remaining: u64,
}

pub async fn evaluate<S: UserStore>(
    State(st): State<AppState<S>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<EvaluateResponse>, ApiError> {
    // Authorization comes first, so an unauthenticated caller learns nothing about the body.
    let bearer = bearer_token(&headers)?;
    st.tokens.verify_scope(&bearer, SCOPE).await?;

    let req: EvaluateRequest =
        serde_json::from_slice(&body).map_err(|_| ApiError::InvalidRequest)?;
    let n = req.blinded_elements.len();
    if n == 0 {
        // trust-relay would turn `amount: 0` into 1.
        return Err(ApiError::EmptyBatch);
    }
    if n > st.max_batch {
        return Err(ApiError::BatchTooLarge { max: st.max_batch });
    }

    // The whole batch is charged, invalid elements included, before anything is evaluated.
    let remaining = match st
        .quota
        .consume(&bearer, n as u64)
        .await
        .map_err(|_| ApiError::Unavailable)?
    {
        Consumed::Ok { remaining } => remaining,
        Consumed::Exceeded { remaining } => return Err(ApiError::QuotaExceeded { remaining }),
        Consumed::Refused { status, error } => return Err(ApiError::Upstream { status, error }),
    };

    let elements = req
        .blinded_elements
        .iter()
        .map(|s| {
            let bytes = B64.decode(s).map_err(|_| ApiError::InvalidElement)?;
            BlindedElement::deserialize(&bytes).map_err(|_| ApiError::InvalidElement)
        })
        .collect::<Result<Vec<_>, _>>()?;

    let oprf = match req.key {
        Key::Epoch => st.oprf.clone(),
        Key::Log => st.log.clone(),
    };
    let result = tokio::task::spawn_blocking(move || {
        oprf.batch_blind_evaluate(&mut rand_core::OsRng, &elements)
    })
    .await
    .map_err(|_| ApiError::Unavailable)?
    .map_err(|_| ApiError::InvalidElement)?;

    tracing::info!(elements = n, "evaluated batch");
    Ok(Json(EvaluateResponse {
        key: req.key,
        key_epoch: st.key_epoch,
        evaluated_elements: result
            .messages
            .iter()
            .map(|m| B64.encode(m.serialize()))
            .collect(),
        proof: B64.encode(result.proof.serialize()),
        remaining,
    }))
}
