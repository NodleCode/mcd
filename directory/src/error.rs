//! Route errors and their HTTP shapes. Bodies follow trust-relay's `{"error": code}` convention
//! and never echo a request value.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;
use trust_auth::AuthError;

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error(transparent)]
    Auth(#[from] AuthError),
    #[error("malformed request")]
    InvalidRequest,
    #[error("empty batch")]
    EmptyBatch,
    #[error("batch over {max} elements")]
    BatchTooLarge { max: usize },
    #[error("invalid blinded element")]
    InvalidElement,
    #[error("quota exceeded")]
    QuotaExceeded { remaining: Option<u64> },
    /// A trust-relay refusal passed through: `phone_unverified`, `phone_blocked`,
    /// `wallet_blocked`, `invalid_token`.
    #[error("refused by trust-relay: {error}")]
    Upstream { status: u16, error: String },
    #[error("dependency unavailable")]
    Unavailable,
    #[error("unsupported signature suite")]
    UnsupportedSuite,
    #[error("invalid public key")]
    InvalidKey,
    #[error("invalid enrollment grant: {0}")]
    InvalidGrant(#[from] crate::grant::GrantError),
    #[error("enrollment grant required")]
    GrantRequired,
    #[error("enrollment grant already spent")]
    GrantReplayed,
    #[error("enrollment grant does not match the request")]
    GrantMismatch,
    #[error("kind does not match the number's enrollment state")]
    KindMismatch,
    #[error("generation is not the next one")]
    WrongGeneration,
    #[error("enrollment signature does not verify")]
    BadSignature,
    #[error("concurrent enrollment won")]
    Conflict,
}

impl ApiError {
    fn status_and_code(&self) -> (StatusCode, &str) {
        use ApiError::*;
        match self {
            Auth(e) => (
                StatusCode::from_u16(e.status_code()).unwrap_or(StatusCode::UNAUTHORIZED),
                e.error_code(),
            ),
            InvalidRequest => (StatusCode::BAD_REQUEST, "invalid_request"),
            EmptyBatch => (StatusCode::BAD_REQUEST, "empty_batch"),
            BatchTooLarge { .. } => (StatusCode::BAD_REQUEST, "batch_too_large"),
            InvalidElement => (StatusCode::BAD_REQUEST, "invalid_element"),
            QuotaExceeded { .. } => (StatusCode::TOO_MANY_REQUESTS, "quota_exceeded"),
            Upstream { status, error } => (
                StatusCode::from_u16(*status).unwrap_or(StatusCode::FORBIDDEN),
                error.as_str(),
            ),
            Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
            UnsupportedSuite => (StatusCode::BAD_REQUEST, "unsupported_suite"),
            InvalidKey => (StatusCode::BAD_REQUEST, "invalid_key"),
            InvalidGrant(_) | GrantRequired => (StatusCode::UNAUTHORIZED, "invalid_grant"),
            GrantReplayed => (StatusCode::CONFLICT, "grant_replayed"),
            GrantMismatch => (StatusCode::FORBIDDEN, "grant_mismatch"),
            KindMismatch => (StatusCode::CONFLICT, "kind_mismatch"),
            WrongGeneration => (StatusCode::CONFLICT, "wrong_generation"),
            BadSignature => (StatusCode::FORBIDDEN, "bad_signature"),
            Conflict => (StatusCode::CONFLICT, "conflict"),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code) = self.status_and_code();
        tracing::info!(status = status.as_u16(), error = code, "request refused");
        if let ApiError::Auth(e) = self {
            // trust-auth's own shape, with `WWW-Authenticate` on a 401.
            return e.into_response();
        }
        let mut body = json!({ "error": code });
        match &self {
            ApiError::BatchTooLarge { max } => body["max"] = json!(max),
            ApiError::QuotaExceeded { remaining: Some(r) } => body["remaining"] = json!(r),
            _ => {}
        }
        (status, Json(body)).into_response()
    }
}
