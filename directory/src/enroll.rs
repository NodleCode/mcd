//! `POST /v1/enroll`: appends one generation to a number's enrollment chain (architecture
//! section 3). A root (generation 0) and a re-root present trust-relay's enrollment grant; a
//! rotation is signed by the previous generation's `sk_enroll` and needs nothing else.

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use mcd_core::l1::Error as CoreError;
use mcd_core::l1::enroll::{self, Kind, Link, SUITE_ED25519};
use mcd_core::l1::key_table::validate_pubkey;
use mcd_core::l1::oprf::{self, validate_e164};
use serde::{Deserialize, Serialize};

use crate::AppState;
use crate::error::ApiError;
use crate::store::{Record, UserStore};

/// The Ed25519 base point: a valid key, used only so an absent number's rotation does the same
/// verification work as an enrolled one. Its result is ignored.
const DECOY_SIGNER: [u8; 32] = [
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
];

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnrollRequest {
    pub kind: String,
    pub phone_number: String,
    pub generation: u32,
    pub suite: u8,
    pub discovery_key: String,
    pub enroll_key: String,
    pub signature: String,
    #[serde(default)]
    pub grant: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub struct EnrollResponse {
    pub generation: u32,
}

fn decode<const N: usize>(s: &str) -> Result<[u8; N], ApiError> {
    B64.decode(s)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or(ApiError::InvalidRequest)
}

fn parse_kind(s: &str) -> Result<Kind, ApiError> {
    match s {
        "root" => Ok(Kind::Root),
        "reroot" => Ok(Kind::Reroot),
        "rotate" => Ok(Kind::Rotate),
        _ => Err(ApiError::InvalidRequest),
    }
}

pub async fn enroll<S: UserStore>(
    State(st): State<AppState<S>>,
    body: Bytes,
) -> Result<(StatusCode, Json<EnrollResponse>), ApiError> {
    let req: EnrollRequest = serde_json::from_slice(&body).map_err(|_| ApiError::InvalidRequest)?;
    let kind = parse_kind(&req.kind)?;
    validate_e164(&req.phone_number).map_err(|_| ApiError::InvalidRequest)?;
    if req.suite != SUITE_ED25519 {
        return Err(ApiError::UnsupportedSuite);
    }
    let discovery_key: [u8; 32] = decode(&req.discovery_key)?;
    let enroll_key: [u8; 32] = decode(&req.enroll_key)?;
    let signature: [u8; 64] = decode(&req.signature)?;
    // Checked before the grant is spent, so a malformed request does not burn it. `check_link`
    // repeats both checks.
    validate_pubkey(&discovery_key).map_err(|_| ApiError::InvalidKey)?;
    enroll::validate_enroll_key(&enroll_key).map_err(|_| ApiError::InvalidKey)?;

    let e164 = req.phone_number.as_str();

    match kind {
        Kind::Root | Kind::Reroot => {
            let token = req.grant.as_deref().ok_or(ApiError::GrantRequired)?;
            let now = (st.clock)();
            let grant = st.grants.verify(token, now).await?;
            // Spent on first presentation, whatever happens next: a grant is single-use.
            if !st
                .store
                .spend_grant(&grant.jti, grant.exp, now)
                .await
                .map_err(|_| ApiError::Unavailable)?
            {
                return Err(ApiError::GrantReplayed);
            }
            let pk = B64.encode(enroll::grant_commitment(
                req.suite,
                &discovery_key,
                &enroll_key,
            ));
            // `req.kind` is `root` or `reroot` here, so a `delete` grant never matches, and its
            // missing `pk` never equals a commitment either.
            if grant.kind != req.kind
                || grant.phone_number != e164
                || grant.pk.as_deref() != Some(pk.as_str())
            {
                return Err(ApiError::GrantMismatch);
            }
        }
        Kind::Rotate => {
            if req.grant.is_some() {
                return Err(ApiError::InvalidRequest);
            }
        }
    }

    // The message is rebuilt from what the service knows: the label from the claimed number, and
    // `prev` from the stored chain. A request naming another number yields another label and fails.
    let label = enroll::log_label(&st.log, e164).map_err(|_| ApiError::InvalidRequest)?;
    let current = st
        .store
        .current(&label)
        .await
        .map_err(|_| ApiError::Unavailable)?;
    let current_chain = current.as_ref();
    let link = Link {
        suite: req.suite,
        kind,
        generation: req.generation,
        prev: enroll::next_prev(&label, current_chain),
        discovery_key,
        enroll_key,
    };
    if kind == Kind::Rotate {
        // A rotation carries no grant, so nothing about the number's state is revealed until the
        // signature verifies. An absent number runs the same verification against a decoy key and
        // fails the same way, so the response and the work match an enrolled one.
        let signer = current_chain.map_or(DECOY_SIGNER, |c| c.link.enroll_key);
        let verified = enroll::verify(&signer, &enroll::message(&label, &link), &signature);
        if current_chain.is_none() || verified.is_err() {
            return Err(ApiError::BadSignature);
        }
    }
    // trust-relay cannot know whether a number already has a key, so `kind` is enforced here.
    enroll::check_link(&label, current_chain, &link, &signature).map_err(|e| match e {
        CoreError::KindMismatch => ApiError::KindMismatch,
        CoreError::WrongGeneration => ApiError::WrongGeneration,
        CoreError::InvalidPublicKey | CoreError::InvalidEnrollKey => ApiError::InvalidKey,
        CoreError::Unsupported(_) => ApiError::UnsupportedSuite,
        // `prev` is the service's own, so a mismatch can only come from the signature.
        _ => ApiError::BadSignature,
    })?;

    let record = Record {
        link,
        sig: signature,
    };
    // The number is used here for the last time: the store keeps its outputs, never the number
    // or the grant that carried it (docs/03 section 7.4).
    let outputs = st
        .ahead
        .iter()
        .map(|(epoch, server)| Ok((*epoch, oprf::evaluate(server, e164)?.0)))
        .collect::<Result<Vec<_>, CoreError>>()
        .map_err(|_| ApiError::InvalidRequest)?;
    if !st
        .store
        .append(&label, current_chain, record, outputs)
        .await
        .map_err(|_| ApiError::Unavailable)?
    {
        return Err(ApiError::Conflict);
    }
    tracing::info!(kind = req.kind.as_str(), "enrolled");
    Ok((
        StatusCode::CREATED,
        Json(EnrollResponse {
            generation: req.generation,
        }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeadRequest {
    pub grant: String,
}

#[derive(Serialize, Deserialize)]
pub struct HeadResponse {
    /// The generation a re-root must carry.
    pub generation: u32,
    /// The `prev` a re-root must sign: the hash of the number's current record.
    pub prev: String,
}

/// `POST /v1/enroll/head`: what a client that lost its state needs to sign a re-root, the next
/// generation and `prev`. Authorized by a re-root grant, which proves the caller verified the
/// number just now, and not spent here, so the same grant then enrolls. A device that still has
/// its state, or received it with the seed by direct transfer, does not need this.
pub async fn head<S: UserStore>(
    State(st): State<AppState<S>>,
    body: Bytes,
) -> Result<Json<HeadResponse>, ApiError> {
    let req: HeadRequest = serde_json::from_slice(&body).map_err(|_| ApiError::InvalidRequest)?;
    let grant = st.grants.verify(&req.grant, (st.clock)()).await?;
    if grant.kind != "reroot" {
        return Err(ApiError::GrantMismatch);
    }
    let e164 = grant.phone_number.as_str();
    validate_e164(e164).map_err(|_| ApiError::InvalidRequest)?;
    let label = enroll::log_label(&st.log, e164).map_err(|_| ApiError::InvalidRequest)?;
    let current = st
        .store
        .current(&label)
        .await
        .map_err(|_| ApiError::Unavailable)?
        .ok_or(ApiError::KindMismatch)?;
    let generation = current
        .link
        .generation
        .checked_add(1)
        .ok_or(ApiError::WrongGeneration)?;
    Ok(Json(HeadResponse {
        generation,
        prev: B64.encode(enroll::record_hash(&label, &current)),
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteRequest {
    pub grant: String,
}

/// `POST /v1/enroll/delete`: removes a number's enrollment, authorized by a trust-relay grant of
/// kind `delete` (docs/03 section 7.4). The answer is `204` whether or not the number had a
/// record, so it reveals nothing about the number's state. The next build leaves the user out.
pub async fn delete<S: UserStore>(
    State(st): State<AppState<S>>,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let req: DeleteRequest = serde_json::from_slice(&body).map_err(|_| ApiError::InvalidRequest)?;
    let now = (st.clock)();
    let grant = st.grants.verify(&req.grant, now).await?;
    // Spent on first presentation, whatever happens next, as for an enrollment.
    if !st
        .store
        .spend_grant(&grant.jti, grant.exp, now)
        .await
        .map_err(|_| ApiError::Unavailable)?
    {
        return Err(ApiError::GrantReplayed);
    }
    // An exact match on a one-entry allow-list: a `root` or `reroot` grant, which also carries a
    // `pk`, is never accepted for a deletion (TOKEN-SPEC section 11).
    if grant.kind != "delete" || grant.pk.is_some() {
        return Err(ApiError::GrantMismatch);
    }
    let e164 = grant.phone_number.as_str();
    validate_e164(e164).map_err(|_| ApiError::InvalidRequest)?;
    let label = enroll::log_label(&st.log, e164).map_err(|_| ApiError::InvalidRequest)?;
    st.store
        .delete(&label)
        .await
        .map_err(|_| ApiError::Unavailable)?;
    tracing::info!("enrollment deleted");
    Ok(StatusCode::NO_CONTENT)
}
