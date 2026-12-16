//! Route tests for the directory's HTTP surface.

mod common;

use axum::http::StatusCode;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use common::*;
use mcd_core::l1::enroll::{self, Kind};
use serde_json::json;
use voprf::{EvaluationElement, Proof, Ristretto255, VoprfClient};

const EVAL: &str = "/v1/evaluate";
const ENROLL: &str = "/v1/enroll";

// ---- evaluation: authorization ----

#[tokio::test]
async fn test_missing_token_is_401_and_charges_nothing() {
    let h = Harness::new().await;
    let (_, els) = blind(&[E164]);
    let (status, body, headers) = h.post(EVAL, None, json!({"blindedElements": els})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_token");
    assert!(headers.contains_key("www-authenticate"));
    assert!(h.consumed().is_empty());
}

#[tokio::test]
async fn test_nodle_backend_token_carrying_mcd_oprf_is_refused() {
    let h = Harness::new().await;
    // trust-relay grants one scope list to every token, so a wallet token has mcd:oprf too.
    let t = h.token(
        "nodle-backend",
        "ai:invoke mcd:oprf",
        1,
        "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266",
    );
    let (_, els) = blind(&[E164]);
    let (status, body, _) = h
        .post(EVAL, Some(&t), json!({"blindedElements": els}))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_token");
    assert!(h.consumed().is_empty());
}

#[tokio::test]
async fn test_other_pairwise_audience_is_refused() {
    let h = Harness::new().await;
    let t = h.token("some-other-rs", "mcd:oprf", 2, "1:abc");
    let (_, els) = blind(&[E164]);
    let (status, _, _) = h
        .post(EVAL, Some(&t), json!({"blindedElements": els}))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(h.consumed().is_empty());
}

#[tokio::test]
async fn test_missing_scope_is_403() {
    let h = Harness::new().await;
    let t = h.token(mcd_directory::AUDIENCE, "ai:invoke", 2, "1:abc");
    let (_, els) = blind(&[E164]);
    let (status, body, _) = h
        .post(EVAL, Some(&t), json!({"blindedElements": els}))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "insufficient_scope");
}

#[tokio::test]
async fn test_forged_token_is_401() {
    let h = Harness::new().await;
    let t = h.caller("1:a", Caller::Remaining(10));
    let forged = format!("{}x", &t[..t.len() - 1]);
    let (_, els) = blind(&[E164]);
    let (status, _, _) = h
        .post(EVAL, Some(&forged), json!({"blindedElements": els}))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

// ---- evaluation: batch shape and quota ----

#[tokio::test]
async fn test_empty_batch_is_400_and_charges_nothing() {
    let h = Harness::new().await;
    let t = h.caller("1:a", Caller::Remaining(10));
    let (status, body, _) = h.post(EVAL, Some(&t), json!({"blindedElements": []})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "empty_batch");
    assert!(h.consumed().is_empty());
}

#[tokio::test]
async fn test_batch_over_cap_is_400_and_charges_nothing() {
    let h = Harness::new().await;
    let t = h.caller("1:a", Caller::Remaining(10_000));
    let (_, one) = blind(&[E164]);
    let els = vec![one[0].clone(); mcd_directory::MAX_BATCH + 1];
    let (status, body, _) = h
        .post(EVAL, Some(&t), json!({"blindedElements": els}))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "batch_too_large");
    assert_eq!(body["max"], mcd_directory::MAX_BATCH);
    assert!(h.consumed().is_empty());
}

#[tokio::test]
async fn test_malformed_body_is_400() {
    let h = Harness::new().await;
    let t = h.caller("1:a", Caller::Remaining(10));
    let (status, body, _) = h.post(EVAL, Some(&t), json!({"elements": ["x"]})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_request");
}

#[tokio::test]
async fn test_evaluation_verifies_and_matches_server_side_prf() {
    let h = Harness::new().await;
    let t = h.caller("1:a", Caller::Remaining(10));
    let numbers = [E164, "+447700900123", "+33612345678"];
    let (clients, els) = blind(&numbers);
    let (status, body, _) = h
        .post(EVAL, Some(&t), json!({"blindedElements": els}))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["keyEpoch"], KEY_EPOCH);
    assert_eq!(body["remaining"], 7);
    assert_eq!(h.consumed(), vec![3]);

    let server = mcd_core::l1::oprf::epoch_server(&SEED, KEY_EPOCH).unwrap();
    let messages: Vec<EvaluationElement<Ristretto255>> = body["evaluatedElements"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| EvaluationElement::deserialize(&B64.decode(e.as_str().unwrap()).unwrap()).unwrap())
        .collect();
    let proof = Proof::deserialize(&B64.decode(body["proof"].as_str().unwrap()).unwrap()).unwrap();
    let inputs: Vec<Vec<u8>> = numbers
        .iter()
        .map(|n| mcd_core::l1::oprf::oprf_input(n).unwrap())
        .collect();
    let outputs: Vec<_> = VoprfClient::batch_finalize(
        &inputs,
        &clients,
        &messages,
        &proof,
        server.get_public_key(),
    )
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap();
    for (n, out) in numbers.iter().zip(outputs) {
        assert_eq!(
            &out[..],
            &mcd_core::l1::oprf::evaluate(&server, n).unwrap().0
        );
    }
}

#[tokio::test]
async fn test_full_batch_is_charged_before_evaluation_invalid_elements_included() {
    let h = Harness::new().await;
    let t = h.caller("1:a", Caller::Remaining(10));
    let (_, mut els) = blind(&[E164, "+447700900123"]);
    els.push(B64.encode([0u8; 32])); // the identity, which deserialization rejects
    els.push("not base64!".into());
    let (status, body, _) = h
        .post(EVAL, Some(&t), json!({"blindedElements": els}))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_element");
    assert_eq!(
        h.consumed(),
        vec![4],
        "charged for all four, before any element was parsed"
    );
}

#[tokio::test]
async fn test_exhausted_quota_reads_remaining_from_the_429_body() {
    let h = Harness::new().await;
    h.relay.lock().unwrap().remaining_in_429 = true;
    let t = h.caller("1:a", Caller::Remaining(2));
    let (_, els) = blind(&[E164, "+447700900123", "+33612345678"]);
    let (status, body, _) = h
        .post(EVAL, Some(&t), json!({"blindedElements": els}))
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["remaining"], 2);
    // trust-relay's v2.3.0 body carries the count, so the public quota endpoint is not asked.
    assert_eq!(h.relay.lock().unwrap().status_calls, 0);
}

/// trust-relay `v2.2.0`'s 429 has no count, so the directory asks `GET /v1/auth/quota`.
#[tokio::test]
async fn test_exhausted_quota_is_429_with_remaining() {
    let h = Harness::new().await;
    let t = h.caller("1:a", Caller::Remaining(2));
    let (_, els) = blind(&[E164, "+447700900123", "+33612345678"]);
    let (status, body, _) = h
        .post(EVAL, Some(&t), json!({"blindedElements": els}))
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["error"], "quota_exceeded");
    assert_eq!(body["remaining"], 2);
    assert_eq!(h.relay.lock().unwrap().status_calls, 1);
    // All or nothing: a chunk that fits still goes through.
    let (status, body, _) = h
        .post(EVAL, Some(&t), json!({"blindedElements": &els[..2]}))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["remaining"], 0);
    assert_eq!(h.consumed(), vec![3, 2]);
}

#[tokio::test]
async fn test_trust_relay_refusals_pass_through() {
    for (status, code) in [
        (403, "phone_unverified"),
        (403, "phone_blocked"),
        (403, "wallet_blocked"),
        (401, "invalid_token"),
    ] {
        let h = Harness::new().await;
        let t = h.caller("1:a", Caller::Refuse(status, code));
        let (_, els) = blind(&[E164]);
        let (got, body, _) = h
            .post(EVAL, Some(&t), json!({"blindedElements": els}))
            .await;
        assert_eq!(got.as_u16(), status, "{code}");
        assert_eq!(body["error"], code);
    }
}

#[tokio::test]
async fn test_quota_service_failure_is_503() {
    let h = Harness::new().await;
    let t = h.caller("1:a", Caller::Refuse(500, "internal"));
    let (_, els) = blind(&[E164]);
    let (status, body, _) = h
        .post(EVAL, Some(&t), json!({"blindedElements": els}))
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"], "unavailable");
}

// ---- enrollment ----

async fn root(h: &Harness, keys: &Keys) {
    let g = h.grant("g-root", E164, keys, "root");
    let (status, body, _) = h
        .post(
            ENROLL,
            None,
            h.enroll_body("root", E164, 0, keys, &keys.enroll, Some(g)),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

#[tokio::test]
async fn test_root_then_rotations_build_a_chain() {
    let h = Harness::new().await;
    let k0 = Keys::new(1);
    root(&h, &k0).await;
    let k1 = Keys::new(2);
    let (status, body, _) = h
        .post(
            ENROLL,
            None,
            h.enroll_body("rotate", E164, 1, &k1, &k0.enroll, None),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["generation"], 1);
    let k2 = Keys::new(3);
    let (status, _, _) = h
        .post(
            ENROLL,
            None,
            h.enroll_body("rotate", E164, 2, &k2, &k1.enroll, None),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let chain = h.history(E164);
    assert_eq!(
        chain.iter().map(|r| r.link.kind).collect::<Vec<_>>(),
        [Kind::Root, Kind::Rotate, Kind::Rotate]
    );
    assert_eq!(chain[2].link.discovery_key, k2.discovery);
}

#[tokio::test]
async fn test_enrollment_stores_outputs_for_the_key_epoch_and_the_next_three() {
    let h = Harness::new().await;
    root(&h, &Keys::new(1)).await;
    let l = label(E164);
    for e in KEY_EPOCH..=KEY_EPOCH + 3 {
        let server = mcd_core::l1::oprf::epoch_server(&SEED, e).unwrap();
        let want = mcd_core::l1::oprf::evaluate(&server, E164).unwrap().0;
        assert_eq!(h.store.output(&l, e), Some(want), "key epoch {e}");
    }
    assert_eq!(h.store.output(&l, KEY_EPOCH + 4), None);
    assert_eq!(h.store.output(&l, KEY_EPOCH - 1), None);
}

#[test]
fn test_outputs_ahead_stop_at_the_last_key_epoch() {
    let epochs = |e| {
        mcd_directory::ahead_servers(&SEED, e)
            .unwrap()
            .into_iter()
            .map(|(e, _)| e)
            .collect::<Vec<_>>()
    };
    assert_eq!(epochs(4), [4, 5, 6, 7]);
    assert_eq!(epochs(u32::MAX - 1), [u32::MAX - 1, u32::MAX]);
}

#[tokio::test]
async fn test_replayed_grant_jti_is_refused() {
    let h = Harness::new().await;
    let k = Keys::new(1);
    let g = h.grant("g-1", E164, &k, "root");
    let body = h.enroll_body("root", E164, 0, &k, &k.enroll, Some(g));
    let (status, _, _) = h.post(ENROLL, None, body.clone()).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, resp, _) = h.post(ENROLL, None, body).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(resp["error"], "grant_replayed");
}

#[tokio::test]
async fn test_root_grant_for_a_number_that_has_a_key_is_refused() {
    let h = Harness::new().await;
    let k0 = Keys::new(1);
    root(&h, &k0).await;
    let k1 = Keys::new(2);
    let g = h.grant("g-2", E164, &k1, "root");
    let (status, body, _) = h
        .post(
            ENROLL,
            None,
            h.enroll_body("root", E164, 0, &k1, &k1.enroll, Some(g)),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "kind_mismatch");
    assert_eq!(h.history(E164).len(), 1);
}

#[tokio::test]
async fn test_reroot_appends_the_next_generation() {
    let h = Harness::new().await;
    let k0 = Keys::new(1);
    root(&h, &k0).await;
    // Seed lost: the new keys are self-signed and the grant authorizes them.
    let k1 = Keys::new(2);
    let g = h.grant("g-3", E164, &k1, "reroot");
    let (status, body, _) = h
        .post(
            ENROLL,
            None,
            h.enroll_body("reroot", E164, 1, &k1, &k1.enroll, Some(g)),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let cur = h.history(E164).pop().unwrap();
    assert_eq!((cur.link.kind, cur.link.generation), (Kind::Reroot, 1));
}

#[tokio::test]
async fn test_reroot_without_a_record_is_refused() {
    let h = Harness::new().await;
    let k = Keys::new(1);
    let g = h.grant("g-4", E164, &k, "reroot");
    let (status, body, _) = h
        .post(
            ENROLL,
            None,
            h.enroll_body("reroot", E164, 0, &k, &k.enroll, Some(g)),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "kind_mismatch");
}

#[tokio::test]
async fn test_bad_chain_signature_is_refused() {
    let h = Harness::new().await;
    let k0 = Keys::new(1);
    root(&h, &k0).await;
    let k1 = Keys::new(2);
    // Signed by the new key instead of generation 0's.
    let (status, body, _) = h
        .post(
            ENROLL,
            None,
            h.enroll_body("rotate", E164, 1, &k1, &k1.enroll, None),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "bad_signature");
    // Signed correctly but over a different number.
    let mut b = h.enroll_body("rotate", "+14155550199", 1, &k1, &k0.enroll, None);
    b["phoneNumber"] = json!(E164);
    let (status, _, _) = h.post(ENROLL, None, b).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(h.history(E164).len(), 1);
}

#[tokio::test]
async fn test_rotation_must_be_the_next_generation() {
    let h = Harness::new().await;
    let k0 = Keys::new(1);
    root(&h, &k0).await;
    let k1 = Keys::new(2);
    let (status, body, _) = h
        .post(
            ENROLL,
            None,
            h.enroll_body("rotate", E164, 2, &k1, &k0.enroll, None),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "wrong_generation");
    let (status, _, _) = h
        .post(
            ENROLL,
            None,
            h.enroll_body("rotate", "+14155550100", 1, &k1, &k0.enroll, None),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "no record to rotate, reported as a bad signature"
    );
}

#[tokio::test]
async fn test_grant_must_match_number_key_and_kind() {
    let h = Harness::new().await;
    let k = Keys::new(1);
    let other = Keys::new(2);
    for (i, grant) in [
        h.grant("m-1", "+14155550199", &k, "root"),
        h.grant("m-2", E164, &other, "root"),
        h.grant("m-3", E164, &k, "reroot"),
        // The right discovery key, but committed with another enrollment key.
        h.grant_with(
            "m-4",
            E164,
            &B64.encode(enroll::grant_commitment(
                1,
                &k.discovery,
                &other.enroll_pub(),
            )),
            "root",
            "mcd-enroll+jwt",
            h.t0 + 300,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let (status, body, _) = h
            .post(
                ENROLL,
                None,
                h.enroll_body("root", E164, 0, &k, &k.enroll, Some(grant)),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "case {i}");
        assert_eq!(body["error"], "grant_mismatch");
    }
}

#[tokio::test]
async fn test_grant_checks_typ_expiry_audience_and_signature() {
    let h = Harness::new().await;
    let k = Keys::new(1);
    let pk = k.commitment();
    let cases = [
        // An access-token typ is not a grant.
        h.grant_with("t-1", E164, &pk, "root", "at+jwt", h.t0 + 300),
        // Rejected at exp, with no leeway.
        h.grant_with("t-2", E164, &pk, "root", "mcd-enroll+jwt", h.t0),
        h.grant_with("t-3", E164, &pk, "root", "mcd-enroll+jwt", h.t0 - 1),
        // An access token presented as a grant.
        h.token(mcd_directory::AUDIENCE, "mcd:oprf", 2, "1:a"),
        "garbage".to_string(),
    ];
    for (i, g) in cases.into_iter().enumerate() {
        let (status, body, _) = h
            .post(
                ENROLL,
                None,
                h.enroll_body("root", E164, 0, &k, &k.enroll, Some(g)),
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "case {i}");
        assert_eq!(body["error"], "invalid_grant");
    }
    let (status, _, _) = h
        .post(
            ENROLL,
            None,
            h.enroll_body("root", E164, 0, &k, &k.enroll, None),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "root without a grant");
    assert!(h.history(E164).is_empty());
}

#[tokio::test]
async fn test_grant_one_second_before_exp_is_accepted() {
    let h = Harness::new().await;
    let k = Keys::new(1);
    *h.now.lock().unwrap() = h.t0 + 299;
    root(&h, &k).await;
}

#[tokio::test]
async fn test_identity_and_malformed_keys_are_rejected() {
    let h = Harness::new().await;
    let k = Keys::new(1);
    let g = h.grant("i-1", E164, &k, "root");
    let mut b = h.enroll_body("root", E164, 0, &k, &k.enroll, Some(g));
    b["discoveryKey"] = json!(B64.encode([0u8; 32]));
    let (status, body, _) = h.post(ENROLL, None, b.clone()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_key");
    for (field, value) in [
        ("discoveryKey", json!("short")),
        ("phoneNumber", json!("4155550123")),
        ("kind", json!("graft")),
        ("suite", json!(2)),
    ] {
        let mut b = b.clone();
        b[field] = value;
        let (status, _, _) = h.post(ENROLL, None, b).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{field}");
    }
    let mut b = h.enroll_body("rotate", E164, 1, &k, &k.enroll, None);
    b["grant"] = json!("x");
    let (status, _, _) = h.post(ENROLL, None, b).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a rotation carries no grant"
    );
}

#[tokio::test]
async fn test_healthz() {
    let h = Harness::new().await;
    let resp = tower::ServiceExt::oneshot(
        h.app.clone(),
        axum::http::Request::get("/healthz")
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_log_key_evaluation_verifies_and_gives_the_enrollment_label() {
    let h = Harness::new().await;
    let t = h.caller("1:a", Caller::Remaining(10));
    let (clients, els) = blind(&[E164]);
    let (status, body, _) = h
        .post(
            EVAL,
            Some(&t),
            json!({"blindedElements": els, "key": "log"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["key"], "log");
    assert_eq!(h.consumed(), vec![1], "charged like any evaluation");
    let log = mcd_core::l1::oprf::log_server(&SEED).unwrap();
    let el = EvaluationElement::deserialize(
        &B64.decode(body["evaluatedElements"][0].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    let proof = Proof::deserialize(&B64.decode(body["proof"].as_str().unwrap()).unwrap()).unwrap();
    let input = mcd_core::l1::oprf::oprf_input(E164).unwrap();
    // Verified against k_log's public key, which the manifest carries as log_public_key.
    let out = clients[0]
        .finalize(&input, &el, &proof, log.get_public_key())
        .unwrap();
    let mut o = [0u8; 64];
    o.copy_from_slice(&out);
    assert_eq!(
        enroll::label(&mcd_core::l1::oprf::OprfOutput(o)),
        label(E164)
    );
    // The default key is k_epoch, whose proof does not verify under k_log.
    let (_, body, _) = h
        .post(EVAL, Some(&t), json!({"blindedElements": els}))
        .await;
    assert_eq!(body["key"], "epoch");
    let (_, body, _) = h
        .post(
            EVAL,
            Some(&t),
            json!({"blindedElements": els, "key": "other"}),
        )
        .await;
    assert_eq!(body["error"], "invalid_request");
}

#[tokio::test]
async fn test_rotation_signed_over_a_wrong_prev_is_refused() {
    let h = Harness::new().await;
    let k0 = Keys::new(1);
    root(&h, &k0).await;
    let k1 = Keys::new(2);
    let b = h.enroll_body_with_prev("rotate", E164, 1, &k1, &k0.enroll, None, [0u8; 32]);
    let (status, body, _) = h.post(ENROLL, None, b).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "bad_signature");
    // A generation-2 rotation must name generation 1's record, not the root's.
    let (status, _, _) = h
        .post(
            ENROLL,
            None,
            h.enroll_body("rotate", E164, 1, &k1, &k0.enroll, None),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let k2 = Keys::new(3);
    let root_hash = enroll::record_hash(&label(E164), &h.history(E164)[0]);
    let b = h.enroll_body_with_prev("rotate", E164, 2, &k2, &k1.enroll, None, root_hash);
    let (status, _, _) = h.post(ENROLL, None, b).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn test_small_order_enroll_key_is_rejected() {
    let h = Harness::new().await;
    let k = Keys::new(1);
    let g = h.grant("so-1", E164, &k, "root");
    let mut b = h.enroll_body("root", E164, 0, &k, &k.enroll, Some(g));
    // The identity point encodes as 1 followed by zeros, and it has small order.
    let mut identity = [0u8; 32];
    identity[0] = 1;
    b["enrollKey"] = json!(B64.encode(identity));
    let (status, body, _) = h.post(ENROLL, None, b).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_key");
}

#[tokio::test]
async fn test_non_canonical_enroll_key_encoding_is_rejected() {
    // y + p for small y is a second, non-canonical encoding of the point with coordinate y.
    // ed25519-dalek decodes it, so only the re-encoding check catches it.
    let non_canonical = (2u8..19)
        .flat_map(|y| [0x7fu8, 0xff].map(move |top| (y, top)))
        .map(|(y, top)| {
            let mut b = [0xffu8; 32];
            b[0] = 0xed + y;
            b[31] = top;
            b
        })
        .find(|b| ed25519_dalek::VerifyingKey::from_bytes(b).is_ok_and(|vk| !vk.is_weak()))
        .expect("some y below 19 has a large-order point");
    assert!(enroll::validate_enroll_key(&non_canonical).is_err());

    let h = Harness::new().await;
    let k = Keys::new(1);
    let g = h.grant("nc-1", E164, &k, "root");
    let mut b = h.enroll_body("root", E164, 0, &k, &k.enroll, Some(g));
    b["enrollKey"] = json!(B64.encode(non_canonical));
    let (status, body, _) = h.post(ENROLL, None, b).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_key");
}

#[tokio::test]
async fn test_forged_rotation_looks_the_same_for_absent_and_enrolled_numbers() {
    let h = Harness::new().await;
    let k0 = Keys::new(1);
    root(&h, &k0).await;
    let forger = Keys::new(9);
    let absent = "+14155550111";
    // Generation 0 is wrong for the enrolled number and "no record" for the absent one. Neither
    // may show through before the signature verifies.
    let mut seen = Vec::new();
    for number in [E164, absent] {
        for generation in [0, 1, 7] {
            let b = h.enroll_body("rotate", number, generation, &forger, &forger.enroll, None);
            let (status, body, _) = h.post(ENROLL, None, b).await;
            seen.push((status, body));
        }
    }
    assert!(
        seen.iter()
            .all(|s| *s == (StatusCode::FORBIDDEN, json!({"error": "bad_signature"}))),
        "{seen:?}"
    );
    // The key holder does learn its generation is wrong.
    let k1 = Keys::new(2);
    let b = h.enroll_body("rotate", E164, 3, &k1, &k0.enroll, None);
    let (status, body, _) = h.post(ENROLL, None, b).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::CONFLICT, Some("wrong_generation"))
    );
}

#[tokio::test]
async fn test_recovery_reroot_through_the_public_api_alone() {
    let h = Harness::new().await;
    let k0 = Keys::new(1);
    root(&h, &k0).await;
    let k1 = Keys::new(2);
    let k2 = Keys::new(3);
    let (status, _, _) = h
        .post(
            ENROLL,
            None,
            h.enroll_body("rotate", E164, 1, &k1, &k0.enroll, None),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    // All state lost. The re-root grant fetches what must be signed, without being spent.
    let g = h.grant("rec-1", E164, &k2, "reroot");
    let (status, head, _) = h.post("/v1/enroll/head", None, json!({"grant": g})).await;
    assert_eq!(status, StatusCode::OK, "{head}");
    assert_eq!(head["generation"], 2);
    let prev: [u8; 32] = B64
        .decode(head["prev"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let b = h.enroll_body_with_prev("reroot", E164, 2, &k2, &k2.enroll, Some(g), prev);
    let (status, body, _) = h.post(ENROLL, None, b).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    // A root grant, an absent number and a bad grant are refused.
    let g = h.grant("rec-2", E164, &k2, "root");
    let (status, _, _) = h.post("/v1/enroll/head", None, json!({"grant": g})).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let g = h.grant("rec-3", "+14155550111", &k2, "reroot");
    let (status, body, _) = h.post("/v1/enroll/head", None, json!({"grant": g})).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::CONFLICT, Some("kind_mismatch"))
    );
    let (status, _, _) = h.post("/v1/enroll/head", None, json!({"grant": "x"})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = h.post("/v1/enroll/head", None, json!({})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_consume_carries_a_cached_id_token_beside_the_user_bearer() {
    let h = Harness::with_id_token().await;
    h.relay.lock().unwrap().id_token_ttl = 3600;
    let t = h.caller("1:a", Caller::Remaining(10));
    let (_, els) = blind(&[E164]);
    for _ in 0..3 {
        let (status, _, _) = h
            .post(EVAL, Some(&t), json!({"blindedElements": els}))
            .await;
        assert_eq!(status, StatusCode::OK);
    }
    let g = h.relay.lock().unwrap();
    // One metadata fetch for three consumes, for the internal base URL with no path.
    assert_eq!(g.id_token_audiences.len(), 1);
    assert!(g.id_token_audiences[0].starts_with("http://127.0.0.1:"));
    assert!(!g.id_token_audiences[0].ends_with('/'));
    assert!(g.serverless_auth.iter().all(|a| {
        a.as_deref()
            .is_some_and(|a| a.starts_with("Bearer e30.") && a.ends_with(".sig1"))
    }));
    // The user's bearer still reached trust-relay, which is how it found the caller.
    assert_eq!(g.consumed.len(), 3);
}

#[tokio::test]
async fn test_id_token_near_expiry_is_refreshed() {
    let h = Harness::with_id_token().await;
    // Inside the refresh margin, so no issued token is reused.
    h.relay.lock().unwrap().id_token_ttl = 120;
    let t = h.caller("1:a", Caller::Remaining(10));
    let (_, els) = blind(&[E164]);
    for _ in 0..2 {
        h.post(EVAL, Some(&t), json!({"blindedElements": els}))
            .await;
    }
    let g = h.relay.lock().unwrap();
    assert_eq!(g.id_token_audiences.len(), 2);
    assert_eq!(
        g.serverless_auth
            .iter()
            .map(|a| a.as_deref().unwrap().rsplit('.').next().unwrap().to_owned())
            .collect::<Vec<_>>(),
        ["sig1", "sig2"]
    );
}

#[tokio::test]
async fn test_metadata_failure_is_503_and_never_an_unauthenticated_consume() {
    let h = Harness::with_id_token().await;
    h.relay.lock().unwrap().metadata_fails = true;
    let t = h.caller("1:a", Caller::Remaining(10));
    let (_, els) = blind(&[E164]);
    let (status, body, _) = h
        .post(EVAL, Some(&t), json!({"blindedElements": els}))
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"], "unavailable");
    // Right after a failure the next request fails at once, without another metadata call.
    let (status, _, _) = h
        .post(EVAL, Some(&t), json!({"blindedElements": els}))
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(h.relay.lock().unwrap().id_token_audiences.len(), 1);
    assert!(h.consumed().is_empty());
}

#[tokio::test]
async fn test_failed_refresh_keeps_sending_an_unexpired_token() {
    let h = Harness::with_id_token().await;
    // Inside the refresh margin but minutes from `exp`.
    h.relay.lock().unwrap().id_token_ttl = 120;
    let t = h.caller("1:a", Caller::Remaining(10));
    let (_, els) = blind(&[E164]);
    h.post(EVAL, Some(&t), json!({"blindedElements": els}))
        .await;
    h.relay.lock().unwrap().metadata_fails = true;
    let (status, _, _) = h
        .post(EVAL, Some(&t), json!({"blindedElements": els}))
        .await;
    assert_eq!(status, StatusCode::OK);
    let g = h.relay.lock().unwrap();
    assert_eq!(g.id_token_audiences.len(), 2);
    assert!(g.serverless_auth[1].as_deref().unwrap().ends_with(".sig1"));
}

#[tokio::test]
async fn test_no_id_token_header_when_switched_off() {
    let h = Harness::new().await;
    let t = h.caller("1:a", Caller::Remaining(10));
    let (_, els) = blind(&[E164]);
    let (status, _, _) = h
        .post(EVAL, Some(&t), json!({"blindedElements": els}))
        .await;
    assert_eq!(status, StatusCode::OK);
    let g = h.relay.lock().unwrap();
    assert_eq!(g.serverless_auth, [None]);
    assert!(g.id_token_audiences.is_empty());
}

// ---- deletion ----

const DELETE: &str = "/v1/enroll/delete";

#[tokio::test]
async fn test_delete_removes_the_chain_and_outputs_and_a_root_starts_again() {
    let h = Harness::new().await;
    root(&h, &Keys::new(1)).await;
    let (status, body, _) = h
        .post(DELETE, None, json!({"grant": h.delete_grant("d-1", E164)}))
        .await;
    assert_eq!(
        (status, body),
        (StatusCode::NO_CONTENT, serde_json::Value::Null)
    );
    assert!(h.history(E164).is_empty());
    for e in KEY_EPOCH..=KEY_EPOCH + 3 {
        assert_eq!(h.store.output(&label(E164), e), None);
    }
    // The chain is gone, so the number enrolls again as a root at generation 0.
    let k = Keys::new(2);
    let g = h.grant("d-root", E164, &k, "root");
    let (status, body, _) = h
        .post(
            ENROLL,
            None,
            h.enroll_body("root", E164, 0, &k, &k.enroll, Some(g)),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

#[tokio::test]
async fn test_delete_answers_the_same_for_a_number_never_enrolled() {
    let h = Harness::new().await;
    root(&h, &Keys::new(1)).await;
    let enrolled = h
        .post(DELETE, None, json!({"grant": h.delete_grant("d-2", E164)}))
        .await;
    let absent = h
        .post(
            DELETE,
            None,
            json!({"grant": h.delete_grant("d-3", "+447700900123")}),
        )
        .await;
    assert_eq!((enrolled.0, enrolled.1), (absent.0, absent.1));
    assert_eq!(absent.0, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn test_delete_takes_only_a_delete_grant_without_pk_once() {
    let h = Harness::new().await;
    let k = Keys::new(1);
    root(&h, &k).await;
    // A root or re-root grant, which carries a `pk`, is refused, and stays spent.
    for (jti, kind) in [("x-1", "root"), ("x-2", "reroot")] {
        let (status, body, _) = h
            .post(DELETE, None, json!({"grant": h.grant(jti, E164, &k, kind)}))
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{kind}");
        assert_eq!(body["error"], "grant_mismatch");
    }
    // `kind: delete` with a `pk` is refused too: the kind fixes whether `pk` is present.
    let with_pk = h.grant_with(
        "x-3",
        E164,
        &k.commitment(),
        "delete",
        "mcd-enroll+jwt",
        h.t0 + 300,
    );
    let (status, _, _) = h.post(DELETE, None, json!({"grant": with_pk})).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    assert_eq!(h.history(E164).len(), 1, "nothing was deleted");

    // An explicit `"pk": null` reads as an omitted `pk`, as trust-relay reads it.
    let null_pk = h.delete_grant_with("x-5", E164, Some(("pk", serde_json::Value::Null)));
    let (status, _, _) = h.post(DELETE, None, json!({"grant": null_pk})).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(h.history(E164).is_empty());
    let g = h.delete_grant("x-4", E164);
    let (status, _, _) = h.post(DELETE, None, json!({"grant": g.clone()})).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, body, _) = h.post(DELETE, None, json!({"grant": g})).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "grant_replayed");
    let (status, _, _) = h
        .post(DELETE, None, json!({"grant": "x", "extra": 1}))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_a_delete_grant_never_enrolls_or_recovers() {
    let h = Harness::new().await;
    let k = Keys::new(1);
    let (status, body, _) = h
        .post(
            ENROLL,
            None,
            h.enroll_body(
                "root",
                E164,
                0,
                &k,
                &k.enroll,
                Some(h.delete_grant("y-1", E164)),
            ),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "grant_mismatch");
    root(&h, &k).await;
    let (status, _, _) = h
        .post(
            "/v1/enroll/head",
            None,
            json!({"grant": h.delete_grant("y-2", E164)}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}
