//! Merge gate for AGENTS.md "Never log": runs every route, success and failure paths, with a
//! TRACE-level subscriber over the whole process (dependencies included) and asserts no E.164,
//! token, grant, key or element appears in what was emitted, in any of the encodings used here.

mod common;

use std::io::Write;
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64};
use common::*;
use serde_json::{Value, json};

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Every spelling of a secret this test can reasonably expect a careless log line to use.
fn spellings(secret: &[u8]) -> Vec<String> {
    vec![
        B64.encode(secret),
        STANDARD.encode(secret),
        hex(secret),
        hex(secret).to_uppercase(),
        format!("{secret:?}"),
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn test_no_number_token_or_key_reaches_the_logs() {
    let cap = Capture::default();
    let writer = cap.clone();
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .try_init()
        .expect("only this test installs a subscriber");

    // As deployed: every consume also carries an ID token for trust-relay-internal.
    let h = Harness::with_id_token().await;
    h.relay.lock().unwrap().id_token_ttl = 3600;
    let mut secrets: Vec<String> =
        vec![E164.into(), E164.trim_start_matches('+').into(), hex(&SEED)];
    let mut post = |path: &'static str, bearer: Option<String>, body: Value| {
        secrets.extend(bearer.clone());
        secrets.push(body.to_string());
        for v in body.as_object().into_iter().flat_map(|o| o.values()) {
            match v {
                Value::String(s) if s.len() > 8 => secrets.push(s.clone()),
                Value::Array(a) => {
                    secrets.extend(a.iter().filter_map(|e| e.as_str().map(str::to_owned)))
                }
                _ => {}
            }
        }
        let h = &h;
        async move { h.post(path, bearer.as_deref(), body).await }
    };

    // Evaluation: success, quota exhausted, refused upstream, invalid element, wrong audience.
    let ok = h.caller("1:ok", Caller::Remaining(3));
    let (_, els) = blind(&[E164, "+447700900123"]);
    let (_, resp, _) = post(
        "/v1/evaluate",
        Some(ok.clone()),
        json!({"blindedElements": els}),
    )
    .await;
    let evaluated: Vec<String> = resp["evaluatedElements"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e.as_str().unwrap().to_owned())
        .chain([resp["proof"].as_str().unwrap().to_owned()])
        .collect();
    post("/v1/evaluate", Some(ok), json!({"blindedElements": els})).await;
    let refused = h.caller("1:no", Caller::Refuse(403, "phone_unverified"));
    post(
        "/v1/evaluate",
        Some(refused),
        json!({"blindedElements": els}),
    )
    .await;
    let bad = h.caller("1:bad", Caller::Remaining(9));
    post(
        "/v1/evaluate",
        Some(bad),
        json!({"blindedElements": [B64.encode([0u8; 32])]}),
    )
    .await;
    let wallet = h.token(
        "nodle-backend",
        "mcd:oprf",
        1,
        "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266",
    );
    post(
        "/v1/evaluate",
        Some(wallet),
        json!({"blindedElements": els}),
    )
    .await;

    // Enrollment: root, replay, rotation, bad signature, grant mismatch, re-root.
    let k0 = Keys::new(1);
    let k1 = Keys::new(2);
    let k2 = Keys::new(3);
    let g = h.grant("log-1", E164, &k0, "root");
    let root = h.enroll_body("root", E164, 0, &k0, &k0.enroll, Some(g));
    post("/v1/enroll", None, root.clone()).await;
    post("/v1/enroll", None, root).await;
    post(
        "/v1/enroll",
        None,
        h.enroll_body("rotate", E164, 1, &k1, &k0.enroll, None),
    )
    .await;
    post(
        "/v1/enroll",
        None,
        h.enroll_body("rotate", E164, 2, &k2, &k2.enroll, None),
    )
    .await;
    let g = h.grant("log-2", "+14155550199", &k2, "reroot");
    post(
        "/v1/enroll",
        None,
        h.enroll_body("reroot", E164, 2, &k2, &k2.enroll, Some(g)),
    )
    .await;
    let g = h.grant("log-3", E164, &k2, "reroot");
    post(
        "/v1/enroll",
        None,
        h.enroll_body("reroot", E164, 2, &k2, &k2.enroll, Some(g)),
    )
    .await;
    assert_eq!(h.history(E164).len(), 3, "the flows above ran");

    for k in [&k0, &k1, &k2] {
        secrets.extend(spellings(&k.discovery));
        secrets.extend(spellings(&k.enroll_pub()));
        secrets.extend(spellings(k.enroll.as_bytes()));
    }
    secrets.extend(evaluated);
    // Derived from the number, so it must not appear either.
    secrets.extend(spellings(&label(E164)));
    // So are the stored k_epoch outputs.
    for e in KEY_EPOCH..=KEY_EPOCH + 3 {
        let out = h.store.output(&label(E164), e).expect("enrolled above");
        secrets.extend(spellings(&out));
    }
    let id_tokens: Vec<String> = h
        .relay
        .lock()
        .unwrap()
        .serverless_auth
        .iter()
        .flatten()
        .map(|a| a.trim_start_matches("Bearer ").to_owned())
        .collect();
    assert!(!id_tokens.is_empty(), "the flows above consumed quota");
    secrets.extend(id_tokens);

    let logs = String::from_utf8(cap.0.lock().unwrap().clone()).unwrap();
    assert!(
        logs.contains("evaluated batch") && logs.contains("enrolled"),
        "capture is live:\n{logs}"
    );
    for (i, s) in secrets.iter().enumerate() {
        assert!(!logs.contains(s.as_str()), "secret #{i} reached the logs");
    }
}
