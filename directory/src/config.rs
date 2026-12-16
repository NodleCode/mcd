//! Configuration from the environment. Errors name the variable, never its value.

use std::sync::Arc;

use trust_auth::{TokenVerifier, VerifierConfig};

use crate::grant::{GrantVerifier, JwksSource};
use crate::quota::{IdToken, QuotaClient};
use crate::store::UserStore;
use crate::{AUDIENCE, AppState, MAX_BATCH, system_clock};

#[derive(Clone, PartialEq, Eq)]
pub struct Config {
    pub listen: String,
    /// The OPRF seed. Custody is a deployment concern, out of this crate's scope.
    pub oprf_seed: [u8; 32],
    pub key_epoch: u32,
    /// Trusted `iss` values for access tokens.
    pub token_issuers: Vec<String>,
    /// Trusted `iss` values for enrollment grants.
    pub grant_issuers: Vec<String>,
    pub jwks_url: String,
    pub trust_relay_internal: String,
    pub trust_relay_public: String,
    /// PostgreSQL connection URL for the user table. Carries the password, so never formatted.
    pub database_url: String,
    pub database_max_connections: u32,
    /// The metadata server to fetch trust-relay-internal's ID token from, or `None` to send
    /// none (tests, local runs). Set by `MCD_TRUST_RELAY_ID_TOKEN=metadata`.
    pub id_token_metadata: Option<String>,
}

impl core::fmt::Debug for Config {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Config")
            .field("listen", &self.listen)
            .field("key_epoch", &self.key_epoch)
            .field("database_max_connections", &self.database_max_connections)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error("{0} is not set")]
    Missing(&'static str),
    #[error("{0} is malformed")]
    Malformed(&'static str),
    #[error("could not build the token verifier")]
    Verifier,
    #[error("could not derive the OPRF key")]
    Oprf,
}

fn list(v: &str) -> Vec<String> {
    v.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

impl Config {
    /// Reads `MCD_*` variables through `get`, so tests need not touch the process environment.
    pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let req = |k: &'static str| {
            get(k)
                .filter(|v| !v.is_empty())
                .ok_or(ConfigError::Missing(k))
        };
        let seed_hex = req("MCD_OPRF_SEED_HEX")?;
        let mut oprf_seed = [0u8; 32];
        if seed_hex.len() != 64 {
            return Err(ConfigError::Malformed("MCD_OPRF_SEED_HEX"));
        }
        for (o, pair) in oprf_seed
            .iter_mut()
            .zip(seed_hex.as_bytes().chunks_exact(2))
        {
            *o = std::str::from_utf8(pair)
                .ok()
                .and_then(|p| u8::from_str_radix(p, 16).ok())
                .ok_or(ConfigError::Malformed("MCD_OPRF_SEED_HEX"))?;
        }
        let token_issuers = list(&req("MCD_TOKEN_ISSUERS")?);
        let grant_issuers = get("MCD_GRANT_ISSUERS")
            .map(|v| list(&v))
            .filter(|l| !l.is_empty())
            .unwrap_or_else(|| token_issuers.clone());
        Ok(Self {
            listen: get("MCD_LISTEN").unwrap_or_else(|| "0.0.0.0:8080".into()),
            oprf_seed,
            key_epoch: req("MCD_KEY_EPOCH")?
                .parse()
                .map_err(|_| ConfigError::Malformed("MCD_KEY_EPOCH"))?,
            token_issuers,
            grant_issuers,
            jwks_url: req("MCD_JWKS_URL")?,
            trust_relay_internal: req("MCD_TRUST_RELAY_INTERNAL_URL")?,
            trust_relay_public: req("MCD_TRUST_RELAY_PUBLIC_URL")?,
            // Parsed here so a typo is named at startup. The driver's error is dropped: it can
            // quote the URL, password included.
            database_url: req("MCD_DATABASE_URL").and_then(|u| {
                u.parse::<sqlx::postgres::PgConnectOptions>()
                    .map(|_| u)
                    .map_err(|_| ConfigError::Malformed("MCD_DATABASE_URL"))
            })?,
            // Explicit, so production never drops the header because a variable went missing:
            // `off` sends no ID token and is meant for tests and local runs only.
            id_token_metadata: match get("MCD_TRUST_RELAY_ID_TOKEN").as_deref() {
                None | Some("") | Some("off") => None,
                Some("metadata") => Some(format!(
                    "http://{}",
                    get("GCE_METADATA_HOST")
                        .filter(|h| !h.is_empty())
                        .unwrap_or_else(|| "metadata.google.internal".into())
                )),
                Some(_) => return Err(ConfigError::Malformed("MCD_TRUST_RELAY_ID_TOKEN")),
            },
            database_max_connections: match get("MCD_DATABASE_MAX_CONNECTIONS") {
                None => 10,
                Some(v) => v
                    .parse()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or(ConfigError::Malformed("MCD_DATABASE_MAX_CONNECTIONS"))?,
            },
        })
    }

    pub fn state<S: UserStore>(&self, store: Arc<S>) -> Result<AppState<S>, ConfigError> {
        let tokens = TokenVerifier::new(
            VerifierConfig::new(self.token_issuers.clone(), AUDIENCE).jwks_url(&self.jwks_url),
        )
        .map_err(|_| ConfigError::Verifier)?;
        let oprf = mcd_core::l1::oprf::epoch_server(&self.oprf_seed, self.key_epoch)
            .map_err(|_| ConfigError::Oprf)?;
        let log = mcd_core::l1::oprf::log_server(&self.oprf_seed).map_err(|_| ConfigError::Oprf)?;
        let ahead =
            crate::ahead_servers(&self.oprf_seed, self.key_epoch).map_err(|_| ConfigError::Oprf)?;
        Ok(AppState {
            tokens: Arc::new(tokens),
            grants: Arc::new(GrantVerifier::new(
                JwksSource::Url(self.jwks_url.clone()),
                self.grant_issuers.clone(),
            )),
            quota: match &self.id_token_metadata {
                None => QuotaClient::new(&self.trust_relay_internal, &self.trust_relay_public),
                Some(metadata) => {
                    QuotaClient::new(&self.trust_relay_internal, &self.trust_relay_public)
                        .with_id_token(IdToken::from_metadata(metadata, &self.trust_relay_internal))
                }
            },
            oprf: Arc::new(oprf),
            log: Arc::new(log),
            key_epoch: self.key_epoch,
            ahead: Arc::new(ahead),
            max_batch: MAX_BATCH,
            store,
            clock: system_clock(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::MemoryStore;
    use std::collections::HashMap;

    fn env(overrides: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let mut m: HashMap<String, String> = [
            ("MCD_OPRF_SEED_HEX", "0a".repeat(32).as_str()),
            ("MCD_KEY_EPOCH", "3"),
            ("MCD_TOKEN_ISSUERS", "https://a.test, https://b.test"),
            ("MCD_JWKS_URL", "https://a.test/.well-known/jwks.json"),
            ("MCD_TRUST_RELAY_INTERNAL_URL", "http://internal.test"),
            ("MCD_TRUST_RELAY_PUBLIC_URL", "https://a.test"),
            ("MCD_DATABASE_URL", "postgres://mcd:hunter2@db.test/mcd"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
        for (k, v) in overrides {
            m.insert((*k).to_owned(), (*v).to_owned());
        }
        move |k| m.get(k).cloned()
    }

    #[test]
    fn test_from_env_reads_defaults_and_lists() {
        let c = Config::from_env(env(&[])).unwrap();
        assert_eq!(c.oprf_seed, [0x0a; 32]);
        assert_eq!(c.key_epoch, 3);
        assert_eq!(c.token_issuers, ["https://a.test", "https://b.test"]);
        assert_eq!(c.grant_issuers, c.token_issuers);
        assert_eq!(c.listen, "0.0.0.0:8080");
        assert_eq!(c.database_max_connections, 10);
        assert_eq!(c.id_token_metadata, None);
        let c = Config::from_env(env(&[("MCD_TRUST_RELAY_ID_TOKEN", "metadata")])).unwrap();
        assert_eq!(
            c.id_token_metadata.as_deref(),
            Some("http://metadata.google.internal")
        );
        let c = Config::from_env(env(&[
            ("MCD_TRUST_RELAY_ID_TOKEN", "metadata"),
            ("GCE_METADATA_HOST", "127.0.0.1:8188"),
        ]))
        .unwrap();
        assert_eq!(
            c.id_token_metadata.as_deref(),
            Some("http://127.0.0.1:8188")
        );
        c.state(Arc::new(MemoryStore::default())).unwrap();
        assert_eq!(
            Config::from_env(env(&[("MCD_TRUST_RELAY_ID_TOKEN", "yes")])).unwrap_err(),
            ConfigError::Malformed("MCD_TRUST_RELAY_ID_TOKEN")
        );
        let c = Config::from_env(env(&[("MCD_DATABASE_MAX_CONNECTIONS", "4")])).unwrap();
        assert_eq!(c.database_max_connections, 4);
        let c = Config::from_env(env(&[("MCD_GRANT_ISSUERS", "https://auth.test")])).unwrap();
        assert_eq!(c.grant_issuers, ["https://auth.test"]);
    }

    #[test]
    fn test_from_env_names_the_variable_never_the_value() {
        let secret = "zz".repeat(32);
        let err = Config::from_env(env(&[("MCD_OPRF_SEED_HEX", &secret)])).unwrap_err();
        assert_eq!(err, ConfigError::Malformed("MCD_OPRF_SEED_HEX"));
        assert!(!err.to_string().contains("zz"));
        assert_eq!(
            Config::from_env(env(&[("MCD_OPRF_SEED_HEX", "0a")])).unwrap_err(),
            ConfigError::Malformed("MCD_OPRF_SEED_HEX")
        );
        assert_eq!(
            Config::from_env(env(&[("MCD_KEY_EPOCH", "x")])).unwrap_err(),
            ConfigError::Malformed("MCD_KEY_EPOCH")
        );
        assert_eq!(
            Config::from_env(env(&[("MCD_JWKS_URL", "")])).unwrap_err(),
            ConfigError::Missing("MCD_JWKS_URL")
        );
        let err = Config::from_env(env(&[(
            "MCD_DATABASE_URL",
            "postgres://u:hunter2@h:port/db",
        )]));
        assert_eq!(err.unwrap_err(), ConfigError::Malformed("MCD_DATABASE_URL"));
        assert_eq!(
            Config::from_env(env(&[("MCD_DATABASE_MAX_CONNECTIONS", "0")])).unwrap_err(),
            ConfigError::Malformed("MCD_DATABASE_MAX_CONNECTIONS")
        );
    }

    #[test]
    fn test_debug_omits_the_seed() {
        let c = Config::from_env(env(&[])).unwrap();
        let d = format!("{c:?}");
        assert!(!d.contains("10, 10") && !d.contains("oprf_seed"), "{d}");
        assert!(!d.contains("hunter2") && !d.contains("database_url"), "{d}");
    }

    #[tokio::test]
    async fn test_state_builds_from_config() {
        let c = Config::from_env(env(&[])).unwrap();
        let st = c.state(Arc::new(MemoryStore::default())).unwrap();
        assert_eq!(st.key_epoch, 3);
        assert_eq!(
            st.ahead.iter().map(|(e, _)| *e).collect::<Vec<_>>(),
            [3, 4, 5, 6]
        );
        let hex = |k: [u8; 32]| k.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let log = mcd_core::l1::oprf::public_key(&st.log);
        let e3 = mcd_core::l1::oprf::public_key(&st.oprf);
        let line = crate::public_keys_hex(&st);
        assert!(
            line.starts_with(&format!("log={} epoch3={}", hex(log), hex(e3))),
            "{line}"
        );
        assert_eq!(line.matches(" epoch").count(), 4);
        assert_eq!(st.max_batch, MAX_BATCH);
        assert!((st.clock)() > 1_700_000_000);
        let mut no_issuer = c.clone();
        no_issuer.token_issuers.clear();
        assert_eq!(
            no_issuer.state(Arc::new(MemoryStore::default())).err(),
            Some(ConfigError::Verifier)
        );
    }
}
